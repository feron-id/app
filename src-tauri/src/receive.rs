use std::{fs, io::ErrorKind, path::PathBuf, time::Duration};

use anchor_client::{RpcClient, TrustedChain, VerificationPolicy};
use anchor_identity::{IdentityAction, apply_inception, apply_ordinary_event};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::{Client, Url, header::CONTENT_TYPE, redirect::Policy};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tauri::{
    AppHandle, Manager, Wry,
    plugin::{Builder, PluginHandle, TauriPlugin},
};
use time::OffsetDateTime;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::{
    credential::{self, MAX_JWT_BYTES},
    onboarding::{GENESIS, RPC_URL, enrolled_did},
};

#[derive(Default)]
pub struct State(Mutex<Option<String>>);

#[derive(Deserialize)]
struct ScanResult {
    contents: Option<String>,
}

#[derive(Serialize)]
pub struct Summary {
    id: String,
    title: String,
    issuer: String,
    issuer_name: String,
}

pub fn scanner() -> TauriPlugin<Wry> {
    Builder::new("credential-scanner")
        .setup(|app, api| {
            let handle = api.register_android_plugin("id.feron.app", "CredentialScanner")?;
            app.manage(handle);

            Ok(())
        })
        .build()
}

#[tauri::command]
pub async fn scan_credential(app: AppHandle) -> Result<Option<Summary>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        tauri::async_runtime::block_on(async {
            scan(&app).await.map_err(|error| error.to_string())
        })
    })
    .await
    .map_err(|error| error.to_string())?
}

async fn scan(app: &AppHandle) -> Result<Option<Summary>> {
    let did = enrolled_did(app)?;
    let state = app.state::<State>();
    let mut pending = state.0.lock().await;
    *pending = None;

    let result: ScanResult = app
        .state::<PluginHandle<Wry>>()
        .run_mobile_plugin("scan", ())?;
    let Some(contents) = result.contents else {
        return Ok(None);
    };

    let jwt = fetch(&contents).await?;
    let summary = verify(&jwt, &did).await?;
    *pending = Some(jwt);

    Ok(Some(summary))
}

#[tauri::command]
pub async fn save_credential(app: AppHandle) -> Result<Vec<Summary>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        tauri::async_runtime::block_on(async {
            save(&app).await.map_err(|error| error.to_string())
        })
    })
    .await
    .map_err(|error| error.to_string())?
}

async fn save(app: &AppHandle) -> Result<Vec<Summary>> {
    let state = app.state::<State>();
    let mut pending = state.0.lock().await;
    let jwt = pending.as_deref().context("Scan a credential first.")?;
    let did = enrolled_did(app)?;
    let summary = verify(jwt, &did).await?;
    let directory = credentials_dir(app)?;
    fs::create_dir_all(&directory)?;
    let path = directory.join(format!("{}.jwt", summary.id));

    if !path.exists() {
        let temporary = path.with_extension("tmp");
        fs::write(&temporary, jwt.as_bytes())?;
        fs::rename(temporary, path)?;
    }

    *pending = None;

    list(app)
}

#[tauri::command]
pub fn list_credentials(app: AppHandle) -> Result<Vec<Summary>, String> {
    list(&app).map_err(|error| error.to_string())
}

#[tauri::command]
pub async fn discard_credential(state: tauri::State<'_, State>) -> Result<(), String> {
    *state.0.lock().await = None;

    Ok(())
}

fn credentials_dir(app: &AppHandle) -> Result<PathBuf> {
    Ok(app.path().app_data_dir()?.join("credentials"))
}

fn list(app: &AppHandle) -> Result<Vec<Summary>> {
    let did = enrolled_did(app)?;
    let entries = match fs::read_dir(credentials_dir(app)?) {
        Ok(entries) => entries,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let mut summaries = Vec::new();

    for entry in entries {
        let path = entry?.path();
        if path.extension().and_then(|value| value.to_str()) != Some("jwt") {
            continue;
        }
        let jwt = fs::read_to_string(&path)?;
        let parsed = credential::parse(&jwt)?;
        if parsed.subject == did {
            summaries.push(summary(&jwt, parsed));
        }
    }
    summaries.sort_by(|a, b| a.title.cmp(&b.title).then_with(|| a.id.cmp(&b.id)));

    Ok(summaries)
}

fn download_url(contents: &str) -> Result<Url> {
    let mut url = Url::parse(contents).context("Scan a Charter credential claim QR code.")?;
    let local_debug = cfg!(debug_assertions)
        && url.scheme() == "http"
        && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    ensure!(
        url.scheme() == "https" || local_debug,
        "Credential claims require HTTPS."
    );
    ensure!(
        url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "Expected a plain Charter claim URL."
    );
    let token = url
        .path()
        .strip_prefix("/claim/")
        .context("Expected a Charter claim link.")?;
    let id = Uuid::parse_str(token).context("Invalid credential claim token.")?;
    ensure!(token == id.to_string(), "Invalid credential claim path.");
    url.set_path(&format!("/claim/{id}/credential.jwt"));

    Ok(url)
}

async fn fetch(contents: &str) -> Result<String> {
    let url = download_url(contents)?;
    let client = Client::builder()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(15))
        .build()?;
    let mut response = client
        .get(url)
        .send()
        .await
        .map_err(|error| error.without_url())
        .context("Could not reach Charter")?;

    ensure!(
        response.status().is_success(),
        "Charter could not deliver this credential (HTTP {}). The link may have expired.",
        response.status()
    );
    ensure!(
        response
            .headers()
            .get(CONTENT_TYPE)
            .is_some_and(|value| value == "application/vc+jwt"),
        "Charter did not return a credential JWT."
    );

    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| error.without_url())?
    {
        ensure!(
            chunk.len() <= MAX_JWT_BYTES - bytes.len(),
            "Credential exceeds the size limit."
        );
        bytes.extend_from_slice(&chunk);
    }

    Ok(String::from_utf8(bytes).context("Credential is not valid UTF-8")?)
}

async fn verify(jwt: &str, did: &str) -> Result<Summary> {
    let parsed = credential::parse(jwt)?;
    ensure!(
        parsed.subject == did,
        "This credential belongs to a different DID."
    );

    let issuer = anchor_did::parse_did(&parsed.issuer)?;
    let trusted = TrustedChain::from_genesis_json(GENESIS)?;
    let policy = VerificationPolicy {
        max_header_age: Duration::from_secs(60),
        max_clock_drift: Duration::from_secs(10),
    };
    let rpc = RpcClient::new(RPC_URL);
    let history = anchor_client::history(&rpc, &trusted, &policy, issuer).await?;
    let hash = credential::hash(jwt);

    ensure!(
        !history.state.is_deactivated(),
        "Credential issuer is deactivated."
    );
    ensure!(
        !history.events.iter().filter_map(|event| event.as_ordinary()).any(|event| {
            matches!(event.event().action(), IdentityAction::RevokeCredential(revocation) if revocation.credential() == &hash)
        }),
        "Credential has been revoked."
    );
    let commitment = history.events.iter().position(|event| {
        event.as_ordinary().is_some_and(|event| {
            matches!(event.event().action(), IdentityAction::CommitCredential(commitment) if commitment.credential() == &hash)
        })
    }).context("Credential has no matching Anchor commitment.")?;

    let (inception, events) = history.events[..commitment]
        .split_first()
        .context("Missing issuer inception.")?;
    let mut state = apply_inception(inception)?;
    for event in events {
        state = apply_ordinary_event(&state, event)?;
    }

    parsed.verify(&state, OffsetDateTime::now_utc())?;

    Ok(summary(jwt, parsed))
}

fn summary(jwt: &str, parsed: credential::Parsed<'_>) -> Summary {
    Summary {
        id: URL_SAFE_NO_PAD.encode(Sha256::digest(jwt.as_bytes())),
        title: parsed.title,
        issuer: parsed.issuer,
        issuer_name: parsed.issuer_name,
    }
}
