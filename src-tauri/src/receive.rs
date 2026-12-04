use std::{
    fs,
    io::{ErrorKind, Read},
    path::PathBuf,
    time::Duration,
};

use anchor_client::{ClientError, CredentialStatus, RpcClient, TrustedChain, VerificationPolicy};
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

const VERIFICATION_POLICY: VerificationPolicy = VerificationPolicy {
    max_header_age: Duration::from_secs(60),
    max_clock_drift: Duration::from_secs(10),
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
    let rpc = RpcClient::new(RPC_URL);
    let hash = credential::hash(jwt);
    let result = anchor_client::query_credential_verification(
        &rpc,
        &trusted,
        &VERIFICATION_POLICY,
        issuer,
        hash,
    )
    .await
    .map_err(|error| match error {
        ClientError::DeactivatedCredentialIssuer => {
            anyhow::anyhow!("Credential issuer is deactivated.")
        }
        ClientError::RevokedCredential => anyhow::anyhow!("Credential has been revoked."),
        ClientError::UncommittedCredential => {
            anyhow::anyhow!("Credential has no matching Anchor commitment.")
        }
        error => error.into(),
    })?;

    parsed.verify(&result.signing_state, OffsetDateTime::now_utc())?;

    Ok(summary(jwt, parsed))
}

fn summary(jwt: &str, parsed: credential::Parsed<'_>) -> Summary {
    Summary {
        id: credential_id(jwt),
        title: parsed.title,
        issuer: parsed.issuer,
        issuer_name: parsed.issuer_name,
    }
}

fn credential_id(jwt: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(jwt.as_bytes()))
}

#[derive(Serialize)]
pub struct Status {
    status: &'static str,
    height: String,
}

#[tauri::command]
pub async fn check_credential_status(app: AppHandle, id: String) -> Result<Status, String> {
    tauri::async_runtime::spawn_blocking(move || {
        tauri::async_runtime::block_on(async {
            check_status(&app, &id)
                .await
                .map_err(|error| error.to_string())
        })
    })
    .await
    .map_err(|error| error.to_string())?
}

async fn check_status(app: &AppHandle, id: &str) -> Result<Status> {
    ensure!(
        id.len() == 43
            && URL_SAFE_NO_PAD
                .decode(id)
                .is_ok_and(|bytes| bytes.len() == 32),
        "Invalid credential ID."
    );

    let path = credentials_dir(app)?.join(format!("{id}.jwt"));
    let mut jwt = String::new();
    fs::File::open(path)?
        .take(MAX_JWT_BYTES as u64 + 1)
        .read_to_string(&mut jwt)?;
    ensure!(
        credential_id(&jwt) == id,
        "Saved credential does not match its ID."
    );

    let parsed = credential::parse(&jwt)?;
    ensure!(
        parsed.subject == enrolled_did(app)?,
        "This credential belongs to a different DID."
    );
    let issuer = anchor_did::parse_did(&parsed.issuer)?;
    let trusted = TrustedChain::from_genesis_json(GENESIS)?;
    let rpc = RpcClient::new(RPC_URL);
    let result = anchor_client::query_credential_status(
        &rpc,
        &trusted,
        &VERIFICATION_POLICY,
        issuer,
        credential::hash(&jwt),
    )
    .await?;

    let status = match result.status {
        CredentialStatus::Active => "active",
        CredentialStatus::Revoked => "revoked",
        CredentialStatus::Unknown => "unknown",
    };
    Ok(Status {
        status,
        height: result.height.to_string(),
    })
}
