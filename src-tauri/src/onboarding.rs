use std::{fs, future::Future, io::ErrorKind, path::PathBuf, time::Duration};

use anchor_client::{InceptionRequest, RpcClient, TrustedChain, VerificationPolicy};
use anchor_identity::{
    EventAuthorization, KeySignature, PublicKey, Signature, derive_device_id, derive_identity_id,
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use bip39::{Mnemonic, WordCount};
use hkdf::Hkdf;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey, signature::Verifier};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use tauri::{AppHandle, Manager};
use tauri_plugin_secure_element::SecureElementExt;
use tokio::sync::Mutex;
use uuid::Uuid;
use zeroize::Zeroizing;

pub(crate) const GENESIS: &str = include_str!(concat!(env!("OUT_DIR"), "/anchor-genesis.json"));
pub(crate) const RPC_URL: &str = include_str!(concat!(env!("OUT_DIR"), "/anchor-rpc-url"));

#[derive(Default)]
pub struct State(Mutex<Option<Wallet>>);

#[derive(Serialize, Deserialize)]
struct Wallet {
    genesis_hash: Vec<u8>,
    control_alias: String,
    control_key: Vec<u8>,
    device_alias: String,
    device_key: Vec<u8>,
    next_key: [u8; 32],
    enrolled: bool,
}

impl Wallet {
    fn inception(&self) -> Result<InceptionRequest> {
        Ok(anchor_client::prepare_inception(
            &[anchor_key(&self.control_key)?],
            Some(1),
            &[PublicKey::from_ed25519_bytes(self.next_key)],
            Some(1),
        )?)
    }

    fn did(&self) -> Result<String> {
        let id = derive_identity_id(self.inception()?.configuration())?;

        Ok(anchor_did::to_did(&id).to_string())
    }

    fn check_network(&self) -> Result<()> {
        ensure!(
            self.genesis_hash == Sha256::digest(GENESIS.as_bytes()).as_slice(),
            "This wallet was created on a different Anchor network."
        );

        Ok(())
    }
}

#[derive(Serialize)]
#[serde(tag = "stage", rename_all = "snake_case")]
pub enum Status {
    New,
    Pending { did: String },
    Enrolled { did: String },
}

#[derive(Serialize)]
pub struct RecoveryDetails {
    did: String,
    phrase: String,
}

#[tauri::command]
pub async fn wallet_status(
    app: AppHandle,
    state: tauri::State<'_, State>,
) -> Result<Status, String> {
    let _guard = state.0.lock().await;

    status(&app).map_err(message)
}

#[tauri::command]
pub async fn prepare_wallet(
    app: AppHandle,
    state: tauri::State<'_, State>,
) -> Result<RecoveryDetails, String> {
    let mut staged = state.0.lock().await;
    let (wallet, details) = prepare(&app).map_err(message)?;
    *staged = Some(wallet);

    Ok(details)
}

#[tauri::command]
pub async fn enroll_wallet(app: AppHandle) -> Result<Status, String> {
    // Keep Anchor's submission future on one thread. Tauri requires the IPC
    // command future to be Send, and Keystore signing can block on user input.
    tauri::async_runtime::spawn_blocking(move || {
        tauri::async_runtime::block_on(async {
            let state = app.state::<State>();
            let mut staged = state.0.lock().await;

            enroll(&app, &mut staged).await.map_err(message)
        })
    })
    .await
    .map_err(|error| error.to_string())?
}

fn status(app: &AppHandle) -> Result<Status> {
    let Some(wallet) = load(app)? else {
        return Ok(Status::New);
    };
    wallet.check_network()?;

    let did = wallet.did()?;

    Ok(if wallet.enrolled {
        Status::Enrolled { did }
    } else {
        Status::Pending { did }
    })
}

pub(crate) fn enrolled_did(app: &AppHandle) -> Result<String> {
    match status(app)? {
        Status::Enrolled { did } => Ok(did),
        _ => anyhow::bail!("Enroll this device before receiving credentials."),
    }
}

fn prepare(app: &AppHandle) -> Result<(Wallet, RecoveryDetails)> {
    ensure!(load(app)?.is_none(), "Wallet setup is already in progress.");
    let setup_id = Uuid::new_v4();
    let control_alias = format!("feron-control-{setup_id}");
    let device_alias = format!("feron-device-{setup_id}");
    let mnemonic = Mnemonic::generate(WordCount::Words24)?;

    let wallet = Wallet {
        genesis_hash: Sha256::digest(GENESIS.as_bytes()).to_vec(),
        control_key: generate_key(app, &control_alias, "pinOrBiometric")?,
        control_alias,
        device_key: generate_key(app, &device_alias, "none")?,
        device_alias,
        next_key: derive_next_key(&mnemonic)?,
        enrolled: false,
    };

    let details = RecoveryDetails {
        did: wallet.did()?,
        phrase: mnemonic.to_string(),
    };

    Ok((wallet, details))
}

async fn enroll(app: &AppHandle, staged: &mut Option<Wallet>) -> Result<Status> {
    let mut wallet = match load(app)? {
        Some(wallet) => wallet,
        None => {
            let wallet = staged.as_ref().context("Start wallet setup first.")?;
            save(app, wallet)?;
            staged.take().expect("staged wallet was saved")
        }
    };
    wallet.check_network()?;
    if wallet.enrolled {
        return status(app);
    }

    let rpc = RpcClient::new(RPC_URL);
    let trusted = TrustedChain::from_genesis_json(GENESIS)?;
    let policy = VerificationPolicy {
        max_header_age: Duration::from_secs(60),
        max_clock_drift: Duration::from_secs(10),
    };

    let inception = wallet.inception()?;
    let id = derive_identity_id(inception.configuration())?;
    let device = anchor_key(&wallet.device_key)?;
    let device_id = derive_device_id(&device)?;

    let chain = anchor_client::query(&rpc, &trusted, &policy, id)
        .await?
        .state;
    let chain = match chain {
        Some(chain) => chain,
        None => {
            let signature = sign_control(
                app,
                &wallet,
                inception.signing_target(),
                "Create your Feron ID",
            )?;
            anchor_client::finish_inception(&rpc, &trusted, &policy, inception, vec![signature])
                .await?;
            wait_for_confirmation("your DID", || async {
                Ok(anchor_client::query(&rpc, &trusted, &policy, id)
                    .await?
                    .state)
            })
            .await?
        }
    };

    ensure!(!chain.is_deactivated(), "This DID has been deactivated.");

    if !chain.devices().contains_key(&device_id) {
        ensure!(
            chain.control() == wallet.inception()?.configuration().control(),
            "This phone no longer controls the DID."
        );
        let event = anchor_client::prepare_authorize_device(&rpc, id, device).await?;
        ensure!(
            event.event().previous() == chain.latest_event(),
            "DID state advanced. Retry enrollment."
        );
        let signature = sign_control(app, &wallet, event.signing_target(), "Enroll this phone")?;
        anchor_client::finish_event(
            &rpc,
            &trusted,
            &policy,
            event,
            EventAuthorization::Control {
                signatures: vec![signature],
            },
        )
        .await?;

        wait_for_confirmation("this phone", || async {
            let state = anchor_client::query(&rpc, &trusted, &policy, id)
                .await?
                .state;
            let Some(state) = state else {
                return Ok(None);
            };
            ensure!(!state.is_deactivated(), "This DID has been deactivated.");
            Ok(state.devices().contains_key(&device_id).then_some(()))
        })
        .await?;
    }

    wallet.enrolled = true;
    save(app, &wallet)?;

    status(app)
}

async fn wait_for_confirmation<T, F>(subject: &str, mut read: impl FnMut() -> F) -> Result<T>
where
    F: Future<Output = Result<Option<T>>>,
{
    // A verified query can trail a successful submission by a block.
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut delay = Duration::from_millis(500);
        loop {
            if let Some(confirmed) = read().await? {
                return Ok(confirmed);
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(Duration::from_secs(2));
        }
    })
    .await
    .with_context(|| format!("Anchor is taking longer than expected to confirm {subject}."))?
}

fn derive_next_key(mnemonic: &Mnemonic) -> Result<[u8; 32]> {
    let seed = Zeroizing::new(mnemonic.to_seed(""));
    let mut secret = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(None, seed.as_ref())
        .expand(b"id.feron.wallet.recovery.ed25519.v1", secret.as_mut())
        .map_err(|_| anyhow::anyhow!("Unable to derive the recovery key"))?;

    Ok(ed25519_dalek::SigningKey::from_bytes(&secret)
        .verifying_key()
        .to_bytes())
}

fn generate_key(app: &AppHandle, alias: &str, auth_mode: &str) -> Result<Vec<u8>> {
    let request = serde_json::from_value(json!({
        "keyName": alias,
        "authMode": auth_mode,
    }))?;
    let key = app.secure_element().generate_secure_key(request)?;
    let key = serde_json::to_value(key)?;
    ensure!(
        matches!(key["backing"].as_str(), Some("integrated" | "discrete")),
        "Wallet setup requires a hardware-backed Android Keystore key."
    );
    let encoded = key["publicKey"]
        .as_str()
        .context("Missing Keystore public key")?;
    let key = VerifyingKey::from_sec1_bytes(&STANDARD.decode(encoded)?)?;
    let compressed: p256::CompressedPoint = (&key).into();

    Ok(compressed.as_slice().to_vec())
}

fn anchor_key(bytes: &[u8]) -> Result<PublicKey> {
    Ok(PublicKey::from_p256_bytes(bytes.try_into()?))
}

fn sign_control(
    app: &AppHandle,
    wallet: &Wallet,
    target: &[u8],
    reason: &str,
) -> Result<KeySignature> {
    let request = json!({
        "keyName": wallet.control_alias,
        "data": target,
        "reason": reason,
    });
    let request = serde_json::from_value(request.clone()).or_else(|_| {
        let mut request = request;
        request["data"] = json!(STANDARD.encode(target));
        serde_json::from_value(request)
    })?;
    let response = app.secure_element().sign_with_key(request)?;
    let response = serde_json::to_value(response)?;
    let der = match response["signature"].as_str() {
        Some(encoded) => STANDARD.decode(encoded)?,
        None => serde_json::from_value::<Vec<u8>>(response["signature"].clone())?,
    };
    let signature = P256Signature::from_der(&der)?.normalize_s();

    VerifyingKey::from_sec1_bytes(&wallet.control_key)?.verify(target, &signature)?;

    Ok(KeySignature::new(
        0,
        Signature::from_p256_bytes(signature.to_bytes().as_slice().try_into()?),
    ))
}

fn wallet_path(app: &AppHandle) -> Result<PathBuf> {
    Ok(app.path().app_data_dir()?.join("wallet.json"))
}

fn load(app: &AppHandle) -> Result<Option<Wallet>> {
    match fs::read(wallet_path(app)?) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn save(app: &AppHandle, wallet: &Wallet) -> Result<()> {
    let path = wallet_path(app)?;
    fs::create_dir_all(path.parent().context("Missing wallet directory")?)?;
    let temporary = path.with_extension("tmp");
    fs::write(&temporary, serde_json::to_vec(wallet)?)?;
    fs::rename(temporary, path)?;

    Ok(())
}

fn message(error: anyhow::Error) -> String {
    error.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirmation_polls_until_the_ledger_catches_up() {
        tauri::async_runtime::block_on(async {
            let mut reads = 0;
            let confirmed = wait_for_confirmation("DID", || {
                reads += 1;
                let state = (reads == 3).then_some("confirmed");
                async move { Ok(state) }
            })
            .await
            .unwrap();

            assert_eq!(confirmed, "confirmed");
            assert_eq!(reads, 3);
        });
    }
}
