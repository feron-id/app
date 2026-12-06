#[cfg(target_os = "android")]
mod credential;
#[cfg(target_os = "android")]
mod onboarding;
#[cfg(target_os = "android")]
mod receive;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = tauri::Builder::default();
    #[cfg(target_os = "android")]
    let builder = builder
        .plugin(tauri_plugin_secure_element::init())
        .plugin(receive::scanner())
        .manage(receive::State::default())
        .manage(onboarding::State::default())
        .invoke_handler(tauri::generate_handler![
            onboarding::wallet_status,
            onboarding::prepare_wallet,
            onboarding::enroll_wallet,
            receive::scan_credential,
            receive::watch_credential_offers,
            receive::take_credential_offer,
            receive::list_credentials,
            receive::check_credential_status,
            receive::save_credential,
            receive::discard_credential
        ]);

    builder
        .run(tauri::generate_context!())
        .expect("failed to run Feron ID");
}
