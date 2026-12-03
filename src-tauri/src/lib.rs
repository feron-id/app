#[cfg(target_os = "android")]
mod onboarding;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = tauri::Builder::default();
    #[cfg(target_os = "android")]
    let builder = builder
        .plugin(tauri_plugin_secure_element::init())
        .manage(onboarding::State::default())
        .invoke_handler(tauri::generate_handler![
            onboarding::wallet_status,
            onboarding::prepare_wallet,
            onboarding::enroll_wallet
        ]);

    builder
        .run(tauri::generate_context!())
        .expect("failed to run Feron ID");
}
