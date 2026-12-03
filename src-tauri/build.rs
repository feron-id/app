use std::{env, fs, path::PathBuf};

fn main() {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("android") {
        bundle_anchor_config();
    }
    tauri_build::build();
}

fn bundle_anchor_config() {
    println!("cargo:rerun-if-env-changed=FERON_ANCHOR_RPC_URL");
    println!("cargo:rerun-if-env-changed=FERON_ANCHOR_GENESIS");
    let release = env::var("PROFILE").as_deref() == Ok("release");

    let rpc = env::var("FERON_ANCHOR_RPC_URL").unwrap_or_else(|_| {
        assert!(
            !release,
            "Set FERON_ANCHOR_RPC_URL for Android release builds"
        );
        "http://127.0.0.1:26657".into()
    });
    assert!(
        !release || rpc.starts_with("https://"),
        "Android release builds require an HTTPS Anchor RPC URL"
    );

    let genesis = env::var_os("FERON_ANCHOR_GENESIS").map_or_else(
        || {
            assert!(
                !release,
                "Set FERON_ANCHOR_GENESIS for Android release builds"
            );
            PathBuf::from("../../anchor/.devenv/state/devnet/node0/config/genesis.json")
        },
        PathBuf::from,
    );
    println!("cargo:rerun-if-changed={}", genesis.display());
    let output = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR"));
    fs::copy(&genesis, output.join("anchor-genesis.json")).unwrap_or_else(|error| {
        panic!(
            "Cannot bundle Anchor genesis {}: {error}",
            genesis.display()
        )
    });
    fs::write(output.join("anchor-rpc-url"), rpc).expect("Write Anchor RPC URL");
}
