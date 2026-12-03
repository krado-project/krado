//! The devnet genesis overrides (`--genesis-time`, `--genesis-btc-hash`) are refused for every
//! other network, before the wallet file is touched.

use std::process::Command;

#[test]
fn genesis_overrides_are_refused_outside_devnet() {
    let wallet =
        std::env::temp_dir().join(format!("kd-cli-genesis-flags-{}.db", std::process::id()));
    let hash = "11".repeat(32);
    for net in ["testnet", "mainnet"] {
        for (flag, v) in [
            ("--genesis-time", "1760000000"),
            ("--genesis-btc-hash", hash.as_str()),
            ("--initial-difficulty", "65536"),
        ] {
            let out = Command::new(env!("CARGO_BIN_EXE_kd-wallet-cli"))
                .args(["--network", net, flag, v, "--password", "x", "-w"])
                .arg(&wallet)
                .arg("balance")
                .output()
                .expect("run");
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(!out.status.success(), "{net} {flag}");
            // Before its launch the mainnet is refused first (D189).
            let expected = if net == "mainnet" && !kd_consensus::params::MAINNET_FINAL {
                kd_consensus::params::MAINNET_NOT_LAUNCHED
            } else {
                "only allowed with --network devnet"
            };
            assert!(err.contains(expected), "{net} {flag}: {err}");
        }
    }
    assert!(!wallet.exists());
}
