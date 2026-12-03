//! D189: without a network flag the wallet uses the mainnet (as `monero-wallet-cli`); before
//! the launch it refuses with the common message and creates nothing. `--testnet` and
//! `--devnet` select the other networks; `--version` names the commit.

use std::process::Command;

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_kd-wallet-cli"))
}

#[test]
fn mainnet_is_the_default_and_refused_before_the_launch() {
    let home = tempfile::tempdir().expect("tmp");
    if !kd_consensus::params::MAINNET_FINAL {
        let out = cli()
            .env("HOME", home.path())
            .env("LOCALAPPDATA", home.path())
            .args(["--password", "x", "balance"])
            .output()
            .expect("run");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success());
        assert!(
            err.contains(kd_consensus::params::MAINNET_NOT_LAUNCHED),
            "{err}"
        );
        assert!(
            std::fs::read_dir(home.path())
                .expect("dir")
                .next()
                .is_none(),
            "a refused start must not create the data directory"
        );
    }
    // The flags are exclusive.
    for args in [
        &["--testnet", "--devnet"][..],
        &["--testnet", "--network", "testnet"],
        &["--devnet", "--network", "devnet"],
    ] {
        let out = cli()
            .args(args)
            .args(["--password", "x", "balance"])
            .output()
            .expect("run");
        assert!(!out.status.success(), "{args:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("cannot be used with"),
            "{args:?}"
        );
    }
}

#[test]
fn version_names_the_commit() {
    let out = cli().arg("--version").output().expect("run");
    assert!(out.status.success());
    let v = String::from_utf8_lossy(&out.stdout);
    assert!(
        v.starts_with(&format!("kd-wallet-cli {} (", env!("CARGO_PKG_VERSION")))
            && v.trim_end().ends_with(')'),
        "{v}"
    );
}
