//! Smoke test of the `kradod` binary: devnet with the real STARK verifier, built-in light-mode
//! miner (real RandomX), JSON-RPC, graceful shutdown on SIGTERM.

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use jsonrpsee::core::client::ClientT;
use jsonrpsee::rpc_params;
use jsonrpsee_http_client::HttpClientBuilder;
use serde_json::Value;

mod ports;

#[test]
fn mock_proofs_are_refused_outside_devnet() {
    let dir = tempfile::tempdir().expect("tmp");
    for net in ["testnet", "mainnet"] {
        let out = Command::new(env!("CARGO_BIN_EXE_kradod"))
            .args(["--network", net, "--insecure-mock-proofs", "--datadir"])
            .arg(dir.path())
            .output()
            .expect("run");
        assert!(!out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("only allowed with --network devnet")
        );
    }
}

/// D189: `kradod` without a network flag runs the mainnet (as monerod); before the launch it
/// refuses with the common message and creates no data directory. `--version` names the
/// commit.
#[test]
fn plain_kradod_refuses_the_mainnet_before_the_launch() {
    // After the launch a plain `kradod` would start a mainnet node.
    if !kd_consensus::params::MAINNET_FINAL {
        let dir = tempfile::tempdir().expect("tmp");
        let out = Command::new(env!("CARGO_BIN_EXE_kradod"))
            .arg("--datadir")
            .arg(dir.path())
            .output()
            .expect("run");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success());
        assert!(
            err.contains(kd_consensus::params::MAINNET_NOT_LAUNCHED),
            "{err}"
        );
        assert!(
            std::fs::read_dir(dir.path()).expect("dir").next().is_none(),
            "a refused start must not create the network's directory"
        );
    }
    let out = Command::new(env!("CARGO_BIN_EXE_kradod"))
        .arg("--version")
        .output()
        .expect("run");
    assert!(out.status.success());
    let v = String::from_utf8_lossy(&out.stdout);
    assert!(
        v.starts_with(&format!("kradod {} (", env!("CARGO_PKG_VERSION")))
            && v.trim_end().ends_with(')'),
        "{v}"
    );
}

/// 06 §6.11 (D159): `--print-rpc-fingerprint` creates the keys of the configured TLS listeners
/// (separate clearnet and onion keys, mode 0600) and prints their fingerprints; they are kept
/// across runs, `--rotate-rpc-key` replaces one, and a malformed key file is never replaced.
#[test]
fn rpc_keys_are_created_printed_kept_and_rotated() {
    let dir = tempfile::tempdir().expect("tmp");
    let run = |extra: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_kradod"))
            .args([
                "--network",
                "devnet",
                "--rpc-restricted-bind",
                "0.0.0.0:1",
                "--rpc-onion-bind",
                "127.0.0.1:2",
            ])
            .args(extra)
            .arg("--datadir")
            .arg(dir.path())
            .output()
            .expect("run");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    };
    let fps = |out: &str| -> Vec<String> {
        out.split_whitespace()
            .filter(|w| w.starts_with("kdn1"))
            .map(str::to_owned)
            .collect()
    };
    let (ok, out) = run(&["--print-rpc-fingerprint"]);
    assert!(ok, "{out}");
    let first = fps(&out);
    assert_eq!(first.len(), 2, "{out}");
    assert_ne!(first[0], first[1], "the clearnet and onion keys differ");
    assert!(out.contains("sha256//"), "{out}");
    let keys = dir.path().join("devnet");
    for f in ["rpc-key-clearnet.p8", "rpc-key-onion.p8"] {
        let meta = std::fs::metadata(keys.join(f)).expect("key file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(meta.permissions().mode() & 0o777, 0o600, "{f}");
        }
        let _ = meta;
    }
    let (_, out) = run(&["--print-rpc-fingerprint"]);
    assert_eq!(fps(&out), first, "keys are kept");
    let (ok, out) = run(&["--rotate-rpc-key", "onion"]);
    assert!(ok, "{out}");
    let (_, out) = run(&["--print-rpc-fingerprint"]);
    let after = fps(&out);
    assert_eq!(after[0], first[0]);
    assert_ne!(after[1], first[1], "the onion key was rotated");
    // Node audit 2026-11-15, L6: rotation is refused while the node runs (its database is
    // open, here by this process), and two equal keys are refused (06 §6.11: they must differ).
    let db = kd_storage::Store::open(keys.join("node.db")).expect("db");
    let (ok, out) = run(&["--rotate-rpc-key", "onion"]);
    assert!(!ok, "rotated while the node runs: {out}");
    drop(db);
    let (_, out) = run(&["--print-rpc-fingerprint"]);
    assert_eq!(fps(&out), after, "nothing rotated");
    std::fs::copy(
        keys.join("rpc-key-clearnet.p8"),
        keys.join("rpc-key-onion.p8"),
    )
    .expect("copy");
    let (ok, _) = run(&["--print-rpc-fingerprint"]);
    assert!(!ok, "equal clearnet and onion keys are an error");
    std::fs::write(keys.join("rpc-key-clearnet.p8"), b"garbage").expect("write");
    let (ok, _) = run(&["--print-rpc-fingerprint"]);
    assert!(!ok, "a malformed key file is an error");
    assert_eq!(
        std::fs::read(keys.join("rpc-key-clearnet.p8")).expect("read"),
        b"garbage"
    );
}

#[test]
fn genesis_overrides_are_refused_outside_devnet() {
    let dir = tempfile::tempdir().expect("tmp");
    for net in ["testnet", "mainnet"] {
        for (flag, v) in [
            ("--genesis-time", "1760000000".to_owned()),
            ("--genesis-btc-hash", "11".repeat(32)),
        ] {
            let out = Command::new(env!("CARGO_BIN_EXE_kradod"))
                .args(["--network", net, flag, &v, "--datadir"])
                .arg(dir.path())
                .output()
                .expect("run");
            assert!(!out.status.success(), "{net} {flag}");
            assert!(
                String::from_utf8_lossy(&out.stderr).contains("only allowed with --network devnet"),
                "{net} {flag}"
            );
        }
    }
    assert!(
        !dir.path().join("testnet").exists(),
        "refused before touching the datadir"
    );
}

/// `kradod --rx-selftest` runs only the RandomX JIT self-test (the child process of the
/// startup probe, `kd_pow::probe_jit_self`), whatever `KRADO_RANDOMX_JIT` says; with any
/// other argument the flag is not special, and `--help` documents it.
#[test]
fn rx_selftest_flag_runs_only_the_jit_self_test() {
    let dir = tempfile::tempdir().expect("tmp");
    for jit_env in [None, Some("off")] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_kradod"));
        cmd.arg(kd_pow::SELFTEST_ARG).current_dir(dir.path());
        if let Some(v) = jit_env {
            cmd.env(kd_pow::JIT_ENV, v);
        }
        let out = cmd.output().expect("run");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{jit_env:?}: {:?} {stdout} {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            stdout.contains("rx-selftest: RandomX JIT ok")
                || stdout.contains("rx-selftest: no RandomX JIT on this platform (interpreter ok)"),
            "{jit_env:?}: {stdout}"
        );
    }
    assert!(
        std::fs::read_dir(dir.path()).expect("dir").next().is_none(),
        "the self-test must not create a datadir"
    );
    // Not the only argument: parsed (and here refused) by clap like any unknown option.
    let out = Command::new(env!("CARGO_BIN_EXE_kradod"))
        .args([kd_pow::SELFTEST_ARG, "--network", "devnet"])
        .current_dir(dir.path())
        .output()
        .expect("run");
    assert!(!out.status.success());
    assert!(!String::from_utf8_lossy(&out.stdout).contains("rx-selftest:"));
    let out = Command::new(env!("CARGO_BIN_EXE_kradod"))
        .arg("--help")
        .output()
        .expect("run");
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("kradod --rx-selftest"));
}

/// The devnet genesis of a private network started now (`--genesis-time`,
/// `--genesis-btc-hash`): the block id the daemon prints at startup.
fn expected_genesis(time: i64, btc: [u8; 32]) -> String {
    let params = kd_consensus::params::Params {
        genesis_time: time,
        ..kd_node::config::Network::Devnet.params()
    };
    let (h, _) =
        kd_consensus::state::genesis_block(&params, &kd_consensus::crypto::PoseidonCrypto, btc);
    hex::encode(kd_core::ids::block_id(&h))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_mines_on_devnet_and_shuts_down_on_sigterm() {
    let dir = tempfile::tempdir().expect("tmp");
    let log_path = dir.path().join("log");
    let log = std::fs::File::create(&log_path).expect("log");
    // A private devnet started now: the real 120 s ASERT schedule from genesis on.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let genesis_time = i64::try_from(now).expect("time") - 60;
    let btc = [0x5a; 32];
    let mut child = Command::new(env!("CARGO_BIN_EXE_kradod"))
        .args([
            "--network",
            "devnet",
            "--mine",
            "--mining-light",
            "--miner-pd",
            &"00".repeat(52),
            "--p2p-bind",
            "127.0.0.1:0",
            "--rpc-bind",
            "127.0.0.1:0",
            "--genesis-time",
            &genesis_time.to_string(),
            "--genesis-btc-hash",
            &hex::encode(btc),
            "--datadir",
        ])
        .arg(dir.path())
        // The bound RPC port is read from the info log (T10).
        .env("RUST_LOG", "info")
        .env("NO_COLOR", "1")
        .stdout(Stdio::null())
        .stderr(log)
        .spawn()
        .expect("spawn kradod");
    let rpc_addr = match ports::wait_bound(
        &mut child,
        &log_path,
        0,
        &[ports::KRADOD_RPC],
        ports::LISTEN_TIMEOUT,
    ) {
        Ok(a) => a[0],
        Err(e) => {
            let _ = child.kill();
            panic!("kradod: {e}");
        }
    };
    let client = HttpClientBuilder::default()
        .build(format!("http://{rpc_addr}"))
        .expect("client");
    let deadline = Instant::now() + Duration::from_secs(180);
    let mut height = 0;
    while height < 3 {
        if Instant::now() > deadline || child.try_wait().expect("wait").is_some() {
            let _ = child.kill();
            let log = std::fs::read_to_string(dir.path().join("log")).unwrap_or_default();
            panic!("daemon did not mine 3 blocks (height {height}); log:\n{log}");
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
        if let Ok(info) = client.request::<Value, _>("get_info", rpc_params![]).await {
            height = info["height"].as_u64().unwrap_or(0);
        }
    }
    // Audit L11: a key is not rotated under a running node (its database is locked).
    let out = Command::new(env!("CARGO_BIN_EXE_kradod"))
        .args([
            "--network",
            "devnet",
            "--rotate-rpc-key",
            "onion",
            "--datadir",
        ])
        .arg(dir.path())
        .output()
        .expect("run");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("stop the node"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!dir.path().join("devnet").join("rpc-key-onion.p8").exists());
    let status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("kill");
    assert!(status.success());
    let deadline = Instant::now() + Duration::from_secs(60);
    let exit = loop {
        if let Some(s) = child.try_wait().expect("wait") {
            break s;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("daemon did not stop after SIGTERM");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let log = std::fs::read_to_string(dir.path().join("log")).unwrap_or_default();
    assert!(exit.success(), "exit status {exit:?}; log:\n{log}");
    assert!(log.contains("stopped"), "log:\n{log}");
    // The startup probe ran `kradod --rx-selftest` (no separate helper binary needed).
    assert!(
        log.contains("RandomX JIT self-test passed"),
        "JIT probe failed; log:\n{log}"
    );
    let genesis = expected_genesis(genesis_time, btc);
    assert!(
        log.contains(&format!("devnet genesis {genesis}")),
        "genesis id not printed; log:\n{log}"
    );
    assert!(dir.path().join("devnet").join("node.db").exists());
    assert!(log.contains("data directory"), "log:\n{log}");
    // Audit L8: the network's directory and the database are the owner's only.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode =
            |p: &std::path::Path| std::fs::metadata(p).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode(&dir.path().join("devnet")), 0o700);
        assert_eq!(mode(&dir.path().join("devnet").join("node.db")), 0o600);
    }
}
