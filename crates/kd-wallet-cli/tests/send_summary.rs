//! `kd-wallet-cli send` / `consolidate` against an in-process node over HTTP, with real proofs
//! (the CLI proves with the STARK prover; the node verifies them): `--dry-run` prints the
//! summary of what will be built (07 §7.14: payment, change, fee tier and implied fee of every
//! transaction), the command shows it on stderr before building, and the JSON answer carries
//! the summary of the transactions sent — the same one, for a split payment and a
//! consolidation.
#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};

use kd_circuit::StarkVerifier;
use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::params::Params;
use kd_crypto::kdf::{Sha3Label, sha3_labeled_parts};
use kd_node::node::{NodeCore, PowHasher};
use kd_storage::Store;
use serde_json::{Value, json};

/// Mock PoW: the first 32 bytes of a labelled SHA3-384 hash.
fn mock_pow(seed: &[u8; 32], blob: &[u8]) -> [u8; 32] {
    let h = sha3_labeled_parts(Sha3Label::Block, &[seed, blob]);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h[..32]);
    out
}

#[derive(Debug)]
struct MockPow;
impl PowHasher for MockPow {
    fn pow_hash(
        &self,
        seed: &[u8; 32],
        blob: &[u8],
    ) -> Result<[u8; 32], kd_node::node::PowUnavailable> {
        Ok(mock_pow(seed, blob))
    }
}

type Shared = Arc<Mutex<NodeCore<PoseidonCrypto, StarkVerifier, MockPow>>>;

/// The node of the CLI's `devnet` preset (genesis time and Bitcoin hash of
/// `WalletConfig::preset("devnet")`).
fn devnet_node() -> Shared {
    let mut btc = [0u8; 32];
    btc[0] = 3;
    let n = NodeCore::open(
        Params {
            genesis_time: 1_700_000_000,
            ..Params::devnet()
        },
        PoseidonCrypto,
        StarkVerifier::new(),
        MockPow,
        Store::in_memory().unwrap(),
        btc,
    )
    .unwrap();
    Arc::new(Mutex::new(n))
}

fn mine(node: &Shared, pd: [u8; 52], count: usize) {
    for _ in 0..count {
        let mut n = node.lock().unwrap();
        let t = n.state().tip().timestamp + 120;
        let (mut h, b, w) = n.block_template(pd, t, vec![]).unwrap();
        let seed = n.next_seed_id();
        let target = n.next_target();
        while !kd_consensus::asert::meets_target(
            &MockPow
                .pow_hash(&seed[..32].try_into().expect("rx key"), &h.encode())
                .expect("mock"),
            target,
        ) {
            h.nonce += 1;
        }
        n.submit_block(h, b, w).unwrap();
    }
}

/// Runs the CLI on `wallet`; returns its JSON answer and its stderr.
fn cli(url: &str, wallet: &Path, args: &[&str]) -> (Value, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_kd-wallet-cli"))
        .args(["--network", "devnet", "--node", url, "--no-verify-pow"])
        .args(["--password", "pw", "--wallet"])
        .arg(wallet)
        .args(args)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "{args:?}: {err}");
    (
        serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{args:?}: {e}: {err}")),
        err,
    )
}

fn amount(v: &Value) -> u128 {
    v.as_str().unwrap().parse().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_and_consolidate_show_the_summary() {
    let node = devnet_node();
    let (addr, handle) = kd_node::rpc::serve("127.0.0.1:0".parse().unwrap(), node.clone())
        .await
        .unwrap();
    tokio::task::spawn_blocking(move || {
        let dir = tempfile::tempdir().unwrap();
        let url = format!("http://{addr}");
        let (a, b) = (dir.path().join("a.db"), dir.path().join("b.db"));
        // The blocks are dated from the preset's genesis (2023): birthday 0.
        cli(&url, &a, &["create", "--birthday", "0"]);
        let (created, _) = cli(&url, &b, &["create", "--birthday", "0"]);
        let dest = created["address"].as_str().unwrap().to_string();
        let (pd, _) = cli(&url, &a, &["miner-pd"]);
        let pd: [u8; 52] = hex::decode(pd["pd"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        mine(&node, pd, 90);
        let (bal, _) = cli(&url, &a, &["balance"]);
        // Three quarters of the spendable notes: more than one transaction carries.
        let big = (amount(&bal["spendable"]) / 4 * 3).to_string();

        let (dry, _) = cli(&url, &a, &["send", &dest, &big, "--tier", "0", "--dry-run"]);
        let s = &dry["summary"];
        let txs = s["txs"].as_array().unwrap();
        assert!(txs.len() >= 2, "{dry}");
        assert_eq!(s["amount"], big.as_str());
        assert_eq!(s["tier"], 0);
        for t in txs {
            assert_eq!(t["payments"][0]["address"], dest.as_str());
            assert_eq!(t["tier"], 0);
            assert!(amount(&t["fee"]) > 0);
            amount(&t["change"]);
        }
        assert_eq!(dry["first_contact"], true);
        // A dry run builds nothing.
        let (bal2, _) = cli(&url, &a, &["balance"]);
        assert_eq!(bal2["locked"], "0");

        // Send everything and consolidate everything / below an amount (D182): previews,
        // before anything is sent.
        let (all, _) = cli(
            &url,
            &a,
            &["send", &dest, "all", "--tier", "0", "--dry-run"],
        );
        let (bal, _) = cli(&url, &a, &["balance"]);
        let all_amount = amount(&all["summary"]["amount"]);
        let all_fee = amount(&all["summary"]["fee"]);
        assert!(all_amount > 0, "{all}");
        assert_eq!(
            all_amount + all_fee,
            amount(&bal["spendable"]),
            "every note"
        );
        let (every, _) = cli(
            &url,
            &a,
            &["consolidate", "--all", "--tier", "0", "--dry-run"],
        );
        assert!(
            !every["summary"]["txs"].as_array().unwrap().is_empty(),
            "{every}"
        );
        let (none, _) = cli(
            &url,
            &a,
            &[
                "consolidate",
                "--all",
                "--below",
                "1",
                "--tier",
                "0",
                "--dry-run",
            ],
        );
        assert_eq!(
            none["summary"]["txs"],
            json!([]),
            "no note is worth less than 1"
        );

        let (sent, err) = cli(&url, &a, &["send", &dest, &big, "--tier", "0", "--yes"]);
        assert_eq!(sent["summary"], dry["summary"], "{err}");
        assert_eq!(
            sent["fee"].as_u64().map(u128::from),
            Some(amount(&s["fee"]))
        );
        assert!(err.contains("summary (amounts in atomic units)"), "{err}");
        assert!(err.contains("transaction 1/"), "{err}");
        assert!(err.contains(&format!("to {dest}")), "{err}");
        assert!(err.contains("change "), "{err}");
        assert!(err.contains("fee tier 0"), "{err}");
        // The number of transactions and the total fee first, and the timing note (D182).
        assert!(
            err.contains(&format!(
                "{} transactions with a total fee of {}",
                txs.len(),
                amount(&s["fee"])
            )),
            "{err}"
        );
        assert!(err.contains("linkable by their timing"), "{err}");

        let (dry, _) = cli(
            &url,
            &a,
            &["consolidate", "--max-txs", "1", "--tier", "0", "--dry-run"],
        );
        let cs = &dry["summary"];
        assert_eq!(cs["txs"].as_array().unwrap().len(), 1, "{dry}");
        assert_eq!(cs["txs"][0]["payments"], json!([]));
        assert_eq!(cs["amount"], "0");
        let (done, err) = cli(
            &url,
            &a,
            &["consolidate", "--max-txs", "1", "--tier", "0", "-y"],
        );
        assert_eq!(done["summary"], dry["summary"], "{err}");
        assert_eq!(
            done["txs"][0]["amount"].as_u64().map(u128::from),
            Some(amount(&cs["txs"][0]["change"])),
            "the merged value is the change"
        );
        assert!(err.contains("no payment (to this wallet)"), "{err}");
    })
    .await
    .unwrap();
    handle.stop().unwrap();
}
