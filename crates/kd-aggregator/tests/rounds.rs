//! The aggregator against a mock node RPC: the mock mode's statement and its per-epoch backoff
//! (a failing epoch does not block later ones), and bounded responses (block pages shrink to
//! fit, an oversized response is refused instead of allocated).
#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use jsonrpsee::server::{RpcModule, Server, ServerConfig, ServerHandle};
use jsonrpsee::types::{ErrorObjectOwned, Params as RpcParams};
use kd_aggregator::rpc::Submission;
use kd_aggregator::{Config, MockAggregator, NodeRpc, PayoutSource, Retry};
use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::params::Params;
use kd_core::statement::ChainStatement;
use kd_core::types::{BlockBody, Coinbase, EpochProof, Header};
use serde_json::{Value, json};

const EPOCH_LEN: u64 = 10;
/// Epochs 0..3 are eligible; the tip is inside epoch 4.
const TIP: u64 = 45;

#[derive(Default)]
struct Mock {
    /// Hex characters of padding per block in `get_blocks` answers.
    pad: usize,
    /// Bytes of the (hex) witness answer.
    witness_hex: usize,
    /// `(from, count)` of every `get_blocks` call.
    calls: Vec<(u64, u64)>,
    /// Submitted epoch proofs.
    submitted: Vec<EpochProof>,
}

type Shared = Arc<Mutex<Mock>>;

fn arg(p: &RpcParams<'_>) -> Value {
    p.one::<Value>().unwrap_or(Value::Null)
}

fn fail(msg: &str) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(-32000, msg.to_owned(), None::<()>)
}

fn header(h: u64) -> Header {
    let (g, _) = kd_consensus::state::genesis_block(&Params::devnet(), &PoseidonCrypto, [0; 32]);
    Header { height: h, ..g }
}

async fn serve(mock: Shared) -> (String, ServerHandle) {
    let cfg = ServerConfig::builder()
        .max_response_body_size(256 << 20)
        .build();
    let server = Server::builder()
        .set_config(cfg)
        .build("127.0.0.1:0")
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    let mut m = RpcModule::new(mock);
    m.register_method("get_info", |_, _, _| -> Result<Value, ErrorObjectOwned> {
        Ok(json!({ "height": TIP, "tip": hex::encode([1u8; 48]), "epochs_proven": 0 }))
    })
    .unwrap();
    m.register_method(
        "get_epoch_info",
        |p, _, _| -> Result<Value, ErrorObjectOwned> {
            let e = arg(&p)["epoch"].as_u64().ok_or_else(|| fail("epoch"))?;
            let first = e * EPOCH_LEN;
            let complete = first + EPOCH_LEN - 1 <= TIP;
            Ok(json!({
                "epoch": e,
                "first_height": first,
                "last_height": first + EPOCH_LEN - 1,
                "claimed": false,
                "complete": complete,
                "pending": false,
                "eligible": e < 3,
                "state_root": complete.then(|| hex::encode([u8::try_from(e).unwrap(); 52])),
                "accumulator": complete.then(|| hex::encode([0u8; 52])),
                "vk": hex::encode([3u8; 52]),
                "n_leaves": complete.then_some(23 + e),
            }))
        },
    )
    .unwrap();
    m.register_method(
        "submit_epoch_proof",
        |p, ctx, _| -> Result<Value, ErrorObjectOwned> {
            let b = hex::decode(arg(&p)["object"].as_str().unwrap()).unwrap();
            let mut r = kd_core::wire::Reader::new(&b);
            let e = EpochProof::read(&mut r).unwrap();
            let epoch = e.epoch;
            ctx.lock().unwrap().submitted.push(e);
            if epoch == 0 {
                return Err(fail("invalid epoch proof"));
            }
            Ok(json!({ "accepted": true }))
        },
    )
    .unwrap();
    m.register_method(
        "get_blocks",
        |p, ctx, _| -> Result<Value, ErrorObjectOwned> {
            let a = arg(&p);
            let (from, count) = (a["from"].as_u64().unwrap(), a["count"].as_u64().unwrap());
            let mut mock = ctx.lock().unwrap();
            mock.calls.push((from, count));
            let list: Vec<Value> = (from..from + count)
                .map(|h| {
                    let body = BlockBody {
                        coinbase: Coinbase {
                            height: h,
                            outputs: vec![],
                            claims: vec![],
                            extra_nonce: vec![],
                        },
                        txs: vec![],
                        epoch_proofs: vec![],
                    };
                    let hd = header(h);
                    json!({
                        "height": h,
                        "id": hex::encode(kd_core::ids::block_id(&hd)),
                        "header": hex::encode(hd.encode()),
                        "body": hex::encode(body.encode()),
                        "pad": "00".repeat(mock.pad / 2),
                    })
                })
                .collect();
            Ok(Value::Array(list))
        },
    )
    .unwrap();
    m.register_method(
        "get_witnesses",
        |_, ctx, _| -> Result<Value, ErrorObjectOwned> {
            let n = ctx.lock().unwrap().witness_hex;
            Ok(json!({ "witnesses": "00".repeat(n / 2) }))
        },
    )
    .unwrap();
    let handle = server.start(m);
    (format!("http://{addr}"), handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mock_mode_submits_the_statement_and_a_failing_epoch_backs_off() {
    let mock: Shared = Arc::new(Mutex::new(Mock::default()));
    let (url, handle) = serve(mock.clone()).await;
    let work = tempfile::tempdir().unwrap();
    let pd = [5u8; 52];
    let cfg = Config {
        retry: Retry {
            base: Duration::from_millis(400),
            max: Duration::from_millis(800),
        },
        ..Config::new(
            url,
            Params::devnet(),
            PayoutSource::Fixed(pd),
            work.path().to_path_buf(),
        )
    };
    let mut agg = MockAggregator::new(&cfg).unwrap();
    // Epoch 0 is refused: it backs off, and the next round moves on to epoch 1.
    let s = agg.step().await.unwrap().unwrap();
    assert_eq!(s.epoch, 0);
    assert!(matches!(s.outcome, Submission::Rejected(_)));
    assert!(agg.backoff().waiting(0));
    let s = agg.step().await.unwrap().unwrap();
    assert_eq!(s.epoch, 1);
    assert_eq!(s.outcome, Submission::Accepted);
    // The proof of epoch 1: the encoded chain statement with the pd at every position.
    let p = mock.lock().unwrap().submitted[1].clone();
    assert_eq!(p.n_leaves, 24);
    assert_eq!(p.payees, vec![pd; kd_consensus::payee::payee_count(24)]);
    assert_eq!(p.check_form(), Ok(()));
    let st = ChainStatement {
        epoch: 1,
        state_root: [1; 52],
        accumulator: [0; 52],
        vk: [3; 52],
        payees: kd_consensus::payee::payee_digest(&PoseidonCrypto, 24, &p.payees).unwrap(),
        n_leaves: 24,
    };
    assert_eq!(p.proof.bytes, st.encode());
    // After the delay epoch 0 is retried first.
    tokio::time::sleep(Duration::from_millis(450)).await;
    assert_eq!(agg.step().await.unwrap().unwrap().epoch, 0);
    assert_eq!(agg.backoff().failures(0), 2);
    handle.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn responses_are_bounded_and_block_pages_shrink_to_fit() {
    let mock: Shared = Arc::new(Mutex::new(Mock {
        pad: 300_000,
        witness_hex: 2 << 20,
        ..Mock::default()
    }));
    let (url, handle) = serve(mock.clone()).await;
    let rpc = NodeRpc::new(&url, 1 << 20).unwrap();
    // Ten blocks of ~300 kB do not fit one 1 MiB response: the page shrinks to 2 blocks.
    let page = rpc.blocks(10, 10).await.unwrap();
    assert_eq!(page.len(), 2);
    assert_eq!(page[0].height, 10);
    assert_eq!(page[1].header.height, 11);
    let calls = mock.lock().unwrap().calls.clone();
    assert_eq!(calls, [(10, 10), (10, 5), (10, 2)]);
    // A single response over the bound is "unavailable", not a 2 MiB allocation.
    assert!(rpc.witnesses(&[7; 48], 1).await.unwrap().is_none());
    handle.stop().unwrap();
}
