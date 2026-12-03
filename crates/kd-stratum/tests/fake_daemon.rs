//! Stratum bridge against a scripted daemon RPC: login, jobs, valid / invalid / duplicate /
//! stale / low-difficulty shares, block submission, new jobs on tip changes, protocol abuse.

mod common;
use common::*;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use jsonrpsee::server::{RpcModule, Server, ServerHandle};
use jsonrpsee::types::ErrorObjectOwned;
use kd_core::types::Header;
use kd_stratum::vardiff::VardiffConfig;
use kd_stratum::{Config, Stratum, StratumStats};
use ruint::aliases::U256;
use serde_json::{Value, json};

const PD: [u8; 32] = [5; 32];
const SEED: [u8; 32] = [7; 32];

#[derive(Debug)]
struct Fake {
    height: u64,
    tip: [u8; 32],
    target: U256,
    templates: u64,
    submitted: Vec<Vec<u8>>,
    advance_on_submit: bool,
}

impl Fake {
    fn new_tip(&mut self, height: u64, tag: u8, target: U256) {
        self.height = height;
        self.tip = [tag; 32];
        self.target = target;
    }
}

type St = Arc<Mutex<Fake>>;

fn rpc_err(msg: &str) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(-32000, msg.to_owned(), None::<()>)
}

async fn fake_daemon(st: St) -> (SocketAddr, ServerHandle) {
    let mut m = RpcModule::new(st);
    m.register_method("get_info", |_, st, _| -> Result<Value, ErrorObjectOwned> {
        let f = st.lock().map_err(|_| rpc_err("poisoned"))?;
        Ok(json!({"height": f.height, "tip": hex::encode(f.tip)}))
    })
    .expect("register");
    m.register_method(
        "get_block_template",
        |p, st, _| -> Result<Value, ErrorObjectOwned> {
            let p: Value = p.one()?;
            if p["miner_pd"] != json!(hex::encode(PD)) {
                return Err(rpc_err("wrong miner_pd"));
            }
            if p["extra_nonce"].as_str().map(str::len) != Some(16) {
                return Err(rpc_err("expected an 8-byte extra_nonce"));
            }
            let mut f = st.lock().map_err(|_| rpc_err("poisoned"))?;
            f.templates += 1;
            let h = Header {
                height: f.height + 1,
                timestamp: 1_800_000_000 + f.templates,
                prev_id: f.tip,
                tx_root: [u8::try_from(f.templates % 256).unwrap_or(0); 32],
                witness_root: [3; 32],
                state_root: [0; 48],
                weight: 0,
                fees: 0,
                generated: 0,
                epochs_proven: 0,
                epoch_root: [4; 32],
                nonce: 0,
            };
            Ok(json!({
                "height": h.height,
                "header": hex::encode(h.encode()),
                "body": "0102",
                "witnesses": "",
                "target": format!("{:#066x}", f.target),
                "seed": hex::encode(SEED),
            }))
        },
    )
    .expect("register");
    m.register_method(
        "submit_block",
        |p, st, _| -> Result<Value, ErrorObjectOwned> {
            let p: Value = p.one()?;
            if p["body"] != json!("0102") || p["witnesses"] != json!("") {
                return Err(rpc_err("body/witnesses not passed through"));
            }
            let header =
                hex::decode(p["header"].as_str().unwrap_or("")).map_err(|_| rpc_err("hex"))?;
            let h = Header::decode(&header).map_err(|_| rpc_err("header"))?;
            let mut f = st.lock().map_err(|_| rpc_err("poisoned"))?;
            f.submitted.push(header);
            if f.advance_on_submit {
                let t = f.target;
                f.new_tip(h.height, 0xb0 + u8::try_from(h.height % 16).unwrap_or(0), t);
            }
            Ok(json!({"outcome": "new-tip", "disconnected": 0}))
        },
    )
    .expect("register");
    let server = Server::builder()
        .build("127.0.0.1:0")
        .await
        .expect("server");
    let addr = server.local_addr().expect("addr");
    (addr, server.start(m))
}

fn config(daemon: SocketAddr, start_diff: u64) -> Config {
    let mut c = Config::new(PD);
    c.bind = "127.0.0.1:0".parse().expect("bind");
    c.daemon = format!("http://{daemon}");
    c.vardiff = VardiffConfig {
        start: start_diff,
        min: 1,
        max: u64::MAX,
        share_time: Duration::from_secs(30),
        retarget: Duration::from_secs(3600),
    };
    c.max_submits_per_sec = 1000;
    c.poll = Duration::from_millis(50);
    c.refresh = Duration::from_secs(3600);
    c.verify_threads = 2;
    c
}

fn blob_header(job: &Value) -> Header {
    Header::decode(&hex::decode(job["blob"].as_str().expect("blob")).expect("hex")).expect("hdr")
}

fn err_msg(r: &Value) -> &str {
    r["error"]["message"].as_str().unwrap_or("")
}

async fn wait_for(what: &str, f: impl Fn() -> bool) {
    for _ in 0..1200 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn share_flow_against_a_scripted_daemon() {
    let st: St = Arc::new(Mutex::new(Fake {
        height: 0,
        tip: [1; 32],
        target: U256::from(1u8), // no hash meets it: shares only
        templates: 0,
        submitted: Vec::new(),
        advance_on_submit: false,
    }));
    let (daddr, _daemon) = fake_daemon(Arc::clone(&st)).await;
    let bridge = Stratum::start(config(daddr, 1)).await.expect("bridge");
    let addr = bridge.local_addr();
    assert!(addr.ip().is_loopback());

    // Login and the first job.
    let (mut c, job) = login_when_ready(addr).await;
    assert_eq!(job["algo"], "rx/xkd");
    assert_eq!(job["height"], 1);
    assert_eq!(job["seed_hash"], json!(hex::encode(SEED)));
    assert_eq!(job["target"], "ffffffffffffffff");
    let h = blob_header(&job);
    assert_eq!((h.height, h.prev_id), (1, [1; 32]));
    assert_eq!(h.nonce & 0xffff_ffff, 0, "miner half of the nonce is zero");
    let vm = vm(job["seed_hash"].as_str().expect("seed"));

    // A valid share (not a block).
    let (_, nonce, result, _) = mine(&vm, &job, 0);
    let r = c.submit(&job, &nonce, &result).await;
    assert_eq!(r["result"]["status"], "OK", "{r}");
    assert_eq!(StratumStats::get(&bridge.stats().accepted), 1);
    // Difficulty 1 (target ffff…): one hash of work.
    assert_eq!(
        StratumStats::get(&bridge.stats_handle().accepted_difficulty),
        1
    );
    // Duplicate.
    let r = c.submit(&job, &nonce, &result).await;
    assert_eq!(err_msg(&r), "Duplicate share", "{r}");
    // Wrong result hash.
    let (nonce2, mut result2, _) = hash_at(&vm, &job, 1000);
    result2.replace_range(
        0..2,
        if result2.starts_with("00") {
            "11"
        } else {
            "00"
        },
    );
    let r = c.submit(&job, &nonce2, &result2).await;
    assert_eq!(err_msg(&r), "Bad hash", "{r}");
    // Malformed nonce, unknown job, wrong session.
    let r = c.submit(&job, "xyz", &result).await;
    assert_eq!(err_msg(&r), "Invalid nonce");
    let r = c.submit(&job, "0011223344", &result).await;
    assert_eq!(err_msg(&r), "Invalid nonce");
    let r = c
        .call(
            "submit",
            json!({"id": c.session, "job_id": "nope", "nonce": nonce, "result": result}),
        )
        .await;
    assert_eq!(err_msg(&r), "Invalid job id");
    let r = c
        .call(
            "submit",
            json!({"id": "other", "job_id": job["job_id"], "nonce": nonce, "result": result}),
        )
        .await;
    assert_eq!(err_msg(&r), "Unauthenticated");
    let r = c.call("keepalived", json!({"id": c.session})).await;
    assert_eq!(r["result"]["status"], "KEEPALIVED");
    let r = c.call("frobnicate", json!({})).await;
    assert_eq!(r["error"]["code"], -32601);
    assert!(st.lock().expect("st").submitted.is_empty());

    // Tip change (a block from elsewhere) with an easy network target: new job pushed.
    st.lock().expect("st").new_tip(5, 2, U256::MAX);
    let job2 = c.job_where(|j| j["height"] == 6).await;
    assert_eq!(blob_header(&job2).prev_id, [2; 32]);
    assert_ne!(job2["job_id"], job["job_id"]);
    // A share on the old tip's job is stale.
    let (_, n_old, r_old, _) = mine(&vm, &job, 5000);
    let r = c.submit(&job, &n_old, &r_old).await;
    assert_eq!(err_msg(&r), "Block expired", "{r}");

    // Every hash meets the network target now: the share is a block.
    st.lock().expect("st").advance_on_submit = true;
    let (n, nonce, result, hash) = mine(&vm, &job2, 0);
    let r = c.submit(&job2, &nonce, &result).await;
    assert_eq!(r["result"]["status"], "OK", "{r}");
    wait_for("submitted block", || {
        st.lock().expect("st").submitted.len() == 1
    })
    .await;
    let submitted = st.lock().expect("st").submitted[0].clone();
    assert_eq!(
        submitted,
        blob_with(&job2, n),
        "submitted header is the solved blob"
    );
    assert_eq!(vm.pow(&submitted), hash);
    let sh = Header::decode(&submitted).expect("header");
    assert_eq!(sh.prev_id, [2; 32]);
    assert_eq!(sh.nonce & 0xffff_ffff, u64::from(n));
    assert_eq!(StratumStats::get(&bridge.stats().blocks_found), 1);
    wait_for("accepted block", || {
        StratumStats::get(&bridge.stats().blocks_accepted) == 1
    })
    .await;
    // The daemon moved to the new tip: a job for the next height arrives.
    let job3 = c.job_where(|j| j["height"] == 7).await;
    assert_eq!(blob_header(&job3).prev_id, [0xb0 + 6; 32]);

    // Jobs on one template get distinct extra-nonces (upper half of the header nonce);
    // templates differ anyway (fresh coinbase extra nonce, here the scripted `tx_root`).
    let ja = c.call("getjob", json!({"id": c.session})).await["result"].clone();
    let jb = c.call("getjob", json!({"id": c.session})).await["result"].clone();
    assert_eq!(
        blob_header(&ja).tx_root,
        blob_header(&jb).tx_root,
        "one template"
    );
    assert_ne!(blob_header(&ja).nonce >> 32, blob_header(&jb).nonce >> 32);
    assert_ne!(blob_header(&job2).tx_root, blob_header(&job3).tx_root);

    // Hard network target again; a second bridge with a high start difficulty.
    st.lock().expect("st").new_tip(9, 3, U256::from(1u8));
    let bridge2 = Stratum::start(config(daddr, 1 << 62))
        .await
        .expect("bridge2");
    let (mut c2, j2) = loop {
        let (c2, j2) = login_when_ready(bridge2.local_addr()).await;
        if j2["height"] == 10 {
            break (c2, j2);
        }
    };
    assert_eq!(j2["target"], "0300000000000000"); // floor((2^64 − 1) / 2^62)
    let (nonce, result, _) = hash_at(&vm, &j2, 0);
    let r = c2.submit(&j2, &nonce, &result).await;
    assert_eq!(err_msg(&r), "Low difficulty share", "{r}");
    assert_eq!(StratumStats::get(&bridge2.stats().accepted), 0);
    drop(bridge2);

    // Abuse on fresh connections of the first bridge.
    let mut a = Client::connect(addr).await;
    let r = a.login(&["rx/0", "cn/r"]).await;
    assert!(err_msg(&r).starts_with("Unsupported algorithm"), "{r}");
    a.expect_closed().await;

    let mut a = Client::connect(addr).await;
    let r = a
        .call(
            "submit",
            json!({"id": "x", "job_id": "1", "nonce": "00000000", "result": ""}),
        )
        .await;
    assert_eq!(err_msg(&r), "Unauthenticated");
    a.send_raw(b"{not json\n").await;
    let m = a.recv().await.expect("parse error reply");
    assert_eq!(m["error"]["code"], -32700);
    a.expect_closed().await;

    let mut a = Client::connect(addr).await;
    a.send_raw(&vec![b'a'; 10_000]).await;
    let m = a.recv().await.expect("line too long reply");
    assert_eq!(m["error"]["code"], -32700);
    a.expect_closed().await;

    // The logged-in miner is unaffected.
    let r = c.call("keepalived", json!({"id": c.session})).await;
    assert_eq!(r["result"]["status"], "KEEPALIVED");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connection_limits_and_login_timeout() {
    let st: St = Arc::new(Mutex::new(Fake {
        height: 0,
        tip: [1; 32],
        target: U256::from(1u8),
        templates: 0,
        submitted: Vec::new(),
        advance_on_submit: false,
    }));
    let (daddr, _daemon) = fake_daemon(st).await;
    let mut cfg = config(daddr, 1);
    cfg.max_connections_per_ip = 2;
    cfg.login_timeout = Duration::from_millis(500);
    let bridge = Stratum::start(cfg).await.expect("bridge");
    let addr = bridge.local_addr();
    let mut a = Client::connect(addr).await;
    let mut b = Client::connect(addr).await;
    wait_for("two connections", || {
        StratumStats::get(&bridge.stats().connections) == 2
    })
    .await;
    // Third connection from the same IP: closed at once.
    let mut c = Client::connect(addr).await;
    c.expect_closed().await;
    // No login within the timeout: closed.
    a.expect_closed().await;
    b.expect_closed().await;
    wait_for("slots released", || {
        StratumStats::get(&bridge.stats().connections) == 0
    })
    .await;
}

async fn login_with(addr: SocketAddr, pass: &str) -> (Client, Value) {
    for _ in 0..600 {
        let mut c = Client::connect(addr).await;
        let r = c
            .call(
                "login",
                json!({"login": "x", "pass": pass, "agent": "kd-test/1.0", "algo": ["rx/xkd"]}),
            )
            .await;
        if err_msg(&r).starts_with("No job available") {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        }
        if let Some(s) = r["result"]["id"].as_str() {
            c.session = s.to_owned();
        }
        return (c, r);
    }
    panic!("bridge never became ready");
}

/// Finding 5 of docs/reviews/interim-2.md: an optional password, and an address group whose
/// shares keep failing verification is throttled (shares refused without hashing them, also
/// on new connections), with exponential backoff.
/// xmrig `rx/2` dialect: `result` is the RandomX v2 commitment and the optional `commitment`
/// field the RandomX v2 hash; the raw hash as `result` is a bad share.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn commitment_is_the_share_value() {
    let st: St = Arc::new(Mutex::new(Fake {
        height: 0,
        tip: [1; 32],
        target: U256::from(1u8), // shares only
        templates: 0,
        submitted: Vec::new(),
        advance_on_submit: false,
    }));
    let (daddr, _daemon) = fake_daemon(st).await;
    let bridge = Stratum::start(config(daddr, 1)).await.expect("bridge");
    let (mut c, job) = login_when_ready(bridge.local_addr()).await;
    let vm = vm(job["seed_hash"].as_str().expect("seed"));
    let accepted = || StratumStats::get(&bridge.stats().accepted);

    // A share with xmrig's `commitment` field (the raw hash): accepted.
    let (n, nonce, result, pow) = mine(&vm, &job, 0);
    let raw = vm.hash(&blob_with(&job, n));
    assert_eq!(pow, kd_pow::commitment(&blob_with(&job, n), &raw));
    let r = c
        .submit_rx2(&job, &nonce, &result, &json!(hex::encode(raw)))
        .await;
    assert_eq!(r["result"]["status"], "OK", "{r}");
    assert_eq!(accepted(), 1);
    // `commitment: null` is the same as no field.
    let (_, nonce, result, _) = mine(&vm, &job, n.wrapping_add(1));
    let r = c.submit_rx2(&job, &nonce, &result, &Value::Null).await;
    assert_eq!(r["result"]["status"], "OK", "{r}");
    assert_eq!(accepted(), 2);

    // The raw RandomX v2 hash as `result` (the RandomX v1 rule): not the proof-of-work value.
    let (n3, nonce3, _, _) = mine(&vm, &job, 10_000);
    let raw3 = vm.hash(&blob_with(&job, n3));
    let r = c.submit(&job, &nonce3, &hex::encode(raw3)).await;
    assert_eq!(err_msg(&r), "Bad hash", "{r}");
    // The right `result` with a wrong `commitment`.
    let (n4, nonce4, result4, _) = mine(&vm, &job, 20_000);
    let mut wrong = vm.hash(&blob_with(&job, n4));
    wrong[0] ^= 1;
    let r = c
        .submit_rx2(&job, &nonce4, &result4, &json!(hex::encode(wrong)))
        .await;
    assert_eq!(err_msg(&r), "Bad hash", "{r}");
    // A malformed `commitment` is refused before hashing.
    let (_, nonce5, result5, _) = mine(&vm, &job, 30_000);
    for bad in [json!("zz"), json!(7), json!("00".repeat(31))] {
        let r = c.submit_rx2(&job, &nonce5, &result5, &bad).await;
        assert_eq!(err_msg(&r), "Invalid commitment", "{r}");
    }
    assert_eq!(accepted(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn password_and_throttling_of_invalid_shares() {
    let st: St = Arc::new(Mutex::new(Fake {
        height: 0,
        tip: [1; 32],
        target: U256::from(1u8),
        templates: 0,
        submitted: Vec::new(),
        advance_on_submit: false,
    }));
    let (daddr, _daemon) = fake_daemon(st).await;
    let mut cfg = config(daddr, 1);
    cfg.password = Some("sesame".into());
    let bridge = Stratum::start(cfg).await.expect("bridge");
    let addr = bridge.local_addr();
    let verified = || StratumStats::get(&bridge.stats().verified);
    // Wrong password: refused and closed (one strike).
    let (mut c, r) = login_with(addr, "x").await;
    assert_eq!(err_msg(&r), "Unauthenticated: wrong password", "{r}");
    c.expect_closed().await;
    let (mut c, r) = login_with(addr, "sesame").await;
    assert_eq!(r["result"]["status"], "OK", "{r}");
    let job = r["result"]["job"].clone();
    // Shares with a wrong result: verified until the free strikes are used up, then refused
    // without hashing.
    let bad = "00".repeat(32);
    let mut throttled_at = None;
    for k in 0..10u32 {
        let r = c.submit(&job, &format!("{k:08x}"), &bad).await;
        if err_msg(&r) == "Too many invalid shares: retry later" {
            throttled_at = Some(k);
            break;
        }
        assert_eq!(err_msg(&r), "Bad hash", "{r}");
    }
    let k = throttled_at.expect("throttled");
    assert_eq!(k, 3, "three free strikes (one used by the wrong password)");
    let v = verified();
    assert_eq!(v, 3);
    let r = c.submit(&job, "000000aa", &bad).await;
    assert_eq!(err_msg(&r), "Too many invalid shares: retry later", "{r}");
    assert_eq!(verified(), v, "a throttled share was hashed");
    // After the window one more verification; it fails and doubles the window, which a new
    // connection from the same address shares.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let r = c.submit(&job, "000000ab", &bad).await;
    assert_eq!(err_msg(&r), "Bad hash", "{r}");
    assert_eq!(verified(), v + 1);
    let (mut c2, r) = login_with(addr, "sesame").await;
    assert_eq!(err_msg(&r), "Too many failures: retry later", "{r}");
    c2.expect_closed().await;
    assert!(StratumStats::get(&bridge.stats().throttled) >= 3);
    // Later the right password works again.
    tokio::time::sleep(Duration::from_millis(600)).await;
    let (_c3, r) = login_with(addr, "sesame").await;
    assert_eq!(r["result"]["status"], "OK", "{r}");
}
