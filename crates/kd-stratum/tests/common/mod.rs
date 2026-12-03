//! Test Stratum client and miner (light-mode RandomX, project configuration).
#![allow(dead_code)]

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use kd_pow::{Cache, Vm};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

pub const TIMEOUT: Duration = Duration::from_secs(120);

/// A Stratum client that stashes `job` notifications while waiting for responses.
pub struct Client {
    rd: BufReader<OwnedReadHalf>,
    wr: OwnedWriteHalf,
    next_id: u64,
    jobs: VecDeque<Value>,
    pub session: String,
}

impl Client {
    pub async fn connect(addr: SocketAddr) -> Self {
        let s = TcpStream::connect(addr).await.expect("connect");
        let (rd, wr) = s.into_split();
        Self {
            rd: BufReader::new(rd),
            wr,
            next_id: 1,
            jobs: VecDeque::new(),
            session: String::new(),
        }
    }

    pub async fn send_raw(&mut self, bytes: &[u8]) {
        self.wr.write_all(bytes).await.expect("write");
    }

    /// Next message, `None` at end of stream.
    pub async fn recv(&mut self) -> Option<Value> {
        let mut line = String::new();
        let n = tokio::time::timeout(TIMEOUT, self.rd.read_line(&mut line))
            .await
            .expect("recv timeout")
            .ok()?;
        if n == 0 {
            return None;
        }
        Some(serde_json::from_str(&line).expect("server sent JSON"))
    }

    /// Read until the stream ends (asserting that it does).
    pub async fn expect_closed(&mut self) {
        while let Some(m) = self.recv().await {
            assert!(m.get("method").is_some(), "unexpected message {m}");
        }
    }

    /// Send a request and return its response.
    pub async fn call(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let req = json!({"id": id, "jsonrpc": "2.0", "method": method, "params": params});
        let mut b = serde_json::to_vec(&req).expect("json");
        b.push(b'\n');
        self.send_raw(&b).await;
        loop {
            let m = self.recv().await.expect("connection closed");
            if m.get("method").and_then(Value::as_str) == Some("job") {
                self.jobs.push_back(m["params"].clone());
                continue;
            }
            assert_eq!(m["id"], json!(id), "response id");
            return m;
        }
    }

    /// The next pushed job.
    pub async fn next_job(&mut self) -> Value {
        if let Some(j) = self.jobs.pop_front() {
            return j;
        }
        loop {
            let m = self.recv().await.expect("connection closed");
            if m.get("method").and_then(Value::as_str) == Some("job") {
                return m["params"].clone();
            }
        }
    }

    /// Wait for a pushed job satisfying `f`.
    pub async fn job_where(&mut self, f: impl Fn(&Value) -> bool) -> Value {
        loop {
            let j = self.next_job().await;
            if f(&j) {
                return j;
            }
        }
    }

    /// `login` with an xmrig-like algorithm list; returns the response.
    pub async fn login(&mut self, algos: &[&str]) -> Value {
        let r = self
            .call(
                "login",
                json!({"login": "x", "pass": "x", "agent": "kd-test/1.0", "algo": algos}),
            )
            .await;
        if let Some(s) = r["result"]["id"].as_str() {
            self.session = s.to_owned();
        }
        r
    }

    pub async fn submit(&mut self, job: &Value, nonce: &str, result: &str) -> Value {
        let p =
            json!({"id": self.session, "job_id": job["job_id"], "nonce": nonce, "result": result});
        self.call("submit", p).await
    }

    /// `submit` as xmrig's `rx/2` sends it: `result` (the commitment) and `commitment` (the
    /// RandomX v2 hash).
    pub async fn submit_rx2(
        &mut self,
        job: &Value,
        nonce: &str,
        result: &str,
        commitment: &Value,
    ) -> Value {
        let p = json!({"id": self.session, "job_id": job["job_id"], "nonce": nonce,
            "result": result, "commitment": commitment});
        self.call("submit", p).await
    }
}

/// Connect and log in, retrying while the bridge has no template yet.
pub async fn login_when_ready(addr: SocketAddr) -> (Client, Value) {
    for _ in 0..600 {
        let mut c = Client::connect(addr).await;
        let r = c.login(&["rx/0", "rx/xkd"]).await;
        if r["error"].is_null() {
            let job = r["result"]["job"].clone();
            return (c, job);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("bridge never became ready");
}

pub fn vm(seed_hex: &str) -> Vm {
    let seed = hex::decode(seed_hex).expect("seed hex");
    Vm::light(Arc::new(Cache::new(&seed).expect("cache"))).expect("vm")
}

pub fn job_target64(job: &Value) -> u64 {
    let b = hex::decode(job["target"].as_str().expect("target")).expect("hex");
    u64::from_le_bytes(<[u8; 8]>::try_from(b.as_slice()).expect("8-byte target"))
}

/// Blob of `job` with the miner nonce `n` written at `len − 8` (as an xmrig fork would).
pub fn blob_with(job: &Value, n: u32) -> Vec<u8> {
    let mut blob = hex::decode(job["blob"].as_str().expect("blob")).expect("hex");
    let off = blob.len() - 8;
    blob[off..off + 4].copy_from_slice(&n.to_le_bytes());
    blob
}

/// Proof-of-work value of `job` at nonce `n` (the RandomX v2 commitment, which a miner submits
/// as `result`): (nonce hex, result hex, value).
pub fn hash_at(vm: &Vm, job: &Value, n: u32) -> (String, String, [u8; 32]) {
    let h = vm.pow(&blob_with(job, n));
    (hex::encode(n.to_le_bytes()), hex::encode(h), h)
}

/// First nonce from `start` whose proof-of-work value meets the job's share target.
pub fn mine(vm: &Vm, job: &Value, start: u32) -> (u32, String, String, [u8; 32]) {
    let t = job_target64(job);
    let mut n = start;
    loop {
        let (nh, rh, h) = hash_at(vm, job, n);
        if u64::from_le_bytes(<[u8; 8]>::try_from(&h[24..]).expect("8")) < t {
            return (n, nh, rh, h);
        }
        n = n.wrapping_add(1);
    }
}
