//! The node's JSON-RPC as the aggregator uses it: bounded responses, paged block downloads that
//! shrink until a page fits, and typed answers.
//!
//! Methods: `get_info`, `get_epoch_info`, `get_blocks`, `get_witnesses`, `submit_epoch_proof`,
//! `get_pending_epoch_proof`, and `get_epoch_manifest` for the overlay ([`NodeCall`]).

use std::time::Duration;

use jsonrpsee::core::client::ClientT;
use jsonrpsee::rpc_params;
use jsonrpsee_http_client::{HttpClient, HttpClientBuilder};
use kd_core::types::{BlockBody, EpochProof, Header, ProofDigest, Witness, decode_witnesses};
use serde_json::{Value, json};

use kd_agg_net::manifest::JsonRpcCall;

use crate::AggError;

/// Default bound on an RPC response (128 MiB). The largest response the aggregator needs is the
/// hex-encoded witness body of one block; [`response_bound`] of a block at the launch weight
/// limit `2 · Z` (05 §5.8) is ≈ 78 MiB, so the default covers blocks up to ≈ 3.3 · `Z`. Raise
/// it (`--max-response-mib`) when block weights grow, rather than accepting up to 4 GiB from
/// any node by default.
pub const MAX_RESPONSE_BYTES: u32 = 128 * 1024 * 1024;

/// Blocks per `get_blocks` page (halved until the page fits the response bound).
pub const BLOCKS_PER_PAGE: u64 = 50;

/// The response bound needed for the witnesses of a block of weight `max_weight`: hex of
/// [`kd_consensus::weight::max_block_bytes`] plus 1 MiB of JSON framing (at most `u32::MAX`).
pub fn response_bound(params: &kd_consensus::params::Params, max_weight: u64) -> u32 {
    let bytes = kd_consensus::weight::max_block_bytes(params, max_weight);
    u32::try_from(bytes.saturating_mul(2).saturating_add(1 << 20)).unwrap_or(u32::MAX)
}

/// `get_info`, as far as the aggregator needs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeInfo {
    /// Tip height.
    pub height: u64,
    /// Tip id.
    pub tip: [u8; kd_core::field::ID_BYTES],
    /// Epochs claimed on the node's chain (`epochs_proven` of the tip header).
    pub epochs_proven: u64,
}

/// `get_epoch_info`, as far as the aggregator needs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochInfo {
    /// Epoch.
    pub epoch: u64,
    /// `last(E)`.
    pub last_height: u64,
    /// Claimed on the node's chain.
    pub claimed: bool,
    /// A proof of the epoch is pending at the node.
    pub pending: bool,
    /// `last(E)` exists on the node's chain.
    pub complete: bool,
    /// A proof of the epoch could be included in the next block.
    pub eligible: bool,
    /// `R_{last(E)}`, `A_E` (complete epochs only).
    pub commitment: Option<(ProofDigest, ProofDigest)>,
    /// `n(E)` (complete epochs only).
    pub n_leaves: Option<u64>,
    /// `VK_C` the node pins.
    pub vk: Option<[u8; 52]>,
}

/// One main-chain block from `get_blocks`.
#[derive(Clone, Debug)]
pub struct RpcBlock {
    /// Height.
    pub height: u64,
    /// Block id.
    pub id: [u8; kd_core::field::ID_BYTES],
    /// Header.
    pub header: Header,
    /// Permanent body.
    pub body: BlockBody,
}

/// What the node did with a submitted epoch proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Submission {
    /// Kept for inclusion.
    Accepted,
    /// Another proof of the epoch is pending already (ours is redundant).
    AlreadyPending,
    /// Refused (reason from the node).
    Rejected(String),
}

/// [`JsonRpcCall`] over the node client, for the overlay's
/// [`kd_agg_net::manifest::RpcManifestSource`] (`get_epoch_manifest`, 06 §6.10.2). Synchronous:
/// call it from a blocking thread (it blocks on the runtime `rt`).
#[derive(Clone, Debug)]
pub struct NodeCall {
    /// The node client.
    pub rpc: NodeRpc,
    /// The runtime the client's requests run on.
    pub rt: tokio::runtime::Handle,
}

impl JsonRpcCall for NodeCall {
    fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        self.rt.block_on(self.rpc.call_positional(method, params))
    }
}

/// JSON-RPC client of the local node.
#[derive(Clone, Debug)]
pub struct NodeRpc {
    client: HttpClient,
    url: String,
}

fn u64_field(v: &Value, k: &str) -> Result<u64, AggError> {
    v[k].as_u64()
        .ok_or_else(|| AggError::Response(format!("missing {k}")))
}

fn str_field<'a>(v: &'a Value, k: &str) -> Result<&'a str, AggError> {
    v[k].as_str()
        .ok_or_else(|| AggError::Response(format!("missing {k}")))
}

fn unhex(s: &str) -> Result<Vec<u8>, AggError> {
    hex::decode(s).map_err(|_| AggError::Response("invalid hex".into()))
}

fn array<const N: usize>(v: &Value, k: &str) -> Result<[u8; N], AggError> {
    <[u8; N]>::try_from(unhex(str_field(v, k)?)?.as_slice())
        .map_err(|_| AggError::Response(format!("{k}: not {N} bytes")))
}

fn opt_array<const N: usize>(v: &Value, k: &str) -> Result<Option<[u8; N]>, AggError> {
    if v[k].is_null() {
        return Ok(None);
    }
    array(v, k).map(Some)
}

/// Whether a `get_witnesses` error means the node does not have the witnesses (`-32004`:
/// unknown or pruned) or they do not fit a response (`-32008` from the node, or the
/// client's own bound), as opposed to a transient failure.
fn witnesses_unavailable(e: &jsonrpsee::core::ClientError) -> bool {
    match e {
        jsonrpsee::core::ClientError::Call(c) => matches!(c.code(), -32004 | -32008),
        other => other.to_string().contains("too big"),
    }
}

fn bool_field(v: &Value, k: &str) -> bool {
    v[k].as_bool() == Some(true)
}

impl NodeRpc {
    /// A client of `url` whose responses are bounded by `max_response_bytes`.
    pub fn new(url: &str, max_response_bytes: u32) -> Result<Self, AggError> {
        let client = HttpClientBuilder::default()
            .request_timeout(Duration::from_secs(600))
            .max_response_size(max_response_bytes)
            .build(url)
            .map_err(|e| AggError::Rpc {
                method: "connect",
                reason: e.to_string(),
            })?;
        Ok(Self {
            client,
            url: url.to_owned(),
        })
    }

    /// The node URL.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Calls `method` with one object parameter (or none).
    pub async fn call(
        &self,
        method: &'static str,
        params: Option<Value>,
    ) -> Result<Value, AggError> {
        let r = match params {
            Some(p) => self.client.request(method, rpc_params![p]).await,
            None => self.client.request(method, rpc_params![]).await,
        };
        r.map_err(|e| AggError::Rpc {
            method,
            reason: e.to_string(),
        })
    }

    /// Calls `method` with positional parameters (`params`: a JSON array; any other value is
    /// the single parameter, `null` none) and returns its result or the error text.
    pub async fn call_positional(&self, method: &str, params: Value) -> Result<Value, String> {
        let mut p = jsonrpsee::core::params::ArrayParams::new();
        let list = match params {
            Value::Array(a) => a,
            Value::Null => Vec::new(),
            v => vec![v],
        };
        for v in list {
            p.insert(v).map_err(|e| e.to_string())?;
        }
        self.client
            .request::<Value, _>(method, p)
            .await
            .map_err(|e| format!("{method}: {e}"))
    }

    /// `get_info`.
    pub async fn info(&self) -> Result<NodeInfo, AggError> {
        let v = self.call("get_info", None).await?;
        Ok(NodeInfo {
            height: u64_field(&v, "height")?,
            tip: array(&v, "tip")?,
            epochs_proven: u64_field(&v, "epochs_proven")?,
        })
    }

    /// `get_epoch_info`.
    pub async fn epoch_info(&self, epoch: u64) -> Result<EpochInfo, AggError> {
        let v = self
            .call("get_epoch_info", Some(json!({ "epoch": epoch })))
            .await?;
        let root = opt_array::<52>(&v, "state_root")?;
        let acc = opt_array::<52>(&v, "accumulator")?;
        let claimed = bool_field(&v, "claimed");
        Ok(EpochInfo {
            epoch,
            last_height: u64_field(&v, "last_height")?,
            claimed,
            pending: bool_field(&v, "pending"),
            complete: bool_field(&v, "complete"),
            eligible: v
                .get("eligible")
                .and_then(Value::as_bool)
                .unwrap_or(!claimed && bool_field(&v, "complete")),
            commitment: root.zip(acc),
            n_leaves: v["n_leaves"].as_u64(),
            vk: opt_array::<52>(&v, "vk")?,
        })
    }

    /// One page of `get_blocks` from `from` (at most `count` blocks, fewer at the tip); the page
    /// is halved while the node's answer fails (e.g. a response over the bound).
    pub async fn blocks(&self, from: u64, count: u64) -> Result<Vec<RpcBlock>, AggError> {
        let mut count = count.max(1);
        let list = loop {
            match self
                .call("get_blocks", Some(json!({ "from": from, "count": count })))
                .await
            {
                Ok(Value::Array(list)) => break list,
                Ok(_) => return Err(AggError::Response("get_blocks".into())),
                Err(e) if count > 1 => {
                    tracing::debug!("get_blocks {from}+{count}: {e}; smaller page");
                    count /= 2;
                }
                Err(e) => return Err(e),
            }
        };
        let mut out = Vec::with_capacity(list.len());
        for (k, b) in list.iter().enumerate() {
            let height = u64_field(b, "height")?;
            if height != from + k as u64 {
                return Err(AggError::Response("get_blocks: heights".into()));
            }
            let header = Header::decode(&unhex(str_field(b, "header")?)?)
                .map_err(|e| AggError::Response(format!("header: {e}")))?;
            let body = BlockBody::decode(&unhex(str_field(b, "body")?)?)
                .map_err(|e| AggError::Response(format!("block body: {e}")))?;
            let id = array(b, "id")?;
            if kd_core::ids::block_id(&header) != id || header.height != height {
                return Err(AggError::Response("get_blocks: block id".into()));
            }
            out.push(RpcBlock {
                height,
                id,
                header,
                body,
            });
        }
        Ok(out)
    }

    /// The main-chain block id at `height`, if the node has one.
    pub async fn block_id_at(
        &self,
        height: u64,
    ) -> Result<Option<[u8; kd_core::field::ID_BYTES]>, AggError> {
        let v = self
            .call("get_blocks", Some(json!({ "from": height, "count": 1 })))
            .await?;
        match v.as_array().and_then(|a| a.first()) {
            Some(b) => array(b, "id").map(Some),
            None => Ok(None),
        }
    }

    /// The witnesses of block `id` with `n` transactions; `None` if the node does not have them
    /// (pruned or unknown) or they do not fit the response bound.
    pub async fn witnesses(
        &self,
        id: &[u8; kd_core::field::ID_BYTES],
        n: usize,
    ) -> Result<Option<Vec<Witness>>, AggError> {
        if n == 0 {
            return Ok(Some(Vec::new()));
        }
        let r: Result<Value, _> = self
            .client
            .request(
                "get_witnesses",
                rpc_params![json!({ "id": hex::encode(id) })],
            )
            .await;
        let w = match r {
            Ok(w) => w,
            Err(e) if witnesses_unavailable(&e) => return Ok(None),
            // A transport error, a timeout or a restarting node is not "pruned": the caller
            // retries instead of following the block without its witnesses for good.
            Err(e) => {
                return Err(AggError::Rpc {
                    method: "get_witnesses",
                    reason: e.to_string(),
                });
            }
        };
        let ws = decode_witnesses(&unhex(str_field(&w, "witnesses")?)?, n)
            .map_err(|e| AggError::Response(format!("witnesses: {e}")))?;
        Ok(Some(ws))
    }

    /// `submit_epoch_proof`.
    pub async fn submit(&self, proof: &EpochProof) -> Result<Submission, AggError> {
        match self
            .call(
                "submit_epoch_proof",
                Some(json!({ "object": hex::encode(proof.encode()) })),
            )
            .await
        {
            Ok(v) if v["accepted"].as_bool() == Some(true) => Ok(Submission::Accepted),
            Ok(_) => Ok(Submission::Rejected("not accepted".into())),
            Err(AggError::Rpc { reason, .. }) if reason.contains("already pending") => {
                Ok(Submission::AlreadyPending)
            }
            Err(AggError::Rpc { reason, .. }) => Ok(Submission::Rejected(reason)),
            Err(e) => Err(e),
        }
    }

    /// `get_pending_epoch_proof`: the proof the node keeps for inclusion, if any.
    pub async fn pending_epoch_proof(&self, epoch: u64) -> Result<Option<EpochProof>, AggError> {
        let v = self
            .call("get_pending_epoch_proof", Some(json!({ "epoch": epoch })))
            .await?;
        if v["proof"].is_null() {
            return Ok(None);
        }
        let bytes = unhex(str_field(&v, "proof")?)?;
        let mut r = kd_core::wire::Reader::new(&bytes);
        let e = EpochProof::read(&mut r).map_err(|e| AggError::Response(e.to_string()))?;
        r.finish().map_err(|e| AggError::Response(e.to_string()))?;
        if e.epoch != epoch {
            return Err(AggError::Response("pending proof of another epoch".into()));
        }
        Ok(Some(e))
    }
}
