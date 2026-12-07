//! The main-chain backend: the operator's own `kradod` over its loopback JSON-RPC (07 §7.8):
//! `get_info`, `get_blocks` (the genesis id), `get_block_template` with the P2Pool options,
//! `check_template_header`, `validate_block_template` and `submit_block`.

use std::time::Duration;

use jsonrpsee::core::client::{ClientT, Error as RpcError};
use jsonrpsee::rpc_params;
use jsonrpsee_http_client::{HttpClient, HttpClientBuilder};
use kd_core::types::{BlockBody, Header, Tx, Witness};
use ruint::aliases::U256;
use serde_json::{Value, json};

use crate::chain::MainCheck;
use crate::share::Id;

/// Largest template or block (the daemon reports its own limit; 128 MiB covers every block).
const DATA_LIMIT: u32 = 128 * 1024 * 1024;

/// The daemon's tip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MainInfo {
    /// Tip block id.
    pub tip: Id,
    /// Tip height.
    pub height: u64,
    /// Target of the next block.
    pub target: U256,
}

/// A block template with the P2Pool options.
#[derive(Clone, Debug)]
pub struct MainTemplate {
    /// Header (nonce 0).
    pub header: Header,
    /// Permanent body.
    pub body: BlockBody,
    /// Body hex (for `submit_block`).
    pub body_hex: String,
    /// Witnesses hex (for `submit_block`).
    pub witnesses_hex: String,
    /// Network target.
    pub target: U256,
    /// RandomX key (the first 32 bytes of the seed block id, 05 §5.2).
    pub seed: [u8; 32],
    /// Transaction ids in block order.
    pub txids: Vec<Id>,
}

/// The template request.
#[derive(Clone, Debug)]
pub struct TemplateRequest {
    /// `(pd, weight)` entries, strictly ascending by `pd`.
    pub entries: Vec<kd_split::Entry>,
    /// `Q`.
    pub max_outputs: u32,
    /// Split seed.
    pub seed: [u8; 32],
    /// Coinbase `extra_nonce`.
    pub extra_nonce: Vec<u8>,
    /// Coinbase bytes to reserve.
    pub coinbase_reserve: u64,
    /// At most this many transactions.
    pub max_txs: u64,
    /// Minimum transaction age in seconds.
    pub min_tx_age: u64,
}

/// Why `check_template_header` gave no answer.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CheckError {
    /// The parent block is unknown to the daemon (retry after the next main tip).
    #[error("main parent unknown")]
    UnknownParent,
    /// The parent's header state is unavailable (the historical index may be warming up).
    #[error("main header state unavailable")]
    NoState,
    /// A header rule fails.
    #[error("invalid header: {0}")]
    Invalid(String),
    /// Transport or daemon failure.
    #[error("daemon: {0}")]
    Daemon(String),
}

/// The answer of `validate_block_template` (07 §7.8, D184).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BodyVerdict {
    /// Every rule except the proof of work holds.
    Valid,
    /// A rule fails.
    Invalid(String),
    /// Transactions the daemon lacks (`txid`s; or epoch proofs, then empty).
    Missing(Vec<Id>),
    /// Not judged: the parent is not the daemon's tip (or it moved), unknown, or its state is
    /// not kept.
    NotJudged(String),
}

/// Client of the daemon RPC.
#[derive(Clone, Debug)]
pub struct MainRpc {
    small: HttpClient,
    data: HttpClient,
}

fn hex_n<const N: usize>(v: &Value, name: &str) -> Result<[u8; N], String> {
    let s = v
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing `{name}`"))?;
    let b = hex::decode(s).map_err(|_| format!("`{name}` not hex"))?;
    <[u8; N]>::try_from(b.as_slice()).map_err(|_| format!("`{name}` not {N} bytes"))
}

fn hex32(v: &Value, name: &str) -> Result<[u8; 32], String> {
    hex_n::<32>(v, name)
}

fn hex_id(v: &Value, name: &str) -> Result<Id, String> {
    hex_n::<{ kd_core::field::ID_BYTES }>(v, name)
}

fn target(v: &Value, name: &str) -> Result<U256, String> {
    let s = v
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing `{name}`"))?;
    kd_stratum::job::parse_target(s).ok_or_else(|| format!("bad `{name}`"))
}

impl MainRpc {
    /// Client for `url` (`http://127.0.0.1:<port>`).
    pub fn new(url: &str, timeout: Duration) -> Result<Self, String> {
        let build = |limit: u32| {
            HttpClientBuilder::default()
                .request_timeout(timeout)
                .max_request_size(limit)
                .max_response_size(limit)
                .build(url)
                .map_err(|e| format!("daemon rpc {url}: {e}"))
        };
        Ok(Self {
            small: build(4 << 20)?,
            data: build(DATA_LIMIT)?,
        })
    }

    /// `get_info`.
    pub async fn info(&self) -> Result<MainInfo, String> {
        let v: Value = self
            .small
            .request("get_info", rpc_params![])
            .await
            .map_err(|e| format!("get_info: {e}"))?;
        Ok(MainInfo {
            tip: hex_id(&v, "tip")?,
            height: v
                .get("height")
                .and_then(Value::as_u64)
                .ok_or("get_info: missing height")?,
            target: target(&v, "target")?,
        })
    }

    /// The genesis block id (`get_blocks` from 0).
    pub async fn genesis_id(&self) -> Result<Id, String> {
        let v: Value = self
            .data
            .request(
                "get_blocks",
                rpc_params![json!({"from": 0, "count": 1, "epoch_proofs": false})],
            )
            .await
            .map_err(|e| format!("get_blocks: {e}"))?;
        let first = v
            .get("blocks")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .or_else(|| v.as_array().and_then(|a| a.first()))
            .ok_or("get_blocks: no genesis")?;
        hex_id(first, "id")
    }

    /// `get_block_template` with the P2Pool options.
    pub async fn template(&self, req: &TemplateRequest) -> Result<MainTemplate, String> {
        let entries: Vec<Value> = req
            .entries
            .iter()
            .map(|e| json!({"pd": hex::encode(e.pd), "weight": e.weight.to_string()}))
            .collect();
        let v: Value = self
            .data
            .request(
                "get_block_template",
                rpc_params![json!({
                    "miner_split": {
                        "entries": entries,
                        "max_outputs": req.max_outputs,
                        "seed": hex::encode(req.seed),
                    },
                    "extra_nonce": hex::encode(&req.extra_nonce),
                    "coinbase_reserve": req.coinbase_reserve,
                    "max_txs": req.max_txs,
                    "min_tx_age": req.min_tx_age,
                })],
            )
            .await
            .map_err(|e| format!("get_block_template: {e}"))?;
        let field = |n: &str| {
            v.get(n)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| format!("template: missing `{n}`"))
        };
        let header_hex = field("header")?;
        let header = hex::decode(&header_hex)
            .ok()
            .and_then(|b| Header::decode(&b).ok())
            .ok_or("template: bad header")?;
        let body_hex = field("body")?;
        let body = hex::decode(&body_hex)
            .ok()
            .and_then(|b| BlockBody::decode(&b).ok())
            .ok_or("template: bad body")?;
        let txids = body.txs.iter().map(kd_core::ids::txid).collect();
        Ok(MainTemplate {
            header,
            body,
            body_hex,
            witnesses_hex: field("witnesses")?,
            target: target(&v, "target")?,
            seed: hex32(&v, "seed")?,
            txids,
        })
    }

    /// `check_template_header` (share rule 4).
    pub async fn check_header(&self, header: &Header) -> Result<MainCheck, CheckError> {
        let r: Result<Value, RpcError> = self
            .small
            .request(
                "check_template_header",
                rpc_params![json!({"header": hex::encode(header.encode())})],
            )
            .await;
        let v = match r {
            Ok(v) => v,
            Err(RpcError::Call(e)) => {
                return Err(match e.code() {
                    -32010 => CheckError::UnknownParent,
                    -32011 => CheckError::NoState,
                    -32001 => CheckError::Invalid(e.message().to_owned()),
                    _ => CheckError::Daemon(e.message().to_owned()),
                });
            }
            Err(e) => return Err(CheckError::Daemon(e.to_string())),
        };
        let bad = |m: &str| CheckError::Daemon(format!("check_template_header: {m}"));
        let d_main = v
            .get("d_main")
            .and_then(Value::as_str)
            .and_then(|s| U256::from_str_radix(s, 10).ok())
            .ok_or_else(|| bad("d_main"))?;
        Ok(MainCheck {
            miner_total: v
                .get("miner_total")
                .and_then(Value::as_u64)
                .ok_or_else(|| bad("miner_total"))?,
            claims: v
                .get("claims")
                .and_then(Value::as_u64)
                .ok_or_else(|| bad("claims"))?,
            d_main,
            seed: hex32(&v, "seed").map_err(|e| bad(&e))?,
        })
    }

    /// `validate_block_template` of a share's candidate block with `txs` supplied.
    pub async fn validate(
        &self,
        share: &crate::share::Share,
        txs: &[(Tx, Witness)],
    ) -> Result<BodyVerdict, String> {
        let supplied: Vec<Value> = txs
            .iter()
            .map(
                |(t, w)| json!({"tx": hex::encode(t.encode()), "witness": hex::encode(w.encode())}),
            )
            .collect();
        let r: Result<Value, RpcError> = self
            .data
            .request(
                "validate_block_template",
                rpc_params![json!({
                    "header": hex::encode(share.header.encode()),
                    "coinbase": hex::encode(share.coinbase.encode()),
                    "txids": share.txids.iter().map(hex::encode).collect::<Vec<_>>(),
                    "txs": supplied,
                })],
            )
            .await;
        let v = match r {
            Ok(v) => v,
            Err(RpcError::Call(e)) if matches!(e.code(), -32013..=-32010) => {
                return Ok(BodyVerdict::NotJudged(e.message().to_owned()));
            }
            Err(e) => return Err(format!("validate_block_template: {e}")),
        };
        match v.get("valid") {
            Some(Value::Bool(true)) => Ok(BodyVerdict::Valid),
            Some(Value::Bool(false)) => Ok(BodyVerdict::Invalid(
                v.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("invalid")
                    .to_owned(),
            )),
            Some(Value::Null) => {
                let missing = v
                    .get("missing")
                    .and_then(Value::as_array)
                    .ok_or("validate_block_template: missing `missing`")?
                    .iter()
                    .map(|m| {
                        m.as_str()
                            .and_then(|s| hex::decode(s).ok())
                            .and_then(|b| Id::try_from(b.as_slice()).ok())
                            .ok_or("validate_block_template: bad txid")
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                if missing.is_empty() {
                    // Only epoch proofs are missing: nothing a peer can supply.
                    return Ok(BodyVerdict::NotJudged("epoch proofs not held".into()));
                }
                Ok(BodyVerdict::Missing(missing))
            }
            _ => Err("validate_block_template: no verdict".into()),
        }
    }

    /// `submit_block`.
    pub async fn submit_block(
        &self,
        header: &Header,
        body_hex: &str,
        witnesses_hex: &str,
    ) -> Result<String, String> {
        let v: Value = self
            .data
            .request(
                "submit_block",
                rpc_params![json!({
                    "header": hex::encode(header.encode()),
                    "body": body_hex,
                    "witnesses": witnesses_hex,
                })],
            )
            .await
            .map_err(|e| format!("submit_block: {e}"))?;
        Ok(v.get("outcome")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned())
    }
}

/// `D_main = ⌊2^256 / (target + 1)⌋` (05 §5.5 work).
pub fn work(target: U256) -> U256 {
    if target == U256::MAX {
        return U256::from(1u8);
    }
    // ⌊2^256 / (t + 1)⌋ = ⌊(2^256 − 1 − t) / (t + 1)⌋ + 1.
    ((U256::MAX - target) / (target + U256::from(1u8))).saturating_add(U256::from(1u8))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn work_matches_the_definition() {
        assert_eq!(work(U256::MAX), U256::from(1u8));
        assert_eq!(work(U256::MAX >> 1), U256::from(2u8));
        assert_eq!(work(U256::from(0u8)), U256::MAX);
        assert_eq!(work(U256::from(1u8)), U256::from(1u8) << 255);
        assert_eq!(work(U256::from(2u8)), (U256::MAX) / U256::from(3u8));
    }
}
