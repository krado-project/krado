//! Node access. The wallet talks to a node through [`NodeClient`]; [`RpcNode`] implements it
//! over the daemon's JSON-RPC (`get_info`, `get_blocks`, `get_f_min`, `send_raw_transaction`,
//! `get_mempool`, `get_fee_info`, `get_public_nodes`). Tests may implement it directly over an
//! in-process node.

use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::sigma::StateVector;
use kd_core::ids;
use kd_core::types::{BlockBody, Header, Tx, Witness};
use serde_json::{Value, json};

use crate::error::{Result, WalletError};
use crate::http::JsonRpc;

/// One main-chain block (permanent data only; light wallets never need witnesses).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainBlock {
    /// Height.
    pub height: u64,
    /// Block id.
    pub id: [u8; 32],
    /// Header.
    pub header: Header,
    /// Permanent body.
    pub body: BlockBody,
    /// False if the block is at or below the node's snapshot base and its `HISTORY` replay
    /// has not checked it yet (05 §5.10, D73): its state transition is covered by the chain
    /// proof, its bytes are not. The wallet checks the body roots itself and scans such a
    /// block only with its `σ_h` (07 §7.1).
    pub verified: bool,
    /// `σ_h`, the proven state after the block (05 §5.3), if the node serves it. It must hash
    /// to the header's `state_root`; the wallet then checks its own note tree against it
    /// (07 §7.1).
    pub sigma: Option<StateVector>,
}

impl ChainBlock {
    /// Check that the body belongs to the header and the id to the header (07 §7.1, D73: a
    /// wallet MUST recompute the SHA3 body roots of everything it downloads and compare them
    /// with the header; a mismatch means a dishonest node). PoW is checked separately
    /// ([`crate::pow`]). `epoch_root` is checked when the body carries its epoch proofs (a node
    /// that pruned them serves none, 06 §6.7); a served `σ_h` must hash to `state_root`.
    pub fn check(&self) -> Result<()> {
        if ids::block_id(&self.header) != self.id {
            return Err(WalletError::InconsistentChain("block id"));
        }
        if self.header.height != self.height || self.body.coinbase.height != self.height {
            return Err(WalletError::InconsistentChain("height"));
        }
        if ids::tx_root(&self.body) != self.header.tx_root {
            return Err(WalletError::InconsistentChain("tx_root"));
        }
        if !self.body.epoch_proofs.is_empty()
            && ids::epoch_root(&self.body) != self.header.epoch_root
        {
            return Err(WalletError::InconsistentChain("epoch_root"));
        }
        if let Some(s) = &self.sigma
            && s.root(&PoseidonCrypto, self.height) != self.header.state_root
        {
            return Err(WalletError::InconsistentChain("state_root"));
        }
        Ok(())
    }

    /// Check downloaded witnesses against the header's `witness_root` (07 §7.1).
    pub fn check_witnesses(&self, witnesses: &[Witness]) -> Result<()> {
        if witnesses.len() != self.body.txs.len()
            || ids::witness_root(&self.body, witnesses) != self.header.witness_root
        {
            return Err(WalletError::InconsistentChain("witness_root"));
        }
        Ok(())
    }
}

/// What a node reports about itself (`get_info`): peers and the state of its chain data.
/// Untrusted and informational: wallets show it as warnings, nothing they verify depends on
/// it. `None` fields were not reported (an older node, or no networking service).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeStatus {
    /// Tip height.
    pub height: u64,
    /// Ready inbound peers.
    pub inbound_peers: Option<u64>,
    /// Ready outbound peers.
    pub outbound_peers: Option<u64>,
    /// Peers the node may send its own transactions to on the Dandelion++ stem (06 §6.3).
    /// `Some(0)`: the node holds transactions submitted to it; they are not broadcast until a
    /// stem relay connects.
    pub own_tx_relays: Option<u64>,
    /// Epochs since the last claimed one (05 §5.10).
    pub proof_lag: Option<u64>,
    /// The proof lag exceeds 3 epochs (nodes SHOULD warn).
    pub proof_lag_warning: bool,
    /// Height of the snapshot base the node synced from, if any (06 §6.9).
    pub base_height: Option<u64>,
    /// Replay of the bodies below the base: `"complete"`, `"running"`, `"off"`
    /// (`--state-only`), `"failed"`.
    pub history: Option<String>,
    /// Blocks replayed so far while `history` is `"running"`.
    pub history_replayed: Option<u64>,
    /// Height of the invalid block when `history` is `"failed"`.
    pub history_invalid: Option<u64>,
    /// The node keeps no history below its base (`--state-only`).
    pub state_only: bool,
    /// The best chain forks below the node's base: it is re-syncing.
    pub resync: bool,
}

impl NodeStatus {
    /// From a `get_info` answer; only `height` is required, unknown or malformed optional
    /// fields are treated as not reported.
    pub fn from_info(v: &Value) -> Result<Self> {
        let num = |k: &str| v.get(k).and_then(Value::as_u64);
        let flag = |k: &str| v.get(k).and_then(Value::as_bool).unwrap_or(false);
        let history = v
            .get("history")
            .and_then(Value::as_str)
            .filter(|h| matches!(*h, "complete" | "running" | "off" | "failed"))
            .map(str::to_string);
        Ok(Self {
            height: num("height").ok_or_else(|| bad("height"))?,
            inbound_peers: num("inbound_peers"),
            outbound_peers: num("outbound_peers"),
            own_tx_relays: num("own_tx_relays"),
            proof_lag: num("proof_lag"),
            proof_lag_warning: flag("proof_lag_warning"),
            base_height: v
                .get("base")
                .and_then(|b| b.get("height"))
                .and_then(Value::as_u64),
            history,
            history_replayed: num("history_replayed"),
            history_invalid: num("history_invalid"),
            state_only: flag("state_only"),
            resync: flag("resync"),
        })
    }
}

/// Endpoints read from one `get_public_nodes` answer, at most (the RPC's own limit is 100).
pub const MAX_PUBLIC_NODES_REPLY: usize = 100;

/// What the wallet needs from a node.
pub trait NodeClient {
    /// `(height, id)` of the main-chain tip.
    fn tip(&self) -> Result<(u64, [u8; 32])>;
    /// Main-chain blocks `from .. from + count` (fewer at the tip), with the node's
    /// verification status ([`ChainBlock::verified`]).
    fn blocks(&self, from: u64, count: u64) -> Result<Vec<ChainBlock>>;
    /// `F_min` at an anchor height inside the anchor window.
    fn f_min(&self, height: u64) -> Result<u128>;
    /// Submit a transaction; returns its txid. [`WalletError::Rejected`] means the node gave
    /// a rejection response; it does not prove non-exposure in the network, including an
    /// earlier transport/retry attempt (D219).
    fn send_raw_transaction(&self, tx: &Tx, witness: &Witness) -> Result<[u8; 32]>;
    /// Transactions currently in the mempool (counter coordination, 07 §7.3).
    fn mempool(&self) -> Result<Vec<Tx>>;
    /// The lowest fee tier the node's mempool admits now (06 §6.3): `Some(0)` while it has
    /// room, `None` if it accepts no tier. Untrusted: [`crate::WalletConfig::max_fee`] bounds
    /// what a lying node can make the wallet pay. The default (for nodes without a mempool
    /// view) reports room.
    fn min_accept_tier(&self) -> Result<Option<u8>> {
        Ok(Some(0))
    }
    /// Public RPC endpoints (`host:port`) the node knows (`get_public_nodes`, 06 §6.8, D136):
    /// untrusted strings for [`crate::discovery`]. The default (nodes without the method)
    /// knows none.
    fn public_nodes(&self) -> Result<Vec<String>> {
        Ok(Vec::new())
    }
    /// The node's own status (peers, chain-data state); informational. The default (nodes
    /// without such a report) has the tip height only.
    fn status(&self) -> Result<NodeStatus> {
        Ok(NodeStatus {
            height: self.tip()?.0,
            ..NodeStatus::default()
        })
    }
}

/// JSON-RPC node client.
#[derive(Clone, Debug)]
pub struct RpcNode {
    rpc: JsonRpc,
}

fn bad(what: &str) -> WalletError {
    WalletError::Node(format!("malformed {what} in node answer"))
}

fn hex_field(v: &Value, k: &str) -> Result<Vec<u8>> {
    v.get(k)
        .and_then(Value::as_str)
        .and_then(|s| hex::decode(s).ok())
        .ok_or_else(|| bad(k))
}

impl RpcNode {
    /// A client for `url` (`https://host:port[#kdn1…]`, or `http://` for a node on this host;
    /// node keys remembered in memory only, 07 §7.11).
    pub fn new(url: &str) -> Result<Self> {
        Ok(Self {
            rpc: JsonRpc::new(url)?,
        })
    }

    /// A client for `url` through a SOCKS5 proxy (e.g. Tor, `socks5://127.0.0.1:9050`; the
    /// host name is resolved by the proxy).
    pub fn with_proxy(url: &str, proxy: &str) -> Result<Self> {
        Ok(Self {
            rpc: JsonRpc::with_proxy(url, proxy)?,
        })
    }

    /// [`RpcNode::new`] or, with `Some(proxy)`, [`RpcNode::with_proxy`].
    pub fn connect(url: &str, proxy: Option<&str>) -> Result<Self> {
        match proxy {
            Some(p) => Self::with_proxy(url, p),
            None => Self::new(url),
        }
    }

    /// A client that authenticates the node with the remembered keys `keys` (07 §7.11);
    /// `advertised` for a discovered or bootstrap entry ([`JsonRpc::with_options`]).
    pub fn connect_with(
        url: &str,
        proxy: Option<&str>,
        keys: std::sync::Arc<crate::nodekeys::NodeKeyStore>,
        advertised: bool,
    ) -> Result<Self> {
        Ok(Self {
            rpc: JsonRpc::with_options(url, proxy, keys, advertised)?,
        })
    }

    /// The JSON-RPC client.
    pub fn rpc(&self) -> &JsonRpc {
        &self.rpc
    }
}

impl NodeClient for RpcNode {
    fn tip(&self) -> Result<(u64, [u8; 32])> {
        let v = self.rpc.call("get_info", json!({}))?;
        let h = v
            .get("height")
            .and_then(Value::as_u64)
            .ok_or_else(|| bad("height"))?;
        let id = <[u8; 32]>::try_from(hex_field(&v, "tip")?.as_slice()).map_err(|_| bad("tip"))?;
        Ok((h, id))
    }

    fn blocks(&self, from: u64, count: u64) -> Result<Vec<ChainBlock>> {
        let v = self
            .rpc
            // Without the epoch proofs (≈ 1.5 MB per claiming block, slow over Tor): the wallet
            // does not use them; nodes that do not know the field send them anyway.
            .call(
                "get_blocks",
                json!({"from": from, "count": count, "epoch_proofs": false}),
            )?;
        let arr = v.as_array().ok_or_else(|| bad("blocks"))?;
        let mut out = Vec::with_capacity(arr.len());
        for (i, b) in arr.iter().enumerate() {
            let height = b
                .get("height")
                .and_then(Value::as_u64)
                .ok_or_else(|| bad("height"))?;
            if Some(height) != from.checked_add(i as u64) {
                return Err(bad("block sequence"));
            }
            let id = <[u8; 32]>::try_from(hex_field(b, "id")?.as_slice()).map_err(|_| bad("id"))?;
            let header = Header::decode(&hex_field(b, "header")?).map_err(|_| bad("header"))?;
            let body = BlockBody::decode(&hex_field(b, "body")?).map_err(|_| bad("body"))?;
            let verified = b
                .get("verified")
                .and_then(Value::as_bool)
                .ok_or_else(|| bad("verified"))?;
            let sigma = match b.get("state") {
                None | Some(Value::Null) => None,
                Some(_) => {
                    Some(StateVector::decode(&hex_field(b, "state")?).map_err(|_| bad("state"))?)
                }
            };
            let cb = ChainBlock {
                height,
                id,
                header,
                body,
                verified,
                sigma,
            };
            cb.check()?;
            out.push(cb);
        }
        Ok(out)
    }

    fn f_min(&self, height: u64) -> Result<u128> {
        let v = self.rpc.call("get_f_min", json!({"height": height}))?;
        v.get("f_min")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<u128>().ok())
            .ok_or_else(|| bad("f_min"))
    }

    fn send_raw_transaction(&self, tx: &Tx, witness: &Witness) -> Result<[u8; 32]> {
        let v = self
            .rpc
            .call_outcome(
                "send_raw_transaction",
                json!({"tx": hex::encode(tx.encode()), "witness": hex::encode(witness.encode())}),
            )?
            .map_err(|(code, msg)| WalletError::Rejected(format!("error {code}: {msg}")))?;
        let echoed =
            <[u8; 32]>::try_from(hex_field(&v, "txid")?.as_slice()).map_err(|_| bad("txid"))?;
        if echoed != ids::txid(tx) {
            return Err(bad("txid does not match the submitted transaction"));
        }
        Ok(echoed)
    }

    fn min_accept_tier(&self) -> Result<Option<u8>> {
        let v = self.rpc.call("get_fee_info", json!({}))?;
        match v.get("min_accept_tier") {
            Some(Value::Null) => Ok(None),
            Some(t) => t
                .as_u64()
                .and_then(|t| u8::try_from(t).ok())
                .map(Some)
                .ok_or_else(|| bad("min_accept_tier")),
            None => Err(bad("min_accept_tier")),
        }
    }

    fn status(&self) -> Result<NodeStatus> {
        NodeStatus::from_info(&self.rpc.call("get_info", json!({}))?)
    }

    fn public_nodes(&self) -> Result<Vec<String>> {
        let limit = crate::discovery::DISCOVERY_LIMIT;
        let v = self.rpc.call("get_public_nodes", json!({"limit": limit}))?;
        let list = v
            .get("nodes")
            .and_then(Value::as_array)
            .ok_or_else(|| bad("nodes"))?;
        Ok(list
            .iter()
            .take(MAX_PUBLIC_NODES_REPLY)
            .filter_map(Value::as_str)
            .filter(|s| s.len() <= 300)
            .map(str::to_string)
            .collect())
    }

    fn mempool(&self) -> Result<Vec<Tx>> {
        let v = self.rpc.call("get_mempool", json!({}))?;
        v.as_array()
            .ok_or_else(|| bad("mempool"))?
            .iter()
            .map(|t| {
                t.as_str()
                    .and_then(|s| hex::decode(s).ok())
                    .and_then(|b| Tx::decode(&b).ok())
                    .ok_or_else(|| bad("mempool tx"))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_status_reads_get_info_leniently() {
        let s = NodeStatus::from_info(&json!({
            "height": 120, "inbound_peers": 2, "outbound_peers": 0, "own_tx_relays": 0,
            "proof_lag": 5, "proof_lag_warning": true,
            "base": {"height": 100, "id": "00", "epoch": 4},
            "history": "running", "history_replayed": 40, "history_invalid": null,
            "state_only": false, "resync": false,
        }))
        .expect("status");
        assert_eq!(s.height, 120);
        assert_eq!(
            (s.inbound_peers, s.outbound_peers, s.own_tx_relays),
            (Some(2), Some(0), Some(0))
        );
        assert_eq!((s.proof_lag, s.proof_lag_warning), (Some(5), true));
        assert_eq!(s.base_height, Some(100));
        assert_eq!(s.history.as_deref(), Some("running"));
        assert_eq!((s.history_replayed, s.history_invalid), (Some(40), None));
        // An older node (or no networking service): no peer counts; nonsense is ignored.
        let s = NodeStatus::from_info(&json!({
            "height": 7, "outbound_peers": null, "own_tx_relays": "many", "history": "weird",
            "base": null,
        }))
        .expect("status");
        assert_eq!((s.outbound_peers, s.own_tx_relays), (None, None));
        assert_eq!((s.history, s.base_height), (None, None));
        assert!(!s.proof_lag_warning && !s.resync && !s.state_only);
        assert!(NodeStatus::from_info(&json!({"outbound_peers": 1})).is_err());
    }

    /// An answer that is not JSON at all, over HTTP: an error, not a panic.
    #[test]
    fn invalid_json_from_a_node() {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = l.local_addr().expect("addr");
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let body = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"f_min\":";
                let mut r = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len())
                    .into_bytes();
                r.extend_from_slice(body);
                let _ = s.write_all(&r);
            }
        });
        let n = RpcNode::new(&format!("http://{addr}")).expect("client");
        assert!(matches!(n.f_min(0), Err(WalletError::Node(_))));
    }
}
