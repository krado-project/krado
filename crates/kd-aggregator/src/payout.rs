//! Payout destinations of the aggregator's payee positions (D76, 07 §7.8): a fresh
//! subaddress per epoch from the operator's wallet (wallet RPC `create_address`), or one fixed
//! `pd` (every epoch's payouts then link to each other; the aggregator warns).
//!
//! The `pd` chosen for an epoch is recorded in the work directory, so a restarted aggregator
//! keeps proving the epoch under the same one (its stored node proofs bind it).

use std::time::Duration;

use jsonrpsee::core::client::ClientT;
use jsonrpsee::rpc_params;
use jsonrpsee_http_client::{HeaderMap, HeaderValue, HttpClientBuilder};
use serde_json::Value;

use crate::AggError;
use crate::store::DiskStore;

/// Where the `pd` of each epoch comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PayoutSource {
    /// The same `pd` for every epoch (reused: payouts of different epochs are linkable).
    Fixed([u8; kd_core::field::WIDE_BYTES]),
    /// A fresh subaddress per epoch from a wallet RPC (`create_address`).
    Wallet {
        /// Wallet RPC URL (HTTP Basic credentials may be given in it, `--rpc-login`).
        url: String,
        /// The wallet RPC's bearer token (`<wallet>.rpc-token`), sent as
        /// `Authorization: Bearer <token>`; `None` for a wallet RPC with `--rpc-login`.
        token: Option<String>,
    },
}

/// Parses a payout destination: 104 hex characters (a canonical wide digest) or a full address.
pub fn parse_payout(s: &str) -> Result<[u8; kd_core::field::WIDE_BYTES], String> {
    let p = kd_crypto::poseidon::P;
    if let Ok(bytes) = hex::decode(s) {
        let pd = <[u8; kd_core::field::WIDE_BYTES]>::try_from(bytes.as_slice())
            .map_err(|_| "pd must be 52 bytes")?;
        kd_crypto::poseidon::wide_from_bytes(&pd)
            .map_err(|_| "pd is not a canonical wide digest")?;
        return Ok(pd);
    }
    for net in kd_crypto::address::Network::ALL {
        if let Ok(a) = kd_crypto::address::FullAddress::decode(net, s, p) {
            return Ok(a.pd);
        }
    }
    Err("not a 52-byte hex pd or a full address".into())
}

impl PayoutSource {
    /// The `pd` of `epoch`: the recorded one, else a new one (recorded before it is returned).
    pub async fn pd_for(
        &self,
        epoch: u64,
        store: &DiskStore,
    ) -> Result<[u8; kd_core::field::WIDE_BYTES], AggError> {
        if let Some(pd) = store.pd(epoch) {
            return Ok(pd);
        }
        let pd = match self {
            Self::Fixed(pd) => *pd,
            Self::Wallet { url, token } => fresh_subaddress(url, token.as_deref()).await?,
        };
        store.set_pd(epoch, &pd)?;
        Ok(pd)
    }
}

/// A new subaddress from the wallet RPC (`create_address` → `{index, address}`), with the
/// bearer `token` if given.
async fn fresh_subaddress(
    url: &str,
    token: Option<&str>,
) -> Result<[u8; kd_core::field::WIDE_BYTES], AggError> {
    let rpc = |reason: String| AggError::Rpc {
        method: "create_address",
        reason,
    };
    let mut headers = HeaderMap::new();
    if let Some(t) = token {
        let v = HeaderValue::from_str(&format!("Bearer {}", t.trim()))
            .map_err(|_| rpc("the wallet RPC token is not a valid header value".into()))?;
        headers.insert("authorization", v);
    }
    let client = HttpClientBuilder::default()
        .set_headers(headers)
        .request_timeout(Duration::from_secs(60))
        .max_response_size(1 << 20)
        .build(url)
        .map_err(|e| rpc(e.to_string()))?;
    let v: Value = client
        .request("create_address", rpc_params![])
        .await
        .map_err(|e| rpc(e.to_string()))?;
    let a = v["address"]
        .as_str()
        .ok_or_else(|| AggError::Response("create_address: no address".into()))?;
    parse_payout(a).map_err(|e| AggError::Response(format!("create_address: {e}")))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A wallet RPC stand-in that, like `kd-wallet-rpc` by default, answers 403 unless the
    /// request carries `Authorization: Bearer tok`.
    async fn wallet_rpc_with_token() -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                // Head and body (the client sends a small JSON body with Content-Length).
                loop {
                    let n = s.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf).to_ascii_lowercase();
                    if let Some(end) = text.find("\r\n\r\n") {
                        let len = text
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if buf.len() >= end + 4 + len {
                            break;
                        }
                    }
                }
                let text = String::from_utf8_lossy(&buf).to_ascii_lowercase();
                let resp = if text.contains("\r\nauthorization: bearer tok\r\n") {
                    let body = format!(
                        r#"{{"jsonrpc":"2.0","id":0,"result":{{"index":1,"address":"{}"}}}}"#,
                        "00".repeat(52)
                    );
                    format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                         content-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    "HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                        .to_string()
                };
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            }
        });
        format!("http://{addr}")
    }

    /// QA finding: `--payout-wallet-rpc` sent no credentials, so a default `kd-wallet-rpc`
    /// (bearer token) refused every `create_address` with 403 and no epoch was ever started.
    #[tokio::test]
    async fn the_wallet_rpc_token_is_sent() {
        let url = wallet_rpc_with_token().await;
        assert!(
            fresh_subaddress(&url, None).await.is_err(),
            "403 without it"
        );
        assert_eq!(
            fresh_subaddress(&url, Some("tok\n")).await.unwrap(),
            [0; 52]
        );
    }
}
