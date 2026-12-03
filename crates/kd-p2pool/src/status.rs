//! The local status API of `krado-p2pool` (design §8.3): JSON-RPC `get_status` on a loopback
//! address. It answers the pool's snapshot ([`Pool::status_json`]) plus what only the binary
//! knows: the network, the version, the overlay's ready peers, the Stratum counters and the
//! hash rate of the miners connected to this node. Fields are only ever added.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{Value, json};

use crate::pool::Pool;

/// Hash rate from samples of a cumulative work counter (the summed difficulty of accepted
/// Stratum shares) over a sliding time span.
#[derive(Clone, Debug)]
pub struct HashrateMeter {
    samples: VecDeque<(u64, u64)>,
    keep_ms: u64,
}

impl HashrateMeter {
    /// A meter over the last `keep_ms` milliseconds.
    pub fn new(keep_ms: u64) -> Self {
        Self {
            samples: VecDeque::new(),
            keep_ms: keep_ms.max(1),
        }
    }

    /// The counter was `work` at `at_ms` (monotonic milliseconds; the counter may wrap).
    pub fn push(&mut self, at_ms: u64, work: u64) {
        if self.samples.back().is_some_and(|&(t, _)| at_ms < t) {
            // A clock that went back: start over.
            self.samples.clear();
        }
        self.samples.push_back((at_ms, work));
        // Keep the oldest sample at or before the span's start, so the span stays covered.
        while self.samples.len() > 2
            && self
                .samples
                .get(1)
                .is_some_and(|&(t, _)| at_ms.saturating_sub(t) >= self.keep_ms)
        {
            self.samples.pop_front();
        }
    }

    /// Hashes per second over the kept samples (`None` with fewer than two samples).
    pub fn rate(&self) -> Option<u64> {
        let (&(t0, w0), &(t1, w1)) = (self.samples.front()?, self.samples.back()?);
        let dt = t1.checked_sub(t0).filter(|d| *d > 0)?;
        let r = u128::from(w1.wrapping_sub(w0)) * 1000 / u128::from(dt);
        Some(u64::try_from(r).unwrap_or(u64::MAX))
    }
}

/// What the binary measures besides the pool (refreshed every few seconds).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Live {
    /// Ready overlay peers.
    pub peers: usize,
    /// Connected Stratum miners.
    pub connections: u64,
    /// Accepted Stratum shares.
    pub accepted: u64,
    /// Rejected Stratum shares.
    pub rejected: u64,
    /// Hash rate of the connected miners (hashes per second).
    pub hashrate: Option<u64>,
}

/// The status API's state.
#[derive(Debug)]
pub struct StatusApi {
    pool: Arc<Pool>,
    network: &'static str,
    live: Mutex<Live>,
}

impl StatusApi {
    /// The status of `pool` on `network`.
    pub fn new(pool: Arc<Pool>, network: &'static str) -> Self {
        Self {
            pool,
            network,
            live: Mutex::new(Live::default()),
        }
    }

    /// New measurements.
    pub fn set_live(&self, live: Live) {
        *self.live.lock().unwrap_or_else(PoisonError::into_inner) = live;
    }

    /// The `get_status` answer.
    pub fn json(&self) -> Value {
        let live = self
            .live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        merge(self.pool.status_json(), self.network, &live)
    }
}

/// `pool` with the binary's fields added.
pub fn merge(mut pool: Value, network: &str, live: &Live) -> Value {
    if let Some(m) = pool.as_object_mut() {
        m.insert("network".into(), json!(network));
        m.insert("version".into(), json!(env!("CARGO_PKG_VERSION")));
        m.insert("peers".into(), json!(live.peers));
        m.insert(
            "stratum".into(),
            json!({
                "connections": live.connections,
                "accepted": live.accepted,
                "rejected": live.rejected,
            }),
        );
        m.insert("hashrate".into(), json!(live.hashrate));
    }
    pool
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_rate_over_a_sliding_span() {
        let mut m = HashrateMeter::new(60_000);
        assert_eq!(m.rate(), None);
        m.push(0, 0);
        assert_eq!(m.rate(), None);
        m.push(10_000, 50_000);
        assert_eq!(m.rate(), Some(5_000));
        // Only the last minute counts (plus the sample at its start).
        for i in 2..=12u64 {
            m.push(i * 10_000, 50_000 + (i - 1) * 10_000);
        }
        assert_eq!(m.rate(), Some(1_000));
        assert!(m.samples.len() <= 8);
        // A wrapping counter.
        let mut w = HashrateMeter::new(60_000);
        w.push(0, u64::MAX - 999);
        w.push(1_000, 1_000);
        assert_eq!(w.rate(), Some(2_000));
        // A clock that goes back starts over.
        w.push(500, 7);
        assert_eq!(w.rate(), None);
    }

    #[test]
    fn binary_fields_are_added() {
        let live = Live {
            peers: 3,
            connections: 2,
            accepted: 40,
            rejected: 1,
            hashrate: Some(1234),
        };
        let v = merge(json!({"side_height": 7}), "testnet", &live);
        assert_eq!(v["side_height"], 7);
        assert_eq!(v["network"], "testnet");
        assert_eq!(v["peers"], 3);
        assert_eq!(v["stratum"]["accepted"], 40);
        assert_eq!(v["hashrate"], 1234);
    }
}
