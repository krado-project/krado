//! Background fetch of the epoch proofs of tail blocks accepted without them (05 §5.10
//! step 4, 06 §6.9, D115), network side.
//!
//! The node lists the blocks ([`crate::node::NodeCore::tail_proofs_wanted`]); each is asked
//! from one peer at a time with `GetBlockData` (`ARCHIVE` peers first), at most
//! [`IN_FLIGHT`] blocks at once and one block per peer, every ready peer once per round; when
//! every peer was asked, the next round starts after [`super::NetConfig::tail_proof_round`].
//! A `BlockData` with `n_ep = 0` or a `BlockNotFound` moves on to the next peer without
//! penalty; proofs that do not match the header's `epoch_root` are invalid data; matching ones
//! are checked and verified off the manager and then stored, or make the block invalid.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use kd_core::types::BlockBody;
use kd_p2p::{Message, Services};
use tokio::time::Instant;

use super::{Event, Manager, PeerId};
use crate::chain::BlockId;
use crate::net::NetNode;
use crate::net::ban;
use crate::net::util::{BoundedSet, with_node};
use crate::node::{NodeError, TailProofError, TailProofs};

/// Called only inside the core lock: no service may read a tip already judged invalid.
fn stop_on_tail_correction(error: &NodeError) {
    if matches!(error, NodeError::TailCorrection { .. }) {
        crate::fatal::exit(&error.to_string());
    }
}

/// Blocks with a tail-proof request or a retained reply through verification and verdict.
const IN_FLIGHT: usize = 4;
/// Blocks the node lists per tick.
const WANTED: usize = 64;

/// Result of the checks done off the manager.
#[derive(Debug)]
pub(crate) struct Checked {
    peer: Option<PeerId>,
    id: BlockId,
    result: Result<(TailProofs, bool), TailProofError>,
}

enum Input {
    Cached(TailProofs),
    Reply(PeerId, BlockBody),
}

/// State of the fetch.
#[derive(Debug)]
pub(crate) struct TailProofFetch {
    inflight: HashMap<BlockId, (PeerId, Instant)>,
    /// Peers asked in the current round, per block, and when the round started.
    asked: HashMap<BlockId, (HashSet<PeerId>, Instant)>,
    /// Blocks with retained proof input through verdict handling. `None` is local cache.
    checking: HashMap<BlockId, Option<PeerId>>,
    /// Timed-out or superseded requests whose replies are still solicited.
    late: BoundedSet<(PeerId, BlockId)>,
}

impl Default for TailProofFetch {
    fn default() -> Self {
        Self {
            inflight: HashMap::new(),
            asked: HashMap::new(),
            checking: HashMap::new(),
            late: BoundedSet::new(4096),
        }
    }
}

impl TailProofFetch {
    fn retain_wanted(&mut self, wanted: &HashSet<BlockId>) {
        self.asked.retain(|id, _| wanted.contains(id));
        self.inflight.retain(|id, (peer, _)| {
            let keep = wanted.contains(id);
            if !keep {
                self.late.insert((*peer, *id));
            }
            keep
        });
    }

    /// Whether a `BlockData` / `BlockNotFound` entry from `peer` for `id` belongs here.
    pub(crate) fn expects(&self, peer: PeerId, id: &BlockId) -> bool {
        self.inflight.get(id).is_some_and(|(p, _)| *p == peer) || self.late.contains(&(peer, *id))
    }

    pub(crate) fn peer_gone(&mut self, peer: PeerId) {
        self.inflight.retain(|_, (p, _)| *p != peer);
    }

    fn room(&self) -> bool {
        self.inflight.len() + self.checking.len() < IN_FLIGHT
    }

    fn peer_busy(&self, peer: PeerId) -> bool {
        self.inflight.values().any(|(p, _)| *p == peer)
            || self.checking.values().any(|p| *p == Some(peer))
    }

    /// Transfer a normal reply's slot. A late reply has no slot to transfer; it can
    /// enter only under the same counts, without displacing another request or check.
    fn begin_check(&mut self, peer: PeerId, id: BlockId, has_proofs: bool) -> bool {
        if !self.expects(peer, &id) {
            return false;
        }
        self.answered(peer, &id);
        if !has_proofs || !self.room() || self.peer_busy(peer) || self.checking.contains_key(&id) {
            return false;
        }
        self.checking.insert(id, Some(peer));
        true
    }

    fn begin_cached_check(&mut self, id: BlockId) -> bool {
        if !self.room() || self.inflight.contains_key(&id) || self.checking.contains_key(&id) {
            return false;
        }
        self.checking.insert(id, None);
        true
    }

    fn answered(&mut self, peer: PeerId, id: &BlockId) {
        if self.inflight.get(id).is_some_and(|(p, _)| *p == peer) {
            self.inflight.remove(id);
        }
        self.late.remove(&(peer, *id));
    }
}

impl<N: NetNode> Manager<N> {
    /// Housekeeping: timeouts, new requests.
    pub(super) async fn tail_proofs_tick(&mut self) {
        if self.snap.active() {
            return;
        }
        let wanted = match with_node(&self.node, |n| n.tail_proof_candidates(WANTED)).await {
            Some(Ok(wanted)) => wanted,
            Some(Err(error)) => {
                tracing::warn!("local tail-proof lookup failed: {error}");
                return;
            }
            None => return,
        };
        let wanted_set = wanted.iter().map(|(id, _)| *id).collect();
        self.tail_proofs.retain_wanted(&wanted_set);
        let now = Instant::now();
        let timeout = self.cfg.request_timeout;
        let slow: Vec<(BlockId, PeerId)> = self
            .tail_proofs
            .inflight
            .iter()
            .filter(|(_, (_, t))| now.duration_since(*t) > timeout)
            .map(|(id, (p, _))| (*id, *p))
            .collect();
        let mut scored = HashSet::new();
        for (id, p) in slow {
            self.tail_proofs.inflight.remove(&id);
            self.tail_proofs.late.insert((p, id));
            if scored.insert(p) {
                self.misbehave(p, ban::TIMEOUT, "block data request timed out");
            }
        }
        let f = &self.tail_proofs;
        if wanted.is_empty() || !f.room() {
            return;
        }
        // Ready peers, `ARCHIVE` first, not busy with a request or retained reply.
        let mut peers: Vec<(bool, PeerId)> = self
            .peers
            .iter()
            .filter(|(id, p)| p.ready && p.zone == super::Zone::Clearnet && !f.peer_busy(**id))
            .map(|(id, p)| (!p.services.contains(Services::ARCHIVE), *id))
            .collect();
        peers.sort_unstable();
        let mut free: Vec<PeerId> = peers.into_iter().map(|(_, p)| p).collect();
        let round = self.cfg.tail_proof_round;
        let all_ready: Vec<PeerId> = self.ready_peers();
        for (id, try_cached) in wanted {
            if !self.tail_proofs.room() {
                break;
            }
            if self.tail_proofs.inflight.contains_key(&id)
                || self.tail_proofs.checking.contains_key(&id)
            {
                continue;
            }
            if try_cached {
                match with_node(&self.node, move |n| n.prepare_cached_tail_proofs(&id)).await {
                    Some(Ok(Some(proofs))) => {
                        if self.tail_proofs.begin_cached_check(id) {
                            self.launch_tail_check(id, Input::Cached(proofs));
                        }
                        continue;
                    }
                    Some(Err(e)) => tracing::debug!("local epoch proofs of a tail block: {e}"),
                    Some(Ok(None)) => {}
                    None => return,
                }
            }
            if free.is_empty() {
                continue;
            }
            let (asked, since) = self
                .tail_proofs
                .asked
                .entry(id)
                .or_insert_with(|| (HashSet::new(), now));
            if all_ready.iter().all(|p| asked.contains(p)) {
                // Every peer was asked in this round: wait for the next one.
                if now.duration_since(*since) < round {
                    continue;
                }
                asked.clear();
                *since = now;
            }
            let Some(pos) = free.iter().position(|p| !asked.contains(p)) else {
                continue;
            };
            let peer = free.remove(pos);
            asked.insert(peer);
            if self.send(peer, Message::GetBlockData(vec![id])) {
                self.tail_proofs.inflight.insert(id, (peer, now));
            }
        }
    }

    /// A `BlockNotFound` entry for a tail block: ask the next peer.
    pub(super) fn tail_proofs_not_found(&mut self, peer: PeerId, id: &BlockId) {
        self.tail_proofs.answered(peer, id);
    }

    /// A `BlockData` reply for a tail block.
    pub(super) fn tail_proofs_on_block(&mut self, peer: PeerId, id: BlockId, body: BlockBody) {
        if !self
            .tail_proofs
            .begin_check(peer, id, !body.epoch_proofs.is_empty())
        {
            return;
        }
        self.launch_tail_check(id, Input::Reply(peer, body));
    }

    fn launch_tail_check(&self, id: BlockId, input: Input) {
        let peer = match &input {
            Input::Cached(_) => None,
            Input::Reply(peer, _) => Some(*peer),
        };
        let node = Arc::clone(&self.node);
        let sem = Arc::clone(&self.verify_sem);
        let events = self.events_tx.clone();
        tokio::spawn(async move {
            let prepared = with_node(&node, move |n| {
                let prepared = match input {
                    Input::Cached(proofs) => Ok(proofs),
                    Input::Reply(_, body) => n.prepare_received_tail_proofs(&id, body),
                };
                prepared
                    .inspect_err(|error| {
                        if let TailProofError::Node(error) = error {
                            stop_on_tail_correction(error);
                        }
                    })
                    .map(|t| (t, n.verifier_handle()))
            })
            .await
            .unwrap_or(Err(TailProofError::NotWanted));
            let result = match prepared {
                Ok((t, v)) => match sem.acquire_owned().await {
                    Ok(_permit) => tokio::task::spawn_blocking(move || {
                        let ok = t.verify(&*v);
                        (t, ok)
                    })
                    .await
                    .map_err(|_| TailProofError::NotWanted),
                    Err(_) => Err(TailProofError::NotWanted),
                },
                Err(e) => Err(e),
            };
            let _ = events
                .send(Event::TailProofs(Box::new(Checked { peer, id, result })))
                .await;
        });
    }

    /// The checks of a reply finished.
    pub(super) async fn on_tail_proofs_checked(&mut self, c: Checked) {
        match c.result {
            Ok((_, false)) if c.peer.is_none() => {
                tracing::debug!("cached tail proof did not verify; still wanted from peers");
            }
            Ok((t, verified)) => {
                let r = with_node(&self.node, move |n| {
                    n.commit_tail_proofs(t, verified)
                        .inspect_err(stop_on_tail_correction)
                })
                .await;
                if let Some(Err(e)) = r {
                    tracing::warn!("storing the epoch proofs of a tail block: {e}");
                }
                self.tail_proofs.asked.remove(&c.id);
                if !verified {
                    // An applicable failure may have moved the tip.
                    self.check_tip().await;
                }
            }
            Err(TailProofError::BadData) => {
                if let Some(peer) = c.peer {
                    self.misbehave(
                        peer,
                        ban::INVALID_BLOCK,
                        "block body does not match its header",
                    );
                }
            }
            Err(TailProofError::Invalid(e)) => {
                // The bound rule failure was already applied under its original core lock.
                tracing::error!("epoch proofs of a tail block break a rule: {e}");
                self.check_tip().await;
            }
            Err(TailProofError::NotWanted | TailProofError::NotHeld) => {}
            Err(TailProofError::Node(e)) => tracing::warn!("tail epoch proofs: {e}"),
        }
        self.tail_proofs.checking.remove(&c.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removed_tail_request_still_owns_its_reply_route() {
        let mut fetch = TailProofFetch::default();
        let wanted = HashSet::from([[2; 48], [3; 48], [4; 48]]);
        let now = Instant::now();
        for i in 1u8..=4 {
            fetch.inflight.insert([i; 48], (u64::from(i), now));
        }
        assert!(!fetch.room());
        fetch.retain_wanted(&wanted);
        assert!(fetch.room());
        assert!(!fetch.peer_busy(1));
        assert!(fetch.expects(1, &[1; 48]));
        assert!(!fetch.expects(7, &[1; 48]));
        assert!(fetch.expects(2, &[2; 48]));
        assert!(!fetch.begin_check(1, [1; 48], false));
        assert!(!fetch.expects(1, &[1; 48]));
    }

    #[test]
    fn cached_check_uses_a_regular_tail_slot() {
        let mut fetch = TailProofFetch::default();
        let now = Instant::now();
        for i in 1u8..=3 {
            fetch.inflight.insert([i; 48], (u64::from(i), now));
        }
        assert!(!fetch.begin_cached_check([1; 48]));
        assert!(fetch.begin_cached_check([4; 48]));
        assert!(!fetch.room());
        assert!(!fetch.begin_cached_check([5; 48]));
        assert!(!fetch.peer_busy(4));
        fetch.checking.remove(&[4; 48]);
        assert!(fetch.room());
    }

    #[test]
    fn tail_reply_transfers_its_slot_through_verdict() {
        let mut fetch = TailProofFetch::default();
        let now = Instant::now();
        for i in 1u8..=4 {
            fetch.inflight.insert([i; 48], (u64::from(i), now));
        }
        assert!(!fetch.room());
        assert!(fetch.begin_check(1, [1; 48], true));
        assert!(fetch.peer_busy(1));
        assert!(!fetch.room(), "the retained reply still owns its slot");

        let late = [5; 48];
        fetch.late.insert((5, late));
        assert!(!fetch.begin_check(5, late, true));
        assert!(!fetch.peer_busy(5));
        assert!(!fetch.expects(5, &late));

        // An empty regular reply releases its slot; that does not free peer 1's slot.
        assert!(!fetch.begin_check(2, [2; 48], false));
        assert!(fetch.room());
        fetch.late.insert((1, late));
        assert!(!fetch.begin_check(1, late, true));
        assert!(fetch.room());
        let _ = fetch.checking.remove(&[1; 48]);
        assert!(!fetch.peer_busy(1));
        fetch.late.insert((5, late));
        assert!(fetch.begin_check(5, late, true));
        assert!(fetch.peer_busy(5));
    }
}
