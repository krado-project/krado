//! Claims and leases (design §4.1–4.2, 06 §6.10). A claim is a free, unauthenticated hint "I am
//! working on position `p`". It expires unless backed by evidence (published checkpoint proofs
//! inside the claimed task); it never blocks an idle participant forever. Only its claimant can
//! release it before: the id is the hash of a secret that the release reveals (D144,
//! [`crate::codec::claim_id_of`]; the engine checks it before [`ClaimTable::remove`]).
//!
//! - A task claim expires at `received + min(lease_s, cap)`, the cap being the lease the
//!   receiver grants for that task (`lease_refs · t_ref`, design §4.2); an announcement of the
//!   task's proof naming the claim extends it (there is no other evidence, D83).
//! - A claim may be renewed without evidence once, by re-sending it before expiry.
//! - A claim on an upper position or the chain step expires `ASM_LEASE` after
//!   `max(received, inputs available)`; while the inputs do not exist it cannot expire (nothing
//!   can be proven there anyway).
//! - At most `per_pos` live claims per position (the smallest claim ids without evidence are
//!   kept, consistent with the tie-break) and at most `per_peer` live claims without evidence
//!   first heard from one peer.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::codec::{ClaimEntry, ClaimId};
use crate::consts::ASM_LEASE_S;
use crate::limits::BoundedSet;
use crate::position::Pos;

/// Connection-local peer handle.
pub type PeerId = u64;

/// Who made (or relayed) a claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Origin {
    /// This participant.
    Local,
    /// Heard first from this peer.
    Peer(PeerId),
}

/// Kind of claimed position, for its lease.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimKind {
    /// A task position: lease from receipt, extended by evidence.
    Task,
    /// An upper position or the chain step, with the time its inputs became available.
    Assembly {
        /// When the inputs became available (`None`: not yet).
        ready_ms: Option<u64>,
    },
}

/// A live claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    /// Claim id.
    pub claim_id: ClaimId,
    /// Position.
    pub pos: Pos,
    /// Origin.
    pub origin: Origin,
    /// Kind.
    pub kind: ClaimKind,
    /// When it was first received (or made).
    pub received_ms: u64,
    /// Granted lease (ms).
    pub lease_ms: u64,
    /// Expiry (`u64::MAX` while an assembly claim waits for its inputs).
    pub expires_ms: u64,
    /// Checkpoint positions published as evidence.
    pub evidence: BTreeSet<Pos>,
    /// Receipt or latest evidence.
    pub last_activity_ms: u64,
    /// Renewed without evidence already.
    pub renewed: bool,
}

/// Result of [`ClaimTable::insert`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimOutcome {
    /// A new claim (relay it).
    New,
    /// A renewal of a known claim (relay it).
    Renewed,
    /// Already known (do not relay).
    Known,
    /// Not accepted (do not relay).
    Ignored(&'static str),
}

/// Limits of a claim table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClaimLimits {
    /// Live claims per position.
    pub per_pos: usize,
    /// Live claims without evidence first heard from one peer.
    pub per_peer: usize,
    /// Largest lease granted to any claim (ms); task claims are also capped per task.
    pub lease_max_ms: u64,
    /// Lease of assembly claims after their inputs exist (ms).
    pub asm_lease_ms: u64,
    /// Remembered ids of released and expired claims.
    pub gone: usize,
}

impl Default for ClaimLimits {
    fn default() -> Self {
        Self {
            per_pos: 4,
            per_peer: 256,
            lease_max_ms: u64::from(u16::MAX) * 1000,
            asm_lease_ms: ASM_LEASE_S * 1000,
            gone: 8192,
        }
    }
}

/// The claims of one epoch.
#[derive(Clone, Debug)]
pub struct ClaimTable {
    limits: ClaimLimits,
    by_pos: BTreeMap<Pos, Vec<Claim>>,
    pos_of: HashMap<ClaimId, Pos>,
    gone: BoundedSet<ClaimId>,
    per_peer: HashMap<PeerId, usize>,
    /// When each claimed position got its first live claim (reset when it has none).
    since: BTreeMap<Pos, u64>,
}

impl ClaimTable {
    /// An empty table.
    pub fn new(limits: ClaimLimits) -> Self {
        Self {
            limits,
            by_pos: BTreeMap::new(),
            pos_of: HashMap::new(),
            gone: BoundedSet::new(limits.gone),
            per_peer: HashMap::new(),
            since: BTreeMap::new(),
        }
    }

    /// The limits.
    pub fn limits(&self) -> &ClaimLimits {
        &self.limits
    }

    fn unevidenced_peer(c: &Claim) -> Option<PeerId> {
        match c.origin {
            Origin::Peer(p) if c.evidence.is_empty() => Some(p),
            _ => None,
        }
    }

    fn count_down(&mut self, c: &Claim) {
        if let Some(p) = Self::unevidenced_peer(c)
            && let Some(n) = self.per_peer.get_mut(&p)
        {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.per_peer.remove(&p);
            }
        }
    }

    fn expiry(&self, kind: ClaimKind, received_ms: u64, lease_ms: u64) -> u64 {
        match kind {
            ClaimKind::Task => received_ms.saturating_add(lease_ms),
            ClaimKind::Assembly { ready_ms: None } => u64::MAX,
            ClaimKind::Assembly {
                ready_ms: Some(ready),
            } => received_ms
                .max(ready)
                .saturating_add(self.limits.asm_lease_ms),
        }
    }

    /// Records a claim entry received from `origin` at `now_ms`.
    pub fn insert(
        &mut self,
        entry: &ClaimEntry,
        origin: Origin,
        kind: ClaimKind,
        now_ms: u64,
    ) -> ClaimOutcome {
        self.insert_capped(entry, origin, kind, now_ms, u64::MAX)
    }

    /// [`ClaimTable::insert`] with the lease additionally capped at `cap_ms`.
    pub fn insert_capped(
        &mut self,
        entry: &ClaimEntry,
        origin: Origin,
        kind: ClaimKind,
        now_ms: u64,
        cap_ms: u64,
    ) -> ClaimOutcome {
        let lease_ms = (u64::from(entry.lease_s) * 1000)
            .min(self.limits.lease_max_ms)
            .min(cap_ms);
        if let Some(&pos) = self.pos_of.get(&entry.claim_id) {
            if pos != entry.pos {
                return ClaimOutcome::Ignored("claim id reused for another position");
            }
            let asm_lease = self.limits.asm_lease_ms;
            let Some(c) = self
                .by_pos
                .get_mut(&pos)
                .and_then(|v| v.iter_mut().find(|c| c.claim_id == entry.claim_id))
            else {
                return ClaimOutcome::Known;
            };
            if c.renewed || !c.evidence.is_empty() || now_ms >= c.expires_ms {
                return ClaimOutcome::Known;
            }
            c.renewed = true;
            c.lease_ms = lease_ms;
            c.expires_ms = match c.kind {
                ClaimKind::Task => now_ms.saturating_add(lease_ms),
                ClaimKind::Assembly { ready_ms: None } => u64::MAX,
                ClaimKind::Assembly { ready_ms: Some(r) } => {
                    now_ms.max(r).saturating_add(asm_lease)
                }
            };
            return ClaimOutcome::Renewed;
        }
        if self.gone.contains(&entry.claim_id) {
            return ClaimOutcome::Known;
        }
        if let Origin::Peer(p) = origin
            && self.per_peer.get(&p).copied().unwrap_or(0) >= self.limits.per_peer
        {
            return ClaimOutcome::Ignored("too many claims without evidence from this peer");
        }
        let per_pos = self.limits.per_pos;
        let list = self.by_pos.entry(entry.pos).or_default();
        if list.len() >= per_pos {
            // Keep the smallest claim ids (the tie-break winners): the new claim replaces the
            // largest claim without evidence if its id is smaller. (Replacing per relaying peer
            // instead loses the relayed claims of competing claimants in sparse overlays.)
            let victim = list
                .iter()
                .enumerate()
                .filter(|(_, c)| c.evidence.is_empty() && c.origin != Origin::Local)
                .max_by_key(|(_, c)| c.claim_id)
                .filter(|(_, c)| c.claim_id > entry.claim_id)
                .map(|(j, _)| j);
            let Some(j) = victim else {
                return ClaimOutcome::Ignored("position has enough claims");
            };
            let old = list.remove(j);
            self.pos_of.remove(&old.claim_id);
            self.gone.insert(old.claim_id);
            self.count_down(&old);
        }
        let claim = Claim {
            claim_id: entry.claim_id,
            pos: entry.pos,
            origin,
            kind,
            received_ms: now_ms,
            lease_ms,
            expires_ms: self.expiry(kind, now_ms, lease_ms),
            evidence: BTreeSet::new(),
            last_activity_ms: now_ms,
            renewed: false,
        };
        if let Origin::Peer(p) = origin {
            *self.per_peer.entry(p).or_insert(0) += 1;
        }
        self.pos_of.insert(entry.claim_id, entry.pos);
        self.since.entry(entry.pos).or_insert(now_ms);
        self.by_pos.entry(entry.pos).or_default().push(claim);
        ClaimOutcome::New
    }

    /// The inputs of an assembly position became available at `ready_ms`: its claims now expire
    /// `ASM_LEASE` after `max(received, ready)`.
    pub fn inputs_ready(&mut self, pos: Pos, ready_ms: u64) {
        let asm = self.limits.asm_lease_ms;
        if let Some(list) = self.by_pos.get_mut(&pos) {
            for c in list.iter_mut() {
                if let ClaimKind::Assembly { ready_ms: None } = c.kind {
                    c.kind = ClaimKind::Assembly {
                        ready_ms: Some(ready_ms),
                    };
                    c.expires_ms = c.received_ms.max(ready_ms).saturating_add(asm);
                }
            }
        }
    }

    /// Evidence for `claim_id`: a published proof at `checkpoint`. Extends a task claim when the
    /// checkpoint is new. Returns `true` if the claim exists and was extended.
    pub fn evidence(&mut self, claim_id: &ClaimId, checkpoint: Pos, now_ms: u64) -> bool {
        let Some(&pos) = self.pos_of.get(claim_id) else {
            return false;
        };
        let Some(c) = self
            .by_pos
            .get_mut(&pos)
            .and_then(|v| v.iter_mut().find(|c| &c.claim_id == claim_id))
        else {
            return false;
        };
        if now_ms >= c.expires_ms || c.evidence.contains(&checkpoint) {
            return false;
        }
        let first = c.evidence.is_empty();
        c.evidence.insert(checkpoint);
        c.last_activity_ms = now_ms;
        if c.kind == ClaimKind::Task {
            c.expires_ms = now_ms.saturating_add(c.lease_ms);
        }
        let origin = c.origin;
        if first
            && let Origin::Peer(p) = origin
            && let Some(n) = self.per_peer.get_mut(&p)
        {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.per_peer.remove(&p);
            }
        }
        true
    }

    /// Removes a claim (released, voided or taken over); its id is not accepted again.
    pub fn remove(&mut self, claim_id: &ClaimId) -> Option<Claim> {
        let pos = self.pos_of.remove(claim_id)?;
        self.gone.insert(*claim_id);
        let list = self.by_pos.get_mut(&pos)?;
        let j = list.iter().position(|c| &c.claim_id == claim_id)?;
        let c = list.remove(j);
        if list.is_empty() {
            self.by_pos.remove(&pos);
            self.since.remove(&pos);
        }
        self.count_down(&c);
        Some(c)
    }

    /// Drops every claim expired at `now_ms`; returns them.
    pub fn expire(&mut self, now_ms: u64) -> Vec<Claim> {
        let ids: Vec<ClaimId> = self
            .by_pos
            .values()
            .flatten()
            .filter(|c| now_ms >= c.expires_ms)
            .map(|c| c.claim_id)
            .collect();
        ids.iter().filter_map(|id| self.remove(id)).collect()
    }

    /// When `pos` became claimed (its oldest continuous claim), if it has a live claim.
    pub fn claimed_since(&self, pos: Pos) -> Option<u64> {
        self.since.get(&pos).copied()
    }

    /// A new claim on `pos` arrived at `now_ms`: if the position was already claimed for
    /// `stale_ms` or longer, its age restarts (the new claim is a takeover in progress; without
    /// this every idle participant would duplicate the same stale task).
    pub fn restart_age_if_stale(&mut self, pos: Pos, now_ms: u64, stale_ms: u64) {
        if let Some(t) = self.since.get_mut(&pos)
            && now_ms.saturating_sub(*t) >= stale_ms
        {
            *t = now_ms;
        }
    }

    /// Live claims on `pos`.
    pub fn at(&self, pos: Pos) -> &[Claim] {
        self.by_pos.get(&pos).map_or(&[], Vec::as_slice)
    }

    /// A claim by id.
    pub fn get(&self, claim_id: &ClaimId) -> Option<&Claim> {
        let pos = self.pos_of.get(claim_id)?;
        self.by_pos
            .get(pos)?
            .iter()
            .find(|c| &c.claim_id == claim_id)
    }

    /// Every live claim.
    pub fn iter(&self) -> impl Iterator<Item = &Claim> {
        self.by_pos.values().flatten()
    }

    /// Number of live claims.
    pub fn len(&self) -> usize {
        self.pos_of.len()
    }

    /// `true` if there is no live claim.
    pub fn is_empty(&self) -> bool {
        self.pos_of.is_empty()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn entry(pos: Pos, id: u8, lease_s: u16) -> ClaimEntry {
        ClaimEntry {
            pos,
            claim_id: [id; 16],
            lease_s,
        }
    }

    fn table() -> ClaimTable {
        ClaimTable::new(ClaimLimits::default())
    }

    #[test]
    fn lease_expiry_and_evidence_extension() {
        let mut t = table();
        let task = Pos::node(3, 1);
        assert_eq!(
            t.insert(&entry(task, 1, 100), Origin::Peer(7), ClaimKind::Task, 0),
            ClaimOutcome::New
        );
        assert_eq!(t.get(&[1; 16]).map(|c| c.expires_ms), Some(100_000));
        // Evidence at 90 s extends to 190 s; repeating the same checkpoint does not.
        assert!(t.evidence(&[1; 16], Pos::node(1, 4), 90_000));
        assert!(!t.evidence(&[1; 16], Pos::node(1, 4), 95_000));
        assert_eq!(t.get(&[1; 16]).map(|c| c.expires_ms), Some(190_000));
        assert!(t.expire(189_999).is_empty());
        assert_eq!(t.expire(190_000).len(), 1);
        assert!(t.at(task).is_empty());
        // An expired id is not accepted again.
        assert_eq!(
            t.insert(
                &entry(task, 1, 100),
                Origin::Peer(7),
                ClaimKind::Task,
                200_000
            ),
            ClaimOutcome::Known
        );
    }

    #[test]
    fn lease_is_capped_and_renewal_once() {
        let mut t = table();
        let task = Pos::node(3, 1);
        t.insert(&entry(task, 1, 1800), Origin::Peer(1), ClaimKind::Task, 0);
        let mut lim = ClaimTable::new(ClaimLimits {
            lease_max_ms: 10_000,
            ..ClaimLimits::default()
        });
        lim.insert(&entry(task, 1, 1800), Origin::Peer(1), ClaimKind::Task, 0);
        assert_eq!(lim.get(&[1; 16]).map(|c| c.expires_ms), Some(10_000));
        assert_eq!(
            t.insert(
                &entry(task, 1, 1800),
                Origin::Peer(2),
                ClaimKind::Task,
                1_000_000
            ),
            ClaimOutcome::Renewed
        );
        assert_eq!(t.get(&[1; 16]).map(|c| c.expires_ms), Some(2_800_000));
        assert_eq!(
            t.insert(
                &entry(task, 1, 1800),
                Origin::Peer(2),
                ClaimKind::Task,
                2_000_000
            ),
            ClaimOutcome::Known
        );
        // Another position with the same id is ignored.
        assert!(matches!(
            t.insert(
                &entry(Pos::node(3, 2), 1, 10),
                Origin::Peer(2),
                ClaimKind::Task,
                0
            ),
            ClaimOutcome::Ignored(_)
        ));
    }

    #[test]
    fn capped_leases_and_claim_age() {
        let mut t = table();
        let task = Pos::node(3, 1);
        t.insert_capped(
            &entry(task, 1, 60_000),
            Origin::Peer(1),
            ClaimKind::Task,
            0,
            5_000,
        );
        assert_eq!(t.get(&[1; 16]).map(|c| c.expires_ms), Some(5_000));
        assert_eq!(t.claimed_since(task), Some(0));
        t.insert(
            &entry(task, 2, 100),
            Origin::Peer(2),
            ClaimKind::Task,
            3_000,
        );
        assert!(t.remove(&[1; 16]).is_some());
        // Still continuously claimed: the age counts from the first claim.
        assert_eq!(t.claimed_since(task), Some(0));
        assert!(t.remove(&[2; 16]).is_some());
        assert_eq!(t.claimed_since(task), None);
    }

    #[test]
    fn assembly_claims_wait_for_inputs() {
        let mut t = table();
        let up = Pos::node(5, 0);
        t.insert(
            &entry(up, 1, 0),
            Origin::Peer(1),
            ClaimKind::Assembly { ready_ms: None },
            1_000,
        );
        assert!(t.expire(10_000_000_000).is_empty());
        t.inputs_ready(up, 50_000);
        assert_eq!(t.get(&[1; 16]).map(|c| c.expires_ms), Some(350_000));
        assert_eq!(t.expire(350_000).len(), 1);
    }

    #[test]
    fn per_position_and_per_peer_bounds() {
        let mut t = ClaimTable::new(ClaimLimits {
            per_peer: 3,
            ..ClaimLimits::default()
        });
        let task = Pos::node(2, 0);
        for id in 1..=4u8 {
            assert_eq!(
                t.insert(
                    &entry(task, id, 60),
                    Origin::Peer(u64::from(id)),
                    ClaimKind::Task,
                    u64::from(id)
                ),
                ClaimOutcome::New
            );
        }
        // A fifth with a larger id is ignored; one with a smaller id replaces the largest.
        assert!(matches!(
            t.insert(&entry(task, 5, 60), Origin::Peer(5), ClaimKind::Task, 10),
            ClaimOutcome::Ignored(_)
        ));
        let mut small = entry(task, 0, 60);
        small.claim_id[15] = 1;
        assert_eq!(
            t.insert(&small, Origin::Peer(6), ClaimKind::Task, 10),
            ClaimOutcome::New
        );
        assert_eq!(t.at(task).len(), 4);
        assert!(t.get(&[4; 16]).is_none());
        // Per-peer: peer 9 may hold 3 claims without evidence.
        for (k, id) in (20..23u8).enumerate() {
            assert_eq!(
                t.insert(
                    &entry(Pos::node(2, 1 + u32::try_from(k).unwrap_or(0)), id, 60),
                    Origin::Peer(9),
                    ClaimKind::Task,
                    0
                ),
                ClaimOutcome::New
            );
        }
        assert!(matches!(
            t.insert(
                &entry(Pos::node(2, 9), 30, 60),
                Origin::Peer(9),
                ClaimKind::Task,
                0
            ),
            ClaimOutcome::Ignored(_)
        ));
        // Evidence frees a slot.
        assert!(t.evidence(&[20; 16], Pos::node(1, 2), 1));
        assert_eq!(
            t.insert(
                &entry(Pos::node(2, 9), 30, 60),
                Origin::Peer(9),
                ClaimKind::Task,
                0
            ),
            ClaimOutcome::New
        );
        // Release.
        assert!(t.remove(&[30; 16]).is_some());
        assert!(t.remove(&[30; 16]).is_none());
    }
}
