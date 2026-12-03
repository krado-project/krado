//! Deterministic in-memory simulation of an overlay: many [`Engine`]s exchange messages through
//! a simulated network with latency, run mock proving jobs with simulated durations and verify
//! with the [`MockProver`]. Used by the tests for coordination, the seat rule and griefing; no
//! sockets, no threads.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::claims::PeerId;
use crate::codec::{ClaimEntry, HaveEntry, HaveFlag, OverlayMessage};
use crate::consts::{LEASE_MAX_S, U_INNER};
use crate::engine::{Action, Engine, EngineConfig, JobSpec, PeerInfo, execute_job};
use crate::manifest::Manifest;
use crate::payee::{Payees, Pd, position_units};
use crate::position::Pos;
use crate::proof::{ChainProof, ChainSource, MockProver, PrevChain, verify_node};
use crate::stamp::{self, StampInput};
use crate::zone::Zone;

/// Simulation parameters.
#[derive(Clone, Debug)]
pub struct SimConfig {
    /// One-way message latency (ms).
    pub latency_ms: u64,
    /// Transfer speed of node proofs (bytes per ms).
    pub bytes_per_ms: u64,
    /// Time per work unit at speed 1 (ms); a leaf is `U_LEAF` units, an inner node `U_INNER`.
    pub unit_ms: u64,
    /// Verification time (ms).
    pub verify_ms: u64,
    /// Engine tick interval (ms).
    pub tick_ms: u64,
    /// Hashes per credited unit of the announcement stamps (D186), set on every participant:
    /// the protocol value ([`crate::stamp::STAMP_WORK_PER_UNIT`]) costs real CPU time per
    /// simulated proof, so the simulator uses a small one (griefers pay it too).
    pub stamp_work_per_unit: u64,
}

impl Default for SimConfig {
    fn default() -> Self {
        Self {
            latency_ms: 50,
            bytes_per_ms: 10_000,
            unit_ms: 1_000,
            verify_ms: 100,
            tick_ms: 500,
            stamp_work_per_unit: 16,
        }
    }
}

/// A participant that claims everything, announces fake task proofs and serves nothing.
#[derive(Clone, Debug)]
struct Griefer {
    pd: Pd,
    manifests: Vec<Arc<Manifest>>,
    counter: u64,
    last_round: Option<u64>,
    round_ms: u64,
    fake_proofs: bool,
    /// Stamp work per unit the griefer pays for its fake announcements (D186).
    stamp_work_per_unit: u64,
}

impl Griefer {
    fn id16(&mut self) -> [u8; 16] {
        self.counter += 1;
        let mut id = [0xEEu8; 16];
        id[..8].copy_from_slice(&self.counter.to_le_bytes());
        id
    }

    fn id32(&mut self) -> [u8; 32] {
        self.counter += 1;
        let mut id = [0xDDu8; 32];
        id[..8].copy_from_slice(&self.counter.to_le_bytes());
        id
    }

    /// One round of fake claims and fake task proofs (held, never served).
    fn round(&mut self) -> Vec<OverlayMessage> {
        let mut out = Vec::new();
        let manifests = self.manifests.clone();
        for m in manifests {
            let k_task = m.task_level();
            let mut claims = Vec::new();
            for i in 0..m.n_tasks() {
                let claim_id = self.id16();
                claims.push(ClaimEntry {
                    pos: m.task(i),
                    claim_id,
                    lease_s: LEASE_MAX_S,
                });
                // A fake proof of the task itself, announced as held and never served.
                let mut haves = Vec::new();
                if self.fake_proofs
                    && let Some((level, index)) = m.task(i).as_node()
                    && let Some(payees) = Payees::from_vec(vec![self.pd])
                {
                    let rel = if level == 1 { 0 } else { 4 };
                    let proof_id = self.id32();
                    // The griefer pays the stamps of its fakes (D186).
                    let units = position_units(m.tree(), k_task, m.task(i));
                    let stamp = stamp::solve(
                        &StampInput {
                            epoch: m.epoch(),
                            manifest_id: m.id(),
                            level,
                            index,
                            rel,
                            proof_id: &proof_id,
                            payees: &payees,
                        },
                        stamp::work(units, self.stamp_work_per_unit),
                        1,
                    )
                    .unwrap_or(0);
                    haves.push(HaveEntry {
                        flag: HaveFlag::Held,
                        hops: 0,
                        level,
                        index,
                        rel,
                        proof_id,
                        claim_id,
                        payees,
                        stamp,
                    });
                }
                for chunk in haves.chunks(8) {
                    out.push(OverlayMessage::Have {
                        epoch: m.epoch(),
                        manifest_id: *m.id(),
                        entries: chunk.to_vec(),
                    });
                }
            }
            for level in (k_task + 1)..=m.tree().depth() {
                for index in 0..m.tree().count_at(level) {
                    claims.push(ClaimEntry {
                        pos: Pos::node(level, index),
                        claim_id: self.id16(),
                        lease_s: LEASE_MAX_S,
                    });
                }
            }
            claims.push(ClaimEntry {
                pos: Pos::Chain,
                claim_id: self.id16(),
                lease_s: LEASE_MAX_S,
            });
            for chunk in claims.chunks(16) {
                out.push(OverlayMessage::Claim {
                    epoch: m.epoch(),
                    manifest_id: *m.id(),
                    hops: 0,
                    entries: chunk.to_vec(),
                });
            }
        }
        out
    }
}

#[derive(Debug)]
enum Actor {
    Honest(Box<Engine>),
    Griefer(Griefer),
}

#[derive(Debug)]
struct SimNode {
    actor: Actor,
    speed: u64,
    links: BTreeMap<usize, PeerId>,
    by_peer: BTreeMap<PeerId, usize>,
    next_peer: PeerId,
    next_tick: u64,
    alive: bool,
}

#[derive(Debug)]
enum Event {
    Deliver {
        to: usize,
        from: usize,
        msg: OverlayMessage,
    },
    Job {
        node: usize,
        job: u64,
        result: Result<crate::engine::JobOutput, crate::proof::ProveError>,
    },
    Verified {
        node: usize,
        ticket: u64,
        result: Result<(), crate::proof::VerifyError>,
    },
    UploadDone {
        node: usize,
        peer: PeerId,
    },
}

#[derive(Debug)]
struct SimChain;

impl ChainSource for SimChain {
    fn prev_chain(&self, epoch: u64) -> Option<PrevChain> {
        Some(PrevChain {
            epoch: epoch.checked_sub(1),
            artifact: vec![0xC0; 8],
        })
    }

    fn has_chain(&self, _epoch: u64) -> bool {
        false
    }
}

/// The simulator.
#[derive(Debug)]
pub struct Sim {
    cfg: SimConfig,
    now: u64,
    seq: u64,
    events: BTreeMap<(u64, u64), Event>,
    nodes: Vec<SimNode>,
    prover: MockProver,
    /// Chain proofs submitted, by node.
    pub submissions: Vec<(usize, ChainProof)>,
    banned: BTreeSet<(usize, usize)>,
    /// Number of messages delivered.
    pub messages: u64,
    /// Bytes of node proofs transferred.
    pub proof_bytes: u64,
}

impl Sim {
    /// An empty simulation using the mock backend with `key`.
    pub fn new(cfg: SimConfig, key: [u8; 32]) -> Self {
        Self {
            cfg,
            now: 0,
            seq: 0,
            events: BTreeMap::new(),
            nodes: Vec::new(),
            prover: MockProver::new(key),
            submissions: Vec::new(),
            banned: BTreeSet::new(),
            messages: 0,
            proof_bytes: 0,
        }
    }

    /// Current simulated time (ms).
    pub fn now(&self) -> u64 {
        self.now
    }

    fn push(&mut self, at: u64, ev: Event) {
        self.seq += 1;
        self.events.insert((at, self.seq), ev);
    }

    /// Adds an honest participant with relative speed `speed ≥ 1` (job time divided by it).
    pub fn add_honest(&mut self, cfg: EngineConfig, speed: u64) -> usize {
        let cfg = EngineConfig {
            stamp_work_per_unit: self.cfg.stamp_work_per_unit,
            ..cfg
        };
        self.nodes.push(SimNode {
            actor: Actor::Honest(Box::new(Engine::new(cfg))),
            speed: speed.max(1),
            links: BTreeMap::new(),
            by_peer: BTreeMap::new(),
            next_peer: 1,
            next_tick: 0,
            alive: true,
        });
        self.nodes.len() - 1
    }

    /// Adds a griefer that re-claims every position every `round_ms` with fresh claim ids and,
    /// if `fake_proofs`, announces fake proofs of every task as held and never serves them.
    pub fn add_griefer(&mut self, pd: Pd, round_ms: u64, fake_proofs: bool) -> usize {
        self.nodes.push(SimNode {
            actor: Actor::Griefer(Griefer {
                pd,
                manifests: Vec::new(),
                counter: 0,
                last_round: None,
                round_ms,
                fake_proofs,
                stamp_work_per_unit: self.cfg.stamp_work_per_unit,
            }),
            speed: 1,
            links: BTreeMap::new(),
            by_peer: BTreeMap::new(),
            next_peer: 1,
            next_tick: 0,
            alive: true,
        });
        self.nodes.len() - 1
    }

    /// The engine of an honest participant.
    pub fn engine(&self, i: usize) -> Option<&Engine> {
        match &self.nodes.get(i)?.actor {
            Actor::Honest(e) => Some(e),
            Actor::Griefer(_) => None,
        }
    }

    /// Connects `a` (outbound) to `b`.
    pub fn connect(&mut self, a: usize, b: usize) {
        self.connect_with(a, b, false);
    }

    /// Connects helper `a` (outbound) to its coordinator `b` (closed mode).
    pub fn connect_to_coordinator(&mut self, a: usize, b: usize) {
        self.connect_with(a, b, true);
    }

    fn connect_with(&mut self, a: usize, b: usize, coordinator: bool) {
        if a == b
            || self.nodes[a].links.contains_key(&b)
            || self.banned.contains(&(a, b))
            || self.banned.contains(&(b, a))
        {
            return;
        }
        let now = self.now;
        for (x, y, outbound) in [(a, b, true), (b, a, false)] {
            let coordinator = coordinator && outbound;
            let n = &mut self.nodes[x];
            let pid = n.next_peer;
            n.next_peer += 1;
            n.links.insert(y, pid);
            n.by_peer.insert(pid, y);
            if let Actor::Honest(e) = &mut n.actor {
                e.peer_connected(
                    pid,
                    PeerInfo {
                        outbound,
                        coordinator,
                        addr: None,
                        group: None,
                        tor: false,
                        zone: Zone::Clearnet,
                    },
                    now,
                );
            }
        }
        self.flush(a);
        self.flush(b);
    }

    /// Connects every pair.
    pub fn full_mesh(&mut self) {
        let n = self.nodes.len();
        for a in 0..n {
            for b in (a + 1)..n {
                self.connect(a, b);
            }
        }
    }

    /// Cuts every link of participant `i` and never reconnects it (a partition).
    pub fn isolate(&mut self, i: usize) {
        let others: Vec<usize> = self.nodes[i].links.keys().copied().collect();
        for o in others {
            self.disconnect(i, o, true);
        }
    }

    /// Stops participant `i` for good (a crash): isolated, no ticks, no events.
    pub fn crash(&mut self, i: usize) {
        self.isolate(i);
        self.nodes[i].alive = false;
        self.nodes[i].next_tick = u64::MAX;
    }

    fn alive(&self, i: usize) -> bool {
        self.nodes.get(i).is_some_and(|n| n.alive)
    }

    fn disconnect(&mut self, a: usize, b: usize, ban: bool) {
        let now = self.now;
        if ban {
            self.banned.insert((a, b));
        }
        for (x, y) in [(a, b), (b, a)] {
            let n = &mut self.nodes[x];
            if let Some(pid) = n.links.remove(&y) {
                n.by_peer.remove(&pid);
                if let Actor::Honest(e) = &mut n.actor {
                    e.peer_disconnected(pid, now);
                }
            }
        }
        self.flush(a);
        self.flush(b);
    }

    /// Starts an epoch at every participant; `pd(i)` is participant `i`'s payout destination.
    pub fn start_epoch(&mut self, m: &Arc<Manifest>, pd: impl Fn(usize) -> Pd) {
        let now = self.now;
        for i in 0..self.nodes.len() {
            match &mut self.nodes[i].actor {
                Actor::Honest(e) => e.add_epoch(Arc::clone(m), pd(i), now),
                Actor::Griefer(g) => g.manifests.push(Arc::clone(m)),
            }
            self.flush(i);
        }
    }

    fn job_ms(&self, node: usize, spec: &JobSpec, m: &Manifest) -> u64 {
        let units = match spec {
            JobSpec::Subtree { level, index, .. } => m.tree().units(*level, *index),
            JobSpec::Inner { .. } | JobSpec::Chain { .. } => u64::from(U_INNER),
        };
        (units * self.cfg.unit_ms / self.nodes[node].speed).max(1)
    }

    /// Executes the pending actions of node `i`.
    fn flush(&mut self, i: usize) {
        if !self.alive(i) {
            if let Actor::Honest(e) = &mut self.nodes[i].actor {
                e.drain_actions();
            }
            return;
        }
        let actions = match &mut self.nodes[i].actor {
            Actor::Honest(e) => e.drain_actions(),
            Actor::Griefer(_) => return,
        };
        for a in actions {
            match a {
                Action::Send { peer, msg } => {
                    if let Some(&to) = self.nodes[i].by_peer.get(&peer) {
                        let at = self.now + self.cfg.latency_ms;
                        self.push(at, Event::Deliver { to, from: i, msg });
                    }
                }
                Action::Upload { peer, proof } => {
                    let bytes = proof.encode().len() as u64;
                    self.proof_bytes += bytes;
                    let at = self.now + self.cfg.latency_ms + bytes / self.cfg.bytes_per_ms.max(1);
                    if let Some(&to) = self.nodes[i].by_peer.get(&peer) {
                        self.push(
                            at,
                            Event::Deliver {
                                to,
                                from: i,
                                msg: OverlayMessage::Node((*proof).clone()),
                            },
                        );
                    }
                    self.push(at, Event::UploadDone { node: i, peer });
                }
                Action::Disconnect { peer, ban } => {
                    if let Some(&to) = self.nodes[i].by_peer.get(&peer) {
                        self.disconnect(i, to, ban);
                    }
                }
                Action::Prove {
                    job,
                    manifest,
                    spec,
                    stamp_work_per_unit,
                } => {
                    let result = execute_job(
                        &self.prover,
                        &SimChain,
                        &manifest,
                        &spec,
                        stamp_work_per_unit,
                        1,
                    );
                    let at = self.now + self.job_ms(i, &spec, &manifest);
                    self.push(
                        at,
                        Event::Job {
                            node: i,
                            job,
                            result,
                        },
                    );
                }
                Action::Verify {
                    ticket,
                    manifest,
                    proof,
                } => {
                    let result = verify_node(&self.prover, &manifest, &proof);
                    let at = self.now + self.cfg.verify_ms;
                    self.push(
                        at,
                        Event::Verified {
                            node: i,
                            ticket,
                            result,
                        },
                    );
                }
                Action::Submit { proof } => {
                    let epoch = proof.epoch;
                    self.submissions.push((i, proof));
                    // The node relays the epoch proof: every participant learns it exists.
                    for n in &mut self.nodes {
                        if let Actor::Honest(e) = &mut n.actor {
                            e.chain_known(epoch);
                        }
                    }
                }
            }
        }
    }

    fn deliver(&mut self, to: usize, from: usize, msg: OverlayMessage) {
        if !self.alive(to) {
            return;
        }
        self.messages += 1;
        let now = self.now;
        let Some(&peer) = self.nodes[to].links.get(&from) else {
            return;
        };
        if let Actor::Honest(e) = &mut self.nodes[to].actor {
            e.on_message(peer, msg, now);
            self.flush(to);
        }
    }

    fn tick_node(&mut self, i: usize) {
        let now = self.now;
        match &mut self.nodes[i].actor {
            Actor::Honest(e) => {
                e.tick(now);
                self.flush(i);
            }
            Actor::Griefer(g) => {
                if g.last_round.is_some_and(|t| now < t + g.round_ms) || g.manifests.is_empty() {
                    return;
                }
                g.last_round = Some(now);
                let msgs = g.round();
                let targets: Vec<usize> = self.nodes[i].links.keys().copied().collect();
                for to in targets {
                    for m in &msgs {
                        let at = now + self.cfg.latency_ms;
                        self.push(
                            at,
                            Event::Deliver {
                                to,
                                from: i,
                                msg: m.clone(),
                            },
                        );
                    }
                }
            }
        }
    }

    /// Runs until `done(self)` holds or `max_ms` simulated milliseconds have passed. Returns
    /// whether `done` held.
    pub fn run_until(&mut self, max_ms: u64, done: impl Fn(&Sim) -> bool) -> bool {
        let end = self.now + max_ms;
        loop {
            if done(self) {
                return true;
            }
            let next_tick = self
                .nodes
                .iter()
                .filter(|n| n.alive)
                .map(|n| n.next_tick)
                .min()
                .unwrap_or(u64::MAX);
            let next_event = self.events.keys().next().map_or(u64::MAX, |k| k.0);
            let t = next_tick.min(next_event);
            if t > end || t == u64::MAX {
                self.now = end;
                return done(self);
            }
            self.now = self.now.max(t);
            if next_event <= next_tick {
                let Some((_, ev)) = self.events.pop_first() else {
                    continue;
                };
                match ev {
                    Event::Deliver { to, from, msg } => self.deliver(to, from, msg),
                    Event::Job { node, job, result } => {
                        let now = self.now;
                        if let Actor::Honest(e) = &mut self.nodes[node].actor {
                            e.on_job_done(job, result, now);
                        }
                        self.flush(node);
                    }
                    Event::Verified {
                        node,
                        ticket,
                        result,
                    } => {
                        let now = self.now;
                        if let Actor::Honest(e) = &mut self.nodes[node].actor {
                            e.on_verified(ticket, result, now);
                        }
                        self.flush(node);
                    }
                    Event::UploadDone { node, peer } => {
                        let now = self.now;
                        if let Actor::Honest(e) = &mut self.nodes[node].actor {
                            e.on_upload_done(peer, now);
                        }
                        self.flush(node);
                    }
                }
            } else {
                let ticking: Vec<usize> = (0..self.nodes.len())
                    .filter(|&i| self.nodes[i].alive && self.nodes[i].next_tick <= t)
                    .collect();
                for i in ticking {
                    self.nodes[i].next_tick = t + self.cfg.tick_ms;
                    self.tick_node(i);
                }
            }
        }
    }

    /// Number of participants.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// `true` if there is no participant.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }
}
