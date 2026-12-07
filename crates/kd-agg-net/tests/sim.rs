//! Simulated overlays (no sockets): coordination, exactly-once proving in the happy path,
//! positional credit, takeover after a crash, fake-claim flooding, closed groups, bounds.

#![allow(clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use kd_agg_net::codec::{
    AssignEntry, ClaimEntry, HaveEntry, HaveFlag, OverlayMessage, claim_id_of,
};
use kd_agg_net::engine::{Action, Credit, Engine, EngineConfig, Mode, PeerInfo, have_stamp};
use kd_agg_net::manifest::{Manifest, SyntheticEpoch};
use kd_agg_net::payee::{Payees, Pd, credit_by_pd, payee_positions};
use kd_agg_net::position::Pos;
use kd_agg_net::proof::NodeProof;
use kd_agg_net::sim::{Sim, SimConfig};
use kd_agg_net::zone::Zone;

/// Announcement-stamp work per unit of the engine-level tests (the protocol value costs seconds
/// per stamp at the tasks of these epochs; every engine of a test uses the same value).
const STAMP_TEST_WORK: u64 = 16;

/// `e` with a valid stamp at [`STAMP_TEST_WORK`] (D186).
fn stamped(m: &Manifest, mut e: HaveEntry) -> HaveEntry {
    e.stamp = have_stamp(m, &e, STAMP_TEST_WORK).unwrap();
    e
}

fn pd(i: usize) -> Pd {
    let mut b = [0u8; 52];
    b[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
    Pd::new(b).unwrap()
}

fn seed(i: usize, salt: u64) -> [u8; 32] {
    let mut s = [0u8; 32];
    s[..8].copy_from_slice(&(i as u64).to_le_bytes());
    s[8..16].copy_from_slice(&salt.to_le_bytes());
    s
}

fn cfg(i: usize, salt: u64) -> EngineConfig {
    EngineConfig {
        seed: seed(i, salt),
        workers: 1,
        max_tasks: 1,
        claim_settle_ms: 1_000,
        asm_grace_ms: 30_000,
        // The simulator proves one unit per second at speed 1.
        ref_unit_ms: 1_000,
        lease_refs: 4,
        steal_refs: 2,
        fetch_timeout_ms: 5_000,
        stamp_work_per_unit: STAMP_TEST_WORK,
        ..EngineConfig::default()
    }
}

fn manifest(blocks: u64, txs: usize, seed: u64) -> Arc<Manifest> {
    Arc::new(Manifest::build(&SyntheticEpoch::uniform(5, seed, 3600, blocks, txs, 7)).unwrap())
}

/// Every node position (and the chain step) proven by the given credits, with multiplicity.
fn proven(m: &Manifest, credits: &[Credit]) -> BTreeMap<Pos, u32> {
    let mut out = BTreeMap::new();
    for c in credits {
        match (c.pos, c.subtree) {
            (Pos::Node { level, index }, true) => {
                for l in 1..=level {
                    for p in m.tree().descendants_at(level, index, l) {
                        *out.entry(p).or_insert(0) += 1;
                    }
                }
            }
            (p, _) => *out.entry(p).or_insert(0) += 1,
        }
    }
    out
}

fn all_positions(m: &Manifest) -> Vec<Pos> {
    let t = m.tree();
    let mut v: Vec<Pos> = (1..=t.depth())
        .flat_map(|l| (0..t.count_at(l)).map(move |i| Pos::node(l, i)))
        .collect();
    v.push(Pos::Chain);
    v
}

/// Aggregated counters and duplicated positions by level (diagnostics in failure messages).
fn report(sim: &Sim, m: &Manifest, n: usize) -> String {
    let mut c = kd_agg_net::engine::Counters::default();
    let mut counts: BTreeMap<Pos, u32> = BTreeMap::new();
    for i in 0..n {
        let Some(e) = sim.engine(i) else { continue };
        let k = e.status().counters;
        c.claims += k.claims;
        c.yields += k.yields;
        c.steals += k.steals;
        c.unavailable += k.unavailable;
        c.abandoned += k.abandoned;
        c.gave_up += k.gave_up;
        c.late_assembly += k.late_assembly;
        c.penalties += k.penalties;
        c.fetches += k.fetches;
        c.fetch_timeouts += k.fetch_timeouts;
        for (p, x) in proven(m, e.credits()) {
            *counts.entry(p).or_insert(0) += x;
        }
    }
    let mut dup: BTreeMap<u8, u32> = BTreeMap::new();
    for (p, x) in counts {
        if x > 1 {
            *dup.entry(p.level_byte()).or_insert(0) += x - 1;
        }
    }
    format!(
        "t = {} ms, k_task {}, k_ev {}, tasks {}; {c:?}; extra proofs by level {dup:?}",
        sim.now(),
        m.task_level(),
        m.checkpoint_level(),
        m.n_tasks()
    )
}

fn credited(credits: &[Credit]) -> u64 {
    credits.iter().map(|c| c.units).sum()
}

#[test]
fn happy_path_eight_participants_prove_every_position_once() {
    let m = manifest(720, 1, 1);
    assert!(m.n_tasks() >= 16, "{m:?}");
    let mut sim = Sim::new(SimConfig::default(), [9; 32]);
    for i in 0..8 {
        sim.add_honest(cfg(i, 1), 1);
    }
    sim.full_mesh();
    sim.start_epoch(&m, pd);
    assert!(sim.run_until(4 * 3600 * 1000, |s| !s.submissions.is_empty()));
    // Let stragglers settle: no second chain proof, no duplicate work.
    let t = sim.now();
    sim.run_until(60_000, |s| s.now() > t + 59_000);
    assert_eq!(sim.submissions.len(), 1);
    let mut counts: BTreeMap<Pos, u32> = BTreeMap::new();
    for i in 0..8 {
        for (p, c) in proven(&m, sim.engine(i).unwrap().credits()) {
            *counts.entry(p).or_insert(0) += c;
        }
    }
    for p in all_positions(&m) {
        assert_eq!(counts.get(&p).copied(), Some(1), "position {p:?}");
    }
    let (_, chain) = &sim.submissions[0];
    let k = m.task_level();
    assert_eq!(
        chain.payees.len(),
        payee_positions(m.tree(), k, Pos::Chain).len()
    );
    assert!(chain.payees.len() <= 128);
    let credit = credit_by_pd(m.tree(), k, Pos::Chain, &chain.payees).unwrap();
    assert_eq!(credit.values().sum::<u64>(), m.units(Pos::Chain));
    for i in 0..8 {
        let expected = credited(sim.engine(i).unwrap().credits());
        assert!(expected > 0, "participant {i} did no paid work");
        assert_eq!(
            credit.get(&pd(i)).copied(),
            Some(expected),
            "participant {i}"
        );
    }
}

#[test]
fn randomized_large_overlays_complete_within_the_payee_bound() {
    for salt in 0..3u64 {
        let m = manifest(720, 6, 10 + salt);
        let n = 100;
        let mut sim = Sim::new(
            SimConfig {
                tick_ms: 1_000,
                ..SimConfig::default()
            },
            [3; 32],
        );
        for i in 0..n {
            let speed = 1 + (i as u64 * 7 + salt) % 8;
            let mut c = cfg(i, salt);
            c.workers = 1 + i % 3;
            c.max_tasks = c.workers;
            sim.add_honest(c, speed);
        }
        // A random sparse mesh (each participant dials 6 others), connected through a ring.
        for i in 0..n {
            sim.connect(i, (i + 1) % n);
            for j in 1..6usize {
                let o = (i * 31 + j * 17 + usize::try_from(salt).unwrap() * 7) % n;
                sim.connect(i, o);
            }
        }
        sim.start_epoch(&m, pd);
        assert!(
            sim.run_until(12 * 3600 * 1000, |s| !s.submissions.is_empty()),
            "salt {salt}"
        );
        let (_, chain) = &sim.submissions[0];
        let k = m.task_level();
        assert!(chain.payees.len() <= 128);
        assert_eq!(
            chain.payees.len(),
            payee_positions(m.tree(), k, Pos::Chain).len()
        );
        let credit = credit_by_pd(m.tree(), k, Pos::Chain, &chain.payees).unwrap();
        assert_eq!(credit.values().sum::<u64>(), m.units(Pos::Chain));
        // Nobody is paid more than the paid work it did; duplication stays low.
        let mut total_work = 0u64;
        for i in 0..n {
            let e = sim.engine(i).unwrap();
            let paid = credit.get(&pd(i)).copied().unwrap_or(0);
            assert!(paid <= credited(e.credits()), "salt {salt} participant {i}");
            total_work += e
                .credits()
                .iter()
                .map(|c| if c.subtree { m.units(c.pos) } else { 5 })
                .sum::<u64>();
        }
        let ratio_x100 = total_work * 100 / m.units(Pos::Chain);
        assert!(
            ratio_x100 <= 125,
            "salt {salt}: duplication {ratio_x100}%: {}",
            report(&sim, &m, n)
        );
    }
}

#[test]
fn crashed_claimant_is_taken_over() {
    let m = manifest(720, 1, 2);
    let mut sim = Sim::new(SimConfig::default(), [9; 32]);
    for i in 0..6 {
        sim.add_honest(cfg(i, 2), 1);
    }
    sim.full_mesh();
    sim.start_epoch(&m, pd);
    sim.run_until(100_000, |s| s.now() >= 100_000);
    sim.crash(2);
    let done = sim.run_until(4 * 3600 * 1000, |s| !s.submissions.is_empty());
    assert!(done, "{}", report(&sim, &m, 6));
    let (node, chain) = &sim.submissions[0];
    assert_ne!(*node, 2);
    let k = m.task_level();
    let credit = credit_by_pd(m.tree(), k, Pos::Chain, &chain.payees).unwrap();
    assert_eq!(credit.values().sum::<u64>(), m.units(Pos::Chain));
}

fn griefed_run(griefers: usize, fake_proofs: bool) -> (u64, String) {
    griefed_run_key(griefers, fake_proofs, [1; 32])
}

/// Simulation key of seed `s` (the seeds of the griefing sweeps).
fn sim_key(s: u64) -> [u8; 32] {
    let mut k = [0u8; 32];
    k[..8].copy_from_slice(&s.to_le_bytes());
    k
}

fn griefed_run_key(griefers: usize, fake_proofs: bool, key: [u8; 32]) -> (u64, String) {
    let m = manifest(720, 1, 3);
    let mut sim = Sim::new(SimConfig::default(), key);
    for i in 0..6 {
        sim.add_honest(cfg(i, 3), 1);
    }
    for g in 0..griefers {
        sim.add_griefer(pd(100 + g), 20_000, fake_proofs);
    }
    sim.full_mesh();
    sim.start_epoch(&m, pd);
    let done = sim.run_until(8 * 3600 * 1000, |s| !s.submissions.is_empty());
    assert!(done, "griefers {griefers}: {}", report(&sim, &m, 6));
    let (_, chain) = &sim.submissions[0];
    for g in 0..griefers {
        assert!(!chain.payees.contains(&pd(100 + g)));
    }
    (sim.now(), report(&sim, &m, 6))
}

/// Bound of design §14: 1.5 × the honest time plus two task leases.
fn griefing_bound(honest: u64) -> u64 {
    let m = manifest(720, 1, 3);
    let lease = 4 * m.units(m.task(0)) * 1_000;
    honest * 3 / 2 + 2 * lease
}

/// Honest and griefed (two claim-flooding griefers) completion of seed `s`.
fn griefing_pair(s: u64) -> (u64, u64, String) {
    let (honest, _) = griefed_run_key(0, false, sim_key(s));
    let (griefed, why) = griefed_run_key(2, false, sim_key(s));
    (honest, griefed, why)
}

/// The bound holds for every seed of a fixed range, not for one picked seed (measured before
/// the fix: 50 of seeds 1..=400 exceeded it, worst by 1.03 leases).
#[test]
fn fake_claim_flooding_does_not_stall() {
    for s in 1..=64 {
        let (honest, griefed, why) = griefing_pair(s);
        assert!(
            griefed <= griefing_bound(honest),
            "seed {s}: honest {honest} ms, griefed {griefed} ms: {why}"
        );
    }
}

/// Wide sweep for the record: `SWEEP_FROM=1 SWEEP_TO=400 cargo test --release -p kd-agg-net
/// --test sim -- --ignored griefing_sweep --nocapture`.
#[test]
#[ignore]
fn griefing_sweep() {
    let from: u64 = std::env::var("SWEEP_FROM").map_or(1, |v| v.parse().unwrap());
    let to: u64 = std::env::var("SWEEP_TO").map_or(400, |v| v.parse().unwrap());
    let mut over = 0;
    for s in from..=to {
        let (honest, griefed, _) = griefing_pair(s);
        let bound = griefing_bound(honest);
        over += u64::from(griefed > bound);
        println!("SWEEP {s} honest {honest} griefed {griefed} bound {bound}");
    }
    assert_eq!(over, 0, "{over} seeds exceed the bound");
}

/// Griefers that also announce fake task proofs as held and never serve them (`HELD`
/// withholding plus crafted small claim ids): completion is slower than the claim-only bound
/// (fake announcements are only found out when an assembler tries to fetch them), but there is
/// no stall.
#[test]
fn withheld_fake_proofs_do_not_stall() {
    let (honest, _) = griefed_run(0, false);
    let (griefed, why) = griefed_run(2, true);
    eprintln!("honest {honest} ms, withheld {griefed} ms: {why}");
    assert!(
        griefed <= 5 * honest,
        "honest {honest} ms, griefed {griefed} ms: {why}"
    );
}

#[test]
fn closed_group_coordinator_assigns_and_assembles() {
    let m = manifest(720, 1, 4);
    let mut sim = Sim::new(SimConfig::default(), [9; 32]);
    let mut c = cfg(0, 4);
    c.mode = Mode::Coordinator;
    c.closed = true;
    let coord = sim.add_honest(c, 1);
    for i in 1..6 {
        let mut c = cfg(i, 4);
        c.mode = Mode::Follower;
        c.closed = true;
        c.assign_poll_ms = 1_000;
        let h = sim.add_honest(c, 1);
        sim.connect_to_coordinator(h, coord);
    }
    sim.start_epoch(&m, pd);
    assert!(sim.run_until(4 * 3600 * 1000, |s| !s.submissions.is_empty()));
    let (node, chain) = &sim.submissions[0];
    assert_eq!(*node, coord);
    let credit = credit_by_pd(m.tree(), m.task_level(), Pos::Chain, &chain.payees).unwrap();
    for i in 1..6 {
        let e = sim.engine(i).unwrap();
        // Helpers prove only assigned tasks, never upper positions or the chain step.
        assert!(
            e.credits()
                .iter()
                .all(|c| c.pos != Pos::Chain && c.pos.as_node().unwrap().0 <= m.task_level())
        );
        assert_eq!(
            credit.get(&pd(i)).copied(),
            Some(credited(e.credits())),
            "helper {i}"
        );
    }
    assert_eq!(
        credit.get(&pd(0)).copied(),
        Some(credited(sim.engine(0).unwrap().credits()))
    );
}

// ---------------------------------------------------------------------------------------------
// Engine-level bounds (DoS)
// ---------------------------------------------------------------------------------------------

fn engine_with_peer(m: &Arc<Manifest>) -> Engine {
    let mut e = Engine::new(cfg(0, 9));
    e.add_epoch(Arc::clone(m), pd(0), 0);
    e.peer_connected(
        7,
        PeerInfo {
            outbound: false,
            coordinator: false,
            addr: None,
            group: None,
            tor: false,
            zone: Zone::Clearnet,
        },
        0,
    );
    e.drain_actions();
    e
}

fn banned(actions: &[Action]) -> bool {
    actions
        .iter()
        .any(|a| matches!(a, Action::Disconnect { peer: 7, ban: true }))
}

#[test]
fn claim_flood_is_bounded() {
    let m = manifest(720, 1, 5);
    let mut e = engine_with_peer(&m);
    let mut id = 0u64;
    for _ in 0..200 {
        let entries = (0..16)
            .map(|k| {
                id += 1;
                let mut claim_id = [0u8; 16];
                claim_id[..8].copy_from_slice(&id.to_le_bytes());
                ClaimEntry {
                    pos: m.task(k % m.n_tasks()),
                    claim_id,
                    lease_s: 1800,
                }
            })
            .collect();
        e.on_message(
            7,
            OverlayMessage::Claim {
                epoch: m.epoch(),
                manifest_id: *m.id(),
                hops: 4,
                entries,
            },
            500,
        );
    }
    let st = e.status();
    assert!(
        st.epochs[0].live_claims <= 4 * m.n_tasks() as usize,
        "{}",
        st.epochs[0].live_claims
    );
    assert!(!banned(&e.drain_actions()));
}

/// A claim with a fresh id on a position that is already stale does not restart its age: the
/// takeover still happens on the next tick (06 §6.10.4, "re-claiming with fresh ids does not
/// reset it"). Before the fix the age restarted, so a griefer re-claiming every steal period kept
/// every position from being stolen for one more period per re-claim.
#[test]
fn fresh_id_reclaim_does_not_delay_a_steal() {
    let m = manifest(720, 1, 3);
    let mut e = engine_with_peer(&m);
    let mut id = 0u64;
    let mut claim_all = |e: &mut Engine, now: u64| {
        let entries = (0..m.n_tasks())
            .map(|k| {
                id += 1;
                let mut claim_id = [0u8; 16];
                claim_id[..8].copy_from_slice(&id.to_le_bytes());
                ClaimEntry {
                    pos: m.task(k),
                    claim_id,
                    lease_s: 1800,
                }
            })
            .collect();
        e.on_message(
            7,
            OverlayMessage::Claim {
                epoch: m.epoch(),
                manifest_id: *m.id(),
                hops: 0,
                entries,
            },
            now,
        );
    };
    claim_all(&mut e, 0);
    e.tick(1_000);
    assert_eq!(e.status().counters.steals, 0);
    // Past the steal threshold (`steal_refs · t_ref` = 2 · 51 s), the peer re-claims everything
    // with fresh ids just before our next tick.
    let t = 150_000;
    claim_all(&mut e, t);
    e.tick(t + 1);
    assert_eq!(e.status().counters.steals, 1, "{:?}", e.status().counters);
}

#[test]
fn wrong_payee_count_and_unsolicited_proofs_cost_points() {
    let m = manifest(720, 1, 6);
    let mut e = engine_with_peer(&m);
    // An announcement of a task root without its payee.
    let (level, index) = m.task(0).as_node().unwrap();
    e.on_message(
        7,
        OverlayMessage::Have {
            epoch: m.epoch(),
            manifest_id: *m.id(),
            entries: vec![HaveEntry {
                flag: HaveFlag::Held,
                hops: 4,
                level,
                index,
                rel: 4,
                proof_id: [1; 32],
                claim_id: [0; 16],
                payees: Payees::none(),
                stamp: 0,
            }],
        },
        1_000,
    );
    assert!(banned(&e.drain_actions()));

    let mut e = engine_with_peer(&m);
    for _ in 0..19 {
        e.on_message(
            7,
            OverlayMessage::Node(NodeProof {
                epoch: m.epoch(),
                level: 1,
                index: 0,
                rel: 0,
                payees: Payees::none(),
                artifact: vec![],
            }),
            1_000,
        );
    }
    assert_eq!(e.ban_score(7, 1_000), Some(95));
    assert!(!banned(&e.drain_actions()));
    // Messages for an unknown manifest are dropped silently.
    e.on_message(
        7,
        OverlayMessage::Have {
            epoch: m.epoch(),
            manifest_id: [0xAB; 32],
            entries: vec![HaveEntry {
                flag: HaveFlag::Held,
                hops: 4,
                level,
                index,
                rel: 4,
                proof_id: [1; 32],
                claim_id: [0; 16],
                payees: Payees::none(),
                stamp: 0,
            }],
        },
        1_000,
    );
    assert_eq!(e.ban_score(7, 1_000), Some(95));
}

/// QA (docs/qa-network.md, N11): a late reply to a fetch that timed out is not penalised, also
/// while the proof is being fetched again from another peer.
#[test]
fn a_late_node_reply_is_not_penalised_while_it_is_fetched_elsewhere() {
    let m = manifest(720, 1, 9);
    let mut e = engine_with_peer(&m);
    for p in [8, 9] {
        e.peer_connected(
            p,
            PeerInfo {
                outbound: false,
                coordinator: false,
                addr: None,
                group: None,
                tor: false,
                zone: Zone::Clearnet,
            },
            0,
        );
    }
    e.drain_actions();
    let (level, index) = m.task(0).as_node().unwrap();
    let payees = Payees::from_vec(vec![pd(5)]).unwrap();
    let proof = NodeProof {
        epoch: m.epoch(),
        level,
        index,
        rel: 4,
        payees: payees.clone(),
        artifact: vec![1, 2, 3],
    };
    let pid = proof.proof_id();
    let hint = stamped(
        &m,
        HaveEntry {
            flag: HaveFlag::Hint,
            hops: 0,
            level,
            index,
            rel: 4,
            proof_id: pid,
            claim_id: [0; 16],
            payees,
            stamp: 0,
        },
    );
    for p in [7, 9] {
        e.on_message(
            p,
            OverlayMessage::Have {
                epoch: m.epoch(),
                manifest_id: *m.id(),
                entries: vec![hint.clone()],
            },
            1_000,
        );
    }
    e.drain_actions();
    let fetched_from = |actions: Vec<Action>| {
        actions.into_iter().find_map(|a| match a {
            Action::Send {
                peer,
                msg: OverlayMessage::GetNode(ids),
            } if ids.contains(&pid) => Some(peer),
            _ => None,
        })
    };
    // Peer 8 asks for it: fetched (as a proxy) from one of the announcers.
    e.on_message(8, OverlayMessage::GetNode(vec![pid]), 2_000);
    let first = fetched_from(e.drain_actions()).expect("proxy fetch");
    // It does not answer in time: fetched from the other one.
    e.tick(8_000);
    let second = fetched_from(e.drain_actions()).expect("fetched again");
    assert_ne!(first, second);
    let before = e.ban_score(first, 8_000);
    e.on_message(first, OverlayMessage::Node(proof), 8_100);
    assert_eq!(
        e.ban_score(first, 8_100),
        before,
        "the late reply of the timed-out peer was penalised"
    );
}

/// QA (docs/qa-network.md, N9): at most 4 `HELD` and 4 `HINT` alternatives per position
/// (06 §6.10.5). A peer that hints four ids and then announces them as `HELD` must not free
/// the hint slots for four more, and so on without bound (each new id is also flooded on).
#[test]
fn inventory_per_position_stays_bounded_when_hints_become_held() {
    let m = manifest(720, 1, 8);
    let mut e = engine_with_peer(&m);
    e.peer_connected(
        8,
        PeerInfo {
            outbound: false,
            coordinator: false,
            addr: None,
            group: None,
            tor: false,
            zone: Zone::Clearnet,
        },
        0,
    );
    e.drain_actions();
    let (level, index) = m.task(0).as_node().unwrap();
    let have = |flag, id: u64| {
        let mut proof_id = [0u8; 32];
        proof_id[..8].copy_from_slice(&id.to_le_bytes());
        stamped(
            &m,
            HaveEntry {
                flag,
                hops: 4,
                level,
                index,
                rel: 4,
                proof_id,
                claim_id: [0; 16],
                payees: Payees::from_vec(vec![pd(5)]).unwrap(),
                stamp: 0,
            },
        )
    };
    let mut forwarded = BTreeSet::new();
    let mut t = 1_000;
    for round in 0..4u64 {
        for flag in [HaveFlag::Hint, HaveFlag::Held] {
            let entries = (round * 4 + 1..=round * 4 + 4)
                .map(|i| have(flag, i))
                .collect();
            e.on_message(
                7,
                OverlayMessage::Have {
                    epoch: m.epoch(),
                    manifest_id: *m.id(),
                    entries,
                },
                t,
            );
            t += 1_000;
            for a in e.drain_actions() {
                if let Action::Send {
                    peer: 8,
                    msg: OverlayMessage::Have { entries, .. },
                } = a
                {
                    forwarded.extend(
                        entries
                            .iter()
                            .filter(|x| x.level == level && x.index == index)
                            .map(|x| x.proof_id),
                    );
                }
            }
        }
        // Let the announcement buckets refill.
        t += 120_000;
    }
    assert!(
        forwarded.len() <= 8,
        "{} alternatives of one position recorded and flooded",
        forwarded.len()
    );
}

// ---------------------------------------------------------------------------------------------
// QA findings N12–N16 (docs/qa-network.md, formerly "suspected"; N16 (2) by D144)
// ---------------------------------------------------------------------------------------------

fn inbound() -> PeerInfo {
    PeerInfo {
        outbound: false,
        coordinator: false,
        addr: None,
        group: None,
        tor: false,
        zone: Zone::Clearnet,
    }
}

/// An engine with peer 7 (the attacker) and the honest peers `others`.
fn engine_with(m: &Arc<Manifest>, c: EngineConfig, others: &[u64]) -> Engine {
    let mut e = Engine::new(c);
    e.add_epoch(Arc::clone(m), pd(0), 0);
    for p in std::iter::once(&7).chain(others) {
        e.peer_connected(*p, inbound(), 0);
    }
    e.drain_actions();
    e
}

fn rel_at(pos: Pos) -> u8 {
    match pos.as_node() {
        Some((1, _)) => 0,
        _ => 4,
    }
}

fn have_at(
    m: &Manifest,
    pos: Pos,
    flag: HaveFlag,
    proof_id: [u8; 32],
    claim_id: [u8; 16],
) -> OverlayMessage {
    let (level, index) = pos.as_node().unwrap();
    OverlayMessage::Have {
        epoch: m.epoch(),
        manifest_id: *m.id(),
        entries: vec![stamped(
            m,
            HaveEntry {
                flag,
                hops: 4,
                level,
                index,
                rel: rel_at(pos),
                proof_id,
                claim_id,
                payees: Payees::from_vec(vec![pd(5)]).unwrap(),
                stamp: 0,
            },
        )],
    }
}

/// A (mock) proof of task position `pos`; `tag` makes it unique.
fn proof_at(m: &Manifest, pos: Pos, tag: u8) -> NodeProof {
    let (level, index) = pos.as_node().unwrap();
    NodeProof {
        epoch: m.epoch(),
        level,
        index,
        rel: rel_at(pos),
        payees: Payees::from_vec(vec![pd(5)]).unwrap(),
        artifact: vec![tag; 4],
    }
}

fn claim_at(m: &Manifest, pos: Pos, claim_id: [u8; 16]) -> OverlayMessage {
    OverlayMessage::Claim {
        epoch: m.epoch(),
        manifest_id: *m.id(),
        hops: 0,
        entries: vec![ClaimEntry {
            pos,
            claim_id,
            lease_s: 1800,
        }],
    }
}

/// The `AggGetNode` requests among `actions`: (peer, proof id).
fn get_nodes(actions: &[Action]) -> Vec<(u64, [u8; 32])> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Send {
                peer,
                msg: OverlayMessage::GetNode(ids),
            } => Some(ids.iter().map(|id| (*peer, *id)).collect::<Vec<_>>()),
            _ => None,
        })
        .flatten()
        .collect()
}

fn verify_ticket(actions: &[Action]) -> Option<u64> {
    actions.iter().find_map(|a| match a {
        Action::Verify { ticket, .. } => Some(*ticket),
        _ => None,
    })
}

fn banned_peer(actions: &[Action], p: u64) -> bool {
    actions
        .iter()
        .any(|a| matches!(a, Action::Disconnect { peer, ban: true } if *peer == p))
}

/// Ticks every 500 ms from `t` until an `AggGetNode` for one of `ids` is sent (at most until
/// `until`); returns the request.
fn tick_until_fetch(
    e: &mut Engine,
    t: &mut u64,
    until: u64,
    ids: &[[u8; 32]],
) -> Option<(u64, [u8; 32])> {
    while *t < until {
        *t += 500;
        e.tick(*t);
        if let Some(x) = get_nodes(&e.drain_actions())
            .into_iter()
            .find(|(_, id)| ids.contains(id))
        {
            return Some(x);
        }
    }
    None
}

/// Two tasks with the same parent (an upper position the engine assembles after its grace
/// time).
fn sibling_tasks(m: &Manifest) -> (Pos, Pos) {
    let (t0, t1) = (m.task(0), m.task(1));
    let (l, i) = t0.as_node().unwrap();
    assert_eq!(m.tree().children(l + 1, i / 2), Some((t0, Some(t1))));
    (t0, t1)
}

/// QA N12: the `HELD` bound of a position was first-come over all peers: a peer that announced
/// four fake ids first made every later holder's announcement, the real proof's included, be
/// dropped (and not flooded on). The bound is now per announcing peer.
#[test]
fn four_fake_held_ids_do_not_crowd_out_another_holders_announcement() {
    let m = manifest(720, 1, 10);
    let mut e = engine_with(&m, cfg(0, 10), &[8, 9]);
    let pos = m.task(0);
    for k in 1..=4u8 {
        e.on_message(7, have_at(&m, pos, HaveFlag::Held, [k; 32], [0; 16]), 1_000);
    }
    let real = proof_at(&m, pos, 1).proof_id();
    e.on_message(8, have_at(&m, pos, HaveFlag::Held, real, [0; 16]), 1_100);
    let forwarded: BTreeSet<[u8; 32]> = e
        .drain_actions()
        .into_iter()
        .filter_map(|a| match a {
            Action::Send {
                peer: 9,
                msg: OverlayMessage::Have { entries, .. },
            } => Some(entries.into_iter().map(|x| x.proof_id)),
            _ => None,
        })
        .flatten()
        .collect();
    assert!(
        forwarded.contains(&real),
        "the holder's announcement was dropped behind four fakes of another peer"
    );
}

/// QA N13: claim ids are public; a fake `HINT` naming a live claim outranked the claimant's own
/// `HELD` proof, so the assembler fetched the fake first.
#[test]
fn a_fake_hint_naming_a_live_claim_does_not_outrank_a_held_proof() {
    let m = manifest(720, 1, 11);
    let mut e = engine_with(&m, cfg(0, 11), &[8, 9]);
    let (t0, t1) = sibling_tasks(&m);
    let c = [0x33; 16];
    let fake = [0xF0; 32];
    let (r0, r1) = (
        proof_at(&m, t0, 1).proof_id(),
        proof_at(&m, t1, 2).proof_id(),
    );
    e.on_message(8, claim_at(&m, t0, c), 1_000);
    e.on_message(7, have_at(&m, t0, HaveFlag::Hint, fake, c), 1_100);
    e.on_message(8, have_at(&m, t0, HaveFlag::Held, r0, c), 1_200);
    e.on_message(9, have_at(&m, t1, HaveFlag::Held, r1, [0; 16]), 1_300);
    e.drain_actions();
    let mut t = 1_300;
    let first = tick_until_fetch(&mut e, &mut t, 90_000, &[fake, r0]);
    assert_eq!(
        first.map(|x| x.1),
        Some(r0),
        "the assembler fetched the fake hint naming the claim first"
    );
}

/// QA N13: a fake `HELD` naming a live claim (announced first) delays the assembly by one failed
/// fetch: once it is not served, the claimant's real proof is fetched at once (before, the fake
/// kept the claimant preference and was retried for three rounds).
#[test]
fn a_fake_held_proof_naming_a_live_claim_costs_one_failed_fetch() {
    let m = manifest(720, 1, 12);
    let mut e = engine_with(&m, cfg(0, 12), &[8, 9]);
    let (t0, t1) = sibling_tasks(&m);
    let c = [0x33; 16];
    let fake = [0xF0; 32];
    let (r0, r1) = (
        proof_at(&m, t0, 1).proof_id(),
        proof_at(&m, t1, 2).proof_id(),
    );
    e.on_message(8, claim_at(&m, t0, c), 1_000);
    e.on_message(7, have_at(&m, t0, HaveFlag::Held, fake, c), 1_100);
    e.on_message(8, have_at(&m, t0, HaveFlag::Held, r0, c), 1_200);
    e.on_message(9, have_at(&m, t1, HaveFlag::Held, r1, [0; 16]), 1_300);
    e.drain_actions();
    let mut t = 1_300;
    let first = tick_until_fetch(&mut e, &mut t, 90_000, &[fake, r0]);
    assert_eq!(first, Some((7, fake)));
    t += 100;
    e.on_message(7, OverlayMessage::NotFound(vec![fake]), t);
    let mut fetched = get_nodes(&e.drain_actions());
    let until = t + 3_000;
    while t < until {
        t += 500;
        e.tick(t);
        fetched.extend(get_nodes(&e.drain_actions()));
    }
    assert!(
        fetched.contains(&(8, r0)),
        "the real proof was not fetched after the fake failed: {fetched:?}"
    );
}

/// QA N14: a verified proof that the store refused (its quota) stayed usable and was fetched and
/// verified again on every tick.
#[test]
fn a_proof_the_store_refuses_is_not_fetched_again() {
    let m = manifest(720, 1, 13);
    let c = EngineConfig {
        store_cap_bytes: 0,
        ..cfg(0, 13)
    };
    let mut e = engine_with(&m, c, &[8, 9]);
    let (t0, t1) = sibling_tasks(&m);
    let p0 = proof_at(&m, t0, 1);
    let r0 = p0.proof_id();
    let r1 = proof_at(&m, t1, 2).proof_id();
    e.on_message(8, have_at(&m, t0, HaveFlag::Held, r0, [0; 16]), 1_000);
    e.on_message(9, have_at(&m, t1, HaveFlag::Held, r1, [0; 16]), 1_000);
    e.drain_actions();
    let mut t = 1_000;
    assert_eq!(
        tick_until_fetch(&mut e, &mut t, 90_000, &[r0]),
        Some((8, r0))
    );
    t += 100;
    e.on_message(8, OverlayMessage::Node(p0), t);
    let ticket = verify_ticket(&e.drain_actions()).expect("verified");
    e.on_verified(ticket, Ok(()), t);
    e.drain_actions();
    let mut again = 0;
    let until = t + 20_000;
    while t < until {
        t += 500;
        e.tick(t);
        again += get_nodes(&e.drain_actions())
            .iter()
            .filter(|(_, id)| *id == r0)
            .count();
    }
    assert_eq!(again, 0, "a proof the store refused was fetched again");
}

/// QA N15: a local verifier failure (here: the verifier no longer holds the epoch's manifest,
/// which the aggregator drops before the engine) was punished as an invalid proof of the sender
/// (100 points) and as fake evidence of its holders (50).
#[test]
fn a_local_verifier_failure_is_not_punished() {
    let m = manifest(720, 1, 14);
    let mut e = engine_with(&m, cfg(0, 14), &[8, 9]);
    let (t0, t1) = sibling_tasks(&m);
    let p0 = proof_at(&m, t0, 1);
    let r0 = p0.proof_id();
    let r1 = proof_at(&m, t1, 2).proof_id();
    e.on_message(8, have_at(&m, t0, HaveFlag::Held, r0, [0; 16]), 1_000);
    e.on_message(9, have_at(&m, t1, HaveFlag::Held, r1, [0; 16]), 1_000);
    e.drain_actions();
    let mut t = 1_000;
    assert_eq!(
        tick_until_fetch(&mut e, &mut t, 90_000, &[r0]),
        Some((8, r0))
    );
    t += 100;
    e.on_message(8, OverlayMessage::Node(p0), t);
    let ticket = verify_ticket(&e.drain_actions()).expect("verified");
    let before = e.ban_score(8, t);
    e.on_verified(
        ticket,
        Err(kd_agg_net::proof::VerifyError::Unavailable(
            "unknown manifest",
        )),
        t,
    );
    assert_eq!(e.ban_score(8, t), before, "a local failure was punished");
    assert!(!banned_peer(&e.drain_actions(), 8));
}

/// QA N16: a garbage proof announced with another participant's (public) claim id voided that
/// claim when it failed to verify.
#[test]
fn a_garbage_proof_naming_anothers_claim_does_not_void_it() {
    let m = manifest(720, 1, 15);
    let mut e = engine_with(&m, cfg(0, 15), &[8, 9]);
    let t0 = m.task(0);
    let c = [0x33; 16];
    e.on_message(8, claim_at(&m, t0, c), 1_000);
    assert_eq!(e.status().epochs[0].live_claims, 1);
    let garbage = proof_at(&m, t0, 0xBB);
    let g = garbage.proof_id();
    e.on_message(7, have_at(&m, t0, HaveFlag::Held, g, c), 1_100);
    e.drain_actions();
    // Peer 9 asks for it: fetched (as a proxy) from the attacker, which serves garbage.
    e.on_message(9, OverlayMessage::GetNode(vec![g]), 2_000);
    assert!(get_nodes(&e.drain_actions()).contains(&(7, g)));
    e.on_message(7, OverlayMessage::Node(garbage), 2_100);
    let ticket = verify_ticket(&e.drain_actions()).expect("verified");
    e.on_verified(
        ticket,
        Err(kd_agg_net::proof::VerifyError::Artifact("garbage".into())),
        2_200,
    );
    assert!(
        banned_peer(&e.drain_actions(), 7),
        "the sender of garbage is banned"
    );
    assert_eq!(
        e.status().epochs[0].live_claims,
        1,
        "the garbage voided the claim it named"
    );
}

// ---------------------------------------------------------------------------------------------
// D144: claims are released with their secret (QA N16 (2))
// ---------------------------------------------------------------------------------------------

/// The releases among `actions`: (peer, secrets).
fn releases(actions: &[Action]) -> Vec<(u64, Vec<[u8; 16]>)> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Send {
                peer,
                msg: OverlayMessage::Release { secrets, .. },
            } => Some((*peer, secrets.clone())),
            _ => None,
        })
        .collect()
}

/// The claims among `actions`, sent to `to`.
fn claims_to(actions: &[Action], to: u64) -> Vec<ClaimEntry> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Send {
                peer,
                msg: OverlayMessage::Claim { entries, .. },
            } if *peer == to => Some(entries.clone()),
            _ => None,
        })
        .flatten()
        .collect()
}

fn release(m: &Manifest, secrets: Vec<[u8; 16]>) -> OverlayMessage {
    OverlayMessage::Release {
        epoch: m.epoch(),
        secrets,
    }
}

/// QA N16 (2): any peer could void any claim with an `AggRelease` naming its (public) id. A
/// release now carries the claim's secret: a wrong secret, or the id itself, removes nothing,
/// is not relayed and costs no points; the claimant's secret, arriving over any path, releases
/// the claim and is relayed.
#[test]
fn a_release_without_the_claim_secret_is_ignored() {
    let m = manifest(720, 1, 16);
    let mut e = engine_with(&m, cfg(0, 16), &[8, 9]);
    let t0 = m.task(0);
    let secret = [0x51; 16];
    let id = claim_id_of(&secret);
    e.on_message(8, claim_at(&m, t0, id), 1_000);
    assert_eq!(e.status().epochs[0].live_claims, 1);
    e.drain_actions();
    let before = e.ban_score(7, 1_100);
    e.on_message(7, release(&m, vec![[0x52; 16], id]), 1_100);
    assert_eq!(
        e.status().epochs[0].live_claims,
        1,
        "a release without the secret voided the claim"
    );
    let acts = e.drain_actions();
    assert!(releases(&acts).is_empty(), "a forged release was relayed");
    assert!(!banned_peer(&acts, 7));
    assert_eq!(e.ban_score(7, 1_100), before);
    // The claimant's release, relayed by peer 9.
    e.on_message(9, release(&m, vec![secret]), 1_200);
    assert_eq!(e.status().epochs[0].live_claims, 0);
    let mut relayed = releases(&e.drain_actions());
    relayed.sort();
    assert_eq!(relayed, vec![(7, vec![secret]), (8, vec![secret])]);
    // Released for good: neither the claim nor its release comes back.
    e.on_message(7, claim_at(&m, t0, id), 1_300);
    e.on_message(7, release(&m, vec![secret]), 1_300);
    assert_eq!(e.status().epochs[0].live_claims, 0);
    assert!(releases(&e.drain_actions()).is_empty());
}

/// D144: an own claim's id is the hash of a secret that only the release reveals.
#[test]
fn an_own_release_reveals_the_secret_of_its_claim() {
    let m = manifest(720, 1, 17);
    let mut e = Engine::new(cfg(0, 17));
    for p in [8, 9] {
        e.peer_connected(p, inbound(), 0);
    }
    e.drain_actions();
    // The engine claims a task as soon as it starts the epoch.
    e.add_epoch(Arc::clone(&m), pd(0), 0);
    let own = claims_to(&e.drain_actions(), 8)
        .into_iter()
        .next()
        .expect("own claim");
    let mut t = 0;
    // A concurrent claim with a smaller id during the settle time: the engine yields.
    let mut smaller = [0u8; 16];
    smaller[15] = 1;
    assert!(smaller < own.claim_id);
    e.on_message(9, claim_at(&m, own.pos, smaller), t + 100);
    let mut out = Vec::new();
    for _ in 0..8 {
        t += 500;
        e.tick(t);
        out.extend(releases(&e.drain_actions()));
    }
    assert!(!out.is_empty(), "the engine did not yield and release");
    for (_, secrets) in &out {
        assert_eq!(secrets.len(), 1);
        assert_ne!(secrets[0], own.claim_id);
        assert_eq!(claim_id_of(&secrets[0]), own.claim_id);
    }
}

/// D144, closed group: the coordinator floods the claim id of an assignment and gives the helper
/// its secret; the helper's release removes the claim at the coordinator.
#[test]
fn a_coordinator_hands_the_claim_secret_to_its_helper() {
    let m = manifest(720, 1, 18);
    let c = EngineConfig {
        mode: Mode::Coordinator,
        closed: true,
        ..cfg(0, 18)
    };
    let mut e = engine_with(&m, c, &[8, 9]);
    e.on_message(
        8,
        OverlayMessage::AssignReq {
            epoch: m.epoch(),
            manifest_id: *m.id(),
            free: 1,
        },
        1_000,
    );
    let acts = e.drain_actions();
    let assigned: Vec<AssignEntry> = acts
        .iter()
        .filter_map(|a| match a {
            Action::Send {
                peer: 8,
                msg: OverlayMessage::Assign { entries, .. },
            } => Some(entries.clone()),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(assigned.len(), 1);
    let a = assigned[0];
    let flooded = claims_to(&acts, 9);
    assert_eq!(flooded, vec![a.claim()]);
    assert_eq!(flooded[0].claim_id, claim_id_of(&a.claim_secret));
    let before = e.status().epochs[0].live_claims;
    // Peer 9 knows the id only: it cannot release the helper's claim.
    e.on_message(9, release(&m, vec![flooded[0].claim_id]), 1_100);
    assert_eq!(e.status().epochs[0].live_claims, before);
    e.on_message(8, release(&m, vec![a.claim_secret]), 1_200);
    assert_eq!(e.status().epochs[0].live_claims, before - 1);
}

/// D144, closed group: a helper releases an assigned task (here: someone else's verified proof
/// of it arrived) with the secret the coordinator gave it.
#[test]
fn a_helper_releases_an_assigned_claim_with_its_secret() {
    let m = manifest(720, 1, 19);
    let mut e = Engine::new(EngineConfig {
        mode: Mode::Follower,
        closed: true,
        ..cfg(1, 19)
    });
    e.add_epoch(Arc::clone(&m), pd(1), 0);
    e.peer_connected(
        1,
        PeerInfo {
            outbound: true,
            coordinator: true,
            ..inbound()
        },
        0,
    );
    for p in [8, 9] {
        e.peer_connected(p, inbound(), 0);
    }
    e.drain_actions();
    let t0 = m.task(0);
    let secret = [0x61; 16];
    e.on_message(
        1,
        OverlayMessage::Assign {
            epoch: m.epoch(),
            manifest_id: *m.id(),
            entries: vec![AssignEntry {
                pos: t0,
                claim_secret: secret,
                lease_s: 1800,
            }],
        },
        1_000,
    );
    assert_eq!(e.status().epochs[0].own_tasks, 1);
    // The coordinator's flood of the claim is our own claim, not someone else's.
    e.on_message(1, claim_at(&m, t0, claim_id_of(&secret)), 1_050);
    assert_eq!(e.status().epochs[0].live_claims, 0);
    e.drain_actions();
    // Another participant's proof of the task, fetched to serve peer 9 and verified.
    let p0 = proof_at(&m, t0, 1);
    let r0 = p0.proof_id();
    e.on_message(8, have_at(&m, t0, HaveFlag::Held, r0, [0; 16]), 1_100);
    e.on_message(9, OverlayMessage::GetNode(vec![r0]), 1_200);
    assert!(get_nodes(&e.drain_actions()).contains(&(8, r0)));
    e.on_message(8, OverlayMessage::Node(p0), 1_300);
    let ticket = verify_ticket(&e.drain_actions()).expect("verified");
    e.on_verified(ticket, Ok(()), 1_400);
    e.tick(1_500);
    let out = releases(&e.drain_actions());
    assert!(!out.is_empty(), "the helper did not release the task");
    assert!(out.iter().all(|(_, s)| s == &vec![secret]), "{out:?}");
}

// ---------------------------------------------------------------------------------------------
// D185: network zones of the overlay
// ---------------------------------------------------------------------------------------------

fn ip(a: u8, port: u16) -> kd_agg_net::PeerAddr {
    kd_agg_net::PeerAddr::Ipv4 {
        ip: std::net::Ipv4Addr::new(8, 8, 8, a),
        port,
    }
}

fn onion(c: char) -> kd_agg_net::PeerAddr {
    let name: String = std::iter::repeat_n(c, 56).collect();
    kd_agg_net::PeerAddr::Anon(kd_agg_net::AnonAddress::new(&format!("{name}.onion:9")).unwrap())
}

/// The `Peers` reply sent to `peer` among `actions`.
fn peers_sent(actions: &[Action], peer: u64) -> Option<Vec<kd_agg_net::PeerAddr>> {
    actions.iter().find_map(|a| match a {
        Action::Send {
            peer: p,
            msg: OverlayMessage::Peers(v),
        } if *p == peer => Some(v.clone()),
        _ => None,
    })
}

/// D185 (as the node's D177): addresses are learned from a connection only within its zone and
/// served to a connection only from its zone's book; the own address of the zone comes first,
/// the clearnet one only over a direct connection. Before, an IP address planted over Tor was
/// served in every clearnet reply (linking the onion service to the IP address).
#[test]
fn addresses_are_learned_and_served_per_zone() {
    let own_ip = ip(200, 1);
    let own_onion = onion('o');
    let mut e = Engine::new(EngineConfig {
        advertise: Some(own_ip.clone()),
        advertise_onion: Some(own_onion.clone()),
        dial_onion: true,
        ..cfg(0, 30)
    });
    // 7: Tor zone (through our onion service); 8: clearnet, direct; 9: clearnet through a Tor
    // exit (an IP address dialled through the proxy).
    let tor = PeerInfo {
        tor: true,
        zone: Zone::Tor,
        ..inbound()
    };
    let exit = PeerInfo {
        outbound: true,
        addr: Some(ip(9, 9)),
        tor: true,
        ..inbound()
    };
    e.peer_connected(7, tor, 0);
    e.peer_connected(8, inbound(), 0);
    e.peer_connected(9, exit, 0);
    e.drain_actions();
    // The Tor peer plants an IP marker (and onion addresses, its own first by convention); the
    // clearnet peer an onion marker (and IP addresses).
    e.on_message(
        7,
        OverlayMessage::Peers(vec![onion('z'), ip(1, 1), onion('a')]),
        10,
    );
    e.on_message(
        8,
        OverlayMessage::Peers(vec![ip(3, 3), onion('b'), ip(2, 2)]),
        10,
    );
    assert_eq!(e.zone_book_len(Zone::Tor), 2);
    assert_eq!(e.zone_book_len(Zone::Clearnet), 2);
    for p in [7, 8, 9] {
        e.on_message(p, OverlayMessage::GetPeers, 20);
    }
    let out = e.drain_actions();
    let set =
        |v: &[kd_agg_net::PeerAddr]| v.iter().cloned().collect::<std::collections::HashSet<_>>();
    let to_tor = peers_sent(&out, 7).unwrap();
    assert_eq!(to_tor[0], own_onion);
    assert_eq!(set(&to_tor[1..]), set(&[onion('z'), onion('a')]));
    let to_clear = peers_sent(&out, 8).unwrap();
    assert_eq!(to_clear[0], own_ip);
    assert_eq!(set(&to_clear[1..]), set(&[ip(3, 3), ip(2, 2)]));
    // Through a Tor exit: the clearnet zone's book, without our own clearnet address.
    let to_exit = peers_sent(&out, 9).unwrap();
    assert_eq!(set(&to_exit), set(&[ip(3, 3), ip(2, 2)]));
    // Both books are dialled (onion addresses with a proxy); a peer's own address (the first
    // of its reply) is not, since we are connected to it.
    let dial = e.dial_candidates(16, &[]);
    assert_eq!(set(&dial), set(&[ip(2, 2), onion('a')]), "{dial:?}");
}

// ---------------------------------------------------------------------------------------------
// D186: announcement stamps (QA N12, hashcash option (c))
// ---------------------------------------------------------------------------------------------

/// A stamp of `e` that is not valid at [`STAMP_TEST_WORK`].
fn invalid_stamp(m: &Manifest, e: &HaveEntry) -> u64 {
    (0u64..)
        .find(|s| {
            !kd_agg_net::engine::have_stamp_valid(
                m,
                &HaveEntry {
                    stamp: *s,
                    ..e.clone()
                },
                STAMP_TEST_WORK,
            )
        })
        .unwrap()
}

fn have_msg(m: &Manifest, e: HaveEntry) -> OverlayMessage {
    OverlayMessage::Have {
        epoch: m.epoch(),
        manifest_id: *m.id(),
        entries: vec![e],
    }
}

/// The proof ids of `AggHave`s sent to `peer` among `actions`.
fn haves_to(actions: &[Action], peer: u64) -> Vec<[u8; 32]> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Send {
                peer: p,
                msg: OverlayMessage::Have { entries, .. },
            } if *p == peer => Some(entries.iter().map(|x| x.proof_id).collect::<Vec<_>>()),
            _ => None,
        })
        .flatten()
        .collect()
}

/// D186: an announcement without the work of its stamp is refused before it is recorded or
/// relayed, and its sender banned (an honest relay forwards only entries it checked); the same
/// announcement with its stamp is recorded and flooded on. Before D186 (QA N12), fake `HINT`s
/// were free and filled every participant's hint slots.
#[test]
fn an_announcement_without_its_stamp_is_refused_and_not_relayed() {
    let m = manifest(720, 1, 31);
    let mut e = engine_with(&m, cfg(0, 31), &[8]);
    let t0 = m.task(0);
    let OverlayMessage::Have { entries, .. } = have_at(&m, t0, HaveFlag::Hint, [0x31; 32], [0; 16])
    else {
        unreachable!()
    };
    let good = entries[0].clone();
    let bad = HaveEntry {
        stamp: invalid_stamp(&m, &good),
        ..good.clone()
    };
    e.on_message(7, have_msg(&m, bad), 1_000);
    let out = e.drain_actions();
    assert!(banned_peer(&out, 7), "a fake without work was accepted");
    assert!(
        haves_to(&out, 8).is_empty(),
        "a fake without work was relayed"
    );
    assert_eq!(e.status().penalty_reasons.len(), 1);
    // The stamped announcement from an honest peer: recorded and relayed.
    e.on_message(8, have_msg(&m, good.clone()), 1_100);
    e.peer_connected(9, inbound(), 1_100);
    e.drain_actions();
    e.on_message(
        8,
        have_msg(
            &m,
            HaveEntry {
                proof_id: [0x32; 32],
                ..good.clone()
            },
        ),
        1_200,
    );
    let out = e.drain_actions();
    // A stamp is bound to its proof id: the copy with another id is refused.
    assert!(
        banned_peer(&out, 8),
        "a stamp was reused for another proof id"
    );
    let mut e = engine_with(&m, cfg(0, 31), &[8]);
    e.on_message(7, have_msg(&m, good.clone()), 1_000);
    assert_eq!(haves_to(&e.drain_actions(), 8), vec![good.proof_id]);
}

/// D186: the stamp binds the epoch, the manifest, the position, the relation, the proof id and
/// the payees, and its price follows the position's credited units (capped): a stamp is not
/// valid for any other announcement, and a stamp of the cheap upper positions is not valid at
/// a task's price.
#[test]
fn a_stamp_is_bound_to_its_announcement_and_priced_by_its_position() {
    let m = manifest(720, 1, 32);
    let t0 = m.task(0);
    let OverlayMessage::Have { entries, .. } = have_at(&m, t0, HaveFlag::Held, [0x41; 32], [0; 16])
    else {
        unreachable!()
    };
    let good = entries[0].clone();
    let valid = |e: &HaveEntry| kd_agg_net::engine::have_stamp_valid(&m, e, STAMP_TEST_WORK);
    assert!(valid(&good));
    // Flag, hops and the claim named are relay fields, not bound.
    assert!(valid(&HaveEntry {
        flag: HaveFlag::Hint,
        hops: 0,
        claim_id: [9; 16],
        ..good.clone()
    }));
    let (level, index) = t0.as_node().unwrap();
    let other_payees = Payees::from_vec(vec![pd(6)]).unwrap();
    let variants = [
        HaveEntry {
            index: index + 1,
            ..good.clone()
        },
        HaveEntry {
            proof_id: [0x42; 32],
            ..good.clone()
        },
        HaveEntry {
            payees: other_payees,
            ..good.clone()
        },
        HaveEntry {
            rel: if level == 1 { 1 } else { 0 },
            ..good.clone()
        },
    ];
    // At the test price (≈ 16 · units hashes) one variant in a few hundred is valid by chance;
    // all four together essentially never.
    assert!(variants.iter().filter(|v| valid(v)).count() <= 1);
    let other = manifest(720, 1, 33);
    assert!(
        !kd_agg_net::engine::have_stamp_valid(&other, &good, STAMP_TEST_WORK) || {
            // Another manifest of the same shape: the stamp hashes its id and epoch.
            m.id() == other.id()
        }
    );
    // Price: units of a task (its subtree) vs an upper position (`U_INNER`), capped.
    let task_units = kd_agg_net::payee::position_units(m.tree(), m.task_level(), t0);
    assert!(task_units > u64::from(kd_agg_net::consts::U_INNER));
    use kd_agg_net::stamp::{STAMP_MAX_UNITS, STAMP_WORK_PER_UNIT, work};
    assert_eq!(work(task_units, 16), 16 * task_units);
    assert_eq!(
        work(10 * STAMP_MAX_UNITS, STAMP_WORK_PER_UNIT),
        STAMP_MAX_UNITS * STAMP_WORK_PER_UNIT
    );
    // A stamp found at a fraction of the price is (almost always) refused at the full price.
    let cheap = (0u64..)
        .find(|s| {
            let e = HaveEntry {
                stamp: *s,
                ..good.clone()
            };
            kd_agg_net::engine::have_stamp_valid(&m, &e, 1)
                && !kd_agg_net::engine::have_stamp_valid(&m, &e, STAMP_TEST_WORK)
        })
        .unwrap();
    let e = HaveEntry {
        stamp: cheap,
        ..good
    };
    assert!(!valid(&e));
}

/// D186, replay: a proof id is flooded at most once per epoch. A stamped fake whose
/// announcement was forgotten (its only announcer disconnected) and is replayed through a new
/// connection is not flooded a second time, so re-flooding needs fresh stamps.
#[test]
fn a_replayed_stamped_announcement_is_not_flooded_again() {
    let m = manifest(720, 1, 34);
    let mut e = engine_with(&m, cfg(0, 34), &[8]);
    let msg = have_at(&m, m.task(0), HaveFlag::Hint, [0x51; 32], [0; 16]);
    e.on_message(7, msg.clone(), 1_000);
    assert_eq!(haves_to(&e.drain_actions(), 8), vec![[0x51; 32]]);
    // The announcer leaves: its unverified hint is forgotten (06 §6.10.5).
    e.peer_disconnected(7, 2_000);
    e.peer_connected(10, inbound(), 2_000);
    e.drain_actions();
    e.on_message(10, msg, 3_000);
    let out = e.drain_actions();
    assert!(
        haves_to(&out, 8).is_empty(),
        "the replayed id was flooded again"
    );
    assert!(!banned_peer(&out, 10));
}

// ---------------------------------------------------------------------------------------------
// D185 as amended: own work is originated in the home zone only (as Monero's tx-proxy)
// ---------------------------------------------------------------------------------------------

struct NoChain;

impl kd_agg_net::proof::ChainSource for NoChain {
    fn prev_chain(&self, _epoch: u64) -> Option<kd_agg_net::proof::PrevChain> {
        None
    }

    fn has_chain(&self, _epoch: u64) -> bool {
        false
    }
}

/// Runs `e`'s proving jobs with the mock prover until `until`, collecting the messages sent to
/// each peer.
fn run_own_work(
    e: &mut Engine,
    from: u64,
    until: u64,
    sent: &mut BTreeMap<u64, Vec<OverlayMessage>>,
) {
    let prover = kd_agg_net::proof::MockProver::new([5; 32]);
    let mut t = from;
    while t <= until {
        e.tick(t);
        loop {
            let actions = e.drain_actions();
            if actions.is_empty() {
                break;
            }
            for a in actions {
                match a {
                    Action::Send { peer, msg } => sent.entry(peer).or_default().push(msg),
                    Action::Prove {
                        job,
                        manifest,
                        spec,
                        stamp_work_per_unit,
                    } => {
                        let r = kd_agg_net::engine::execute_job(
                            &prover,
                            &NoChain,
                            &manifest,
                            &spec,
                            stamp_work_per_unit,
                            1,
                        );
                        e.on_job_done(job, r, t);
                    }
                    _ => {}
                }
            }
        }
        t += 500;
    }
}

fn is_work(m: &OverlayMessage) -> bool {
    matches!(
        m,
        OverlayMessage::Claim { .. } | OverlayMessage::Have { .. } | OverlayMessage::Release { .. }
    )
}

/// D185 as amended (owner decision 2026-11-16, as Monero's tx-proxy): an observer connected to
/// both identities of a participant whose home zone is Tor sees the participant's own work —
/// claims, announcements, releases, proofs — only over Tor: nothing of it on its clearnet
/// connection (not when the participant does it, not when the observer starts the epoch, not
/// when asked for an own proof, not when the observer sends it back), while other participants'
/// work is still relayed into the clearnet zone. Before, own work went to every peer.
#[test]
fn own_work_is_originated_in_the_home_zone_only() {
    let m = manifest(720, 1, 40);
    let mut e = Engine::new(EngineConfig {
        home_zone: Zone::Tor,
        ..cfg(0, 40)
    });
    e.add_epoch(Arc::clone(&m), pd(0), 0);
    // 7: the observer over Tor; 8: the observer over clearnet; 9: another clearnet peer.
    let tor = PeerInfo {
        tor: true,
        zone: Zone::Tor,
        ..inbound()
    };
    e.peer_connected(7, tor, 0);
    e.peer_connected(8, inbound(), 0);
    e.peer_connected(9, inbound(), 0);
    let st = OverlayMessage::Status(vec![kd_agg_net::codec::StatusEntry {
        epoch: m.epoch(),
        manifest_id: *m.id(),
        packing_version: 1,
        n_leaves: m.tree().leaves(),
    }]);
    let mut sent = BTreeMap::new();
    e.on_message(7, st.clone(), 0);
    run_own_work(&mut e, 0, 120_000, &mut sent);
    let to_tor = sent.remove(&7).unwrap_or_default();
    let own_claims: BTreeSet<[u8; 16]> = to_tor
        .iter()
        .filter_map(|m| match m {
            OverlayMessage::Claim { entries, .. } => {
                Some(entries.iter().map(|c| c.claim_id).collect::<Vec<_>>())
            }
            _ => None,
        })
        .flatten()
        .collect();
    let own_haves: Vec<HaveEntry> = to_tor
        .iter()
        .filter_map(|m| match m {
            OverlayMessage::Have { entries, .. } => Some(entries.clone()),
            _ => None,
        })
        .flatten()
        .collect();
    assert!(!own_claims.is_empty(), "no own claim over Tor");
    assert!(!own_haves.is_empty(), "no own announcement over Tor");
    for p in [8, 9] {
        let clear = sent.remove(&p).unwrap_or_default();
        assert!(
            !clear.iter().any(is_work),
            "own work sent over clearnet: {:?}",
            clear.iter().find(|m| is_work(m))
        );
    }
    // The observer starts the epoch over clearnet: no own held proof or claim is synced.
    e.on_message(8, st, 130_000);
    let out = e.drain_actions();
    assert!(
        !out.iter()
            .any(|a| matches!(a, Action::Send { msg, .. } if is_work(msg))),
        "own work synced over clearnet"
    );
    // An own proof is served over Tor, not over clearnet.
    let own = own_haves[0].proof_id;
    e.on_message(8, OverlayMessage::GetNode(vec![own]), 131_000);
    e.on_message(7, OverlayMessage::GetNode(vec![own]), 131_000);
    let out = e.drain_actions();
    assert!(out.iter().any(|a| matches!(
        a,
        Action::Send { peer: 8, msg: OverlayMessage::NotFound(ids) } if ids == &vec![own]
    )));
    assert!(
        !out.iter()
            .any(|a| matches!(a, Action::Upload { peer: 8, .. })),
        "own proof served over clearnet"
    );
    assert!(
        out.iter()
            .any(|a| matches!(a, Action::Upload { peer: 7, .. }))
    );
    // Own work sent back over clearnet is not passed on in the clearnet zone.
    let echo_claim = OverlayMessage::Claim {
        epoch: m.epoch(),
        manifest_id: *m.id(),
        hops: 3,
        entries: vec![ClaimEntry {
            pos: m.task(0),
            claim_id: *own_claims.iter().next().unwrap(),
            lease_s: 1800,
        }],
    };
    let echo_have = OverlayMessage::Have {
        epoch: m.epoch(),
        manifest_id: *m.id(),
        entries: vec![HaveEntry {
            flag: HaveFlag::Hint,
            hops: 3,
            ..own_haves[0].clone()
        }],
    };
    e.on_message(8, echo_claim, 132_000);
    e.on_message(8, echo_have, 132_000);
    let out = e.drain_actions();
    assert!(
        !out.iter()
            .any(|a| matches!(a, Action::Send { peer: 9, msg } if is_work(msg))),
        "own work re-originated over clearnet"
    );
    // Another participant's announcement arriving over Tor is still relayed into clearnet.
    e.on_message(
        7,
        have_at(&m, m.task(1), HaveFlag::Held, [0x77; 32], [0; 16]),
        133_000,
    );
    let out = e.drain_actions();
    assert!(
        out.iter().any(|a| matches!(
            a,
            Action::Send {
                peer: 8,
                msg: OverlayMessage::Have { .. }
            }
        )),
        "others' work is not relayed between the zones"
    );
}
