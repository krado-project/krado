//! A builder of realistic devnet chains with real V1 transaction proofs (tests only).
//!
//! Coinbase outputs pay known keys (the builder holds `sk`, `d` and every note's `rho`, `rcm`);
//! once mature (`COINBASE_MATURITY`) they are spent by real 2→2 and 8→2 transactions with real
//! Merkle paths of the chain's note tree against the transaction's anchor, at every fee tier,
//! with first-contact outputs (real X-Wing ciphertexts). Transaction outputs go to known keys and are spent again later. Coinbases vary in size
//! (0 … > 70 outputs) and `extra_nonce` length (0 … 64); epochs are claimed with `k_h = 1 … 4`
//! and positional payee groups (one output per payee position of `n(E)`, D83). Epoch proofs are mocks (accepted by
//! [`FixtureVerifier`]); transaction proofs are verified for real.
//!
//! Everything is deterministic in the scenario's seed.

use std::collections::{BTreeMap, HashMap};

use kd_circuit::{StarkProver, StarkVerifier};
use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::econ::{HeaderEcon, block_weight};
use kd_consensus::params::Params;
use kd_consensus::payee;
use kd_consensus::sigma::StateVector;
use kd_consensus::state::{
    ChainState, ConsensusCrypto, EPOCH_SYSTEM_ID, ProofVerifier, TX_SYSTEM_ID, genesis_block,
};
use kd_core::crypto::{digest_bytes, wide_bytes};
use kd_core::ids;
use kd_core::keys::{owner_key, payment_destination};
use kd_core::note::{coinbase_rcm, coinbase_rho, note_commitment, nullifier, output_rho};
use kd_core::payee::payee_count;
use kd_core::statement::{ChainStatement, TxStatement};
use kd_core::tree::{DEPTH, auth_path, empty_roots, root_from_path};
use kd_core::types::{
    BlockBody, Coinbase, CoinbaseOutput, EpochProof, Header, KEM_CT_BYTES, Output, Proof, Shape,
    Tx, WideDigest, Witness,
};
use kd_core::witness::{OutputNote, SpendInput, TxWitnessData};
use kd_crypto::kem;
use kd_crypto::poseidon::{self, DS_AK, DS_NK, DigestFe, Fe, WideFe};
use kd_epoch::native::{ChainTracker, Record};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

/// The consensus hashing.
pub const C: PoseidonCrypto = PoseidonCrypto;
/// The PoW hash every block is given (below any devnet target).
pub const POW: [u8; 32] = [0; 32];

/// Verifies transaction proofs for real and accepts every epoch proof with `system_id = 2`
/// (mock chain proofs).
#[derive(Debug, Default)]
pub struct FixtureVerifier {
    stark: StarkVerifier,
}

impl ProofVerifier for FixtureVerifier {
    fn verify_tx(&self, s: &TxStatement, proof: &Proof) -> bool {
        self.stark.verify(s, proof).is_ok()
    }
    fn verify_epoch(&self, _s: &ChainStatement, proof: &Proof) -> bool {
        proof.system_id == EPOCH_SYSTEM_ID
    }
}

/// Devnet parameters with a fixed genesis time (the epoch length may be overridden).
pub fn devnet(epoch_len: u64) -> Params {
    Params {
        genesis_time: 1_800_000_000,
        epoch_len,
        ..Params::devnet()
    }
}

/// One transaction to build.
#[derive(Clone, Debug)]
pub struct TxPlan {
    /// Shape.
    pub shape: Shape,
    /// Fee tier.
    pub tier: u8,
    /// First-contact outputs.
    pub fc: [bool; 2],
    /// Anchor `a = h − 1 − back` (`back < ANCHOR_WINDOW`).
    pub back: u64,
    /// Real (non-dummy) inputs (`1 ≤ n ≤ shape.inputs()`).
    pub n_real: usize,
    /// Spend notes created by transactions when available.
    pub tx_notes: bool,
}

/// One block to build.
#[derive(Clone, Debug, Default)]
pub struct BlockPlan {
    /// Transactions.
    pub txs: Vec<TxPlan>,
    /// Number of claimed epochs `k_h` (each with `P(n(E))` payee outputs).
    pub claims: usize,
    /// Number of miner outputs (the miner cap is split evenly among them).
    pub miner_outputs: usize,
    /// `|extra_nonce|`.
    pub extra_nonce: usize,
}

/// A chain script: one plan per height `1 ..= blocks.len()`.
#[derive(Clone, Debug)]
pub struct Scenario {
    /// Parameters.
    pub params: Params,
    /// Seed.
    pub seed: u64,
    /// Plans of heights 1, 2, ….
    pub blocks: Vec<BlockPlan>,
}

fn shuffle<T>(r: &mut StdRng, v: &mut [T]) {
    for i in (1..v.len()).rev() {
        let j = r.random_range(0..=i);
        v.swap(i, j);
    }
}

impl Scenario {
    /// The standard scenario on devnet parameters (`EPOCH_LEN = 20`, `Z = 5 000 000`), 215 blocks (epochs
    /// 0 … 9 complete): claims `k_h = 1, 2, 3, 4` at heights 23, 63, 123, 203; coinbases with
    /// 0, 1, 2, 3, 71, 75 and 140 outputs; every `extra_nonce` length class; `extra` + 20
    /// transactions: every kind (shape × first-contact bits), each twice, at every tier class,
    /// anchors at the tip, inside the epoch, before the epoch and `ANCHOR_WINDOW` back, spends of
    /// transaction outputs, 8→2 with 1 … 8 real inputs.
    pub fn standard(seed: u64, extra: usize) -> Self {
        // `Z` raised from 4 000 000 so that the `k_h = 4` block fits `weight ≤ 2 · M_S`: four
        // claims weigh 4 · EPOCH_PROOF_WEIGHT = 8 400 000 units since D126.
        let params = Params {
            full_reward_zone: 5_000_000,
            ..devnet(20)
        };
        let n = 215u64;
        let mut r = StdRng::seed_from_u64(seed ^ 0x5ce7_a210);
        let mut blocks: Vec<BlockPlan> = (1..=n)
            .map(|_| BlockPlan {
                miner_outputs: match r.random_range(0..10) {
                    0 => 2,
                    1 => 3,
                    _ => 1,
                },
                extra_nonce: r.random_range(0..=64),
                ..BlockPlan::default()
            })
            .collect();
        let at = |h: u64| usize::try_from(h - 1).expect("height");
        for (h, m) in [
            (2, 75),
            (4, 3),
            (6, 2),
            (8, 0),
            (45, 0),
            (100, 71),
            (130, 140),
        ] {
            blocks[at(h)].miner_outputs = m;
        }
        blocks[at(1)].extra_nonce = 0;
        blocks[at(2)].extra_nonce = 64;
        blocks[at(23)].claims = 1;
        blocks[at(63)].claims = 2;
        blocks[at(63)].miner_outputs = 0;
        blocks[at(123)].claims = 3;
        blocks[at(123)].miner_outputs = 1;
        blocks[at(203)].claims = 4;
        blocks[at(203)].miner_outputs = 1;

        // Transactions: the 8 kinds twice each, tiers spread over them, plus spends of tx
        // outputs.
        let mut kinds: Vec<(Shape, [bool; 2])> = Vec::new();
        for shape in [Shape::TwoToTwo, Shape::EightToTwo] {
            for fc in [[false, false], [true, false], [false, true], [true, true]] {
                for _ in 0..2 {
                    kinds.push((shape, fc));
                }
            }
        }
        shuffle(&mut r, &mut kinds);
        let mut plans: Vec<TxPlan> = kinds
            .iter()
            .enumerate()
            .map(|(i, &(shape, fc))| TxPlan {
                shape,
                tier: u8::try_from(i % 4).expect("tier"),
                fc,
                back: 0,
                n_real: match shape {
                    Shape::TwoToTwo => 1 + (i % 2),
                    Shape::EightToTwo => 1 + (i % 8),
                },
                tx_notes: false,
            })
            .collect();
        // Ensure the 8→2 extremes 1 and 8 real inputs.
        let eights: Vec<usize> = (0..plans.len())
            .filter(|&i| plans[i].shape == Shape::EightToTwo)
            .collect();
        plans[eights[0]].n_real = 1;
        plans[eights[1]].n_real = 8;
        for i in 0..4 + extra {
            plans.push(TxPlan {
                shape: if i % 3 == 2 {
                    Shape::EightToTwo
                } else {
                    Shape::TwoToTwo
                },
                tier: u8::try_from(i % 4).expect("tier"),
                fc: [i % 2 == 1, false],
                back: 0,
                n_real: 2,
                tx_notes: true,
            });
        }
        // Heights: the 16 kind transactions in 64 … 160 (two per block sometimes), the spends of tx
        // outputs after them; a few with the deepest anchors after 161.
        let mut heights: Vec<u64> = Vec::new();
        for i in 0..16u64 {
            heights.push(64 + 6 * i + r.random_range(0..3));
        }
        heights[3] = heights[2]; // two transactions in one block
        heights[9] = heights[8];
        heights[10] = heights[8]; // three
        for i in 0..4 + extra as u64 {
            heights.push(165 + (i * 47) % 49);
        }
        for (plan, &h) in plans.iter_mut().zip(&heights) {
            let first = h / params.epoch_len * params.epoch_len;
            plan.back = match r.random_range(0..4) {
                0 => 0,
                1 => r.random_range(0..(h - first).max(1)), // inside the epoch (or its start)
                2 => (h - first) + r.random_range(0..10),   // before the epoch
                _ => r.random_range(0..15),
            }
            .min(h - 64); // anchors at 63 or later: blocks 1 … 3 have matured
        }
        // Deepest anchors (a = h − ANCHOR_WINDOW) for the last transactions.
        let k = plans.len();
        for p in &mut plans[k - 2..] {
            p.back = params.anchor_window - 1;
            p.tx_notes = false;
        }
        let mut order: Vec<usize> = (0..plans.len()).collect();
        order.sort_by_key(|&i| heights[i]);
        for i in order {
            blocks[at(heights[i])].txs.push(plans[i].clone());
        }
        Self {
            params,
            seed,
            blocks,
        }
    }
}

/// A key with its note-spending secrets.
#[derive(Clone, Debug)]
struct Key {
    sk: DigestFe,
    d: [Fe; 4],
    nk: DigestFe,
    pd: WideFe,
}

#[derive(Clone, Debug)]
struct Note {
    key: usize,
    v: u64,
    rho: DigestFe,
    rcm: DigestFe,
    cm: WideDigest,
    pos: Option<u64>,
    /// Height of the block that inserted it into the note tree.
    inserted: Option<u64>,
    spent: bool,
    from_tx: bool,
}

/// One block of the chain.
#[derive(Clone, Debug)]
pub struct Block {
    /// Header.
    pub header: Header,
    /// Permanent body with epoch proofs.
    pub body: BlockBody,
    /// Witnesses.
    pub witnesses: Vec<Witness>,
}

/// A built chain.
#[derive(Debug)]
pub struct Chain {
    /// Parameters.
    pub params: Params,
    /// Genesis header.
    pub genesis: Header,
    /// Genesis body.
    pub genesis_body: BlockBody,
    /// Blocks `1 ..= tip`.
    pub blocks: Vec<Block>,
    /// `σ_h` for every height `0 ..= tip`.
    pub sigmas: Vec<StateVector>,
    /// The tracker that followed the chain (keeps every epoch).
    pub tracker: ChainTracker,
    /// The verifier.
    pub verifier: FixtureVerifier,
    /// `(state, records 0 ..= h)` at the epoch boundaries `h = last(E)`.
    pub snapshots: BTreeMap<u64, (ChainState, Vec<Record>)>,
    /// Inputs that spend notes created by transactions.
    pub tx_note_spends: usize,
}

impl Chain {
    /// The block at height `h ≥ 1`.
    pub fn block(&self, h: u64) -> &Block {
        &self.blocks[usize::try_from(h - 1).expect("height")]
    }

    /// The header at height `h`.
    pub fn header(&self, h: u64) -> &Header {
        if h == 0 {
            &self.genesis
        } else {
            &self.block(h).header
        }
    }

    /// `σ_h`.
    pub fn sigma(&self, h: u64) -> StateVector {
        self.sigmas[usize::try_from(h).expect("height")]
    }

    /// The tip height.
    pub fn tip(&self) -> u64 {
        self.blocks.len() as u64
    }
}

/// Builds a [`Chain`] from a [`Scenario`].
#[derive(Debug)]
pub struct Builder {
    params: Params,
    r: StdRng,
    prover: StarkProver,
    keys: Vec<Key>,
    key_of_pd: HashMap<WideDigest, usize>,
    notes: Vec<Note>,
    /// Notes not yet in the tree, by commitment.
    unplaced: HashMap<WideDigest, usize>,
    leaves: Vec<WideDigest>,
    kem_pk: kem::XWingPublicKey,
    empty: [WideDigest; DEPTH + 1],
    time: u64,
    chain: Chain,
}

fn fe(r: &mut StdRng) -> Fe {
    Fe::reduce_u64(r.random::<u64>())
}

fn rand_digest(r: &mut StdRng) -> DigestFe {
    core::array::from_fn(|_| fe(r))
}

fn rand_wide(r: &mut StdRng) -> WideFe {
    core::array::from_fn(|_| fe(r))
}

fn div_bytes(d: &[Fe; 4]) -> [u8; 16] {
    poseidon::elements_to_bytes(d).try_into().expect("16 bytes")
}

impl Builder {
    /// A builder at genesis.
    pub fn new(params: Params, seed: u64) -> Self {
        let mut r = StdRng::seed_from_u64(seed);
        let (gh, gb) = genesis_block(&params, &C, [0x42; 32]);
        let state = ChainState::from_genesis(params.clone(), &C, &gh, &gb).expect("genesis");
        let mut tracker = ChainTracker::from_genesis(state, &gh).expect("tracker");
        tracker.set_retain(u64::MAX);
        let keys: Vec<Key> = (0..12)
            .map(|_| {
                let sk = rand_digest(&mut r);
                let d = core::array::from_fn(|_| fe(&mut r));
                let ak = poseidon::sponge_digest(DS_AK, &sk).expect("ak");
                let nk = poseidon::sponge_digest(DS_NK, &sk).expect("nk");
                let ok = owner_key(&ak, &nk).expect("ok");
                let pd = payment_destination(&ok, &d).expect("pd");
                Key { sk, d, nk, pd }
            })
            .collect();
        let key_of_pd = keys
            .iter()
            .enumerate()
            .map(|(i, k)| (wide_bytes(&k.pd), i))
            .collect();
        let mut seed32 = [0u8; 32];
        r.fill(&mut seed32);
        let (_, kem_pk) = kem::keypair_from_seed(seed32).expect("kem");
        let sigma0 = tracker.state().sigma();
        Self {
            time: params.genesis_time.unsigned_abs(),
            prover: StarkProver::new().insecure_seeded(seed),
            keys,
            key_of_pd,
            notes: Vec::new(),
            unplaced: HashMap::new(),
            leaves: Vec::new(),
            kem_pk,
            empty: empty_roots(&C),
            r,
            chain: Chain {
                params: params.clone(),
                genesis: gh,
                genesis_body: gb,
                blocks: Vec::new(),
                sigmas: vec![sigma0],
                tracker,
                verifier: FixtureVerifier::default(),
                snapshots: BTreeMap::new(),
                tx_note_spends: 0,
            },
            params,
        }
    }

    /// Build the whole scenario.
    pub fn build(s: &Scenario) -> Chain {
        let mut b = Self::new(s.params.clone(), s.seed);
        for plan in &s.blocks {
            b.step(plan);
        }
        b.chain
    }

    fn state(&self) -> &ChainState {
        self.chain.tracker.state()
    }

    /// Build, validate and apply one block.
    pub fn step(&mut self, plan: &BlockPlan) {
        let h = self.state().tip().height + 1;
        let mut txs = Vec::new();
        let mut out_notes = Vec::new();
        for (i, tp) in plan.txs.iter().enumerate() {
            let (tx, w, notes) = self.build_tx(h, tp, i);
            txs.push((tx, w));
            out_notes.extend(notes);
        }
        let eps = self.epoch_proofs(plan.claims);
        let miner: Vec<WideDigest> = (0..plan.miner_outputs)
            .map(|_| {
                let k = self.r.random_range(0..self.keys.len());
                wide_bytes(&self.keys[k].pd)
            })
            .collect();
        let mut extra = vec![0u8; plan.extra_nonce];
        self.r.fill(&mut extra[..]);
        self.time += 120;
        let (header, body, witnesses) = assemble(self.state(), &txs, eps, &miner, extra, self.time);
        let matured = self.state().coinbase_queue().maturing(h).to_vec();
        self.chain
            .tracker
            .apply(&C, &self.chain.verifier, &header, &body, &witnesses, &POW)
            .unwrap_or_else(|e| panic!("block {h} invalid: {e}"));

        // Mirror the note tree and place the known notes.
        for n in out_notes {
            self.unplaced.insert(n.cm, self.notes.len());
            self.notes.push(n);
        }
        let before = self.leaves.len();
        self.leaves.extend(matured);
        for tx in &body.txs {
            self.leaves.extend(tx.outputs.iter().map(|o| o.cm));
        }
        assert_eq!(self.leaves.len() as u64, self.state().note_count());
        for (pos, cm) in self.leaves.iter().enumerate().skip(before) {
            if let Some(i) = self.unplaced.remove(cm) {
                self.notes[i].pos = Some(pos as u64);
                self.notes[i].inserted = Some(h);
            }
        }
        // Coinbase notes of known keys (inserted COINBASE_MATURITY blocks later).
        for (k, o) in body.coinbase.outputs.iter().enumerate() {
            if let Some(&key) = self.key_of_pd.get(&o.pd) {
                let k = u32::try_from(k).expect("index");
                let cm = C.coinbase_cm(&o.pd, o.value, h, k);
                self.unplaced.insert(cm, self.notes.len());
                self.notes.push(Note {
                    key,
                    v: o.value,
                    rho: coinbase_rho(h, k).expect("rho"),
                    rcm: coinbase_rcm(h, k).expect("rcm"),
                    cm,
                    pos: None,
                    inserted: None,
                    spent: false,
                    from_tx: false,
                });
            }
        }
        let sigma = self.state().sigma();
        assert_eq!(sigma.root(&C, h), header.state_root);
        self.chain.sigmas.push(sigma);
        self.chain.blocks.push(Block {
            header,
            body,
            witnesses,
        });
        if (h + 1).is_multiple_of(self.params.epoch_len) {
            let recs = (0..=h)
                .map(|x| self.chain.tracker.record(x).expect("record").clone())
                .collect();
            self.chain.snapshots.insert(h, (self.state().clone(), recs));
        }
    }

    /// The next `k` epoch proofs (mock proofs) with positional payee lists of `P(n(E))`
    /// entries: known keys (repeating) and random destinations.
    fn epoch_proofs(&mut self, k: usize) -> Vec<EpochProof> {
        let mut eps = Vec::new();
        let base = self.state().epochs_proven();
        for i in 0..k {
            let epoch = base + i as u64;
            let n_leaves = self.state().leaf_count(epoch).expect("complete epoch");
            let payees: Vec<WideDigest> = (0..payee_count(n_leaves))
                .map(|j| {
                    if j % 2 == 0 {
                        wide_bytes(&self.keys[(j / 2 + i) % 3].pd)
                    } else {
                        wide_bytes(&rand_wide(&mut self.r))
                    }
                })
                .collect();
            let mut ep = EpochProof {
                epoch,
                n_leaves,
                payees,
                proof: Proof {
                    system_id: EPOCH_SYSTEM_ID,
                    bytes: vec![],
                },
            };
            let cs = self
                .state()
                .chain_statement_for(&C, &ep)
                .expect("claimable epoch");
            ep.proof.bytes = cs.encode();
            eps.push(ep);
        }
        eps
    }

    /// Pick the real inputs: unspent notes in the tree at the anchor, enough for the fee.
    fn pick_inputs(&mut self, a: u64, tp: &TxPlan, fee: u64) -> Vec<usize> {
        let mut cands: Vec<usize> = (0..self.notes.len())
            .filter(|&i| {
                let n = &self.notes[i];
                !n.spent && n.inserted.is_some_and(|x| x <= a)
            })
            .collect();
        if tp.tx_notes && cands.iter().any(|&i| self.notes[i].from_tx) {
            cands.sort_by_key(|&i| !self.notes[i].from_tx);
            let n_tx = cands.iter().filter(|&&i| self.notes[i].from_tx).count();
            shuffle(&mut self.r, &mut cands[..n_tx]);
            shuffle(&mut self.r, &mut cands[n_tx..]);
        } else {
            shuffle(&mut self.r, &mut cands);
        }
        assert!(
            cands.len() >= tp.n_real,
            "not enough notes at anchor {a} for {tp:?}"
        );
        let mut pick: Vec<usize> = cands[..tp.n_real].to_vec();
        let total = |p: &[usize], notes: &[Note]| -> u128 {
            p.iter().map(|&i| u128::from(notes[i].v)).sum()
        };
        if total(&pick, &self.notes) < u128::from(fee) {
            // Replace the first input by the largest candidate.
            let best = *cands
                .iter()
                .filter(|&&i| !pick[1..].contains(&i))
                .max_by_key(|&&i| self.notes[i].v)
                .expect("candidate");
            pick[0] = best;
            // Q128 fees (D351) can exceed the largest note: add the largest further candidates
            // while the shape has input slots left.
            while total(&pick, &self.notes) < u128::from(fee) && pick.len() < tp.shape.inputs() {
                let Some(&next) = cands
                    .iter()
                    .filter(|&&i| !pick.contains(&i))
                    .max_by_key(|&&i| self.notes[i].v)
                else {
                    break;
                };
                pick.push(next);
            }
            assert!(
                total(&pick, &self.notes) >= u128::from(fee),
                "inputs below the fee at anchor {a} for {tp:?}"
            );
        }
        pick
    }

    #[allow(clippy::too_many_lines)]
    fn build_tx(&mut self, h: u64, tp: &TxPlan, index: usize) -> (Tx, Witness, Vec<Note>) {
        let a = h - 1 - tp.back;
        let ct = |r: &mut StdRng, pk: &kem::XWingPublicKey| {
            let mut rnd = [0u8; kem::ENCAPS_RANDOMNESS_LEN];
            r.fill(&mut rnd);
            let (ct, _) = pk.encapsulate_derand(&rnd).expect("encapsulate");
            let b: [u8; KEM_CT_BYTES] = *ct.as_bytes();
            Box::new(b)
        };
        let mut outputs: Vec<Output> = Vec::new();
        for j in 0..2 {
            let mut tag = [0u8; 8];
            let mut enc_v = [0u8; 8];
            self.r.fill(&mut tag);
            self.r.fill(&mut enc_v);
            outputs.push(Output {
                cm: [0; kd_core::field::WIDE_BYTES],
                tag,
                enc_v,
                kem_ct: tp.fc[j].then(|| ct(&mut self.r, &self.kem_pk)),
            });
        }
        let n_in = tp.shape.inputs();
        let mut tx = Tx {
            shape: tp.shape,
            fee_tier: tp.tier,
            anchor: u8::try_from(a % 256).expect("anchor"),
            nullifiers: vec![[0; 36]; n_in],
            outputs: [outputs[0].clone(), outputs[1].clone()],
        };
        assert_eq!(self.state().resolve_anchor(h, tx.anchor), Some(a));
        let fee = self.state().tx_statement(h, &tx).expect("statement").0.fee;

        let picked = self.pick_inputs(a, tp, fee);
        let sigma_a = self.chain.sigma(a);
        let count_a = usize::try_from(sigma_a.note_count).expect("count");
        let mut inputs = Vec::with_capacity(n_in);
        let mut nfs: Vec<DigestFe> = Vec::with_capacity(n_in);
        let mut total: u64 = 0;
        for &i in &picked {
            let n = self.notes[i].clone();
            let key = &self.keys[n.key];
            let pos = n.pos.expect("placed");
            let path = auth_path(&C, &self.leaves[..count_a], pos).expect("path");
            assert_eq!(root_from_path(&C, &n.cm, pos, &path), sigma_a.note_root);
            nfs.push(nullifier(&key.nk, &n.rho).expect("nf"));
            inputs.push(SpendInput {
                sk: digest_bytes(&key.sk),
                d: div_bytes(&key.d),
                value: n.v,
                rho: digest_bytes(&n.rho),
                rcm: digest_bytes(&n.rcm),
                path,
                position: pos,
                dummy: false,
            });
            total = total.checked_add(n.v).expect("value");
            self.notes[i].spent = true;
            self.chain.tx_note_spends += usize::from(n.from_tx);
        }
        while inputs.len() < n_in {
            let sk = rand_digest(&mut self.r);
            let d: [Fe; 4] = core::array::from_fn(|_| fe(&mut self.r));
            let rho = rand_digest(&mut self.r);
            let rcm = rand_digest(&mut self.r);
            let nk = poseidon::sponge_digest(DS_NK, &sk).expect("nk");
            nfs.push(nullifier(&nk, &rho).expect("nf"));
            inputs.push(SpendInput {
                sk: digest_bytes(&sk),
                d: div_bytes(&d),
                value: 0,
                rho: digest_bytes(&rho),
                rcm: digest_bytes(&rcm),
                path: vec![[0u8; kd_core::field::WIDE_BYTES]; DEPTH],
                position: 0,
                dummy: true,
            });
        }
        let rest = total - fee;
        let v0 = rest / self.r.random_range(2..6);
        let values = [v0, rest - v0];
        let mut out_notes = Vec::new();
        let mut wouts = Vec::new();
        for (j, &v) in values.iter().enumerate() {
            let key = self.r.random_range(0..self.keys.len());
            let pd = self.keys[key].pd;
            let rcm = rand_digest(&mut self.r);
            let rho = output_rho(&nfs[0], u32::try_from(j).expect("j")).expect("rho");
            let cm = wide_bytes(&note_commitment(&pd, v, &rho, &rcm).expect("cm"));
            tx.outputs[j].cm = cm;
            wouts.push(OutputNote {
                pd: wide_bytes(&pd),
                value: v,
                rcm: digest_bytes(&rcm),
            });
            out_notes.push(Note {
                key,
                v,
                rho,
                rcm,
                cm,
                pos: None,
                inserted: None,
                spent: false,
                from_tx: true,
            });
        }
        tx.nullifiers = nfs.iter().map(digest_bytes).collect();
        let (st, _) = self.state().tx_statement(h, &tx).expect("statement");
        assert_eq!(st.fee, fee);
        let witness = TxWitnessData {
            inputs,
            outputs: [wouts[0].clone(), wouts[1].clone()],
        };
        let bytes = self
            .prover
            .prove_bytes(&st, &witness)
            .unwrap_or_else(|e| panic!("proof of tx {index} at {h}: {e}"));
        let w = Witness {
            proofs: vec![Proof {
                system_id: TX_SYSTEM_ID,
                bytes,
            }],
        };
        (tx, w, out_notes)
    }
}

/// `ChainState::assemble_block` with the miner cap split evenly among `miner` outputs (none if
/// `miner` is empty: the miner burns its cap).
pub fn assemble(
    st: &ChainState,
    txs: &[(Tx, Witness)],
    eps: Vec<EpochProof>,
    miner: &[WideDigest],
    extra_nonce: Vec<u8>,
    timestamp: u64,
) -> (Header, BlockBody, Vec<Witness>) {
    let p = st.params();
    let h = st.tip().height + 1;
    let k = eps.len() as u64;
    let epochs_proven = st.econ().epochs_proven() + k;
    let mut fees: u128 = 0;
    let mut nominal_sum: u64 = 0;
    for (tx, _) in txs {
        let (s, nominal) = st.tx_statement(h, tx).expect("statement");
        fees += u128::from(s.fee);
        nominal_sum += nominal;
    }
    let body_txs: Vec<Tx> = txs.iter().map(|(t, _)| t.clone()).collect();
    let witnesses: Vec<Witness> = txs.iter().map(|(_, w)| w.clone()).collect();
    let mut header = Header {
        height: h,
        timestamp: timestamp.max(st.min_next_timestamp()),
        prev_id: st.tip().id,
        tx_root: [0; 48],
        witness_root: [0; 48],
        state_root: [0; kd_core::field::PROOF_DIGEST_BYTES],
        epoch_root: [0; 48],
        weight: 0,
        fees,
        generated: 0,
        epochs_proven,
        nonce: 0,
    };
    let mut cb = Coinbase {
        height: h,
        outputs: Vec::new(),
        claims: eps.iter().map(|e| e.n_leaves).collect(),
        extra_nonce,
    };
    let fill = |w: u64, header: &mut Header, cb: &mut Coinbase| {
        let e = st
            .econ()
            .economics(p, w, fees, epochs_proven)
            .expect("economics");
        cb.outputs = coinbase_outputs(p, &e, &eps, miner);
        header.weight = w;
        header.generated = generated_after(&e, cb);
    };
    let mut w = 0u64;
    let mut done = false;
    for _ in 0..16 {
        fill(w, &mut header, &mut cb);
        let next = block_weight(
            p,
            header.encode().len(),
            cb.encode().len(),
            cb.payee_section_len(),
            nominal_sum,
            k,
        )
        .expect("weight");
        if next == w {
            done = true;
            break;
        }
        w = next;
    }
    assert!(done, "weight fixed point at height {h}");
    fill(w, &mut header, &mut cb);

    // σ_h: the transition of 05 §5.3 on copies of the trees.
    let mut f = st.frontier().clone();
    for cm in st.coinbase_queue().maturing(h) {
        f.append(&C, *cm).expect("append");
    }
    let nft = st.nullifier_tree();
    let mut d = nft.begin();
    for tx in &body_txs {
        for v in &tx.nullifiers {
            nft.insert(&mut d, v).expect("nullifier");
        }
        for o in &tx.outputs {
            f.append(&C, o.cm).expect("append");
        }
    }
    let nf_root = nft.finish(&C, &mut d);
    let cb_cms: Vec<WideDigest> = cb
        .outputs
        .iter()
        .enumerate()
        .map(|(i, o)| C.coinbase_cm(&o.pd, o.value, h, u32::try_from(i).expect("index")))
        .collect();
    let sigma = StateVector {
        note_root: f.root(&C, &empty_roots(&C)),
        note_count: f.size(),
        nf_root,
        nf_count: d.count(),
        cbq_root: st.coinbase_queue().preview(&C, h, &cb_cms),
    };
    header.state_root = sigma.root(&C, h);
    let body = BlockBody {
        coinbase: cb,
        txs: body_txs,
        epoch_proofs: eps,
    };
    header.tx_root = ids::tx_root(&body);
    header.witness_root = ids::witness_root(&body, &witnesses);
    header.epoch_root = ids::epoch_root(&body);
    (header, body, witnesses)
}

fn coinbase_outputs(
    p: &Params,
    e: &HeaderEcon,
    eps: &[EpochProof],
    miner: &[WideDigest],
) -> Vec<CoinbaseOutput> {
    let mut out = Vec::new();
    for (claim, ep) in e.claims.iter().zip(eps) {
        let values = payee::split(claim.payout, ep.n_leaves).expect("split");
        assert_eq!(values.len(), ep.payees.len());
        for (pd, v) in ep.payees.iter().zip(values) {
            out.push(CoinbaseOutput { pd: *pd, value: v });
        }
    }
    if !miner.is_empty() {
        let cap = u64::try_from(e.miner_cap).expect("miner cap");
        let n = miner.len() as u64;
        for (i, pd) in miner.iter().enumerate() {
            let mut v = cap / n;
            if i + 1 == miner.len() {
                v += cap % n;
            }
            assert!(v >= p.min_coinbase_output, "miner output below minimum");
            out.push(CoinbaseOutput { pd: *pd, value: v });
        }
    }
    out
}

/// `G(h + 1) = G(h) + Σ v − fees + agg − claimed`.
fn generated_after(e: &HeaderEcon, cb: &Coinbase) -> u128 {
    let total: u128 = cb.outputs.iter().map(|o| u128::from(o.value)).sum();
    let claimed = u128::try_from(e.claimed).expect("claimed");
    (e.g + total + e.agg)
        .checked_sub(e.fees + claimed)
        .expect("supply")
}
