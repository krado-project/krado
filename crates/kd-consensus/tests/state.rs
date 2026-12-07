//! Chain-state tests with mock (non-cryptographic) tree hashing and proof verification.
//! The protocol sponge `S12` is the real one (the default of `ConsensusCrypto`).

use kd_consensus::packing::{BlockUnits, leaf_count};
use kd_consensus::params::{COINBASE_MATURITY, Params};
use kd_consensus::payee::{payee_count, split, units};
use kd_consensus::state::{
    BlockError, BlockInput, BlockUndo, ChainState, ConsensusCrypto, EPOCH_SYSTEM_ID, ProofVerifier,
    TX_SYSTEM_ID, genesis_block,
};
use kd_core::ids;
use kd_core::statement::{ChainStatement, TxStatement};
use kd_core::tree::Compress;
use kd_core::types::{
    BlockBody, EpochProof, Header, Output, Proof, ProofDigest, Shape, Tx, WideDigest, Witness,
};
use kd_crypto::kdf::{Sha3Label, sha3_labeled_parts};

/// Mock hashing: SHA3, reduced to canonical elements. Not cryptographic for the protocol.
struct Mock;

fn wide(parts: &[&[u8]]) -> WideDigest {
    let a = sha3_labeled_parts(Sha3Label::Node, parts);
    let b = sha3_labeled_parts(Sha3Label::Leaf, &[&a]);
    let mut out = [0u8; 52];
    out[..48].copy_from_slice(&a);
    out[48..].copy_from_slice(&b[..4]);
    for c in out.chunks_exact_mut(4) {
        c[3] &= 0x3f;
    }
    out
}

fn proof_digest(parts: &[&[u8]]) -> ProofDigest {
    let a = sha3_labeled_parts(Sha3Label::Leaf, parts);
    let b = sha3_labeled_parts(Sha3Label::Node, &[&a]);
    let mut out: ProofDigest = [0u8; 52];
    out[..48].copy_from_slice(&a);
    out[48..].copy_from_slice(&b[..4]);
    for c in out.chunks_exact_mut(4) {
        c[3] &= 0x3f;
    }
    out
}

impl Compress for Mock {
    fn h2(&self, l: &WideDigest, r: &WideDigest) -> WideDigest {
        wide(&[l, r])
    }
}

impl ConsensusCrypto for Mock {
    fn coinbase_cm(&self, pd: &WideDigest, value: u64, height: u64, index: u32) -> WideDigest {
        wide(&[
            b"cb",
            pd,
            &value.to_le_bytes(),
            &height.to_le_bytes(),
            &index.to_le_bytes(),
        ])
    }
    fn statement_hash(&self, s: &TxStatement) -> ProofDigest {
        let e: Vec<u8> = s
            .to_elements()
            .iter()
            .flat_map(|x| x.to_le_bytes())
            .collect();
        proof_digest(&[b"stmt", &e])
    }
}

/// Mock verifier: a proof is valid iff its bytes equal the statement hash (transactions) or
/// the encoded chain statement (epoch proofs): models binding.
struct MockVerifier;

impl ProofVerifier for MockVerifier {
    fn verify_tx(&self, s: &TxStatement, proof: &Proof) -> bool {
        proof.bytes == Mock.statement_hash(s).to_vec()
    }
    fn verify_epoch(&self, s: &ChainStatement, proof: &Proof) -> bool {
        proof.bytes == s.encode()
    }
}

const MINER: WideDigest = [7; 52];

type Block = (Header, BlockBody, Vec<Witness>);

struct Chain {
    state: ChainState,
    undo: Vec<BlockUndo>,
    headers: Vec<Header>,
    time: u64,
}

fn pd(x: u8) -> WideDigest {
    let mut d = [0u8; 52];
    d[48] = x; // element 12
    d[0] = 1;
    d
}

impl Chain {
    fn with(params: Params) -> Self {
        let (h, b) = genesis_block(&params, &Mock, [9; 32]);
        let time = h.timestamp;
        Self {
            state: ChainState::from_genesis(params, &Mock, &h, &b).expect("params"),
            undo: vec![],
            headers: vec![h.clone()],
            time,
        }
    }

    fn new() -> Self {
        Self::with(Params {
            genesis_time: 1_800_000_000,
            ..Params::devnet()
        })
    }

    fn witness(&self, tx: &Tx) -> Witness {
        let h = self.state.tip().height + 1;
        let (st, _) = self.state.tx_statement(h, tx).expect("statement");
        Witness {
            proofs: vec![Proof {
                system_id: TX_SYSTEM_ID,
                bytes: Mock.statement_hash(&st).to_vec(),
            }],
        }
    }

    /// A valid block with the given transactions (proved by the mock) and epoch proofs.
    fn block(&self, txs: Vec<Tx>, eps: Vec<EpochProof>) -> Block {
        let pairs: Vec<(Tx, Witness)> = txs
            .into_iter()
            .map(|t| {
                let w = self.witness(&t);
                (t, w)
            })
            .collect();
        self.state
            .assemble_block(&Mock, &pairs, eps, MINER, vec![], self.time + 120)
            .expect("assemble")
    }

    fn apply(&mut self, (h, b, w): &Block) -> Result<(), BlockError> {
        let undo = self.state.apply_block(
            &Mock,
            &MockVerifier,
            BlockInput {
                header: h,
                body: b,
                witnesses: w,
                pow_hash: &[0; 32],
            },
        )?;
        self.undo.push(undo);
        self.headers.push(h.clone());
        self.time = h.timestamp;
        Ok(())
    }

    fn pop(&mut self) {
        let u = self.undo.pop().expect("undo");
        self.headers.pop();
        self.state.undo_block(&Mock, u);
    }

    fn mine(&mut self, n: usize) {
        for _ in 0..n {
            let blk = self.block(vec![], vec![]);
            self.apply(&blk).expect("valid empty block");
        }
    }

    fn mine_to(&mut self, h: u64) {
        while self.state.tip().height < h {
            self.mine(1);
        }
    }

    fn tx(&self, nfs: [u8; 2], tier: u8) -> Tx {
        let out = Output {
            cm: wide(&[&nfs]),
            tag: [1; 8],
            enc_v: [2; 8],
            kem_ct: None,
        };
        let mut out2 = out.clone();
        out2.cm = wide(&[&nfs, b"2"]);
        Tx {
            shape: Shape::TwoToTwo,
            fee_tier: tier,
            anchor: u8::try_from(self.state.tip().height % 256).expect("u8"),
            nullifiers: vec![[nfs[0]; 36], [nfs[1]; 36]],
            outputs: [out, out2],
        }
    }

    fn tx8(&self, first: u8) -> Tx {
        let mut t = self.tx([first, first + 1], 0);
        t.shape = Shape::EightToTwo;
        t.nullifiers = (first..first + 8).map(|i| [i; 36]).collect();
        t
    }

    /// An epoch proof accepted by the mock verifier for `epoch` (with the chain's `n(E)`)
    /// whose payee position `p` has the destination `pick(p)`.
    fn epoch_proof(&self, epoch: u64, pick: impl Fn(usize) -> WideDigest) -> EpochProof {
        let n_leaves = self.state.leaf_count(epoch).expect("epoch complete");
        let mut e = EpochProof {
            epoch,
            n_leaves,
            payees: (0..payee_count(n_leaves)).map(pick).collect(),
            proof: Proof {
                system_id: EPOCH_SYSTEM_ID,
                bytes: vec![],
            },
        };
        let st = self
            .state
            .chain_statement_for(&Mock, &e)
            .expect("statement");
        e.proof.bytes = st.encode();
        e
    }
}

/// Recompute the SHA3 roots after tampering with a body.
fn reseal(mut blk: Block) -> Block {
    blk.0.tx_root = ids::tx_root(&blk.1);
    blk.0.witness_root = ids::witness_root(&blk.1, &blk.2);
    blk.0.epoch_root = ids::epoch_root(&blk.1);
    blk
}

/// A distinct destination per payee position.
fn distinct(p: usize) -> WideDigest {
    pd(u8::try_from(p + 1).expect("P(n) <= 128"))
}

#[test]
fn empty_chain_grows_and_header_fields_follow_the_economics() {
    let mut c = Chain::new();
    let mut g = 0u128;
    for _ in 0..30 {
        let e = c
            .state
            .econ()
            .economics(c.state.params(), 0, 0, 0)
            .expect("economics");
        let blk = c.block(vec![], vec![]);
        // Full claim: G grows by base' (05 §5.7); the miner output is miner_cap.
        assert_eq!(blk.0.generated, g + e.base_pen);
        assert_eq!(blk.0.fees, 0);
        assert_eq!(blk.0.epochs_proven, 0);
        g = blk.0.generated;
        c.apply(&blk).expect("valid");
    }
    assert_eq!(c.state.tip().height, 30);
    assert_eq!(c.state.generated(), g);
    assert!(g > 0);
}

#[test]
fn coinbase_matures_after_coinbase_maturity_blocks() {
    let mut c = Chain::new();
    c.mine(usize::try_from(COINBASE_MATURITY).expect("usize"));
    assert_eq!(c.state.note_count(), 0); // block 1's coinbase not yet inserted
    c.mine(1);
    assert_eq!(c.state.note_count(), 1); // inserted at height 61
    assert_eq!(c.state.sigma().note_count, 1);
}

#[test]
fn spend_double_spend_duplicate_and_zero_nullifier() {
    let mut c = Chain::new();
    c.mine(3);
    let tx = c.tx([1, 2], 0);
    let blk = c.block(vec![tx], vec![]);
    c.apply(&blk).expect("spend");
    assert!(c.state.is_spent(&[1; 36]));
    assert_eq!(c.state.sigma().nf_count, 3);
    for (nfs, reason) in [
        ([1, 3], "nullifier already spent"),
        ([4, 4], "duplicate nullifier in block"),
        ([0, 5], "zero nullifier"),
    ] {
        let t = c.tx(nfs, 0);
        let pairs = vec![(t.clone(), c.witness(&t))];
        let r = c
            .state
            .assemble_block(&Mock, &pairs, vec![], MINER, vec![], c.time + 120);
        assert_eq!(r.err(), Some(BlockError::Tx { index: 0, reason }));
    }
    // Two transactions of one block with the same nullifier.
    let a = c.tx([8, 9], 0);
    let b = c.tx([10, 9], 0);
    let pairs = vec![(a.clone(), c.witness(&a)), (b.clone(), c.witness(&b))];
    let r = c
        .state
        .assemble_block(&Mock, &pairs, vec![], MINER, vec![], c.time + 120);
    assert_eq!(
        r.err(),
        Some(BlockError::Tx {
            index: 1,
            reason: "duplicate nullifier in block"
        })
    );
    // A block built elsewhere with a spent nullifier is rejected by apply.
    let (h, mut body, mut w) = c.block(vec![c.tx([20, 21], 0)], vec![]);
    body.txs[0].nullifiers[0] = [1; 36];
    w[0] = c.witness(&body.txs[0]);
    let blk = reseal((h, body, w));
    assert_eq!(
        c.apply(&blk),
        Err(BlockError::Tx {
            index: 0,
            reason: "nullifier already spent"
        })
    );
}

/// docs/design/pq128.md §5.1: consensus sees only nullifiers. Two spends of ONE note (`rho`)
/// under two keys `nk ≠ nk'` (as an `ok` / `pd` collision would allow, `kd-circuit`
/// `tests::okpd`) carry `nf = H(nk ‖ rho) ≠ nf' = H(nk' ‖ rho)`; with proofs accepted (mock
/// verifier) both transactions are applied, in one block or in two.
#[test]
fn two_nullifiers_of_one_note_are_both_accepted() {
    use kd_crypto::poseidon::{Fe, digest_to_bytes};
    let digest = |s: u32| -> [Fe; 9] {
        core::array::from_fn(|k| Fe::reduce_u32(s + u32::try_from(k).expect("k")))
    };
    let rho = digest(1_000);
    let (nk, nk2) = (digest(2_000), digest(3_000));
    let nf = digest_to_bytes(&kd_core::note::nullifier(&nk, &rho).expect("nf"));
    let nf2 = digest_to_bytes(&kd_core::note::nullifier(&nk2, &rho).expect("nf"));
    assert_ne!(nf, nf2);
    let spend = |c: &Chain, nf: [u8; 36], other: u8| {
        let mut t = c.tx([other, other + 1], 0);
        t.nullifiers[0] = nf;
        t
    };
    // Two blocks.
    let mut c = Chain::new();
    c.mine(3);
    let blk = c.block(vec![spend(&c, nf, 40)], vec![]);
    c.apply(&blk).expect("first spend");
    let blk = c.block(vec![spend(&c, nf2, 50)], vec![]);
    c.apply(&blk).expect("second spend of the same note");
    assert!(c.state.is_spent(&nf) && c.state.is_spent(&nf2));
    // One block.
    let mut c = Chain::new();
    c.mine(3);
    let blk = c.block(vec![spend(&c, nf, 40), spend(&c, nf2, 50)], vec![]);
    c.apply(&blk).expect("both spends in one block");
    // The same nullifier twice is caught (the honest double spend).
    let pairs: Vec<(Tx, Witness)> = [spend(&c, nf, 60)]
        .into_iter()
        .map(|t| {
            let w = c.witness(&t);
            (t, w)
        })
        .collect();
    let r = c
        .state
        .assemble_block(&Mock, &pairs, vec![], MINER, vec![], c.time + 120);
    assert_eq!(
        r.err(),
        Some(BlockError::Tx {
            index: 0,
            reason: "nullifier already spent"
        })
    );
}

#[test]
fn bad_proof_bad_roots_and_state_root() {
    let mut c = Chain::new();
    c.mine(2);
    let (h, b, mut w) = c.block(vec![c.tx([5, 6], 1)], vec![]);
    w[0].proofs[0].bytes[0] ^= 1;
    let mut h2 = h.clone();
    h2.witness_root = ids::witness_root(&b, &w);
    assert_eq!(
        c.apply(&(h2, b.clone(), w.clone())),
        Err(BlockError::Tx {
            index: 0,
            reason: "invalid proof"
        })
    );
    // Witness not matching the committed root.
    assert_eq!(
        c.apply(&(h.clone(), b.clone(), w)),
        Err(BlockError::Root("witness_root"))
    );
    let (mut h, b, w) = c.block(vec![], vec![]);
    h.state_root[0] ^= 1;
    assert_eq!(c.apply(&(h, b, w)), Err(BlockError::Body("state_root")));
    let (mut h, b, w) = c.block(vec![], vec![]);
    h.tx_root[0] ^= 1;
    assert_eq!(c.apply(&(h, b, w)), Err(BlockError::Root("tx_root")));
    // A transaction output differing from the one the state root was computed for.
    let (h, mut b, w) = c.block(vec![c.tx([7, 8], 0)], vec![]);
    b.txs[0].outputs[1].cm = wide(&[b"other"]);
    let mut w2 = w;
    w2[0] = c.witness(&b.txs[0]);
    assert_eq!(
        c.apply(&reseal((h, b, w2))),
        Err(BlockError::Body("state_root"))
    );
}

#[test]
fn fee_tier_changes_implied_fee() {
    let c = Chain::new();
    let (s0, _) = c.state.tx_statement(1, &c.tx([1, 2], 0)).expect("s0");
    let (s3, _) = c.state.tx_statement(1, &c.tx([1, 2], 3)).expect("s3");
    assert_eq!(s3.fee, s0.fee * 1000);
}

#[test]
fn anchor_window_enforced() {
    let mut c = Chain::new();
    c.mine(150);
    let mut tx = c.tx([1, 2], 0);
    tx.anchor = u8::try_from((c.state.tip().height - 105) % 256).expect("u8");
    assert_eq!(
        c.state.tx_statement(151, &tx).map(|_| ()),
        Err("anchor out of window")
    );
    tx.anchor = u8::try_from((c.state.tip().height - 99) % 256).expect("u8");
    assert!(c.state.tx_statement(151, &tx).is_ok());
    // The anchor root is the note root of σ_a.
    let (s, _) = c.state.tx_statement(151, &tx).expect("ok");
    assert_eq!(
        Some(s.root),
        c.state.note_root_at(c.state.tip().height - 99)
    );
}

#[test]
fn header_rules() {
    let mut c = Chain::new();
    c.mine(12); // past slow start (10)
    let (m_l, m_s) = c.state.medians();
    assert_eq!((m_l, m_s), (4_000_000, 4_000_000));
    // Rule 2: weight > 2·M_S (checked before anything else of the economics).
    let (mut h, b, w) = c.block(vec![], vec![]);
    h.weight = 2 * m_s + 1;
    assert_eq!(
        c.apply(&(h, b, w)),
        Err(BlockError::Weight {
            weight: 2 * m_s + 1,
            max: 2 * m_s
        })
    );
    // Rule 4: fees above G(h) (D82).
    let (mut h, b, w) = c.block(vec![], vec![]);
    h.fees = c.state.generated() + 1;
    assert_eq!(
        c.apply(&(h, b, w)),
        Err(BlockError::Econ("fees above G(h)"))
    );
    // Rule 4: a coinbase total above the cap / below the payouts.
    let (mut h, b, w) = c.block(vec![], vec![]);
    h.generated += 1;
    assert_eq!(
        c.apply(&(h, b, w)),
        Err(BlockError::Econ(
            "coinbase total above the payouts plus miner_cap"
        ))
    );
    let (mut h, b, w) = c.block(vec![], vec![]);
    h.generated = 0;
    assert_eq!(
        c.apply(&(h, b, w)),
        Err(BlockError::Econ("coinbase total below the payouts"))
    );
    // Rule 3: an epoch claimed too early, and a decreasing count is impossible for a u64
    // that starts at 0, so only the depth and the per-block maximum are testable here.
    let (mut h, b, w) = c.block(vec![], vec![]);
    h.epochs_proven = 1;
    assert_eq!(
        c.apply(&(h, b, w)),
        Err(BlockError::Econ("epoch claimed before EPOCH_MIN_DEPTH"))
    );
    let (mut h, b, w) = c.block(vec![], vec![]);
    h.epochs_proven = 5;
    assert_eq!(
        c.apply(&(h, b, w)),
        Err(BlockError::Econ("too many claims"))
    );
    // Rule 5: W' < 0.
    let (mut h, b, w) = c.block(vec![], vec![]);
    h.weight = 100;
    assert_eq!(c.apply(&(h, b, w)), Err(BlockError::Econ("W' negative")));
    // Body rule 6: weight and fees must match the body.
    let (mut h, b, w) = c.block(vec![], vec![]);
    h.weight += 1;
    assert_eq!(c.apply(&(h, b, w)), Err(BlockError::Body("weight")));
    let blk = c.block(vec![c.tx([1, 2], 0)], vec![]);
    let (mut h, b, w) = blk.clone();
    // fees + 4 raises agg by 1 and miner_cap and cb_total by 3: the header rules still hold.
    h.fees += 4;
    assert_eq!(c.apply(&(h, b, w)), Err(BlockError::Body("fees")));
    c.apply(&blk).expect("the untampered block is valid");
}

#[test]
fn slow_start_weight_cap() {
    let mut c = Chain::new();
    let p = c.state.params().clone();
    c.mine(2);
    let (mut h, b, w) = c.block(vec![], vec![]);
    h.weight = p.full_reward_zone + 1;
    assert!(matches!(
        c.apply(&(h, b, w)),
        Err(BlockError::Weight { max, .. }) if max == p.full_reward_zone
    ));
}

#[test]
fn coinbase_rules() {
    let mut c = Chain::new();
    c.mine(20);
    // Claiming one atomic unit more than cb_total.
    let (h, mut b, w) = c.block(vec![], vec![]);
    b.coinbase.outputs[0].value += 1;
    assert_eq!(
        c.apply(&reseal((h, b, w))),
        Err(BlockError::Coinbase("total differs from cb_total(h)"))
    );
    // A miner output below MIN_COINBASE_OUTPUT (split off 1 atomic unit, same total).
    let (mut h, mut b, w) = c.block(vec![], vec![]);
    b.coinbase.outputs[0].value -= 1;
    b.coinbase.outputs.push(kd_core::types::CoinbaseOutput {
        pd: MINER,
        value: 1,
    });
    // One more output of 52 + 1 bytes.
    h.weight += 16 * 53;
    let blk = reseal((h, b, w));
    assert_eq!(
        c.apply(&blk),
        Err(BlockError::Coinbase("miner output below minimum"))
    );
    // A claims section without claims.
    let (h, mut b, w) = c.block(vec![], vec![]);
    b.coinbase.claims = vec![1];
    assert_eq!(
        c.apply(&reseal((h, b, w))),
        Err(BlockError::Coinbase("n_claims differs from k_h"))
    );
    let (h, mut b, w) = c.block(vec![], vec![]);
    b.coinbase.height += 1;
    assert_eq!(
        c.apply(&reseal((h, b, w))),
        Err(BlockError::Coinbase("height"))
    );
}

/// Apply `blk`, undo it, and require the full state to be bit-identical.
fn assert_exact_undo(c: &mut Chain, blk: &Block) {
    let before = c.state.clone();
    let t = c.time;
    c.apply(blk).expect("apply");
    c.pop();
    assert_eq!(c.state, before);
    c.time = t;
}

#[test]
fn epoch_claim_pays_the_payees_by_units() {
    let mut c = Chain::new();
    let p = c.state.params().clone();
    c.mine(2);
    let blk = c.block(vec![c.tx([1, 2], 0)], vec![]);
    c.apply(&blk).expect("tx in epoch 0");
    // Epoch 0 = heights 0 … 19; claimable from 19 + 3 = 22.
    c.mine_to(p.epoch_len - 1 + p.epoch_min_depth - 2);
    // n(0) by packing v1: blocks 1 … 19 with one coinbase output each and one 2→2
    // transaction in block 3: units B B B T2 B × 17 → BL (3 units), L2 (T2 B B), BL (15).
    let blocks: Vec<BlockUnits> = (1..p.epoch_len)
        .map(|h| BlockUnits {
            n_matured: 0,
            shapes: if h == 3 {
                vec![Shape::TwoToTwo]
            } else {
                vec![]
            },
            n_out: 1,
        })
        .collect();
    assert_eq!(leaf_count(&blocks), 3);
    assert_eq!(c.state.leaf_count(0), Some(3));
    assert_eq!(c.state.leaf_count(1), None);
    let ep = c.epoch_proof(0, distinct);
    assert_eq!(ep.payees.len(), payee_count(3));
    // One block too early.
    let pairs: Vec<(Tx, Witness)> = vec![];
    assert_eq!(
        c.state
            .assemble_block(&Mock, &pairs, vec![ep.clone()], MINER, vec![], c.time + 120)
            .err(),
        Some(BlockError::Econ("epoch claimed before EPOCH_MIN_DEPTH"))
    );
    c.mine(1);
    let agg0 = c.state.agg(0);
    assert!(agg0 > 0);
    let blk = c.block(vec![], vec![ep.clone()]);
    let e = c
        .state
        .econ()
        .derive(c.state.params(), &Mock, &blk.0, &ids::block_id(&blk.0))
        .expect("derive");
    assert_eq!(e.claims.len(), 1);
    let payout = e.claims[0].payout;
    assert_eq!(
        u128::from(payout) + u128::try_from(e.claims[0].incl).expect("u128"),
        agg0
    );
    // One payee output per position, in positional order, with the split by units.
    let shares = split(payout, 3).expect("split");
    // Three tasks, two upper positions, the root with the chain step (D145): no chain position.
    assert_eq!(units(3), vec![2, 2, 2, 5, 5, 10]);
    assert_eq!(shares.iter().sum::<u64>(), payout);
    assert_eq!(blk.1.coinbase.claims, vec![3]);
    for (j, v) in shares.iter().enumerate() {
        assert_eq!(blk.1.coinbase.outputs[j].pd, distinct(j));
        assert_eq!(blk.1.coinbase.outputs[j].value, *v);
    }
    assert_eq!(blk.1.coinbase.outputs.len(), payee_count(3) + 1);
    assert_eq!(blk.0.epochs_proven, 1);
    assert_exact_undo(&mut c, &blk);

    // Tampered payee section.
    let mut bad = blk.clone();
    bad.1.coinbase.outputs[0].value -= 1;
    bad.1.coinbase.outputs[1].value += 1;
    assert_eq!(
        c.apply(&reseal(bad)),
        Err(BlockError::Coinbase(
            "payee output value differs from its share"
        ))
    );
    let mut bad = blk.clone();
    bad.1.coinbase.outputs[1].pd = pd(100);
    assert_eq!(
        c.apply(&reseal(bad)),
        Err(BlockError::Coinbase(
            "payee output pd differs from the positional list"
        ))
    );
    // Two positions swapped: the values follow the units, so this is caught as well.
    let mut bad = blk.clone();
    bad.1.coinbase.outputs.swap(0, 5);
    assert!(c.apply(&reseal(bad)).is_err());
    // The former chain position (D145): a coinbase that pays the old split, with a separate
    // `U_CHAIN` output after the root's `U_INNER`, is invalid, whatever its last output.
    let old = kd_consensus::econ::split_payout(payout, &[2, 2, 2, 5, 5, 5, 5]).expect("split");
    assert_ne!(old[5], shares[5]);
    for chain_pd in [distinct(5), pd(101)] {
        let mut bad = blk.clone();
        let miner = bad.1.coinbase.outputs[payee_count(3)].clone();
        bad.1.coinbase.outputs = old
            .iter()
            .enumerate()
            .map(|(j, &value)| kd_core::types::CoinbaseOutput {
                pd: if j < 6 { distinct(j) } else { chain_pd },
                value,
            })
            .chain([miner])
            .collect();
        assert!(c.apply(&reseal(bad)).is_err(), "old split accepted");
    }
    // An epoch proof whose list carries a chain position (P(n) + 1 entries) is malformed.
    let mut long = ep.clone();
    long.payees.push(pd(101));
    assert_eq!(
        c.state.chain_statement_for(&Mock, &long).err(),
        Some("payee list length differs from P(n_leaves)")
    );
    let mut bad = blk.clone();
    bad.1.epoch_proofs[0] = long;
    assert!(c.apply(&reseal(bad)).is_err());
    // A coinbase leaf count other than n(E) (with the proof's list unchanged).
    let mut bad = blk.clone();
    bad.1.coinbase.claims = vec![4];
    assert_eq!(
        c.apply(&reseal(bad)),
        Err(BlockError::Coinbase("leaf count differs from n(E)"))
    );
    // An epoch proof with n_leaves != n(E): a valid proof of another tree shape (its own
    // statement), with a matching coinbase, is still rejected.
    for n in [2u64, 4, 64] {
        let mut other = ep.clone();
        other.n_leaves = n;
        other.payees = (0..payee_count(n)).map(distinct).collect();
        let st = c.state.epoch_statement(&Mock, &other).expect("statement");
        other.proof.bytes = st.encode();
        assert_eq!(
            c.state.chain_statement_for(&Mock, &other).err(),
            Some("leaf count differs from n(E)")
        );
        let mut bad = blk.clone();
        bad.1.epoch_proofs[0] = other.clone();
        bad.1.coinbase.claims = vec![n];
        assert_eq!(
            c.apply(&reseal(bad)),
            Err(BlockError::Epoch {
                index: 0,
                reason: "n_leaves differs from n(E)"
            })
        );
    }
    // A malformed list (P(n) − 1 entries) is refused before any statement.
    let mut short = ep.clone();
    short.payees.pop();
    assert_eq!(
        c.state.chain_statement_for(&Mock, &short).err(),
        Some("payee list length differs from P(n_leaves)")
    );
    // The chain statement carries n and d(n).
    let st = c.state.chain_statement_for(&Mock, &ep).expect("statement");
    assert_eq!(st.n_leaves, 3);
    assert_eq!(&st.to_elements()[56..], &[3, 3]);
    // Missing epoch proof, wrong proof bytes, wrong system id.
    let mut bad = blk.clone();
    bad.1.epoch_proofs.clear();
    assert!(matches!(
        c.apply(&reseal(bad)),
        Err(BlockError::Epoch {
            reason: "number of epoch proofs differs from k_h",
            ..
        })
    ));
    let mut bad = blk.clone();
    bad.1.epoch_proofs[0].proof.bytes[0] ^= 1;
    assert_eq!(
        c.apply(&reseal(bad)),
        Err(BlockError::Epoch {
            index: 0,
            reason: "invalid epoch proof"
        })
    );
    let mut bad = blk.clone();
    bad.1.epoch_proofs[0].proof.system_id = 1;
    assert_eq!(
        c.apply(&reseal(bad)),
        Err(BlockError::Epoch {
            index: 0,
            reason: "wrong proof system"
        })
    );
    // A proof against another epoch's statement.
    let mut bad = blk.clone();
    bad.1.epoch_proofs[0].epoch = 1;
    assert_eq!(
        c.apply(&reseal(bad)),
        Err(BlockError::Epoch {
            index: 0,
            reason: "epoch differs from the claimed epoch"
        })
    );
    // Epoch root not matching.
    let mut bad = blk.clone();
    bad.0.epoch_root[0] ^= 1;
    assert_eq!(c.apply(&bad), Err(BlockError::Root("epoch_root")));
    // The same block without its epoch proofs is accepted only in pruned replay.
    let mut pruned = blk.clone();
    pruned.1.epoch_proofs.clear();
    let before = c.state.clone();
    let u = c
        .state
        .apply_block_without_witnesses(
            &Mock,
            &MockVerifier,
            BlockInput {
                header: &pruned.0,
                body: &pruned.1,
                witnesses: &[],
                pow_hash: &[0; 32],
            },
        )
        .expect("pruned replay checks the split, not the proof");
    c.state.undo_block(&Mock, u);
    assert_eq!(c.state, before);

    c.apply(&blk).expect("claim");
    assert!(c.state.is_proven(0));
    assert!(!c.state.is_proven(1));
    assert_eq!(c.state.agg(0), 0);
    assert_eq!(c.state.epochs_proven(), 1);
    // The claimed epoch is not accepted again as pending.
    assert_eq!(
        c.state.chain_statement_for(&Mock, &ep).err(),
        Some("epoch already claimed")
    );
}

#[test]
fn empty_epochs_are_claimed_in_order_and_pending_rules() {
    let mut c = Chain::new();
    let p = c.state.params().clone();
    // Three empty epochs (no rollover, D71): each pays its own AGG.
    c.mine_to(3 * p.epoch_len + p.epoch_min_depth);
    let e2 = c.epoch_proof(2, distinct);
    // Epoch 3 is not complete yet.
    let mut e3 = e2.clone();
    e3.epoch = 3;
    assert_eq!(
        c.state.chain_statement_for(&Mock, &e3).err(),
        Some("epoch not complete on this chain")
    );
    // A non-canonical pd is refused before any statement.
    let mut nc = e2.clone();
    nc.payees[0][..4].copy_from_slice(&kd_core::field::P.to_le_bytes());
    assert_eq!(
        c.state.chain_statement_for(&Mock, &nc).err(),
        Some("payee pd not canonical")
    );
    // Empty epochs of 20 blocks: 21 B units, one BL leaf.
    assert_eq!(c.state.leaf_count(1), Some(1));
    assert_eq!(c.state.leaf_count(2), Some(1));
    // Claims must start at epochs_proven = 0: epoch 2 cannot be claimed first.
    let pairs: Vec<(Tx, Witness)> = vec![];
    assert!(matches!(
        c.state
            .assemble_block(&Mock, &pairs, vec![e2.clone()], MINER, vec![], c.time + 120),
        Err(BlockError::Epoch {
            reason: "epoch proofs not in claim order",
            ..
        })
    ));
    // One prover at every position: still one output per position.
    let eps: Vec<EpochProof> = (0..2).map(|e| c.epoch_proof(e, |_| pd(9))).collect();
    let aggs = [c.state.agg(0), c.state.agg(1), c.state.agg(2)];
    assert!(aggs.iter().all(|a| *a > 0));
    // Two claims weigh 4.2 M units (D126): above M_S = Z, within 2 · M_S after slow start.
    let blk = c.block(vec![], eps);
    assert_exact_undo(&mut c, &blk);
    c.apply(&blk).expect("two claims");
    assert_eq!(c.state.epochs_proven(), 2);
    let n0 = c.state.leaf_count(0).expect("n(0)");
    assert_eq!(blk.1.coinbase.claims, vec![n0, 1]);
    let n_pay = payee_count(n0) + payee_count(1);
    assert!(
        blk.1.coinbase.outputs[..n_pay]
            .iter()
            .all(|o| o.pd == pd(9))
    );
    let blk = c.block(vec![], vec![e2]);
    c.apply(&blk).expect("epoch 2");
    assert_eq!(c.state.epochs_proven(), 3);
    assert_eq!(c.state.agg(2), 0);
}

#[test]
fn epoch_leaf_limit() {
    let mut c = Chain::with(Params {
        genesis_time: 1_800_000_000,
        max_epoch_leaves: 3,
        ..Params::devnet()
    });
    c.mine(2);
    let blk = c.block(vec![c.tx([1, 2], 0), c.tx8(10)], vec![]);
    assert_exact_undo(&mut c, &blk);
    c.apply(&blk).expect("3 leaves");
    assert_eq!(c.state.leaves_remaining(), 0);
    let t = c.tx([30, 31], 0);
    let pairs = vec![(t.clone(), c.witness(&t))];
    assert_eq!(
        c.state
            .assemble_block(&Mock, &pairs, vec![], MINER, vec![], c.time + 120)
            .err(),
        Some(BlockError::EpochLimit)
    );
    // The next epoch starts with an empty count.
    let p = c.state.params().clone();
    c.mine_to(p.epoch_len - 1);
    assert_eq!(c.state.leaves_remaining(), 3);
    let blk = c.block(vec![c.tx8(40)], vec![]);
    c.apply(&blk).expect("new epoch");
    assert_eq!(c.state.leaves_remaining(), 1);
}

#[test]
fn undo_is_exact_across_maturity_epochs_and_claims() {
    let mut c = Chain::new();
    let p = c.state.params().clone();
    c.mine(60);
    let blk = c.block(vec![], vec![]);
    assert_exact_undo(&mut c, &blk); // first maturity pop (height 61)
    c.apply(&blk).expect("61");
    // Epoch boundaries (A_E computed at last(E)).
    while !(c.state.tip().height + 2).is_multiple_of(p.epoch_len) {
        c.mine(1);
    }
    let blk = c.block(vec![c.tx([1, 2], 0), c.tx8(20)], vec![]);
    assert_exact_undo(&mut c, &blk);
    c.apply(&blk).expect("last(E)");
    // Undo the whole chain back to genesis, one block at a time.
    let genesis = Chain::new().state;
    while !c.undo.is_empty() {
        c.pop();
    }
    assert_eq!(c.state, genesis);
}

#[test]
fn timestamp_and_pow_rules() {
    let mut c = Chain::new();
    c.mine(3);
    let (mut h, b, w) = c.block(vec![], vec![]);
    h.timestamp = c.state.min_next_timestamp() - 1;
    assert!(matches!(
        c.apply(&(h, b.clone(), w.clone())),
        Err(BlockError::Time(_))
    ));
    let (mut h, b, w) = c.block(vec![], vec![]);
    h.timestamp = 1 << 40;
    assert!(matches!(c.apply(&(h, b, w)), Err(BlockError::Time(_))));
    let blk = c.block(vec![], vec![]);
    let r = c.state.apply_block(
        &Mock,
        &MockVerifier,
        BlockInput {
            header: &blk.0,
            body: &blk.1,
            witnesses: &blk.2,
            pow_hash: &[0xff; 32],
        },
    );
    assert_eq!(r.err(), Some(BlockError::Pow));
    c.apply(&blk).expect("valid pow");
}

/// The state rebuilt at an epoch boundary from its snapshot form (05 §5.10, 06 §6.9) is the
/// live state: both accept and reject the same next blocks and stay equal afterwards.
#[test]
fn state_rebuilt_from_a_boundary_snapshot_continues_like_the_live_one() {
    use kd_consensus::cbq::CoinbaseQueue;
    use kd_consensus::econ::Econ;
    use kd_consensus::imt::{NfLeaf, NullifierTree};
    use kd_consensus::state::{Boundary, Validation};
    use kd_core::tree::Frontier;

    let mut c = Chain::new();
    let p = c.state.params().clone();
    // Transactions before the boundary (nullifiers, outputs) and coinbases still maturing.
    c.mine(3);
    let blk = c.block(vec![c.tx([1, 2], 0), c.tx8(20)], vec![]);
    c.apply(&blk).expect("txs");
    c.mine_to(4 * p.epoch_len - 1);
    let b = c.state.tip().height;
    let parts = c.state.snapshot_parts(&Mock);
    // Rebuild the parts as a syncing node does.
    let leaves: Vec<NfLeaf> = c.state.nullifier_tree().leaves().to_vec();
    let nf = NullifierTree::from_leaves(&Mock, leaves).expect("sorted list");
    let frontier =
        Frontier::from_left_siblings(parts.sigma.note_count, &parts.frontier).expect("frontier");
    let cbq = CoinbaseQueue::from_snapshot(&Mock, b, &parts.stale, &parts.lists).expect("queue");
    let econ = Econ::from_headers(&p, &Mock, &c.headers[0], &c.headers[1..]).expect("headers");
    let ts: Vec<u64> = c.headers[c.headers.len() - 11..]
        .iter()
        .map(|h| h.timestamp)
        .collect();
    let sigmas: Vec<(u64, _)> = (b.saturating_sub(p.anchor_window)..=b)
        .map(|h| (h, c.state.sigma_at(h).expect("window")))
        .collect();
    let boundary = Boundary {
        height: b,
        id: c.state.tip().id,
        timestamp: c.state.tip().timestamp,
        sigma: parts.sigma,
        frontier,
        nf,
        cbq,
        leaf_counts: c.state.leaf_counts().clone(),
    };
    let rebuilt = ChainState::from_boundary(
        p.clone(),
        &Mock,
        econ.clone(),
        ts.clone(),
        sigmas.clone(),
        boundary.clone(),
    )
    .expect("boundary");
    assert_eq!(rebuilt.snapshot_parts(&Mock), parts);
    // A wrong σ or a non-boundary height is refused.
    let mut bad = boundary.clone();
    bad.sigma.note_count += 1;
    assert!(
        ChainState::from_boundary(
            p.clone(),
            &Mock,
            econ.clone(),
            ts.clone(),
            sigmas.clone(),
            bad
        )
        .is_err()
    );
    let mut wrong_cbq = boundary.clone();
    let mut lists = parts.lists.clone();
    lists[0].push([3; 52]);
    wrong_cbq.cbq = CoinbaseQueue::from_snapshot(&Mock, b, &parts.stale, &lists).expect("q");
    assert!(
        ChainState::from_boundary(
            p.clone(),
            &Mock,
            econ.clone(),
            ts.clone(),
            sigmas.clone(),
            wrong_cbq
        )
        .is_err()
    );
    // From a snapshot the state holds no leaf counts up to the boundary (no bodies, 05 §5.10
    // step 4): a claim of such an epoch is checked without `n(E)` only where the chain proof
    // covers it (or the block was validated before), never in full validation.
    let mut from_snapshot = boundary.clone();
    from_snapshot.leaf_counts.clear();
    let mut snap = ChainState::from_boundary(
        p.clone(),
        &Mock,
        econ.clone(),
        ts.clone(),
        sigmas.clone(),
        from_snapshot,
    )
    .expect("snapshot boundary");
    assert_eq!(snap.leaf_count(0), None);
    let mut bad_counts = boundary.clone();
    bad_counts.leaf_counts.insert(4, 1); // an epoch after the boundary
    assert!(
        ChainState::from_boundary(
            p.clone(),
            &Mock,
            econ.clone(),
            ts.clone(),
            sigmas.clone(),
            bad_counts
        )
        .is_err()
    );
    // The next blocks: a transaction anchored before the boundary, a double spend, a block
    // claiming epoch 0; then both states are equal.
    let mut other = Chain::new();
    other.state = rebuilt;
    other.time = c.time;
    let blk = c.block(vec![c.tx([5, 6], 0)], vec![]);
    let mut spend_again = blk.clone();
    spend_again.1.txs[0].nullifiers[0] = [1; 36]; // spent before the boundary
    let spend_again = reseal(spend_again);
    assert!(c.apply(&spend_again).is_err());
    assert!(other.apply(&spend_again).is_err());
    fn as_input((h, b, w): &Block) -> BlockInput<'_> {
        BlockInput {
            header: h,
            body: b,
            witnesses: w,
            pow_hash: &[0; 32],
        }
    }
    snap.apply_block(&Mock, &MockVerifier, as_input(&blk))
        .expect("snapshot state, no claim");
    c.apply(&blk).expect("live");
    other.apply(&blk).expect("rebuilt");
    assert_eq!(other.state, c.state);
    let ep = c.epoch_proof(0, distinct);
    let blk = c.block(vec![], vec![ep]);
    assert!(
        snap.clone()
            .apply_block(&Mock, &MockVerifier, as_input(&blk))
            .is_err()
    );
    // The snapshot is of epoch 3's boundary: the chain proof covers epochs up to 3.
    let covered = Validation::FullProofsOptional {
        covered: b / p.epoch_len,
    };
    snap.apply_block_with(&Mock, &MockVerifier, as_input(&blk), covered)
        .expect("claim covered by the chain proof");
    c.apply(&blk).expect("claim, live");
    other.apply(&blk).expect("claim, rebuilt");
    assert_eq!(other.state, c.state);
    assert_eq!(snap.sigma(), c.state.sigma());
    // A claim without its epoch proofs: accepted only where the proofs are optional.
    let ep = c.epoch_proof(1, distinct);
    let (h, mut body, w) = c.block(vec![], vec![ep]);
    body.epoch_proofs.clear();
    let input = BlockInput {
        header: &h,
        body: &body,
        witnesses: &w,
        pow_hash: &[0; 32],
    };
    let mut s = c.state.clone();
    assert!(s.apply_block(&Mock, &MockVerifier, input).is_err());
    let mut s = c.state.clone();
    s.apply_block_with(&Mock, &MockVerifier, input, covered)
        .expect("proofs optional");
    // A header claiming epochs that commits to no epoch proof can never get its proofs
    // (audit L-9): refused even where they are optional.
    let mut empty_root = h.clone();
    empty_root.epoch_root = ids::epoch_root(&body);
    let mut s = c.state.clone();
    assert!(
        s.apply_block_with(
            &Mock,
            &MockVerifier,
            BlockInput {
                header: &empty_root,
                ..input
            },
            covered
        )
        .is_err_and(|e| e == BlockError::Root("epoch_root"))
    );
    // ... but not where the chain proof does not cover the claimed epoch.
    let mut s = c.state.clone();
    assert!(
        s.apply_block_with(
            &Mock,
            &MockVerifier,
            input,
            Validation::FullProofsOptional { covered: 0 }
        )
        .is_err()
    );
    // History replay: no witnesses, no epoch proofs, but every other body rule.
    let blk = c.block(vec![c.tx([7, 8], 0)], vec![]);
    let no_w = BlockInput {
        header: &blk.0,
        body: &blk.1,
        witnesses: &[],
        pow_hash: &[0; 32],
    };
    let mut s = c.state.clone();
    assert!(s.apply_block(&Mock, &MockVerifier, no_w).is_err());
    let mut s = c.state.clone();
    s.apply_block_with(&Mock, &MockVerifier, no_w, Validation::History)
        .expect("history");
    let mut tampered = blk.clone();
    tampered.1.txs[0].nullifiers[0] = [1; 36]; // spent before the boundary
    let tampered = reseal(tampered);
    let mut s = c.state.clone();
    assert!(
        s.apply_block_with(
            &Mock,
            &MockVerifier,
            BlockInput {
                header: &tampered.0,
                body: &tampered.1,
                witnesses: &[],
                pow_hash: &[0; 32],
            },
            Validation::History
        )
        .is_err()
    );
}

/// The state of `c`'s tip (a boundary) as a snapshot-synced node holds it: no leaf counts
/// (05 §5.10 step 3).
fn snapshot_state(c: &Chain) -> ChainState {
    use kd_consensus::cbq::CoinbaseQueue;
    use kd_consensus::econ::Econ;
    use kd_consensus::imt::NullifierTree;
    use kd_consensus::state::Boundary;
    use kd_core::tree::Frontier;

    let p = c.state.params().clone();
    let b = c.state.tip().height;
    let parts = c.state.snapshot_parts(&Mock);
    let nf = NullifierTree::from_leaves(&Mock, c.state.nullifier_tree().leaves().to_vec())
        .expect("sorted list");
    let frontier =
        Frontier::from_left_siblings(parts.sigma.note_count, &parts.frontier).expect("frontier");
    let cbq = CoinbaseQueue::from_snapshot(&Mock, b, &parts.stale, &parts.lists).expect("queue");
    let econ = Econ::from_headers(&p, &Mock, &c.headers[0], &c.headers[1..]).expect("headers");
    let ts: Vec<u64> = c.headers[c.headers.len() - 11..]
        .iter()
        .map(|h| h.timestamp)
        .collect();
    let sigmas: Vec<(u64, _)> = (b.saturating_sub(p.anchor_window)..=b)
        .map(|h| (h, c.state.sigma_at(h).expect("window")))
        .collect();
    ChainState::from_boundary(
        p,
        &Mock,
        econ,
        ts,
        sigmas,
        Boundary {
            height: b,
            id: c.state.tip().id,
            timestamp: c.state.tip().timestamp,
            sigma: parts.sigma,
            frontier,
            nf,
            cbq,
            leaf_counts: std::collections::BTreeMap::new(),
        },
    )
    .expect("snapshot")
}

/// Audit consensus H1/T1 (05 §5.10 step 4, D93): after a snapshot of `E*`, the exemption from
/// `n(E)` applies per claimed epoch. A block claiming `{E*, E* + 1}` with its proofs is valid
/// (`n(E*)` unknown, covered; `n(E* + 1)` known and checked); full validation, which a node
/// used for every block claiming past `E*`, refused it; a covered epoch below the claim's
/// does not exempt it.
#[test]
fn claim_spanning_the_covered_epoch_is_exempt_per_epoch() {
    use kd_consensus::state::Validation;

    let mut c = Chain::new();
    let p = c.state.params().clone();
    c.mine(3);
    let blk = c.block(vec![c.tx([1, 2], 0)], vec![]);
    c.apply(&blk).expect("tx");
    // The snapshot of epoch 3 (E* = 3), no epoch claimed yet.
    c.mine_to(4 * p.epoch_len - 1);
    let e_star = c.state.tip().height / p.epoch_len;
    assert_eq!(e_star, 3);
    let mut snap = snapshot_state(&c);
    assert_eq!(snap.leaf_count(e_star), None);
    let covered = Validation::FullProofsOptional { covered: e_star };
    let input = |(h, b, w): &Block| -> (Header, BlockBody, Vec<Witness>) {
        (h.clone(), b.clone(), w.clone())
    };
    let apply_both = |c: &mut Chain, snap: &mut ChainState, blk: &Block| {
        c.apply(blk).expect("live");
        let (h, b, w) = input(blk);
        snap.apply_block_with(
            &Mock,
            &MockVerifier,
            BlockInput {
                header: &h,
                body: &b,
                witnesses: &w,
                pow_hash: &[0; 32],
            },
            covered,
        )
        .expect("snapshot node");
    };
    // Through epoch 4, until it may be claimed.
    let last4 = 5 * p.epoch_len - 1;
    while c.state.tip().height + 1 < last4 + p.epoch_min_depth {
        let blk = c.block(vec![], vec![]);
        apply_both(&mut c, &mut snap, &blk);
    }
    assert!(
        snap.leaf_count(4).is_some(),
        "epoch 4 connected after the base"
    );
    // Epochs 0, 1, 2 in one block (all covered, n(E) unknown).
    let eps = (0..3).map(|e| c.epoch_proof(e, distinct)).collect();
    let blk = c.block(vec![], eps);
    apply_both(&mut c, &mut snap, &blk);
    // Epochs 3 (covered, n unknown) and 4 (after the base, n known) in one block.
    let eps = vec![c.epoch_proof(3, distinct), c.epoch_proof(4, distinct)];
    let blk = c.block(vec![], eps);
    let (h, b, w) = input(&blk);
    let bi = BlockInput {
        header: &h,
        body: &b,
        witnesses: &w,
        pow_hash: &[0; 32],
    };
    assert!(
        snap.clone()
            .apply_block_with(&Mock, &MockVerifier, bi, Validation::Full)
            .is_err(),
        "full validation needs n(3)"
    );
    assert!(
        snap.clone()
            .apply_block_with(
                &Mock,
                &MockVerifier,
                bi,
                Validation::FullProofsOptional { covered: 2 }
            )
            .is_err(),
        "epoch 3 is not covered by a proof of epoch 2"
    );
    // Without its proofs it is not accepted: epoch 4 is not covered.
    let mut no_proofs = b.clone();
    no_proofs.epoch_proofs.clear();
    assert!(
        snap.clone()
            .apply_block_with(
                &Mock,
                &MockVerifier,
                BlockInput {
                    body: &no_proofs,
                    ..bi
                },
                covered
            )
            .is_err()
    );
    apply_both(&mut c, &mut snap, &blk);
    assert_eq!(snap.sigma(), c.state.sigma());
    assert_eq!(snap.epochs_proven(), 5);
}

/// Kind bit 3 (the former registry record, D132) is reserved: such a transaction does not
/// decode, so no block can carry one.
#[test]
fn kind_bit_3_is_reserved() {
    let c = Chain::new();
    let t = c.tx([1, 2], 0);
    let mut b = t.encode();
    b[1] |= 0x08;
    assert!(Tx::decode(&b).is_err());
    b.extend_from_slice(&[5u8; 1248]);
    assert!(Tx::decode(&b).is_err());
}
