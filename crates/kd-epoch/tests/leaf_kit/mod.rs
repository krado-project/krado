//! Test kit of the leaf tests: native trees, a gadget harness and a small native model of
//! the item stream (D87) that hand-builds consistent leaf witnesses over a synthetic chain
//! (header records are fabricated from the states the model computes).
#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use kd_circuit::codec::TxProof;
use kd_crypto::poseidon::{DS_CBQ, DS_CBQNODE, DS_CBQSTEP, DS_NFLEAF, DS_PREC, DS_PRECNODE};
use kd_epoch::config::{Challenge, F};
use kd_epoch::gadgets::basic::{Cb, constrain_equal};
use kd_epoch::gadgets::items::{Consts, rl};
use kd_epoch::geometry::enable_ops;
use kd_epoch::leaf::{OpCounts, Template, op_counts};
use kd_epoch::native::Record;
use kd_epoch::native::witness::{
    AccW, BoundaryW, CbqPathW, CloseW, CoinbaseOutW, LeafWitness, MaturedW, NfInsertW, NoteAppendW,
    OpenW, RecordW, RhoW, SigmaW, SlotW, TxW,
};
use kd_epoch::statement::{Dig8, Digest, Wide, ZERO, h2, limbs16_u64, s12};
use p3_circuit::ExprId;
use p3_field::{PrimeCharacteristicRing, PrimeField32};

// ---------------------------------------------------------------------------- harness

/// A gadget test circuit: private inputs with values, expected outputs as public inputs.
pub struct Harness {
    pub cb: Cb,
    privs: Vec<F>,
    pubs: Vec<F>,
}

impl Default for Harness {
    fn default() -> Self {
        Self::new()
    }
}

impl Harness {
    pub fn new() -> Self {
        let mut cb = Cb::new();
        enable_ops(&mut cb);
        Self {
            cb,
            privs: Vec::new(),
            pubs: Vec::new(),
        }
    }

    /// Private inputs with values.
    pub fn input(&mut self, v: &[F]) -> Vec<ExprId> {
        self.privs.extend_from_slice(v);
        v.iter()
            .map(|_| self.cb.alloc_private_input("test"))
            .collect()
    }

    /// Boolean private inputs.
    pub fn bools(&mut self, v: &[bool]) -> Vec<ExprId> {
        let f: Vec<F> = v.iter().map(|&b| F::from_bool(b)).collect();
        let ids = self.input(&f);
        for &b in &ids {
            self.cb.assert_bool(b);
        }
        ids
    }

    /// The `n` low bits of `x` as boolean inputs.
    pub fn bits(&mut self, x: u64, n: usize) -> Vec<ExprId> {
        let b: Vec<bool> = (0..n).map(|i| i < 64 && (x >> i) & 1 == 1).collect();
        self.bools(&b)
    }

    /// `t = v` with `v` given as public inputs.
    pub fn expect(&mut self, t: &[ExprId], v: &[F]) {
        assert_eq!(t.len(), v.len(), "expect: lengths");
        for (&x, &y) in t.iter().zip(v) {
            self.pubs.push(y);
            let p = self.cb.alloc_public_input("expect");
            constrain_equal(&mut self.cb, x, p);
        }
    }

    /// Builds and runs; the op counts on success.
    pub fn run(self) -> Result<OpCounts, String> {
        let c = self.cb.build().map_err(|e| format!("build: {e:?}"))?;
        let n = op_counts(&c);
        let mut r = c.runner();
        let pubs: Vec<Challenge> = self.pubs.iter().map(|&x| Challenge::from(x)).collect();
        let privs: Vec<Challenge> = self.privs.iter().map(|&x| Challenge::from(x)).collect();
        r.set_public_inputs(&pubs).map_err(|e| format!("{e:?}"))?;
        r.set_private_inputs(&privs).map_err(|e| format!("{e:?}"))?;
        r.run().map_err(|e| format!("{e:?}"))?;
        Ok(n)
    }
}

/// `n` limbs of an integer as field elements.
pub fn limbs(x: u128, n: usize) -> Vec<F> {
    (0..n)
        .map(|i| F::from_u64(u64::try_from((x >> (16 * i)) & 0xffff).expect("limb")))
        .collect()
}

// ---------------------------------------------------------------------------- native trees

/// A sparse binary tree with zero leaves and node function `node`.
#[derive(Clone)]
pub struct Sparse<const W: usize> {
    depth: usize,
    empty: Vec<[F; W]>,
    nodes: HashMap<(usize, u64), [F; W]>,
    node: fn(&[F; W], &[F; W]) -> [F; W],
}

impl<const W: usize> Sparse<W> {
    pub fn new(depth: usize, node: fn(&[F; W], &[F; W]) -> [F; W]) -> Self {
        let mut empty = vec![[F::ZERO; W]];
        for k in 0..depth {
            let e = node(&empty[k], &empty[k]);
            empty.push(e);
        }
        Self {
            depth,
            empty,
            nodes: HashMap::new(),
            node,
        }
    }

    pub fn get(&self, level: usize, i: u64) -> [F; W] {
        self.nodes
            .get(&(level, i))
            .copied()
            .unwrap_or(self.empty[level])
    }

    pub fn root(&self) -> [F; W] {
        self.get(self.depth, 0)
    }

    pub fn siblings(&self, i: u64) -> Vec<[F; W]> {
        (0..self.depth).map(|l| self.get(l, (i >> l) ^ 1)).collect()
    }

    pub fn set(&mut self, i: u64, leaf: [F; W]) {
        self.nodes.insert((0, i), leaf);
        let mut cur = leaf;
        let mut idx = i;
        for l in 0..self.depth {
            let sib = self.get(l, idx ^ 1);
            cur = if idx & 1 == 1 {
                (self.node)(&sib, &cur)
            } else {
                (self.node)(&cur, &sib)
            };
            idx >>= 1;
            self.nodes.insert((l + 1, idx), cur);
        }
    }
}

fn s12_pair<const W: usize>(ds: u32, a: &[F; W], b: &[F; W]) -> Digest {
    let mut x = a.to_vec();
    x.extend_from_slice(b);
    s12(ds, &x)
}

pub fn cbq_node(a: &Digest, b: &Digest) -> Digest {
    s12_pair(DS_CBQNODE, a, b)
}

pub fn rec_node(a: &Digest, b: &Digest) -> Digest {
    s12_pair(DS_PRECNODE, a, b)
}

/// The note tree.
#[derive(Clone)]
pub struct Notes {
    pub tree: Sparse<10>,
    pub count: u64,
}

impl Default for Notes {
    fn default() -> Self {
        Self {
            tree: Sparse::new(32, h2),
            count: 0,
        }
    }
}

impl Notes {
    pub fn append(&mut self, cm: &Wide) -> NoteAppendW {
        let siblings = self.tree.siblings(self.count);
        self.tree.set(self.count, *cm);
        self.count += 1;
        NoteAppendW { siblings }
    }
}

/// `nf_leaf(v, u)`.
pub fn nf_leaf(v: &Dig8, u: &Dig8) -> Wide {
    let mut a = [F::ZERO; 10];
    a[..8].copy_from_slice(v);
    a[8] = F::from_u32(DS_NFLEAF);
    let mut b = [F::ZERO; 10];
    b[..8].copy_from_slice(u);
    h2(&a, &b)
}

/// `a < b` (element 7 most significant).
pub fn nf_lt(a: &Dig8, b: &Dig8) -> bool {
    for i in (0..8).rev() {
        let (x, y) = (a[i].as_canonical_u32(), b[i].as_canonical_u32());
        if x != y {
            return x < y;
        }
    }
    false
}

/// The nullifier tree.
#[derive(Clone)]
pub struct Nfs {
    pub tree: Sparse<10>,
    pub leaves: Vec<(Dig8, Dig8)>,
}

impl Default for Nfs {
    fn default() -> Self {
        let mut tree = Sparse::new(40, h2);
        let z = [F::ZERO; 8];
        tree.set(0, nf_leaf(&z, &z));
        Self {
            tree,
            leaves: vec![(z, z)],
        }
    }
}

impl Nfs {
    pub fn count(&self) -> u64 {
        self.leaves.len() as u64
    }

    pub fn low_leaf(&self, v: &Dig8) -> Option<usize> {
        self.leaves
            .iter()
            .position(|(lv, lu)| nf_lt(lv, v) && (lu.iter().all(|x| *x == F::ZERO) || nf_lt(v, lu)))
    }

    pub fn insert(&mut self, v: &Dig8) -> Option<NfInsertW> {
        let i = self.low_leaf(v)?;
        Some(self.insert_with_low(v, i))
    }

    /// Insertion with a forced low leaf (negative tests).
    pub fn insert_with_low(&mut self, v: &Dig8, i: usize) -> NfInsertW {
        let (lv, lu) = self.leaves[i];
        let low_siblings = self.tree.siblings(i as u64);
        self.leaves[i].1 = *v;
        self.tree.set(i as u64, nf_leaf(&lv, v));
        let n = self.count();
        let new_siblings = self.tree.siblings(n);
        self.tree.set(n, nf_leaf(v, &lu));
        self.leaves.push((*v, lu));
        NfInsertW {
            low_index: i as u64,
            low_value: lv,
            low_next: lu,
            low_siblings,
            new_siblings,
        }
    }
}

/// `q_j` of a block with these commitments.
pub fn queue_digest(j: u64, cms: &[Wide]) -> Digest {
    let mut x = limbs16_u64(j).to_vec();
    x.push(F::from_usize(cms.len()));
    let mut q = s12(DS_CBQ, &x);
    for cm in cms {
        let mut y = q.to_vec();
        y.extend_from_slice(cm);
        q = s12(DS_CBQSTEP, &y);
    }
    q
}

/// The coinbase-queue tree.
#[derive(Clone)]
pub struct Queue {
    pub tree: Sparse<12>,
}

impl Default for Queue {
    fn default() -> Self {
        Self {
            tree: Sparse::new(6, cbq_node),
        }
    }
}

impl Queue {
    pub fn slot(&self, j: u64) -> Digest {
        self.tree.get(0, j % 64)
    }
    pub fn path(&self, j: u64) -> CbqPathW {
        CbqPathW {
            siblings: self.tree.siblings(j % 64),
        }
    }
    pub fn write(&mut self, j: u64, q: Digest) {
        self.tree.set(j % 64, q);
    }
}

/// The header-record tree over 1 024 slots.
pub fn record_tree(records: &BTreeMap<u64, Vec<F>>) -> Sparse<12> {
    let mut t = Sparse::new(10, rec_node);
    for (&slot, r) in records {
        t.set(slot, s12(DS_PREC, r));
    }
    t
}

// ---------------------------------------------------------------------------- model

/// A test coinbase commitment (any wide digest; maturing commitments are not re-derived).
pub fn fake_cm(j: u64, k: u64) -> Wide {
    core::array::from_fn(|i| F::from_u64(j * 1000 + k * 10 + i as u64 + 1))
}

/// `rec` in field elements.
pub fn rec_elements(r: &Record) -> Vec<F> {
    r.to_u32s().into_iter().map(F::from_u32).collect()
}

/// The native model of the item stream.
#[derive(Clone)]
pub struct Model {
    pub consts: Consts,
    pub epoch: u64,
    pub h: u64,
    pub notes: Notes,
    pub nfs: Nfs,
    pub queue: Queue,
    pub acc: Option<AccW>,
    /// Record elements by slot.
    pub records: BTreeMap<u64, Vec<F>>,
    /// Coinbase commitments by block.
    pub cb_cms: BTreeMap<u64, Vec<Wide>>,
    /// `k_h` payouts of the current block.
    pub payouts: Vec<u64>,
    /// `n_out` of the current block.
    pub n_out: u32,
    /// `F_min` written into the records of closed blocks.
    pub f_min: u128,
    mat_next: usize,
}

impl Model {
    /// A closed state at `h0` of epoch `epoch` (epoch length 720, window 100); the queue
    /// holds the blocks `h0 − 63 … h0` with `prior(j)` commitments each.
    pub fn new(epoch: u64, h0: u64, prior: impl Fn(u64) -> usize) -> Self {
        let mut m = Self {
            consts: Consts::v1(),
            epoch,
            h: h0,
            notes: Notes::default(),
            nfs: Nfs::default(),
            queue: Queue::default(),
            acc: None,
            records: BTreeMap::new(),
            cb_cms: BTreeMap::new(),
            payouts: Vec::new(),
            n_out: 0,
            f_min: 1,
            mat_next: 0,
        };
        for j in h0.saturating_sub(63)..=h0 {
            let cms: Vec<Wide> = (0..prior(j) as u64).map(|k| fake_cm(j, k)).collect();
            m.queue.write(j, queue_digest(j, &cms));
            m.cb_cms.insert(j, cms);
        }
        // Some notes so that the paths are not trivial.
        for k in 0..3 {
            m.notes.append(&fake_cm(1, k));
        }
        m
    }

    pub fn sigma(&self) -> SigmaW {
        SigmaW {
            note_root: self.notes.tree.root(),
            note_count: self.notes.count,
            nf_root: self.nfs.tree.root(),
            nf_count: self.nfs.count(),
            cbq_root: self.queue.tree.root(),
        }
    }

    pub fn rho(&self) -> RhoW {
        RhoW {
            h: self.h,
            sigma: self.sigma(),
            acc: self.acc,
        }
    }

    fn acc(&mut self) -> &mut AccW {
        self.acc.get_or_insert_with(AccW::default)
    }

    /// The `P_E` slot of height `h` (`h − first(E) + ANCHOR_WINDOW`).
    pub fn slot_of(&self, h: u64) -> u64 {
        let s = (h + 100)
            .checked_sub(self.epoch * 720)
            .expect("height before the window");
        assert!(s < 1024, "height after the epoch");
        s
    }

    /// A record placeholder for height `h` (patched by [`Model::finish`]).
    pub fn record_w(&self, h: u64) -> RecordW {
        RecordW {
            rec: Vec::new(),
            slot: u32::try_from(self.slot_of(h)).expect("slot"),
            siblings: Vec::new(),
        }
    }

    /// Records a fabricated header record.
    pub fn put_record(&mut self, r: &Record) {
        let s = self.slot_of(r.height);
        self.records.insert(s, rec_elements(r));
    }

    /// A record for an anchor height `a` (before the modelled blocks) with state `σ_a`.
    pub fn anchor_record(&mut self, a: u64, sigma_a: &SigmaW, f_min: u128) {
        let r = Record {
            height: a,
            block_id: [7; 32],
            state_root: kd_epoch::statement::digest_bytes(&sigma_a.root(a)),
            f_min,
            w_prime: 0,
            fees: 0,
            cb_total: 0,
            payouts: Vec::new(),
        };
        self.put_record(&r);
    }

    /// The coinbase of the current block: `n_out` outputs, payouts of the claims.
    pub fn coinbase(&mut self, n_out: u32, payouts: &[u64]) {
        self.n_out = n_out;
        self.payouts = payouts.to_vec();
    }

    pub fn open(&mut self) -> OpenW {
        assert!(self.acc.is_none(), "open: not closed");
        self.h += 1;
        let h = self.h;
        let cm = kd_consensus::params::COINBASE_MATURITY;
        let (m, q_mat) = if h >= cm {
            let cms = self.cb_cms.get(&(h - cm)).cloned().unwrap_or_default();
            let mut x = limbs16_u64(h - cm).to_vec();
            x.push(F::from_usize(cms.len()));
            (u32::try_from(cms.len()).expect("m"), s12(DS_CBQ, &x))
        } else {
            (0, ZERO)
        };
        self.acc = Some(AccW {
            phase: 1,
            q_mat,
            matured_left: m,
            ..AccW::default()
        });
        self.payouts.clear();
        self.n_out = 0;
        self.mat_next = 0;
        self.cb_cms.insert(h, Vec::new());
        OpenW { m }
    }

    pub fn matured(&mut self) -> MaturedW {
        let cm_h = self.h - kd_consensus::params::COINBASE_MATURITY;
        let cm = self.cb_cms[&cm_h][self.mat_next];
        self.mat_next += 1;
        let append = self.notes.append(&cm);
        let a = self.acc();
        let mut x = a.q_mat.to_vec();
        x.extend_from_slice(&cm);
        a.q_mat = s12(DS_CBQSTEP, &x);
        a.matured_left = a.matured_left.wrapping_sub(1);
        MaturedW { cm, append }
    }

    fn start_coinbase(&mut self, n: u32) {
        let h = self.h;
        let a = self.acc();
        if a.phase != 3 {
            let mut x = limbs16_u64(h).to_vec();
            x.push(F::from_u32(n));
            a.q_new = s12(DS_CBQ, &x);
            a.matured_left = n;
            a.phase = 3;
        }
    }

    pub fn out(&mut self, pd: Dig8, v: u64, advance: bool) -> CoinbaseOutW {
        let n = self.n_out;
        self.start_coinbase(n);
        let h = self.h;
        let k = u32::try_from(self.payouts.len()).expect("k");
        let perm = self.consts.perm_mult;
        let a = self.acc.as_mut().expect("open");
        if advance {
            a.grp += 1;
            a.grp_n = 0;
            a.grp_acc = 0;
        }
        if a.grp < k {
            a.grp_n += 1;
            a.grp_acc = a.grp_acc.wrapping_add(v);
        } else {
            a.weight = a
                .weight
                .wrapping_add(perm * (32 + kd_core::wire::varint_len(v) as u64));
        }
        let cm = coinbase_cm(&pd, v, h, a.out_index);
        let mut x = a.q_new.to_vec();
        x.extend_from_slice(&cm);
        a.q_new = s12(DS_CBQSTEP, &x);
        a.cb = a.cb.wrapping_add(u128::from(v));
        a.out_index += 1;
        a.matured_left = a.matured_left.wrapping_sub(1);
        self.cb_cms.entry(h).or_default().push(cm);
        CoinbaseOutW {
            n_out: n,
            advance,
            pd,
            v,
        }
    }

    pub fn close(&mut self, extra_nonce_len: u32) -> CloseW {
        self.start_coinbase(0);
        let h = self.h;
        let cm = kd_consensus::params::COINBASE_MATURITY;
        let mature_read = self.queue.path(h.wrapping_sub(cm));
        let write_old = self.queue.slot(h);
        let write = self.queue.path(h);
        let a = self.acc.expect("open");
        self.queue.write(h, a.q_new);
        let r_h = self.sigma().root(h);
        let len = kd_core::wire::varint_len(u64::from(a.out_index)) as u64;
        let w_prime = a.weight + self.consts.perm_mult * (len + u64::from(extra_nonce_len));
        let rec = Record {
            height: h,
            block_id: [u8::try_from(h % 251).expect("byte"); 32],
            state_root: kd_epoch::statement::digest_bytes(&r_h),
            f_min: self.f_min,
            w_prime,
            fees: a.fees,
            cb_total: a.cb,
            payouts: self.payouts.clone(),
        };
        self.put_record(&rec);
        self.acc = None;
        CloseW {
            extra_nonce_len,
            mature_read,
            write_old,
            write,
        }
    }

    /// A transaction (proof, public values, shape) with an anchor at `a` (a height before the
    /// modelled blocks whose record is fabricated) and fee tier `tier`.
    pub fn tx(
        &mut self,
        proof: Arc<TxProof>,
        pv: Vec<F>,
        n_in: usize,
        a: u64,
        tier: u8,
        f_min_a: u128,
    ) -> TxW {
        let root: Wide = pv[1..11].try_into().expect("root");
        let sigma_a = SigmaW {
            note_root: root,
            note_count: 77,
            nf_root: [F::from_u32(5); 10],
            nf_count: 33,
            cbq_root: [F::from_u32(9); 12],
        };
        self.anchor_record(a, &sigma_a, f_min_a);
        let mut nfs = Vec::new();
        for i in 0..n_in {
            let off = kd_circuit::layout::pv::nf(i);
            let v: Dig8 = pv[off..off + 8].try_into().expect("nf");
            nfs.push(self.nfs.insert(&v).expect("fresh nullifier"));
        }
        let mut cms = Vec::new();
        for j in 0..2 {
            let off = kd_circuit::layout::pv::cm_out(n_in, j);
            let cm: Wide = pv[off..off + 10].try_into().expect("cm");
            cms.push(self.notes.append(&cm));
        }
        let off = kd_circuit::layout::pv::fee(n_in);
        let fee = (0..4).fold(0u128, |acc, i| {
            acc | u128::from(pv[off + i].as_canonical_u32()) << (16 * i)
        });
        let nominal = self.consts.nominal(usize::from(n_in == 8), [false, false]);
        let anchor = self.record_w(a);
        let acc = self.acc.as_mut().expect("open");
        acc.fees = acc.fees.wrapping_add(fee);
        acc.weight = acc.weight.wrapping_add(nominal);
        acc.phase = 2;
        TxW {
            proof,
            public_values: pv,
            anchor,
            sigma_a,
            fee_tier: tier,
            first_contact: [false, false],
            nfs,
            cms: [cms[0].clone(), cms[1].clone()],
        }
    }

    /// The record tree root `P_E` and patches every record opening of the witnesses.
    pub fn finish(&self, leaves: &mut [LeafWitness]) {
        let t = record_tree(&self.records);
        let p = t.root();
        let patch = |r: &mut RecordW| {
            let slot = u64::from(r.slot);
            r.rec = self
                .records
                .get(&slot)
                .cloned()
                .unwrap_or_else(|| vec![F::ZERO; 72]);
            r.siblings = t.siblings(slot);
        };
        for w in leaves.iter_mut() {
            w.p = p;
            if let Some(r) = w.coinbase_rec.as_mut() {
                patch(r);
            }
            for s in &mut w.slots {
                match s {
                    SlotW::Boundary(b) => {
                        if let Some(r) = b.rec.as_mut() {
                            patch(r);
                        }
                    }
                    SlotW::Tx(Some(t)) => patch(&mut t.anchor),
                    _ => {}
                }
            }
        }
    }

    /// A boundary slot with the record of the current block when needed.
    pub fn boundary(&self, b: BoundaryW) -> SlotW {
        SlotW::Boundary(Box::new(b))
    }
}

/// `cm` of coinbase output `k` at height `h` (kd-core).
pub fn coinbase_cm(pd: &Dig8, v: u64, h: u64, k: u32) -> Wide {
    use kd_crypto::poseidon::Fe;
    let pdf: [Fe; 8] = core::array::from_fn(|i| Fe::new(pd[i].as_canonical_u32()).expect("fe"));
    let cm = kd_core::note::coinbase_cm(&pdf, v, h, k).expect("cm");
    core::array::from_fn(|i| F::from_u32(cm[i].value()))
}

/// A test payout destination.
pub fn pd(x: u32) -> Dig8 {
    core::array::from_fn(|i| F::from_u32(x * 100 + 1) + F::from_usize(i))
}

/// Builds a leaf witness from slots.
pub fn leaf(
    t: Template,
    epoch: u64,
    start: RhoW,
    slots: Vec<SlotW>,
    coinbase_rec: Option<RecordW>,
) -> LeafWitness {
    LeafWitness {
        template: t,
        epoch,
        p: ZERO,
        start,
        slots,
        coinbase_rec,
    }
}

/// Pads `slots` with inactive slots of the template's kinds.
pub fn pad(t: Template, mut slots: Vec<SlotW>) -> Vec<SlotW> {
    let inactive = LeafWitness::inactive(t, 0, ZERO, dummy_rho());
    let n = slots.len();
    slots.extend(inactive.slots.into_iter().skip(n));
    slots
}

/// A closed state for templates of inactive leaves.
pub fn dummy_rho() -> RhoW {
    RhoW {
        h: 1000,
        sigma: Model::new(1, 1000, |_| 0).sigma(),
        acc: None,
    }
}

/// Re-exported record offsets.
pub const REC_K: usize = rl::K;
