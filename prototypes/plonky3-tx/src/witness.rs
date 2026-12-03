//! Transaction witness and statement for the 2→2 shape, plus a random honest generator.

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use rand::{Rng, RngExt};

use crate::F;
use crate::hash::{self, DIGEST, WIDE};
use crate::layout::{MERKLE_DEPTH, pv};

pub type Digest = [F; DIGEST];
pub type Wide = [F; WIDE];

#[derive(Clone, Debug)]
pub struct InputWitness {
    pub sk: Digest,
    pub d: [F; 4],
    /// Value limbs (little-endian, 16 bits each for an honest witness).
    pub v: [F; 4],
    pub rho: Digest,
    pub rcm: Digest,
    pub path: [Wide; MERKLE_DEPTH],
    /// Position bits (bit k = 0: the current node is the left child at level k).
    pub pos_bits: [F; MERKLE_DEPTH],
    pub dummy: F,
}

#[derive(Clone, Debug)]
pub struct OutputWitness {
    pub pd: Digest,
    pub v: [F; 4],
    pub rcm: Digest,
}

/// Public statement of spec 04 §4.2 (shape 2→2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    pub pool_id: F,
    pub root: Wide,
    pub nf: [Digest; 2],
    pub cm_out: [Wide; 2],
    pub fee: [F; 4],
    pub txid: [F; 11],
}

impl Statement {
    pub fn to_public_values(&self) -> Vec<F> {
        let mut v = Vec::with_capacity(pv::LEN);
        v.push(self.pool_id);
        v.extend_from_slice(&self.root);
        v.extend_from_slice(&self.nf[0]);
        v.extend_from_slice(&self.nf[1]);
        v.extend_from_slice(&self.cm_out[0]);
        v.extend_from_slice(&self.cm_out[1]);
        v.extend_from_slice(&self.fee);
        v.extend_from_slice(&self.txid);
        assert_eq!(v.len(), pv::LEN);
        v
    }
}

#[derive(Clone, Debug)]
pub struct TxWitness {
    pub inputs: [InputWitness; 2],
    pub outputs: [OutputWitness; 2],
    /// Public parts that are not derived from the private witness.
    pub pool_id: F,
    pub fee: [F; 4],
    pub txid: [F; 11],
    /// Note-tree root (computed by the generator from the real inputs' paths).
    pub root: Wide,
}

pub fn limbs(v: u64) -> [F; 4] {
    core::array::from_fn(|k| F::from_u64((v >> (16 * k)) & 0xffff))
}

pub fn limbs_to_u64(l: &[F; 4]) -> Option<u64> {
    let mut v = 0u64;
    for (k, x) in l.iter().enumerate() {
        let x = x.as_canonical_u32();
        if x >= 1 << 16 {
            return None;
        }
        v |= u64::from(x) << (16 * k);
    }
    Some(v)
}

/// Fixed-length packing of 32 bytes into 11 field elements (3-byte little-endian chunks).
pub fn pack_txid(bytes: &[u8; 32]) -> [F; 11] {
    core::array::from_fn(|i| {
        let mut x = 0u32;
        for b in 0..3 {
            if let Some(&byte) = bytes.get(3 * i + b) {
                x |= u32::from(byte) << (8 * b);
            }
        }
        F::from_u32(x)
    })
}

pub fn random_digest<R: Rng>(rng: &mut R) -> Digest {
    core::array::from_fn(|_| rng.random())
}

pub fn random_wide<R: Rng>(rng: &mut R) -> Wide {
    core::array::from_fn(|_| rng.random())
}

/// Derived per-input values (honest).
pub fn derive_input(w: &InputWitness) -> (Digest, Digest, Digest, Digest, Wide, Digest) {
    let ak = hash::hs8(hash::DS_AK, &w.sk);
    let nk = hash::hs8(hash::DS_NK, &w.sk);
    let ok = ok_of(&ak, &nk);
    let pd = pd_of(&ok, &w.d);
    let cm = cm_of(&pd, &w.v, &w.rho, &w.rcm);
    let nf = nf_of(&nk, &w.rho);
    (ak, nk, ok, pd, cm, nf)
}

pub fn ok_of(ak: &Digest, nk: &Digest) -> Digest {
    let mut x = vec![F::ZERO];
    x.extend_from_slice(ak);
    x.extend_from_slice(nk);
    hash::hs8(hash::DS_OK, &x)
}

pub fn pd_of(ok: &Digest, d: &[F; 4]) -> Digest {
    let mut x = ok.to_vec();
    x.extend_from_slice(d);
    hash::hs8(hash::DS_PD, &x)
}

pub fn cm_of(pd: &Digest, v: &[F; 4], rho: &Digest, rcm: &Digest) -> Wide {
    let mut x = pd.to_vec();
    x.extend_from_slice(v);
    x.extend_from_slice(rho);
    x.extend_from_slice(rcm);
    hash::hs10(hash::DS_CM, &x)
}

pub fn nf_of(nk: &Digest, rho: &Digest) -> Digest {
    let mut x = nk.to_vec();
    x.extend_from_slice(rho);
    hash::hs8(hash::DS_NF, &x)
}

pub fn rho_out_of(nf0: &Digest, j: usize) -> Digest {
    let mut x = nf0.to_vec();
    x.push(F::from_usize(j));
    hash::hs8(hash::DS_RHO, &x)
}

fn random_input<R: Rng>(rng: &mut R, v: u64, dummy: bool) -> InputWitness {
    InputWitness {
        sk: random_digest(rng),
        d: core::array::from_fn(|_| rng.random()),
        v: limbs(v),
        rho: random_digest(rng),
        rcm: random_digest(rng),
        path: core::array::from_fn(|_| random_wide(rng)),
        pos_bits: [F::ZERO; MERKLE_DEPTH],
        dummy: F::from_bool(dummy),
    }
}

fn set_bits(w: &mut InputWitness, pos: u32) {
    w.pos_bits = core::array::from_fn(|k| F::from_bool((pos >> k) & 1 == 1));
}

impl TxWitness {
    /// A random honest 2→2 transaction. With `dummy_second`, input 1 is a dummy (v = 0).
    /// Otherwise both inputs are real notes in the same depth-32 tree with random siblings.
    pub fn random<R: Rng>(rng: &mut R, dummy_second: bool) -> Self {
        let fee: u64 = rng.random_range(0..(1u64 << 40));
        let v0: u64 = rng.random_range(fee..(1u64 << 62));
        let v1: u64 = if dummy_second {
            0
        } else {
            rng.random_range(0..(1u64 << 62))
        };
        let total_out = v0 + v1 - fee;
        let o0: u64 = rng.random_range(0..=total_out);
        let o1 = total_out - o0;

        let mut in0 = random_input(rng, v0, false);
        let mut in1 = random_input(rng, v1, dummy_second);
        let pos0: u32 = rng.random();
        set_bits(&mut in0, pos0);
        let (_, _, _, _, cm0, _) = derive_input(&in0);
        let root = if dummy_second {
            set_bits(&mut in1, rng.random());
            hash::merkle_root(&cm0, &in0.path, &in0.pos_bits)
        } else {
            let mut pos1: u32 = rng.random();
            while pos1 == pos0 {
                pos1 = rng.random();
            }
            set_bits(&mut in1, pos1);
            let (_, _, _, _, cm1, _) = derive_input(&in1);
            // Highest level at which the two leaf-to-root paths still differ.
            let split = 31 - (pos0 ^ pos1).leading_zeros() as usize;
            let node_at = |leaf: &Wide, w: &InputWitness, levels: usize| {
                hash::merkle_root(leaf, &w.path[..levels], &w.pos_bits[..levels])
            };
            let n0 = node_at(&cm0, &in0, split);
            let n1 = node_at(&cm1, &in1, split);
            in0.path[split] = n1;
            in1.path[split] = n0;
            for k in split + 1..MERKLE_DEPTH {
                in1.path[k] = in0.path[k];
            }
            let r0 = hash::merkle_root(&cm0, &in0.path, &in0.pos_bits);
            let r1 = hash::merkle_root(&cm1, &in1.path, &in1.pos_bits);
            assert_eq!(r0, r1, "two inputs must share the root");
            r0
        };
        let mut txid_bytes = [0u8; 32];
        rng.fill(&mut txid_bytes);
        TxWitness {
            inputs: [in0, in1],
            outputs: [
                OutputWitness {
                    pd: random_digest(rng),
                    v: limbs(o0),
                    rcm: random_digest(rng),
                },
                OutputWitness {
                    pd: random_digest(rng),
                    v: limbs(o1),
                    rcm: random_digest(rng),
                },
            ],
            pool_id: F::ONE,
            fee: limbs(fee),
            txid: pack_txid(&txid_bytes),
            root,
        }
    }
}
