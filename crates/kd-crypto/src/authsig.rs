//! The authorization signature of owner type 1 (spec 02 §2.8, 01 §1.2; D152): XMSS over a
//! Winternitz one-time signature with `w = 2` on the width-24 Poseidon1 permutation `π`. The
//! transaction circuit verifies it in its signature slot (04 §4.2); a signer (hardware device or
//! software) produces it.
//!
//! Every hash is one permutation in compression mode with an 8-element (248-bit) output:
//!
//! ```text
//! chain step   F(k, x)        = π([DS_WCHAIN, k, x, 0^14])[0..8]
//! leaf         acc_0 = [DS_WLEAF, 0^7];  acc_{t+1} = π(acc_t ‖ e_{2t} ‖ e_{2t+1})[0..8] + acc_t
//!              leaf = acc_76 over the 152 chain ends e_k = F(k, s_k)
//! tree node    N(l, a, b)     = π([DS_XNODE, l, a, b, 0^6])[0..8]
//! auth root    A(root, h)     = π([DS_AUTH, h, root, 0^14])[0..8]
//! digest       μ(q, ρ, txid)  = π([DS_SIGMSG, q, ρ (4), txid (11), 0^7])[0..6]
//! ```
//!
//! **Encoding.** Each digest element `μ_e = q_e·2^24 + r_e` with `q_e < 127` (otherwise the
//! signer draws another `ρ`; probability `6·2^-31` per attempt); the 144 message bits are the
//! bits of `r_0 … r_5`, least significant first, and the 8 checksum bits encode the number of
//! zero message bits. Chain `k` is revealed at position `β_k` (its bit): `σ_k = s_k` for
//! `β_k = 0` (the verifier hashes once), `σ_k = e_k` for `β_k = 1`.
//!
//! **Tree.** Height `h ≤ H_MAX = 20`; levels `l ≥ h` pass the node through (bit 0), so one
//! verification schedule serves every height. `h` is bound by the auth root.
//!
//! **State.** Keys are stateful: a leaf `q` must never sign two different messages
//! ([`SigningKey::sign`] advances the high-water mark before it returns a signature; 07 §7.13).

use zeroize::Zeroizing;

use crate::poseidon::{self, Fe};

/// Domain of the message digest.
pub const DS_SIGMSG: u32 = 40;
/// Domain of a Winternitz chain step.
pub const DS_WCHAIN: u32 = 41;
/// Initial value of the one-time public-key compression.
pub const DS_WLEAF: u32 = 42;
/// Domain of an XMSS tree node.
pub const DS_XNODE: u32 = 43;
/// Domain of the auth root.
pub const DS_AUTH: u32 = 44;
/// Domain of the signer's secret derivations (chain starts, randomizers; signer only).
pub const DS_WSK: u32 = 45;

/// Digest elements.
pub const MSG_ELEMS: usize = 6;
/// Message bits per digest element.
pub const BITS_PER_ELEM: usize = 24;
/// Message bits.
pub const MSG_BITS: usize = MSG_ELEMS * BITS_PER_ELEM;
/// Checksum bits (`MSG_BITS < 2^8`).
pub const CSUM_BITS: usize = 8;
/// Winternitz chains.
pub const N_CHAINS: usize = MSG_BITS + CSUM_BITS;
/// Chain pairs (one compression each).
pub const N_PAIRS: usize = N_CHAINS / 2;
/// Maximal XMSS height.
pub const H_MAX: usize = 20;
/// Randomizer elements.
pub const RHO_LEN: usize = 4;
/// `txid` elements (`pack_bytes_fixed` of 32 bytes).
pub const TXID_ELEMS: usize = 11;
/// Rejected value of a digest quotient `q_e`.
pub const Q_REJECT: u32 = 127;

const _: () = assert!(MSG_BITS < 1 << CSUM_BITS && N_CHAINS.is_multiple_of(2));
const _: () = assert!((Q_REJECT as u64) << BITS_PER_ELEM < poseidon::P as u64);

/// An 8-element digest.
pub type D8 = [Fe; 8];

/// Errors of the signature module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuthSigError {
    /// The tree height exceeds [`H_MAX`].
    #[error("tree height {0} exceeds {H_MAX}")]
    Height(usize),
    /// Every leaf of the key has signed (or was skipped).
    #[error("the signing key is exhausted")]
    Exhausted,
    /// The leaf is below the key's high-water mark (it may have signed already).
    #[error("leaf {0} is below the high-water mark")]
    Reused(u32),
    /// A malformed signature encoding.
    #[error("malformed signature encoding")]
    Encoding,
}

fn fe(x: u32) -> Fe {
    Fe::reduce_u32(x)
}

fn idx(x: usize) -> Fe {
    Fe::reduce_u64(x as u64)
}

fn first8(s: &[Fe; 24]) -> D8 {
    core::array::from_fn(|k| s[k])
}

/// `F(k, x)`.
pub fn chain_step(k: usize, x: &D8) -> D8 {
    let mut s = [Fe::ZERO; 24];
    s[0] = fe(DS_WCHAIN);
    s[1] = idx(k);
    s[2..10].copy_from_slice(x);
    first8(&poseidon::permuted(s))
}

/// The leaf (compressed one-time public key) of the chain ends.
pub fn leaf(ends: &[D8; N_CHAINS]) -> D8 {
    let mut acc = [Fe::ZERO; 8];
    acc[0] = fe(DS_WLEAF);
    for t in 0..N_PAIRS {
        let mut s = [Fe::ZERO; 24];
        s[..8].copy_from_slice(&acc);
        s[8..16].copy_from_slice(&ends[2 * t]);
        s[16..24].copy_from_slice(&ends[2 * t + 1]);
        let out = poseidon::permuted(s);
        acc = core::array::from_fn(|k| out[k] + acc[k]);
    }
    acc
}

/// `N(l, a, b)`.
pub fn node(l: usize, a: &D8, b: &D8) -> D8 {
    let mut s = [Fe::ZERO; 24];
    s[0] = fe(DS_XNODE);
    s[1] = idx(l);
    s[2..10].copy_from_slice(a);
    s[10..18].copy_from_slice(b);
    first8(&poseidon::permuted(s))
}

/// `A(root, h)`: the value an authorized owner key `ok = H(DS_OK, [1] ‖ A ‖ nk)` commits to.
pub fn auth_root(root: &D8, h: usize) -> D8 {
    let mut s = [Fe::ZERO; 24];
    s[0] = fe(DS_AUTH);
    s[1] = idx(h);
    s[2..10].copy_from_slice(root);
    first8(&poseidon::permuted(s))
}

/// `μ(q, ρ, txid)`.
pub fn digest(q: u32, rho: &[Fe; RHO_LEN], txid: &[Fe; TXID_ELEMS]) -> [Fe; MSG_ELEMS] {
    let mut s = [Fe::ZERO; 24];
    s[0] = fe(DS_SIGMSG);
    s[1] = fe(q);
    s[2..6].copy_from_slice(rho);
    s[6..17].copy_from_slice(txid);
    let out = poseidon::permuted(s);
    core::array::from_fn(|k| out[k])
}

/// The chain positions `β` of a digest, or `None` if an element has `q_e = 127`.
pub fn encode(mu: &[Fe; MSG_ELEMS]) -> Option<[bool; N_CHAINS]> {
    let mut bits = [false; N_CHAINS];
    let mut zeros = 0usize;
    for (e, m) in mu.iter().enumerate() {
        let x = m.value();
        if x >> BITS_PER_ELEM == Q_REJECT {
            return None;
        }
        for j in 0..BITS_PER_ELEM {
            let b = (x >> j) & 1 == 1;
            bits[e * BITS_PER_ELEM + j] = b;
            zeros += usize::from(!b);
        }
    }
    for j in 0..CSUM_BITS {
        bits[MSG_BITS + j] = (zeros >> j) & 1 == 1;
    }
    Some(bits)
}

/// The `txid` as the 11 elements of the statement (`pack_bytes_fixed`, 01 §1.1).
pub fn txid_elems(txid: &[u8; 32]) -> [Fe; TXID_ELEMS] {
    let v = crate::encoding::pack_bytes_fixed(txid);
    core::array::from_fn(|k| fe(v[k]))
}

/// A signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    /// Leaf index (`< 2^h`).
    pub q: u32,
    /// Tree height of the key.
    pub h: usize,
    /// Digest randomizer.
    pub rho: [Fe; RHO_LEN],
    /// Chain values `σ_k` (152).
    pub chains: Vec<D8>,
    /// Authentication path, leaf level first (`H_MAX` entries; zero from level `h` on).
    pub path: [D8; H_MAX],
}

impl Signature {
    /// Encoded length for tree height `h`.
    pub const fn encoded_len(h: usize) -> usize {
        4 + 1 + 4 * RHO_LEN + 32 * N_CHAINS + 32 * h
    }

    /// Canonical encoding (the signer's response to the prover): `q` (u32 LE), `h` (u8), `ρ`,
    /// the 152 chain values and the `h` siblings, each element as 4 bytes LE.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(Self::encoded_len(self.h));
        v.extend_from_slice(&self.q.to_le_bytes());
        v.push(u8::try_from(self.h).unwrap_or(u8::MAX));
        let mut put = |x: &[Fe]| {
            for e in x {
                v.extend_from_slice(&e.to_le_bytes());
            }
        };
        put(&self.rho);
        for c in &self.chains {
            put(c);
        }
        for p in self.path.iter().take(self.h) {
            put(p);
        }
        v
    }

    /// Decodes [`Self::to_bytes`]; rejects a non-canonical or malformed encoding.
    pub fn from_bytes(b: &[u8]) -> Result<Self, AuthSigError> {
        let h = usize::from(*b.get(4).ok_or(AuthSigError::Encoding)?);
        if h > H_MAX {
            return Err(AuthSigError::Height(h));
        }
        if b.len() != Self::encoded_len(h) {
            return Err(AuthSigError::Encoding);
        }
        let q = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        if u64::from(q) >> h != 0 {
            return Err(AuthSigError::Encoding);
        }
        let mut at = 5;
        let mut elem = || -> Result<Fe, AuthSigError> {
            let x = Fe::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
                .map_err(|_| AuthSigError::Encoding)?;
            at += 4;
            Ok(x)
        };
        let d8 = |elem: &mut dyn FnMut() -> Result<Fe, AuthSigError>| -> Result<D8, AuthSigError> {
            let mut d = [Fe::ZERO; 8];
            for x in &mut d {
                *x = elem()?;
            }
            Ok(d)
        };
        let mut rho = [Fe::ZERO; RHO_LEN];
        for x in &mut rho {
            *x = elem()?;
        }
        let mut chains = Vec::with_capacity(N_CHAINS);
        for _ in 0..N_CHAINS {
            chains.push(d8(&mut elem)?);
        }
        let mut path = [[Fe::ZERO; 8]; H_MAX];
        for p in path.iter_mut().take(h) {
            *p = d8(&mut elem)?;
        }
        Ok(Self {
            q,
            h,
            rho,
            chains,
            path,
        })
    }
}

/// The chain ends a signature implies, or `None` if its digest does not encode.
fn ends(txid: &[Fe; TXID_ELEMS], sig: &Signature) -> Option<[D8; N_CHAINS]> {
    if sig.chains.len() != N_CHAINS {
        return None;
    }
    let beta = encode(&digest(sig.q, &sig.rho, txid))?;
    Some(core::array::from_fn(|k| {
        if beta[k] {
            sig.chains[k]
        } else {
            chain_step(k, &sig.chains[k])
        }
    }))
}

/// Verifies `sig` on `txid` against an auth root (the native reference of the circuit's slot).
pub fn verify(auth: &D8, txid: &[u8; 32], sig: &Signature) -> bool {
    if sig.h > H_MAX || u64::from(sig.q) >> sig.h != 0 {
        return false;
    }
    let Some(e) = ends(&txid_elems(txid), sig) else {
        return false;
    };
    let mut cur = leaf(&e);
    for (l, sib) in sig.path.iter().enumerate().take(sig.h) {
        cur = if (sig.q >> l) & 1 == 0 {
            node(l, &cur, sib)
        } else {
            node(l, sib, &cur)
        };
    }
    auth_root(&cur, sig.h) == *auth
}

/// A stateful XMSS signing key (the whole tree in memory; a device keeps a BDS-style traversal
/// state instead).
#[derive(Clone)]
pub struct SigningKey {
    seed: Zeroizing<D8>,
    h: usize,
    /// `levels[l][j]`: node `j` of level `l` (level 0: leaves).
    levels: Vec<Vec<D8>>,
    /// High-water mark: the next unused leaf.
    next: u32,
}

impl core::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SigningKey")
            .field("h", &self.h)
            .field("next", &self.next)
            .finish_non_exhaustive()
    }
}

/// Secret chain start `s_k` of leaf `q`.
fn chain_start(seed: &D8, q: u32, k: usize) -> D8 {
    let mut s = [Fe::ZERO; 24];
    s[0] = fe(DS_WSK);
    s[1] = fe(q);
    s[2] = idx(k);
    s[3..11].copy_from_slice(seed);
    first8(&poseidon::permuted(s))
}

/// The leaf of index `q` of the key with secret seed `seed`.
pub fn leaf_of(seed: &D8, q: u32) -> D8 {
    let ends: [D8; N_CHAINS] = core::array::from_fn(|k| chain_step(k, &chain_start(seed, q, k)));
    leaf(&ends)
}

impl SigningKey {
    /// Key generation from the secret seed: `2^h` leaves of 152 + 152 + 76 permutations each,
    /// then the tree. `leaves` may supply the leaves (computed in parallel by the caller with
    /// [`leaf_of`]); they are recomputed otherwise.
    pub fn generate(seed: D8, h: usize) -> Result<Self, AuthSigError> {
        if h > H_MAX {
            return Err(AuthSigError::Height(h));
        }
        let leaves = (0..1u32 << h).map(|q| leaf_of(&seed, q)).collect();
        Self::from_leaves(seed, h, leaves)
    }

    /// The key of `seed` from its precomputed leaves (`leaves[q] = leaf_of(seed, q)`).
    pub fn from_leaves(seed: D8, h: usize, leaves: Vec<D8>) -> Result<Self, AuthSigError> {
        if h > H_MAX {
            return Err(AuthSigError::Height(h));
        }
        if leaves.len() != 1 << h {
            return Err(AuthSigError::Encoding);
        }
        let mut levels = vec![leaves];
        for l in 0..h {
            let up = levels[l]
                .chunks_exact(2)
                .map(|p| node(l, &p[0], &p[1]))
                .collect();
            levels.push(up);
        }
        Ok(Self {
            seed: Zeroizing::new(seed),
            h,
            levels,
            next: 0,
        })
    }

    /// Tree height.
    pub fn height(&self) -> usize {
        self.h
    }

    /// The XMSS root.
    pub fn root(&self) -> D8 {
        self.levels[self.h][0]
    }

    /// The auth root `A(root, h)`.
    pub fn auth_root(&self) -> D8 {
        auth_root(&self.root(), self.h)
    }

    /// The high-water mark: the next unused leaf.
    pub fn next_leaf(&self) -> u32 {
        self.next
    }

    /// Raises the high-water mark to `floor` (restore, 07 §7.13); never lowers it.
    pub fn raise_floor(&mut self, floor: u32) {
        self.next = self.next.max(floor);
    }

    /// Leaves left.
    pub fn remaining(&self) -> u64 {
        (1u64 << self.h).saturating_sub(u64::from(self.next))
    }

    /// Signs `txid` with the next leaf. The high-water mark advances before the signature is
    /// released; fails once the key is exhausted.
    pub fn sign(&mut self, txid: &[u8; 32]) -> Result<Signature, AuthSigError> {
        if self.remaining() == 0 {
            return Err(AuthSigError::Exhausted);
        }
        let q = self.next;
        self.next += 1;
        Ok(self.sign_leaf(q, txid))
    }

    fn sign_leaf(&self, q: u32, txid: &[u8; 32]) -> Signature {
        let t = txid_elems(txid);
        // Deterministic randomizer: ρ = π([DS_WSK, q, 2^24 + attempt, seed, txid])[0..4].
        let (rho, beta) = (0u32..)
            .find_map(|attempt| {
                let mut s = [Fe::ZERO; 24];
                s[0] = fe(DS_WSK);
                s[1] = fe(q);
                s[2] = fe((1 << 24) + attempt);
                s[3..11].copy_from_slice(&self.seed[..]);
                s[11..22].copy_from_slice(&t);
                let out = poseidon::permuted(s);
                let rho: [Fe; RHO_LEN] = core::array::from_fn(|k| out[k]);
                encode(&digest(q, &rho, &t)).map(|b| (rho, b))
            })
            .unwrap_or_else(|| unreachable!("an encodable digest is found"));
        let chains = (0..N_CHAINS)
            .map(|k| {
                let s = chain_start(&self.seed, q, k);
                if beta[k] { chain_step(k, &s) } else { s }
            })
            .collect();
        let path = core::array::from_fn(|l| {
            if l < self.h {
                self.levels[l][((q >> l) ^ 1) as usize]
            } else {
                [Fe::ZERO; 8]
            }
        });
        Signature {
            q,
            h: self.h,
            rho,
            chains,
            path,
        }
    }
}

/// The dummy signature of a transaction without type-1 inputs (04 §4.3): a one-time key
/// (`h = 0`) from the prover's random `seed` signs `txid`. Nothing spends to its auth root; the
/// slot hides it like any other witness.
pub fn dummy_signature(seed: D8, txid: &[u8; 32]) -> Signature {
    let seed = Zeroizing::new(seed);
    let key = SigningKey {
        levels: vec![vec![leaf_of(&seed, 0)]],
        seed,
        h: 0,
        next: 0,
    };
    key.sign_leaf(0, txid)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed(s: usize) -> D8 {
        core::array::from_fn(|k| idx(s * 100 + k))
    }

    #[test]
    fn sign_verify_and_state() {
        let mut key = SigningKey::generate(seed(10), 3).expect("key");
        let auth = key.auth_root();
        let txid = [7u8; 32];
        let mut sigs = Vec::new();
        for _ in 0..8 {
            let sig = key.sign(&txid).expect("leaf left");
            assert!(verify(&auth, &txid, &sig));
            assert_eq!(Signature::from_bytes(&sig.to_bytes()), Ok(sig.clone()));
            sigs.push(sig);
        }
        assert_eq!(key.sign(&txid), Err(AuthSigError::Exhausted));
        let sig = &sigs[5];
        assert_eq!(sig.q, 5);
        assert!(!verify(&auth, &[8u8; 32], sig));
        let mut bad = sig.clone();
        bad.chains[3][0] += Fe::ONE;
        assert!(!verify(&auth, &txid, &bad));
        let mut bad = sig.clone();
        bad.q ^= 1;
        assert!(!verify(&auth, &txid, &bad));
        let mut bad = sig.clone();
        bad.h = 4;
        assert!(!verify(&auth, &txid, &bad));
        assert_eq!(sig.to_bytes().len(), 4 + 1 + 16 + 32 * 152 + 32 * 3);
        let d = dummy_signature(seed(3), &txid);
        assert_eq!(d.h, 0);
        let e = ends(&txid_elems(&txid), &d).expect("encodes");
        assert!(verify(&auth_root(&leaf(&e), 0), &txid, &d));
    }

    #[test]
    fn high_water_mark_only_rises() {
        let mut key = SigningKey::generate(seed(11), 2).expect("key");
        key.raise_floor(3);
        assert_eq!(key.next_leaf(), 3);
        key.raise_floor(1);
        assert_eq!(key.next_leaf(), 3);
        assert_eq!(key.sign(&[1; 32]).expect("leaf").q, 3);
        assert_eq!(key.sign(&[1; 32]), Err(AuthSigError::Exhausted));
    }

    #[test]
    fn encoding_rejects_malformed() {
        let mut key = SigningKey::generate(seed(12), 1).expect("key");
        let b = key.sign(&[2; 32]).expect("leaf").to_bytes();
        assert!(Signature::from_bytes(&b[..b.len() - 1]).is_err());
        let mut bad = b.clone();
        bad[4] = 21;
        assert!(Signature::from_bytes(&bad).is_err());
        let mut bad = b.clone();
        bad[0] = 2; // q = 2 ≥ 2^1
        assert!(Signature::from_bytes(&bad).is_err());
        let mut bad = b;
        bad[5..9].copy_from_slice(&poseidon::P.to_le_bytes());
        assert!(Signature::from_bytes(&bad).is_err());
    }

    #[test]
    fn checksum_counts_zero_bits() {
        let mu: [Fe; MSG_ELEMS] = [fe(0), fe(0xFF_FFFF), fe(1), fe(0), fe(0), fe(126 << 24)];
        let b = encode(&mu).expect("encodes");
        let ones = b[..MSG_BITS].iter().filter(|x| **x).count();
        let c: usize = (0..CSUM_BITS)
            .map(|j| usize::from(b[MSG_BITS + j]) << j)
            .sum();
        assert_eq!(c, MSG_BITS - ones);
        assert!(encode(&[fe(127 << 24), fe(0), fe(0), fe(0), fe(0), fe(0)]).is_none());
    }
}
