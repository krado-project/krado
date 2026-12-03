//! Random honest transactions built with the native hash functions only (tests, benchmarks).

use std::collections::BTreeMap;

use kd_core::crypto::{digest_bytes, wide_bytes};
use kd_core::keys::{owner_key, payment_destination};
use kd_core::note::{note_commitment, nullifier, output_rho};
use kd_core::statement::TxStatement;
use kd_core::witness::{OutputNote, SpendInput, TxWitnessData};
use kd_crypto::poseidon::{self as native, DS_AK, DS_NK, DigestFe, Fe, WideFe};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

/// A statement and a witness satisfying it.
#[derive(Clone, Debug)]
pub struct Tx {
    /// Public statement.
    pub statement: TxStatement,
    /// Private witness.
    pub witness: TxWitnessData,
}

fn fe(r: &mut StdRng) -> Fe {
    Fe::reduce_u64(r.random::<u64>())
}

fn digest(r: &mut StdRng) -> DigestFe {
    core::array::from_fn(|_| fe(r))
}

fn wide(r: &mut StdRng) -> WideFe {
    core::array::from_fn(|_| fe(r))
}

struct Note {
    sk: DigestFe,
    d: [Fe; 4],
    rho: DigestFe,
    rcm: DigestFe,
    nk: DigestFe,
    cm: WideFe,
}

/// A transaction spending `ins` (value, dummy) into two outputs; the fee is the difference.
///
/// # Panics
/// If the outputs exceed the inputs or the fee does not fit in `u64`.
pub fn build_tx(seed: u64, ins: &[(u64, bool)], outs: [u64; 2]) -> Tx {
    build_tx_auth(seed, ins, outs, &[], None)
}

/// [`build_tx`] where the inputs listed in `authorized` are notes of an authorized account
/// (owner type 1, spec 02 §2.8) with the signing key `key`, which signs the transaction id.
///
/// # Panics
/// As [`build_tx`]; if an input is authorized without a key or the key is exhausted.
pub fn build_tx_auth(
    seed: u64,
    ins: &[(u64, bool)],
    outs: [u64; 2],
    authorized: &[usize],
    key: Option<&mut kd_crypto::authsig::SigningKey>,
) -> Tx {
    let auth_root = key.as_ref().map(|k| k.auth_root());
    let mut r = StdRng::seed_from_u64(seed);
    let n = ins.len();
    let total_in: u128 = ins.iter().map(|x| u128::from(x.0)).sum();
    let total_out = u128::from(outs[0]) + u128::from(outs[1]);
    let fee = u64::try_from(total_in - total_out).expect("fee fits in u64");
    let mut positions: Vec<u64> = Vec::new();
    while positions.len() < n {
        let p = r.random::<u64>() & 0xffff_ffff;
        if !positions.contains(&p) {
            positions.push(p);
        }
    }
    let notes: Vec<Note> = ins
        .iter()
        .enumerate()
        .map(|(k, &(v, _))| {
            let sk = digest(&mut r);
            let d = core::array::from_fn(|_| fe(&mut r));
            let rho = digest(&mut r);
            let rcm = digest(&mut r);
            let ak = native::sponge_digest(DS_AK, &sk).expect("sponge");
            let nk = native::sponge_digest(DS_NK, &sk).expect("sponge");
            let ok = if authorized.contains(&k) {
                let a = auth_root.expect("an authorized input needs a key");
                kd_core::keys::authorized_owner_key(&a, &nk).expect("ok")
            } else {
                owner_key(&ak, &nk).expect("ok")
            };
            let pd = payment_destination(&ok, &d).expect("pd");
            let cm = note_commitment(&pd, v, &rho, &rcm).expect("cm");
            Note {
                sk,
                d,
                rho,
                rcm,
                nk,
                cm,
            }
        })
        .collect();
    // Sparse depth-32 tree over the leaves; missing siblings are random.
    let mut level: BTreeMap<u64, WideFe> = BTreeMap::new();
    for (k, note) in notes.iter().enumerate() {
        level.insert(positions[k], note.cm);
    }
    let mut paths: Vec<Vec<WideFe>> = vec![Vec::new(); n];
    for _ in 0..kd_core::tree::DEPTH {
        let keys: Vec<u64> = level.keys().copied().collect();
        for k in keys {
            level.entry(k ^ 1).or_insert_with(|| wide(&mut r));
        }
        for (k, path) in paths.iter_mut().enumerate() {
            let idx = positions[k] >> path.len();
            path.push(level[&(idx ^ 1)]);
        }
        let mut up = BTreeMap::new();
        for (&k, v) in &level {
            if k & 1 == 0 {
                up.insert(k >> 1, native::h2(v, &level[&(k | 1)]));
            }
        }
        level = up;
    }
    let root = *level.values().next().expect("root");
    let nfs: Vec<DigestFe> = notes
        .iter()
        .map(|nt| nullifier(&nt.nk, &nt.rho).expect("nf"))
        .collect();
    let mut cm_out = [[0u8; 40]; 2];
    let mut outputs = Vec::new();
    for (j, &v) in outs.iter().enumerate() {
        let pd = digest(&mut r);
        let rcm = digest(&mut r);
        let rho = output_rho(&nfs[0], u32::try_from(j).expect("j")).expect("rho");
        cm_out[j] = wide_bytes(&note_commitment(&pd, v, &rho, &rcm).expect("cm"));
        outputs.push(OutputNote {
            pd: digest_bytes(&pd),
            value: v,
            rcm: digest_bytes(&rcm),
        });
    }
    let inputs = notes
        .iter()
        .enumerate()
        .map(|(k, nt)| SpendInput {
            sk: digest_bytes(&nt.sk),
            d: native::elements_to_bytes(&nt.d)
                .try_into()
                .expect("16 bytes"),
            value: ins[k].0,
            rho: digest_bytes(&nt.rho),
            rcm: digest_bytes(&nt.rcm),
            path: paths[k].iter().map(wide_bytes).collect(),
            position: positions[k],
            dummy: ins[k].1,
            authorized: authorized.contains(&k),
        })
        .collect();
    let mut txid = [0u8; 32];
    for b in &mut txid {
        *b = r.random();
    }
    let auth = key.map(|k| k.sign(&txid).expect("signing key exhausted"));
    Tx {
        statement: TxStatement {
            pool_id: 1,
            root: wide_bytes(&root),
            nullifiers: nfs.iter().map(digest_bytes).collect(),
            cm_out,
            fee,
            txid,
        },
        witness: TxWitnessData {
            inputs,
            outputs: [outputs[0].clone(), outputs[1].clone()],
            auth,
        },
    }
}

/// A fixed one-time seed for the dummy signature of test witnesses (the prover draws a random
/// one for every proof).
pub fn test_dummy_seed(seed: u64) -> kd_crypto::authsig::D8 {
    core::array::from_fn(|k| kd_crypto::poseidon::Fe::reduce_u64(seed * 1_000 + k as u64 + 1))
}

/// A random honest `n_in → 2` transaction with large values (carries in every limb).
pub fn honest(n_in: usize, seed: u64) -> Tx {
    let mut ins: Vec<(u64, bool)> = (0..n_in as u64)
        .map(|k| (1_000_000 + 77 * k, false))
        .collect();
    ins[0].0 = u64::MAX / 16;
    let total: u64 = ins.iter().map(|x| x.0).sum();
    build_tx(seed, &ins, [total / 3, total / 3 + 12_345])
}
