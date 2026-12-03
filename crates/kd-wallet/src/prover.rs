//! Proving interface glue.
//!
//! The transaction prover is injected through [`kd_core::witness::TxProver`] (the STARK prover
//! of `kd-circuit` implements it). Before proving, the wallet always runs [`check_witness`], a
//! native re-computation of every constraint of the transaction circuit (04 §4.2), so a
//! malformed witness is caught locally whatever prover is plugged in.
//!
//! With the `mock-prover` feature, [`MockProver`] / [`MockVerifier`] provide an **insecure**
//! stand-in for tests and devnets: the "proof" is the statement hash
//! `Sponge12([DS_STMT, len] ‖ statement)` (04 §4.5).

use kd_consensus::crypto::PoseidonCrypto;
use kd_core::crypto::{digest_fe, wide_bytes};
use kd_core::keys::{authorized_owner_key, owner_key, payment_destination};
use kd_core::note::{note_commitment, nullifier, output_rho};
use kd_core::statement::TxStatement;
use kd_core::tree::{DEPTH, root_from_path};
use kd_core::types::Proof;
use kd_core::witness::{ProveError, TxProver, TxWitnessData};
use kd_crypto::authsig::{self, D8, H_MAX, N_CHAINS, Signature};
use kd_crypto::poseidon::{self, DS_AK, DS_NK, Fe};

/// The auth root a signature on `txid` commits to (the computation of the circuit's signature
/// slot, 04 §4.2): the leaf from the chain ends its digest implies, up the authentication path,
/// then `A(root, h)`. `None` if the signature is malformed or its digest does not encode.
pub fn implied_auth_root(txid: &[u8; 32], sig: &Signature) -> Option<D8> {
    if sig.h > H_MAX || u64::from(sig.q) >> sig.h != 0 || sig.chains.len() != N_CHAINS {
        return None;
    }
    let beta = authsig::encode(&authsig::digest(
        sig.q,
        &sig.rho,
        &authsig::txid_elems(txid),
    ))?;
    let ends: [D8; N_CHAINS] = core::array::from_fn(|k| {
        if beta[k] {
            sig.chains[k]
        } else {
            authsig::chain_step(k, &sig.chains[k])
        }
    });
    let mut cur = authsig::leaf(&ends);
    for (l, sib) in sig.path.iter().enumerate().take(sig.h) {
        cur = if (sig.q >> l) & 1 == 0 {
            authsig::node(l, &cur, sib)
        } else {
            authsig::node(l, sib, &cur)
        };
    }
    Some(authsig::auth_root(&cur, sig.h))
}

/// Re-check every circuit constraint natively (04 §4.2, constraints 1–11, and the owner type
/// of every input against the signature slot): authorized inputs need the signature
/// ([`TxWitnessData::auth`]), whose implied auth root their `ok` commits to.
pub fn check_witness(s: &TxStatement, w: &TxWitnessData) -> Result<(), String> {
    if !w.well_formed() {
        return Err("witness shape".into());
    }
    let auth = match &w.auth {
        Some(sig) => {
            Some(implied_auth_root(&s.txid, sig).ok_or_else(|| "malformed signature".to_string())?)
        }
        None => None,
    };
    check_inputs_outputs(s, w, auth.as_ref())
}

/// [`check_witness`] before the signature exists: authorized inputs are checked against the
/// account's auth root `auth_root` (from its FVK) and [`TxWitnessData::auth`] is ignored. The
/// prover runs it before it asks the signer, so a malformed transaction never uses a leaf.
pub fn check_witness_unsigned(
    s: &TxStatement,
    w: &TxWitnessData,
    auth_root: &D8,
) -> Result<(), String> {
    if !matches!(w.inputs.len(), 2 | 8)
        || w.inputs
            .iter()
            .any(|i| i.path.len() != kd_core::tree::DEPTH)
    {
        return Err("witness shape".into());
    }
    check_inputs_outputs(s, w, Some(auth_root))
}

fn check_inputs_outputs(
    s: &TxStatement,
    w: &TxWitnessData,
    auth: Option<&D8>,
) -> Result<(), String> {
    let e = |m: &str| m.to_string();
    if w.inputs.len() != s.nullifiers.len() {
        return Err(e("witness shape"));
    }
    let c = PoseidonCrypto;
    let mut sum_in: u128 = 0;
    for (i, inp) in w.inputs.iter().enumerate() {
        let sk = digest_fe(&inp.sk).map_err(|_| e("sk"))?;
        let nk = poseidon::sponge_digest(DS_NK, &sk).map_err(|_| e("nk"))?;
        let ok = if inp.authorized {
            let a = auth.ok_or_else(|| format!("input {i}: authorized without a signature"))?;
            authorized_owner_key(a, &nk).map_err(|_| e("ok"))?
        } else {
            let ak = poseidon::sponge_digest(DS_AK, &sk).map_err(|_| e("ak"))?;
            owner_key(&ak, &nk).map_err(|_| e("ok"))?
        };
        let d: [Fe; 4] = poseidon::elements_from_bytes::<4>(&inp.d).map_err(|_| e("d"))?;
        let pd = payment_destination(&ok, &d).map_err(|_| e("pd"))?;
        let rho = digest_fe(&inp.rho).map_err(|_| e("rho"))?;
        let rcm = digest_fe(&inp.rcm).map_err(|_| e("rcm"))?;
        let cm = note_commitment(&pd, inp.value, &rho, &rcm).map_err(|_| e("cm"))?;
        let nf = nullifier(&nk, &rho).map_err(|_| e("nf"))?;
        if kd_core::crypto::digest_bytes(&nf) != s.nullifiers[i] {
            return Err(format!("input {i}: nullifier mismatch"));
        }
        if inp.dummy {
            if inp.value != 0 {
                return Err(format!("input {i}: dummy with value"));
            }
        } else {
            if inp.position >= 1u64 << DEPTH {
                return Err(format!("input {i}: position out of range"));
            }
            let root = root_from_path(&c, &wide_bytes(&cm), inp.position, &inp.path);
            if root != s.root {
                return Err(format!("input {i}: Merkle root mismatch"));
            }
        }
        sum_in += u128::from(inp.value);
    }
    let nf0 = digest_fe(&s.nullifiers[0]).map_err(|_| e("nf0"))?;
    let mut sum_out = u128::from(s.fee);
    for (j, o) in w.outputs.iter().enumerate() {
        let rho = output_rho(&nf0, u32::try_from(j).unwrap_or(0)).map_err(|_| e("rho_out"))?;
        let pd = digest_fe(&o.pd).map_err(|_| e("pd_out"))?;
        let rcm = digest_fe(&o.rcm).map_err(|_| e("rcm_out"))?;
        let cm = note_commitment(&pd, o.value, &rho, &rcm).map_err(|_| e("cm_out"))?;
        if wide_bytes(&cm) != s.cm_out[j] {
            return Err(format!("output {j}: commitment mismatch"));
        }
        sum_out += u128::from(o.value);
    }
    if sum_in != sum_out {
        return Err(format!(
            "balance: inputs {sum_in} != outputs + fee {sum_out}"
        ));
    }
    Ok(())
}

/// Placeholder used when no prover is configured: every call fails.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoProver;

impl TxProver for NoProver {
    fn prove(&self, _: &TxStatement, _: &TxWitnessData) -> Result<Proof, ProveError> {
        Err(ProveError("no transaction prover configured".into()))
    }
}

#[cfg(feature = "mock-prover")]
pub use mock::{MockProver, MockVerifier};

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn implied_auth_root_is_what_verify_checks() {
        let mut key = authsig::SigningKey::generate([Fe::reduce_u32(5); 8], 2).unwrap();
        let txid = [7u8; 32];
        for _ in 0..3 {
            let sig = key.sign(&txid).unwrap();
            assert!(authsig::verify(&key.auth_root(), &txid, &sig));
            assert_eq!(implied_auth_root(&txid, &sig), Some(key.auth_root()));
            assert_ne!(implied_auth_root(&[8u8; 32], &sig), Some(key.auth_root()));
            let mut bad = sig.clone();
            bad.q = 4;
            assert_eq!(implied_auth_root(&txid, &bad), None);
            let mut bad = sig;
            bad.chains.pop();
            assert_eq!(implied_auth_root(&txid, &bad), None);
        }
    }
}

#[cfg(feature = "mock-prover")]
mod mock {
    use kd_consensus::state::{ProofVerifier, TX_SYSTEM_ID};
    use kd_core::statement::{ChainStatement, TxStatement};
    use kd_core::types::Proof;
    use kd_core::witness::{ProveError, TxProver, TxWitnessData};

    fn statement_proof(s: &TxStatement) -> Option<Vec<u8>> {
        kd_core::crypto::statement_hash(s)
            .ok()
            .map(|h| kd_core::crypto::proof_digest_bytes(&h).to_vec())
    }

    /// **INSECURE** devnet/test prover: checks the witness natively, then outputs
    /// the statement hash `s = Sponge12([DS_STMT, len] ‖ statement)` as the "proof".
    #[derive(Clone, Copy, Debug, Default)]
    pub struct MockProver;

    impl TxProver for MockProver {
        fn prove(&self, s: &TxStatement, w: &TxWitnessData) -> Result<Proof, ProveError> {
            super::check_witness(s, w).map_err(ProveError)?;
            Ok(Proof {
                system_id: TX_SYSTEM_ID,
                bytes: statement_proof(s).ok_or_else(|| ProveError("statement hash".into()))?,
            })
        }
    }

    /// **INSECURE** verifier matching [`MockProver`] (usable by an in-process node as well).
    #[derive(Clone, Copy, Debug, Default)]
    pub struct MockVerifier;

    impl ProofVerifier for MockVerifier {
        fn verify_tx(&self, s: &TxStatement, proof: &Proof) -> bool {
            proof.system_id == TX_SYSTEM_ID && statement_proof(s).is_some_and(|p| p == proof.bytes)
        }

        /// An epoch proof is "valid" iff its bytes are the encoded chain statement.
        fn verify_epoch(&self, s: &ChainStatement, proof: &Proof) -> bool {
            proof.bytes == s.encode()
        }
    }
}
