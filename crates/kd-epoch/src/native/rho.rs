//! Field encodings and digests of the running state (04 §4.5.3):
//!
//! ```text
//! σ    = note_root (13) ‖ limbs16_u64(note_count) (4) ‖ nf_root (13) ‖ limbs16_u64(nf_count) (4) ‖ cbq_root (13)
//! acc  = limbs16_u128(fees_acc) (8) ‖ limbs16_u64(weight_acc) (4) ‖ limbs16_u128(cb_acc) (8) ‖ [out_index] ‖ [phase]
//!        ‖ q_new (13) ‖ q_mat (13) ‖ [matured_left] ‖ [grp] ‖ [grp_n] ‖ limbs16_u64(grp_acc) (4)
//! D(ρ) = R_h = S12(DS_STATE, limbs16_u64(h) ‖ σ)                 closed
//! D(ρ) = S12(DS_RUNSTATE, limbs16_u64(h) ‖ σ ‖ acc)               open
//! ```

use kd_consensus::sigma::StateVector;
use kd_crypto::poseidon::{DS_RUNSTATE, DS_STATE};
use p3_field::PrimeCharacteristicRing;

use crate::config::F;
use crate::native::witness::{AccW, RhoW, SigmaW};
use crate::statement::{Digest, elements_n, limbs16_u64, limbs16_u128, s12};

/// Elements of `σ` (05 §5.3; the registry fields of D105 were removed by D132).
pub const SIGMA_LEN: usize = 3 * crate::statement::WIDE + 8;
const _: () = assert!(SIGMA_LEN == 47);
/// Elements of `acc`.
pub const ACC_LEN: usize = 8 + 4 + 8 + 2 + 2 * crate::config::DIGEST + 3 + 4;
const _: () = assert!(ACC_LEN == 55);

impl SigmaW {
    /// The 47 elements of `σ`.
    pub fn elements(&self) -> Vec<F> {
        let mut v = Vec::with_capacity(SIGMA_LEN);
        v.extend_from_slice(&self.note_root);
        v.extend_from_slice(&limbs16_u64(self.note_count));
        v.extend_from_slice(&self.nf_root);
        v.extend_from_slice(&limbs16_u64(self.nf_count));
        v.extend_from_slice(&self.cbq_root);
        v
    }

    /// From the consensus state vector (`None` if a digest is non-canonical).
    pub fn from_state(s: &StateVector) -> Option<Self> {
        Some(Self {
            note_root: elements_n(&s.note_root)?,
            note_count: s.note_count,
            nf_root: elements_n(&s.nf_root)?,
            nf_count: s.nf_count,
            cbq_root: elements_n(&s.cbq_root)?,
        })
    }

    /// The consensus state vector.
    pub fn to_state(&self) -> StateVector {
        use crate::statement::bytes_of;
        let mut note_root = [0u8; kd_core::field::WIDE_BYTES];
        note_root.copy_from_slice(&bytes_of(&self.note_root));
        let mut nf_root = [0u8; kd_core::field::WIDE_BYTES];
        nf_root.copy_from_slice(&bytes_of(&self.nf_root));
        let mut cbq_root = [0u8; kd_core::field::PROOF_DIGEST_BYTES];
        cbq_root.copy_from_slice(&bytes_of(&self.cbq_root));
        StateVector {
            note_root,
            note_count: self.note_count,
            nf_root,
            nf_count: self.nf_count,
            cbq_root,
        }
    }

    /// `R_h = S12(DS_STATE, limbs16_u64(h) ‖ σ)`.
    pub fn root(&self, h: u64) -> Digest {
        let mut x = limbs16_u64(h).to_vec();
        x.extend(self.elements());
        s12(DS_STATE, &x)
    }
}

impl AccW {
    /// The 55 elements of `acc`.
    pub fn elements(&self) -> Vec<F> {
        let mut v = Vec::with_capacity(ACC_LEN);
        v.extend_from_slice(&limbs16_u128(self.fees));
        v.extend_from_slice(&limbs16_u64(self.weight));
        v.extend_from_slice(&limbs16_u128(self.cb));
        v.push(F::from_u32(self.out_index));
        v.push(F::from_u32(self.phase));
        v.extend_from_slice(&self.q_new);
        v.extend_from_slice(&self.q_mat);
        v.push(F::from_u32(self.matured_left));
        v.push(F::from_u32(self.grp));
        v.push(F::from_u32(self.grp_n));
        v.extend_from_slice(&limbs16_u64(self.grp_acc));
        v
    }
}

impl RhoW {
    /// `D(ρ)`.
    pub fn digest(&self) -> Digest {
        match &self.acc {
            None => self.sigma.root(self.h),
            Some(a) => {
                let mut x = limbs16_u64(self.h).to_vec();
                x.extend(self.sigma.elements());
                x.extend(a.elements());
                s12(DS_RUNSTATE, &x)
            }
        }
    }
}
