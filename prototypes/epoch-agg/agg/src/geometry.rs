//! Circuit-side Poseidon2 geometry matching `plonky3_tx::config::geometry`.
//!
//! Plonky3-recursion verifies a quintic proof with a D=1 Poseidon2 table: every lane holds one
//! base-field element, and binary Merkle compression needs `rate = capacity = width / 2`, so the
//! digest length is `width / 2`. Unpatched upstream only has the width-16 (8-element digest)
//! table for D=1 binary Merkle trees; the vendored patch adds width 24 (12-element digests).

use p3_circuit::CircuitBuilder;
use p3_circuit::ops::{Poseidon2Config, generate_poseidon2_trace};

use crate::{Challenge, F, LiftPermToQuintic};
pub use plonky3_tx::config::{PCS_DIGEST, PCS_RATE, PCS_WIDTH, PcsPerm, pcs_perm};

#[cfg(feature = "w16-geometry")]
mod imp {
    use super::*;
    pub type CircuitParams = p3_circuit::ops::KoalaBearD1Width16;
    pub const P2_CONFIG: Poseidon2Config = Poseidon2Config::KOALA_BEAR_D1_W16;

    pub fn enable_poseidon2(cb: &mut CircuitBuilder<Challenge>) {
        cb.enable_poseidon2_perm_base::<CircuitParams, _>(
            generate_poseidon2_trace::<Challenge, CircuitParams>,
            LiftPermToQuintic::<F, PcsPerm, 16>::new(pcs_perm()),
        );
    }
}

#[cfg(not(any(feature = "w16-geometry", feature = "m2-geometry")))]
mod imp {
    use super::*;
    pub type CircuitParams = p3_circuit::ops::KoalaBearD1Width24;
    pub const P2_CONFIG: Poseidon2Config = Poseidon2Config::KOALA_BEAR_D1_W24;

    pub fn enable_poseidon2(cb: &mut CircuitBuilder<Challenge>) {
        cb.enable_poseidon2_perm_base_width_24::<CircuitParams, _>(
            generate_poseidon2_trace::<Challenge, CircuitParams>,
            LiftPermToQuintic::<F, PcsPerm, 24>::new(pcs_perm()),
        );
    }
}

#[cfg(feature = "m2-geometry")]
compile_error!(
    "the M2 geometry (rate 14, 10-element digests) cannot be verified by Plonky3-recursion: \
     its D=1 binary Merkle table requires rate = capacity = width/2"
);

pub use imp::*;

/// Enable every non-primitive op the verifier circuit needs.
pub fn prepare_circuit(cb: &mut CircuitBuilder<Challenge>) {
    enable_poseidon2(cb);
    cb.enable_recompose::<F>(p3_circuit::ops::generate_recompose_trace::<F, Challenge>);
    cb.set_recompose_coeff_ctl_for_decompose_links(true);
}
