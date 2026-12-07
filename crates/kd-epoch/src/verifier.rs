//! Chain-proof verification (05 §5.10, 04 §4.5.4–4.5.5): the node computes the 56-element chain
//! statement from headers and the proof's leaf count and payee list, and checks the proof under
//! the pinned key of `B` (`E = 0`) or `C` (`E ≥ 1`) with `vk = VK_C`.
//!
//! Checks, in order: `system_id = 2`; `len ≤ MAX_EPOCH_PROOF_BYTES`; the statement's `vk` is
//! `VK_C`; the statement's elements are canonical; bounded canonical decoding under the key
//! (the decoded proof re-encodes to the same bytes); the attached statement is the expected
//! one; native verification. Metadata inside the proof is never trusted, and panics of the
//! foreign decoder and verifier are rejections.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, OnceLock};

use p3_field::{PrimeCharacteristicRing, PrimeField32};

use kd_consensus::state::EPOCH_SYSTEM_ID;
use kd_core::statement::ChainStatement;
use kd_core::types::{MAX_EPOCH_PROOF_BYTES, Proof};

use crate::config::F;
use crate::error::EpochError;
use crate::node::attached_statement;
use crate::statement::{STATEMENT_LEN, chain as cs, digest_bytes};
use crate::system::{ParamSet, Relation, RelationId};

type Cell = OnceLock<Result<Relation, EpochError>>;

/// Where the verifier gets `B` and `C` from.
enum Keys {
    /// Embedded, hash-checked keys of the consensus set (decoded on first use).
    Pinned { base: Cell, step: Cell },
    /// Relations given by the caller (tests, non-consensus parameter sets).
    Given {
        base: Box<Relation>,
        step: Box<Relation>,
        vk_c: [u8; kd_core::field::PROOF_DIGEST_BYTES],
    },
}

/// Verifier of chain proofs.
pub struct EpochVerifier {
    set: ParamSet,
    keys: Keys,
}

impl core::fmt::Debug for EpochVerifier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EpochVerifier")
            .field("set", &self.set.name)
            .field(
                "keys",
                &match self.keys {
                    Keys::Pinned { .. } => "pinned",
                    Keys::Given { .. } => "given",
                },
            )
            .finish()
    }
}

fn rejected(s: &str) -> EpochError {
    EpochError::Rejected(s.into())
}

impl EpochVerifier {
    /// The consensus verifier (pinned v1 keys).
    pub fn v1() -> Self {
        Self {
            set: ParamSet::V1,
            keys: Keys::Pinned {
                base: OnceLock::new(),
                step: OnceLock::new(),
            },
        }
    }

    /// A verifier over explicitly given relations `B` and `C` of a non-pinned set (`VK_C` is
    /// `commit(C)`).
    pub fn with_relations(
        set: ParamSet,
        base: Relation,
        step: Relation,
    ) -> Result<Self, EpochError> {
        if base.id != RelationId::Base || step.id != RelationId::Chain {
            return Err(EpochError::Relation(
                "with_relations: expected B and C".into(),
            ));
        }
        let vk_c = crate::chain::vk_bytes(&step.verifier)?;
        Ok(Self {
            set,
            keys: Keys::Given {
                base: Box::new(base),
                step: Box::new(step),
                vk_c,
            },
        })
    }

    /// The parameter set.
    pub fn set(&self) -> &ParamSet {
        &self.set
    }

    /// `VK_C` this verifier pins.
    pub fn vk_c(&self) -> Result<[u8; kd_core::field::PROOF_DIGEST_BYTES], EpochError> {
        match &self.keys {
            Keys::Given { vk_c, .. } => Ok(*vk_c),
            Keys::Pinned { .. } => crate::keys::vk_c(&self.set)
                .ok_or_else(|| EpochError::Relation("no pinned D65 keys yet (S4)".into())),
        }
    }

    /// The relation of `id` (`B` or `C`).
    fn relation(&self, id: RelationId) -> Result<&Relation, EpochError> {
        match &self.keys {
            Keys::Given { base, step, .. } => Ok(if id == RelationId::Base {
                &**base
            } else {
                &**step
            }),
            Keys::Pinned { base, step } => {
                let cell = if id == RelationId::Base { base } else { step };
                cell.get_or_init(|| load_pinned(&self.set, id))
                    .as_ref()
                    .map_err(Clone::clone)
            }
        }
    }

    /// Verifies a chain proof against a chain statement (05 §5.10).
    pub fn verify(&self, s: &ChainStatement, proof: &Proof) -> Result<(), EpochError> {
        self.verify_elements(&s.to_elements(), proof)
    }

    /// Verifies a chain proof against the 56 statement elements `expected` (as `u32`, which
    /// must be canonical field elements; `ChainStatement::to_elements` gives them).
    pub fn verify_elements(&self, expected: &[u32], proof: &Proof) -> Result<(), EpochError> {
        if proof.system_id != EPOCH_SYSTEM_ID {
            return Err(EpochError::Malformed(format!(
                "system id {}",
                proof.system_id
            )));
        }
        let max = usize::try_from(MAX_EPOCH_PROOF_BYTES).unwrap_or(usize::MAX);
        if proof.bytes.len() > max {
            return Err(EpochError::Malformed(format!(
                "{} bytes > MAX_EPOCH_PROOF_BYTES",
                proof.bytes.len()
            )));
        }
        if expected.len() != STATEMENT_LEN {
            return Err(rejected("statement length"));
        }
        let mut elements = Vec::with_capacity(STATEMENT_LEN);
        for &x in expected {
            if x >= F::ORDER_U32 {
                return Err(rejected("non-canonical statement element"));
            }
            elements.push(F::from_u32(x));
        }
        let vk = crate::statement::digest_at(&elements, cs::VK).ok_or_else(|| rejected("vk"))?;
        if digest_bytes(&vk) != self.vk_c()? {
            return Err(rejected("vk is not VK_C"));
        }
        let epoch = crate::statement::u64_of_limbs(&elements[cs::E..cs::E + 4])
            .ok_or_else(|| rejected("epoch limbs"))?;
        let id = if epoch == 0 {
            RelationId::Base
        } else {
            RelationId::Chain
        };
        let relation = self.relation(id)?;
        catch_unwind(AssertUnwindSafe(|| {
            verify_bytes(relation, &proof.bytes, &elements)
        }))
        .unwrap_or(Err(EpochError::Panicked("epoch verifier")))
    }

    /// Decodes and checks the pinned keys and `VK_C` (startup self-check). Without pinned keys
    /// there is nothing to check (every chain proof is then rejected).
    pub fn self_check(&self) -> Result<(), EpochError> {
        if let Keys::Pinned { .. } = self.keys {
            let Some(pins) = crate::keys::pins(&self.set) else {
                return Ok(());
            };
            if pins.vk_c != kd_consensus::params::VK_C {
                return Err(EpochError::Relation(
                    "pinned VK_C differs from kd_consensus::params::VK_C".into(),
                ));
            }
        }
        self.relation(RelationId::Base)?;
        let step = self.relation(RelationId::Chain)?;
        if crate::chain::vk_bytes(&step.verifier)? != self.vk_c()? {
            return Err(EpochError::Relation("VK_C is not commit(C)".into()));
        }
        Ok(())
    }

    /// Shared handle for `kd_circuit::StarkVerifier::with_epoch_verifier`.
    pub fn into_arc(self) -> Arc<dyn kd_circuit::EpochProofVerifier> {
        Arc::new(self)
    }
}

fn load_pinned(set: &ParamSet, id: RelationId) -> Result<Relation, EpochError> {
    let pins = crate::keys::pins(set)
        .ok_or_else(|| EpochError::Relation("no pinned D65 keys yet (S4)".into()))?;
    if *set != ParamSet::V1 {
        return Err(EpochError::Relation("only the v1 keys are embedded".into()));
    }
    crate::keys::load(set, pins, &crate::keys::V1_KEYS, id)
}

/// Bounded canonical decoding, attached statement, native verification.
fn verify_bytes(relation: &Relation, bytes: &[u8], expected: &[F]) -> Result<(), EpochError> {
    let proof = relation.decode_proof(bytes)?;
    if relation.encode_proof(&proof)? != bytes {
        return Err(EpochError::Malformed("not the canonical encoding".into()));
    }
    let attached = attached_statement(&relation.verifier, &proof)
        .ok_or_else(|| EpochError::Malformed("no attached statement".into()))?;
    if attached != expected {
        return Err(rejected("attached statement differs"));
    }
    relation.verify(&proof, expected)
}

impl kd_circuit::EpochProofVerifier for EpochVerifier {
    fn verify_epoch(&self, s: &ChainStatement, proof: &Proof) -> bool {
        self.verify(s, proof).is_ok()
    }
}

/// The node's full proof verifier: transaction proofs plus pinned chain proofs.
pub fn node_verifier() -> kd_circuit::StarkVerifier {
    kd_circuit::StarkVerifier::new().with_epoch_verifier(EpochVerifier::v1().into_arc())
}
