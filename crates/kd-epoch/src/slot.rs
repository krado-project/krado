//! In-circuit verification of one node proof ("slot") whose relation is selected from a list of
//! **commitment sources**: pinned relations (constant commitments) or a commitment given by
//! circuit targets (a cyclic relation's own key `vk`, carried as a public statement value; 04
//! §4.5.4). Ported from the P0 prototype (`docs/design/state-proofs.md` §13).
//!
//! The verifier circuit of a slot is built from a trusted *template* relation: the table AIRs,
//! heights, statement layout and non-statement table public values are the template's; only the
//! preprocessed commitment comes from the child (relations of one profile differ only in the
//! commitment). A pinned source must be compatible with the template (checked here); a target
//! source must be checked by the caller once the relation it names exists ([`same_shape`] — the
//! fixed point of a cyclic relation).

use p3_circuit::ExprId;
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing};
use p3_lookup::logup::LogUpGadget;
use p3_recursion::backend::transcript::replay_trusted_batch_layer_transcript;
use p3_recursion::pcs::fri::{
    FriProofTargets, InputProofTargets, MerkleCapTargets, RecExtensionValMmcs, RecValMmcs, Witness,
};
use p3_recursion::pcs::rate_squeeze::rate_squeeze_fri_private_values;
use p3_recursion::pcs::restore_fri_query_paths;
use p3_recursion::traits::Recursive;
use p3_recursion::verifier::verify_trusted_p3_batch_proof_circuit;
use p3_recursion::{BatchStarkVerifierInputsBuilder, OpeningTranscript, observe_opened_values};

use crate::config::{
    Challenge, F, NODE_DIGEST, NodeConfig, NodeMerkleCompress, NodeMerkleHash, NodeParams,
    SPONGE_RATE, WIDTH,
};
use crate::error::EpochError;
use crate::gadgets::basic::{Cb, constrain_equal};
use crate::geometry::PERM_CONFIG;
use crate::node::{D, NodeProof, NodeVerifier, attached_statement};

type NodeComm = MerkleCapTargets<F, NODE_DIGEST>;
type NodeRecMmcs = RecValMmcs<F, NODE_DIGEST, NodeMerkleHash, NodeMerkleCompress>;
type NodeInputProof = InputProofTargets<F, Challenge, NodeRecMmcs>;
type NodeOpening = FriProofTargets<
    F,
    Challenge,
    RecExtensionValMmcs<F, Challenge, NODE_DIGEST, NodeRecMmcs>,
    NodeInputProof,
    Witness<F>,
>;
type NodeVerifierInputs = BatchStarkVerifierInputsBuilder<NodeConfig, NodeComm, NodeOpening>;

fn rel(e: impl core::fmt::Debug) -> EpochError {
    EpochError::Relation(format!("slot: {e:?}"))
}

/// Commitment limbs of a relation as challenge-field constants.
fn commitment_limbs(v: &NodeVerifier) -> Result<Vec<Challenge>, EpochError> {
    let c = v
        .common_data()
        .preprocessed
        .as_ref()
        .ok_or_else(|| rel("child relation without preprocessing"))?;
    Ok(<NodeComm as Recursive<Challenge>>::get_values(
        &c.commitment,
    ))
}

/// The preprocessed commitment of a relation as base-field elements (`vk`, 04 §4.5.4).
pub fn commitment(v: &NodeVerifier) -> Result<Vec<F>, EpochError> {
    commitment_limbs(v)?
        .iter()
        .map(|c| {
            let coeffs = <Challenge as BasedVectorSpace<F>>::as_basis_coefficients_slice(c);
            if coeffs[1..].iter().any(|x| *x != F::ZERO) {
                return Err(rel("commitment limb outside the base field"));
            }
            Ok(coeffs[0])
        })
        .collect()
}

/// Checks that `other` differs from `template` at most in its preprocessed commitment.
pub fn check_compatible(template: &NodeVerifier, other: &NodeVerifier) -> Result<(), EpochError> {
    let (a, b) = (template.relation(), other.relation());
    let same_npos = a.non_primitives().len() == b.non_primitives().len()
        && a.non_primitives()
            .iter()
            .zip(b.non_primitives())
            .all(|(x, y)| {
                x.op_type() == y.op_type()
                    && x.lanes() == y.lanes()
                    && x.air_variant() == y.air_variant()
            });
    let (pa, pb) = (
        &template.common_data().preprocessed,
        &other.common_data().preprocessed,
    );
    let same_prep = match (pa, pb) {
        (Some(x), Some(y)) => {
            let meta = |m: &Option<p3_batch_stark::common::PreprocessedInstanceMeta>| {
                m.as_ref().map(|m| (m.matrix_index, m.width, m.degree_bits))
            };
            x.instances
                .iter()
                .map(meta)
                .eq(y.instances.iter().map(meta))
                && x.matrix_to_instance == y.matrix_to_instance
        }
        _ => false,
    };
    if a.trace_degree_bits() != b.trace_degree_bits()
        || a.table_packing() != b.table_packing()
        || a.ext_degree() != b.ext_degree()
        || a.reduction() != b.reduction()
        || a.alu_variant() != b.alu_variant()
        || a.constraint_profile() != b.constraint_profile()
        || template.statement_layout() != other.statement_layout()
        || !same_npos
        || !same_prep
    {
        return Err(rel(
            "allowed child relations differ in more than the commitment",
        ));
    }
    Ok(())
}

/// `true` iff `a` and `b` differ at most in their commitment **and** have the same
/// non-statement table public values: a proof of `b` can then be verified by a slot built from
/// template `a`. `st_a`, `st_b`: any statements of the right length.
pub fn same_shape(a: &NodeVerifier, st_a: &[F], b: &NodeVerifier, st_b: &[F]) -> bool {
    if check_compatible(a, b).is_err() {
        return false;
    }
    let Some(idx) = a.statement_layout().table_instance() else {
        return false;
    };
    match (a.table_public_values(st_a), b.table_public_values(st_b)) {
        (Ok(x), Ok(y)) => {
            x.len() == y.len()
                && x.iter()
                    .zip(&y)
                    .enumerate()
                    .all(|(i, (p, q))| i == idx || p == q)
        }
        _ => false,
    }
}

/// Where an allowed child relation's commitment comes from.
#[derive(Clone, Copy)]
pub enum Source<'a> {
    /// A pinned relation: its commitment is a circuit constant.
    Pinned(&'a NodeVerifier),
    /// A commitment given by `NODE_DIGEST` circuit targets.
    Target(&'a [ExprId]),
}

impl core::fmt::Debug for Source<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Pinned(_) => f.write_str("Pinned"),
            Self::Target(_) => f.write_str("Target"),
        }
    }
}

/// One child slot of a node circuit.
pub struct Slot {
    inputs: NodeVerifierInputs,
    template: NodeVerifier,
    sample_statement: Vec<F>,
    params: NodeParams,
    /// Number of commitment sources (selectors are allocated when there is more than one).
    pub sources: usize,
    /// The child's statement targets (public inputs of the node circuit).
    pub statement: Vec<ExprId>,
    /// The selector targets of [`Slot::pin`] (one-hot private inputs; empty with one source).
    pub selectors: Vec<ExprId>,
}

impl core::fmt::Debug for Slot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Slot")
            .field("sources", &self.sources)
            .finish_non_exhaustive()
    }
}

/// One child presented to a slot at run time.
#[derive(Clone, Copy)]
pub struct Child<'a> {
    /// The proof.
    pub proof: &'a NodeProof,
    /// The verifier of the relation the proof was made for (its commitment is fed to the circuit).
    pub verifier: &'a NodeVerifier,
    /// The proof's statement.
    pub statement: &'a [F],
    /// Index of the commitment source to select.
    pub source: usize,
}

impl core::fmt::Debug for Child<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Child")
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

impl Slot {
    /// Allocates the verifier circuit of a child of `template` (`sample` is an honest proof of
    /// the template; only its shape is used). Call [`Slot::pin`] after all slots are allocated.
    pub fn allocate(
        cb: &mut Cb,
        template: &NodeVerifier,
        sample: &NodeProof,
        params: &NodeParams,
    ) -> Result<Self, EpochError> {
        let stmt_instance = template
            .statement_layout()
            .table_instance()
            .ok_or_else(|| rel("child has no statement"))?;
        let sample_statement =
            attached_statement(template, sample).ok_or_else(|| rel("sample has no statement"))?;
        let fri = params.fri_verifier_params();
        let (inputs, mmcs_ops) = verify_trusted_p3_batch_proof_circuit::<
            NodeConfig,
            NodeComm,
            NodeInputProof,
            NodeOpening,
            _,
            _,
            WIDTH,
            SPONGE_RATE,
            D,
        >(
            template,
            cb,
            sample,
            &sample_statement,
            &fri,
            &LogUpGadget::new(),
            PERM_CONFIG,
        )
        .map_err(rel)?;
        // Under the rate-squeeze geometry no MMCS op takes private data: the siblings are
        // private inputs (`Slot::pack`).
        if !mmcs_ops.is_empty() {
            return Err(rel(
                "MMCS ops with private data under the rate-squeeze geometry",
            ));
        }
        let statement = inputs.air_public_targets[stmt_instance].clone();
        Ok(Self {
            inputs,
            template: template.clone(),
            sample_statement,
            params: *params,
            sources: 0,
            statement,
            selectors: Vec::new(),
        })
    }

    /// Constrains the child's commitment to one of `sources` (one-hot selectors as private
    /// inputs, allocated here, when there is more than one) and every non-statement table public
    /// value to the template's.
    pub fn pin(&mut self, cb: &mut Cb, sources: &[Source<'_>]) -> Result<(), EpochError> {
        if sources.is_empty() {
            return Err(rel("no commitment source"));
        }
        let fixed = self
            .template
            .table_public_values(&self.sample_statement)
            .map_err(rel)?;
        for s in sources {
            if let Source::Pinned(v) = s {
                check_compatible(&self.template, v)?;
                if !same_shape(
                    &self.template,
                    &self.sample_statement,
                    v,
                    &self.sample_statement,
                ) {
                    return Err(rel("pinned relation has other fixed table values"));
                }
            }
        }
        let sel: Vec<ExprId> = if sources.len() > 1 {
            let s: Vec<ExprId> = (0..sources.len())
                .map(|_| cb.alloc_private_input("slot selector"))
                .collect();
            cb.assert_exactly_one(&s).map_err(rel)?;
            s
        } else {
            vec![cb.define_const(Challenge::ONE)]
        };
        let mut values: Vec<Vec<ExprId>> = Vec::with_capacity(sources.len());
        for s in sources {
            match s {
                Source::Pinned(v) => {
                    let c = commitment_limbs(v)?;
                    values.push(c.iter().map(|&x| cb.define_const(x)).collect());
                }
                Source::Target(t) => {
                    if t.len() != NODE_DIGEST {
                        return Err(rel("commitment target length"));
                    }
                    values.push(t.to_vec());
                }
            }
        }
        let comm = self
            .inputs
            .common_data
            .preprocessed_commitment()
            .ok_or_else(|| rel("child targets without preprocessing"))?;
        let targets: Vec<ExprId> = comm.cap_targets.iter().flatten().copied().collect();
        if targets.len() != NODE_DIGEST {
            return Err(rel("commitment length"));
        }
        for (j, &t) in targets.iter().enumerate() {
            let v = if values.len() == 1 {
                values[0][j]
            } else {
                let mut acc = ExprId::ZERO;
                for (i, &s) in sel.iter().enumerate() {
                    acc = cb.mul_add(s, values[i][j], acc);
                }
                acc
            };
            constrain_equal(cb, t, v);
        }
        let stmt_instance = self
            .template
            .statement_layout()
            .table_instance()
            .ok_or_else(|| rel("child has no statement"))?;
        for (i, targets) in self.inputs.air_public_targets.iter().enumerate() {
            if i == stmt_instance {
                continue;
            }
            for (k, &t) in targets.iter().enumerate() {
                let x = fixed
                    .get(i)
                    .and_then(|x| x.get(k))
                    .copied()
                    .ok_or_else(|| rel("table public values"))?;
                let c = cb.define_const(Challenge::from(x));
                constrain_equal(cb, t, c);
            }
        }
        self.sources = sources.len();
        if sources.len() > 1 {
            self.selectors = sel;
        }
        Ok(())
    }

    /// The child's commitment targets (constrained by [`Slot::pin`]).
    pub fn commitment_targets(&self) -> Result<Vec<ExprId>, EpochError> {
        let comm = self
            .inputs
            .common_data
            .preprocessed_commitment()
            .ok_or_else(|| rel("child targets without preprocessing"))?;
        Ok(comm.cap_targets.iter().flatten().copied().collect())
    }

    /// Public and private input values of the verifier part: the proof's values, then the
    /// rate-squeeze Merkle siblings of the FRI openings (`docs/design/pq128-epoch.md` §2.3; the
    /// in-circuit FRI verifier allocates them after the proof's targets).
    pub fn pack(&self, child: &Child<'_>) -> Result<(Vec<Challenge>, Vec<Challenge>), EpochError> {
        self.pack_with_paths(child, child)
    }

    /// [`Slot::pack`] with the proof values of `packed` and the FRI Merkle siblings restored
    /// from `paths` (tests: a change of a packed value that leaves the transcript alone).
    pub fn pack_with_paths(
        &self,
        packed: &Child<'_>,
        paths: &Child<'_>,
    ) -> Result<(Vec<Challenge>, Vec<Challenge>), EpochError> {
        let tables = packed
            .verifier
            .table_public_values(packed.statement)
            .map_err(|e| EpochError::Circuit(e.to_string()))?;
        let (public, mut private) =
            self.inputs
                .pack_values(&tables, &packed.proof.proof, packed.verifier.common_data());
        private.extend(self.sibling_values(paths)?);
        Ok((public, private))
    }

    /// Selector values (private inputs of [`Slot::pin`]); empty with one source. `forced`
    /// overrides the one-hot vector (tests).
    pub fn selector_values(
        &self,
        child: &Child<'_>,
        forced: Option<&[Challenge]>,
    ) -> Result<Vec<Challenge>, EpochError> {
        if self.sources <= 1 {
            return Ok(Vec::new());
        }
        if let Some(f) = forced {
            if f.len() != self.sources {
                return Err(EpochError::Circuit("selector length".into()));
            }
            return Ok(f.to_vec());
        }
        if child.source >= self.sources {
            return Err(EpochError::Circuit("source index out of range".into()));
        }
        Ok((0..self.sources)
            .map(|j| {
                if j == child.source {
                    Challenge::ONE
                } else {
                    Challenge::ZERO
                }
            })
            .collect())
    }

    /// The child's FRI Merkle siblings (rate-squeeze private inputs, allocation order).
    fn sibling_values(&self, child: &Child<'_>) -> Result<Vec<Challenge>, EpochError> {
        let circ = |e: String| EpochError::Circuit(e);
        let OpeningTranscript {
            mut challenger,
            commitments_with_opening_points,
        } = replay_trusted_batch_layer_transcript::<NodeConfig, D>(
            child.verifier,
            child.proof,
            child.statement,
        )
        .map_err(|e| circ(format!("transcript replay: {e:?}")))?;
        observe_opened_values::<NodeConfig>(
            &mut challenger,
            &commitments_with_opening_points,
            self.params.batch_pow_bits,
        );
        let claims: Vec<_> = commitments_with_opening_points
            .iter()
            .cloned()
            .map(Into::into)
            .collect();
        let mmcs = NodeParams::mmcs();
        let paths = restore_fri_query_paths(
            &self.params.fri_params(),
            &mmcs,
            &mmcs,
            &child.proof.proof.opening_proof,
            &mut challenger,
            &claims,
        )
        .map_err(|e| circ(format!("restore paths: {e:?}")))?;
        Ok(rate_squeeze_fri_private_values::<F, Challenge, NODE_DIGEST>(&paths))
    }
}

/// Witness generation of a node circuit whose slots were allocated in the order of `slots`
/// (each slot's verifier inputs first, in slot order), followed by the circuit's own inputs
/// `extra_public` / `extra_private` in allocation order (the selectors of [`Slot::pin`]
/// included). Packing a child of another shape may panic inside the recursion's input builder;
/// that is caught and reported as a circuit error.
pub fn execute(
    circuit: &p3_circuit::Circuit<Challenge>,
    slots: &[(&Slot, &Child<'_>)],
    extra_public: Vec<Challenge>,
    extra_private: Vec<Challenge>,
) -> Result<p3_circuit::tables::Traces<Challenge>, EpochError> {
    let circ = |e: String| EpochError::Circuit(e);
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut public = Vec::new();
        let mut private = Vec::new();
        for (s, c) in slots {
            let (p, q) = s.pack(c)?;
            public.extend(p);
            private.extend(q);
        }
        public.extend(extra_public);
        private.extend(extra_private);
        if public.len() != circuit.public_flat_len || private.len() != circuit.private_flat_len {
            return Err(circ(format!(
                "input lengths {} / {} != circuit {} / {}",
                public.len(),
                private.len(),
                circuit.public_flat_len,
                circuit.private_flat_len
            )));
        }
        let mut runner = circuit.runner();
        runner
            .set_public_inputs(&public)
            .map_err(|e| circ(format!("{e:?}")))?;
        runner
            .set_private_inputs(&private)
            .map_err(|e| circ(format!("{e:?}")))?;
        runner.run().map_err(|e| circ(format!("{e:?}")))
    }))
    .map_err(|_| EpochError::Panicked("node circuit runner"))?
}
