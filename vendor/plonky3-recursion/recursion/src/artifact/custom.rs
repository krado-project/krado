//! krado patch 0003: canonical verifier-key and proof artifacts for one application-defined
//! configuration that is not a built-in suite: KoalaBear, quintic trinomial challenge field,
//! non-hiding two-adic FRI over a binary Merkle tree with width-24 leaves
//! (`PaddingFreeSponge<π, 24, 12, 12>`), nodes `TruncatedPermutation<π, 2, 12, 24>` and a
//! rate-12 duplex challenger ([`KoalaBearD5W24Config`]). The permutation `π` is a type
//! parameter ([`W24Permutation`]); krado instantiates it with its Poseidon1 permutation (the
//! Poseidon authors' reference instance for KoalaBear, `t = 24`, the one the D=1 width-24
//! Poseidon1 table `KOALA_BEAR_D1_W24` proves).
//!
//! The encodings reuse the bounded, canonical V1 artifact wire format of this module (same frame,
//! relation descriptor, common-data and FRI proof codecs). Instead of a built-in configuration
//! descriptor, the application supplies an opaque `descriptor` byte string (its FRI parameters),
//! which is stored in the verifier key and must match on decoding. The frame's suite field
//! carries an application tag.

use alloc::vec::Vec;

use p3_challenger::DuplexChallenger;
use p3_circuit_prover::{BatchStarkProof, CircuitVerifier, NonPrimitiveTableEntry};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::Field;
use p3_field::extension::QuinticTrinomialExtensionField;
use p3_fri::TwoAdicFriPcs;
use p3_koala_bear::KoalaBear;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_symmetric::{CryptographicPermutation, PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::StarkConfig;

use super::assembly::{charge_table_packing_copy, try_copy_npo_id, try_copy_slice};
use super::descriptor::{
    RelationDescriptorV1, read_common, read_relation, write_common, write_relation,
};
use super::native::{
    MerkleMmcsCodec, read_batch_proof, read_fri_proof, read_merkle_cap, write_batch_proof,
    write_fri_proof, write_merkle_cap,
};
use super::wire::{FieldEncoding, Reader, Writer, decode_framed, encode_framed};
use super::{ArtifactError, ArtifactKind, ArtifactLimits};

/// Digest length of the configuration.
pub const W24_DIGEST: usize = 12;

/// A width-24 KoalaBear permutation usable as the configuration's `π` (scalar and packed).
pub trait W24Permutation:
    CryptographicPermutation<[KoalaBear; 24]>
    + CryptographicPermutation<[<KoalaBear as Field>::Packing; 24]>
    + Send
    + Sync
    + 'static
{
}

impl<P> W24Permutation for P where
    P: CryptographicPermutation<[KoalaBear; 24]>
        + CryptographicPermutation<[<KoalaBear as Field>::Packing; 24]>
        + Send
        + Sync
        + 'static
{
}

/// Merkle leaf hash.
pub type W24Hash<P> = PaddingFreeSponge<P, 24, 12, W24_DIGEST>;
/// Merkle node compression.
pub type W24Compress<P> = TruncatedPermutation<P, 2, W24_DIGEST, 24>;
/// Base-field Merkle commitment.
pub type W24Mmcs<P> = MerkleTreeMmcs<
    <KoalaBear as Field>::Packing,
    <KoalaBear as Field>::Packing,
    W24Hash<P>,
    W24Compress<P>,
    2,
    W24_DIGEST,
>;
/// Quintic challenge field.
pub type W24Challenge = QuinticTrinomialExtensionField<KoalaBear>;
/// Extension-field Merkle commitment (FRI layers).
pub type W24ChallengeMmcs<P> = ExtensionMmcs<KoalaBear, W24Challenge, W24Mmcs<P>>;
/// The PCS.
pub type W24Pcs<P> =
    TwoAdicFriPcs<KoalaBear, Radix2DitParallel<KoalaBear>, W24Mmcs<P>, W24ChallengeMmcs<P>>;
/// The challenger.
pub type W24Challenger<P> = DuplexChallenger<KoalaBear, P, 24, 12>;
/// The configuration.
pub type KoalaBearD5W24Config<P> = StarkConfig<W24Pcs<P>, W24Challenge, W24Challenger<P>>;

const REVISION: u16 = 1;
const MAX_DESCRIPTOR: usize = 1024;

fn field() -> FieldEncoding<KoalaBear> {
    FieldEncoding::u32()
}

fn write_commitment<P: W24Permutation>(
    writer: &mut Writer,
    c: &p3_batch_stark::Commitment<KoalaBearD5W24Config<P>>,
) -> Result<(), ArtifactError> {
    write_merkle_cap::<KoalaBear, W24_DIGEST>(writer, c, field())
}

fn read_commitment<P: W24Permutation>(
    reader: &mut Reader<'_>,
) -> Result<p3_batch_stark::Commitment<KoalaBearD5W24Config<P>>, ArtifactError> {
    read_merkle_cap::<KoalaBear, W24_DIGEST>(reader, field())
}

fn write_opening<P: W24Permutation>(
    writer: &mut Writer,
    proof: &p3_batch_stark::PcsProof<KoalaBearD5W24Config<P>>,
) -> Result<(), ArtifactError> {
    let codec = MerkleMmcsCodec::<KoalaBear, W24_DIGEST>::new(field());
    write_fri_proof::<KoalaBear, W24Challenge, _, _, _, _>(writer, proof, field(), &codec, &codec)
}

fn read_opening<P: W24Permutation>(
    reader: &mut Reader<'_>,
) -> Result<p3_batch_stark::PcsProof<KoalaBearD5W24Config<P>>, ArtifactError> {
    let codec = MerkleMmcsCodec::<KoalaBear, W24_DIGEST>::new(field());
    read_fri_proof::<KoalaBear, W24Challenge, _, _, _, _>(reader, field(), &codec, &codec)
}

fn write_descriptor(writer: &mut Writer, descriptor: &[u8]) -> Result<(), ArtifactError> {
    if descriptor.len() > MAX_DESCRIPTOR {
        return Err(ArtifactError::DecodeLimitExceeded {
            component: "application descriptor",
            actual: descriptor.len(),
            limit: MAX_DESCRIPTOR,
        });
    }
    writer.write_u16(REVISION)?;
    writer.write_count("application descriptor", descriptor.len())?;
    writer.write_bytes(descriptor)
}

fn read_descriptor(reader: &mut Reader<'_>, expected: &[u8]) -> Result<(), ArtifactError> {
    if reader.read_u16()? != REVISION {
        return Err(ArtifactError::NonCanonicalMetadata);
    }
    let len = reader.read_u32()? as usize;
    if len != expected.len() || reader.read_bytes(len)? != expected {
        return Err(ArtifactError::TypedConfigMismatch);
    }
    Ok(())
}

/// Canonical verifier key of a relation: descriptor, relation descriptor, preprocessing
/// commitment and metadata.
pub fn encode_verifier_key<P: W24Permutation>(
    verifier: &CircuitVerifier<KoalaBearD5W24Config<P>>,
    tag: u16,
    descriptor: &[u8],
    limits: ArtifactLimits,
) -> Result<Vec<u8>, ArtifactError> {
    let relation = RelationDescriptorV1::from_native(verifier.relation())?;
    encode_framed(ArtifactKind::Verifier, tag, limits.max_verifier_bytes, |writer| {
        write_descriptor(writer, descriptor)?;
        write_relation(writer, &relation, field())?;
        write_common(writer, verifier.common_data(), write_commitment::<P>)
    })
}

/// Reconstructs a verifier from a key produced by [`encode_verifier_key`]. The caller must have
/// authenticated `candidate` (e.g. against a pinned hash); the key must be canonical (it is
/// re-encoded and compared).
pub fn decode_verifier_key<P: W24Permutation>(
    config: KoalaBearD5W24Config<P>,
    candidate: &[u8],
    tag: u16,
    descriptor: &[u8],
    limits: ArtifactLimits,
) -> Result<CircuitVerifier<KoalaBearD5W24Config<P>>, ArtifactError> {
    let (relation, common) = decode_framed(
        candidate,
        ArtifactKind::Verifier,
        &limits,
        |raw| raw == tag,
        |_, reader| {
            read_descriptor(reader, descriptor)?;
            let relation = read_relation::<KoalaBear>(reader, field())?;
            let common = read_common::<KoalaBearD5W24Config<P>>(reader, read_commitment::<P>)?;
            Ok((relation, common))
        },
    )?;
    let verifier = CircuitVerifier::from_independently_trusted_builtin_artifact(
        config,
        relation.into_trusted()?,
        common,
    )
    .map_err(|_| ArtifactError::NonCanonicalMetadata)?;
    if encode_verifier_key::<P>(&verifier, tag, descriptor, limits)? != candidate {
        return Err(ArtifactError::NonCanonicalMetadata);
    }
    Ok(verifier)
}

/// Canonical encoding of a proof of `verifier`'s relation: the attached statement and the batch
/// proof. Table metadata is not encoded; it is fixed by the relation.
pub fn encode_proof<P: W24Permutation>(
    verifier: &CircuitVerifier<KoalaBearD5W24Config<P>>,
    proof: &BatchStarkProof<KoalaBearD5W24Config<P>>,
    tag: u16,
    limits: ArtifactLimits,
) -> Result<Vec<u8>, ArtifactError> {
    let statement = match verifier.statement_layout().table_instance() {
        Some(instance) => proof
            .non_primitives
            .get(instance - p3_circuit_prover::NUM_PRIMITIVE_TABLES)
            .ok_or(ArtifactError::NonCanonicalMetadata)?
            .public_values
            .as_slice(),
        None => &[],
    };
    encode_framed(ArtifactKind::Proof, tag, limits.max_proof_bytes, |writer| {
        writer.write_u16(REVISION)?;
        writer.write_vec("attached statement", statement, |writer, value| {
            writer.write_field(field(), *value)
        })?;
        write_batch_proof::<KoalaBearD5W24Config<P>, KoalaBear>(
            writer,
            &proof.proof,
            field(),
            write_commitment::<P>,
            write_opening::<P>,
        )
    })
}

/// Decodes a proof of `verifier`'s relation (bounded by `limits`, canonical: re-encoded and
/// compared), rebuilding the table metadata from the relation. Does **not** verify it.
pub fn decode_proof<P: W24Permutation>(
    verifier: &CircuitVerifier<KoalaBearD5W24Config<P>>,
    bytes: &[u8],
    tag: u16,
    limits: ArtifactLimits,
) -> Result<BatchStarkProof<KoalaBearD5W24Config<P>>, ArtifactError> {
    let native = decode_framed(
        bytes,
        ArtifactKind::Proof,
        &limits,
        |raw| raw == tag,
        |_, reader| {
            if reader.read_u16()? != REVISION {
                return Err(ArtifactError::NonCanonicalMetadata);
            }
            let width = verifier.statement_layout().schema().base_len();
            let attached = reader.read_vec_exact(
                "attached statement",
                width,
                field().encoded_bytes(),
                |reader| reader.read_field(field()),
            )?;
            let proof = read_batch_proof::<KoalaBearD5W24Config<P>, KoalaBear>(
                reader,
                field(),
                read_commitment::<P>,
                read_opening::<P>,
            )?;
            let relation = verifier.relation();
            reader.charge_conversion_vec::<NonPrimitiveTableEntry<KoalaBearD5W24Config<P>>>(
                relation.non_primitives().len(),
            )?;
            let statement_index = verifier
                .statement_layout()
                .table_instance()
                .and_then(|index| index.checked_sub(p3_circuit_prover::NUM_PRIMITIVE_TABLES));
            let mut attached = Some(attached);
            let mut non_primitives = Vec::new();
            for (index, npo) in relation.non_primitives().iter().enumerate() {
                let public_values = if statement_index == Some(index) {
                    attached.take().ok_or(ArtifactError::NonCanonicalMetadata)?
                } else {
                    try_copy_slice(reader, npo.public_values(), "NPO public values copy")?
                };
                non_primitives.push(NonPrimitiveTableEntry {
                    op_type: try_copy_npo_id(reader, npo.op_type())?,
                    rows: npo.rows(),
                    lanes: npo.lanes(),
                    public_values,
                    air_variant: npo.air_variant(),
                });
            }
            if attached.is_some() && width != 0 {
                return Err(ArtifactError::NonCanonicalMetadata);
            }
            charge_table_packing_copy(reader, relation.table_packing())?;
            let table_packing = relation.table_packing().try_clone_for_artifact().map_err(|_| {
                ArtifactError::AllocationFailed {
                    component: "table packing copy",
                }
            })?;
            let (w_binomial, alu_quintic_trinomial) = match relation.reduction() {
                p3_circuit_prover::air::AluExtMulKind::Base => (None, false),
                p3_circuit_prover::air::AluExtMulKind::Binomial { w } => (Some(w), false),
                p3_circuit_prover::air::AluExtMulKind::QuinticTrinomial => (None, true),
            };
            Ok(BatchStarkProof {
                proof,
                table_packing,
                rows: *relation.rows(),
                alu_variant: relation.alu_variant(),
                ext_degree: relation.ext_degree(),
                w_binomial,
                alu_quintic_trinomial,
                non_primitives,
                stark_common: p3_batch_stark::CommonData::new(None, Vec::new()),
            })
        },
    )?;
    if encode_proof::<P>(verifier, &native, tag, limits)? != bytes {
        return Err(ArtifactError::NonCanonicalMetadata);
    }
    Ok(native)
}
