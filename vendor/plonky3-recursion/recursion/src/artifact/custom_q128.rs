//! krado: canonical verifier-key and proof artifacts for the Q128 node geometry, the
//! companion of [`super::custom`] (which stays byte-identical for V1): KoalaBear, degree-16
//! binomial challenge field `K = F[X]/(X^16 - 3)` (vendored `p3-koala-bear` patch 0010),
//! non-hiding two-adic FRI over a binary Merkle tree with 13-element digests and a rate-11
//! duplex challenger on a width-24 permutation `π` ([`KoalaBearD16W24Q128Config`]).
//!
//! The leaf hash and node compression are type parameters: krado's leaf hash is
//! `kd_circuit::q128::RateSqueezeSponge<π, 24, 11, 13>` and its node compression
//! `CompressionFunctionFromHasher<_, 2, 13>`, which live outside this crate. Any pair meeting
//! [`Q128Hasher`] / [`Q128Compress`] instantiates the codec; the encoding only depends on the
//! digest length ([`Q128_DIGEST`]).
//!
//! Wire format: exactly the conventions of [`super::custom`] (same frame, application tag and
//! descriptor, relation descriptor, common data, batch and FRI proof codecs, 32-bit field
//! elements); Merkle caps and paths carry 13 elements per digest, extension elements 16
//! coefficients, and the relation records the ALU reduction `Binomial { w: 3 }`.

use alloc::vec::Vec;

use p3_challenger::DuplexChallenger;
use p3_circuit_prover::{BatchStarkProof, CircuitVerifier, NonPrimitiveTableEntry};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::Field;
use p3_field::extension::BinomialExtensionField;
use p3_fri::TwoAdicFriPcs;
use p3_koala_bear::KoalaBear;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_symmetric::{CryptographicHasher, PseudoCompressionFunction};
use p3_uni_stark::StarkConfig;

use super::assembly::{charge_table_packing_copy, try_copy_npo_id, try_copy_slice};
use super::custom::W24Permutation;
use super::descriptor::{
    RelationDescriptorV1, read_common, read_relation, write_common, write_relation,
};
use super::native::{
    MerkleMmcsCodec, read_batch_proof, read_fri_proof, read_merkle_cap, write_batch_proof,
    write_fri_proof, write_merkle_cap,
};
use super::wire::{FieldEncoding, Reader, Writer, decode_framed, encode_framed};
use super::{ArtifactError, ArtifactKind, ArtifactLimits};

/// Digest length of the configuration (= the sponge capacity `24 - 11`).
pub const Q128_DIGEST: usize = 13;
/// Extension degree of the challenge field.
pub const Q128_EXT_DEGREE: usize = 16;

type Packed = <KoalaBear as Field>::Packing;

/// A Merkle leaf hash with a 13-element digest (scalar and packed).
pub trait Q128Hasher:
    CryptographicHasher<KoalaBear, [KoalaBear; Q128_DIGEST]>
    + CryptographicHasher<Packed, [Packed; Q128_DIGEST]>
    + Clone
    + Send
    + Sync
    + 'static
{
}

impl<H> Q128Hasher for H where
    H: CryptographicHasher<KoalaBear, [KoalaBear; Q128_DIGEST]>
        + CryptographicHasher<Packed, [Packed; Q128_DIGEST]>
        + Clone
        + Send
        + Sync
        + 'static
{
}

/// A binary Merkle node compression of 13-element digests (scalar and packed).
pub trait Q128Compress:
    PseudoCompressionFunction<[KoalaBear; Q128_DIGEST], 2>
    + PseudoCompressionFunction<[Packed; Q128_DIGEST], 2>
    + Clone
    + Send
    + Sync
    + 'static
{
}

impl<C> Q128Compress for C where
    C: PseudoCompressionFunction<[KoalaBear; Q128_DIGEST], 2>
        + PseudoCompressionFunction<[Packed; Q128_DIGEST], 2>
        + Clone
        + Send
        + Sync
        + 'static
{
}

/// Base-field Merkle commitment.
pub type Q128Mmcs<H, C> = MerkleTreeMmcs<Packed, Packed, H, C, 2, Q128_DIGEST>;
/// Degree-16 binomial challenge field.
pub type Q128Challenge = BinomialExtensionField<KoalaBear, Q128_EXT_DEGREE>;
/// Extension-field Merkle commitment (FRI layers).
pub type Q128ChallengeMmcs<H, C> = ExtensionMmcs<KoalaBear, Q128Challenge, Q128Mmcs<H, C>>;
/// The PCS.
pub type Q128Pcs<H, C> =
    TwoAdicFriPcs<KoalaBear, Radix2DitParallel<KoalaBear>, Q128Mmcs<H, C>, Q128ChallengeMmcs<H, C>>;
/// The challenger: rate 11, capacity 13.
pub type Q128Challenger<P> = DuplexChallenger<KoalaBear, P, 24, 11>;
/// The configuration.
pub type KoalaBearD16W24Q128Config<P, H, C> =
    StarkConfig<Q128Pcs<H, C>, Q128Challenge, Q128Challenger<P>>;

const REVISION: u16 = 1;
const MAX_DESCRIPTOR: usize = 1024;

fn field() -> FieldEncoding<KoalaBear> {
    FieldEncoding::u32()
}

/// Shorthand of the configuration inside this module.
type Cfg<P, H, C> = KoalaBearD16W24Q128Config<P, H, C>;

fn write_commitment<P: W24Permutation, H: Q128Hasher, C: Q128Compress>(
    writer: &mut Writer,
    c: &p3_batch_stark::Commitment<Cfg<P, H, C>>,
) -> Result<(), ArtifactError> {
    write_merkle_cap::<KoalaBear, Q128_DIGEST>(writer, c, field())
}

fn read_commitment<P: W24Permutation, H: Q128Hasher, C: Q128Compress>(
    reader: &mut Reader<'_>,
) -> Result<p3_batch_stark::Commitment<Cfg<P, H, C>>, ArtifactError> {
    read_merkle_cap::<KoalaBear, Q128_DIGEST>(reader, field())
}

fn write_opening<P: W24Permutation, H: Q128Hasher, C: Q128Compress>(
    writer: &mut Writer,
    proof: &p3_batch_stark::PcsProof<Cfg<P, H, C>>,
) -> Result<(), ArtifactError> {
    let codec = MerkleMmcsCodec::<KoalaBear, Q128_DIGEST>::new(field());
    write_fri_proof::<KoalaBear, Q128Challenge, _, _, _, _>(writer, proof, field(), &codec, &codec)
}

fn read_opening<P: W24Permutation, H: Q128Hasher, C: Q128Compress>(
    reader: &mut Reader<'_>,
) -> Result<p3_batch_stark::PcsProof<Cfg<P, H, C>>, ArtifactError> {
    let codec = MerkleMmcsCodec::<KoalaBear, Q128_DIGEST>::new(field());
    read_fri_proof::<KoalaBear, Q128Challenge, _, _, _, _>(reader, field(), &codec, &codec)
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
pub fn encode_verifier_key<P: W24Permutation, H: Q128Hasher, C: Q128Compress>(
    verifier: &CircuitVerifier<Cfg<P, H, C>>,
    tag: u16,
    descriptor: &[u8],
    limits: ArtifactLimits,
) -> Result<Vec<u8>, ArtifactError> {
    let relation = RelationDescriptorV1::from_native(verifier.relation())?;
    encode_framed(
        ArtifactKind::Verifier,
        tag,
        limits.max_verifier_bytes,
        |writer| {
            write_descriptor(writer, descriptor)?;
            write_relation(writer, &relation, field())?;
            write_common(writer, verifier.common_data(), write_commitment::<P, H, C>)
        },
    )
}

/// Reconstructs a verifier from a key produced by [`encode_verifier_key`]. The caller must have
/// authenticated `candidate` (e.g. against a pinned hash); the key must be canonical (it is
/// re-encoded and compared).
pub fn decode_verifier_key<P: W24Permutation, H: Q128Hasher, C: Q128Compress>(
    config: Cfg<P, H, C>,
    candidate: &[u8],
    tag: u16,
    descriptor: &[u8],
    limits: ArtifactLimits,
) -> Result<CircuitVerifier<Cfg<P, H, C>>, ArtifactError> {
    let (relation, common) = decode_framed(
        candidate,
        ArtifactKind::Verifier,
        &limits,
        |raw| raw == tag,
        |_, reader| {
            read_descriptor(reader, descriptor)?;
            let relation = read_relation::<KoalaBear>(reader, field())?;
            let common = read_common::<Cfg<P, H, C>>(reader, read_commitment::<P, H, C>)?;
            Ok((relation, common))
        },
    )?;
    let verifier = CircuitVerifier::from_independently_trusted_builtin_artifact(
        config,
        relation.into_trusted()?,
        common,
    )
    .map_err(|_| ArtifactError::NonCanonicalMetadata)?;
    if encode_verifier_key::<P, H, C>(&verifier, tag, descriptor, limits)? != candidate {
        return Err(ArtifactError::NonCanonicalMetadata);
    }
    Ok(verifier)
}

/// Canonical encoding of a proof of `verifier`'s relation: the attached statement and the batch
/// proof. Table metadata is not encoded; it is fixed by the relation.
pub fn encode_proof<P: W24Permutation, H: Q128Hasher, C: Q128Compress>(
    verifier: &CircuitVerifier<Cfg<P, H, C>>,
    proof: &BatchStarkProof<Cfg<P, H, C>>,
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
        write_batch_proof::<Cfg<P, H, C>, KoalaBear>(
            writer,
            &proof.proof,
            field(),
            write_commitment::<P, H, C>,
            write_opening::<P, H, C>,
        )
    })
}

/// Decodes a proof of `verifier`'s relation (bounded by `limits`, canonical: re-encoded and
/// compared), rebuilding the table metadata from the relation. Does **not** verify it.
pub fn decode_proof<P: W24Permutation, H: Q128Hasher, C: Q128Compress>(
    verifier: &CircuitVerifier<Cfg<P, H, C>>,
    bytes: &[u8],
    tag: u16,
    limits: ArtifactLimits,
) -> Result<BatchStarkProof<Cfg<P, H, C>>, ArtifactError> {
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
            let proof = read_batch_proof::<Cfg<P, H, C>, KoalaBear>(
                reader,
                field(),
                read_commitment::<P, H, C>,
                read_opening::<P, H, C>,
            )?;
            let relation = verifier.relation();
            reader.charge_conversion_vec::<NonPrimitiveTableEntry<Cfg<P, H, C>>>(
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
            let table_packing =
                relation
                    .table_packing()
                    .try_clone_for_artifact()
                    .map_err(|_| ArtifactError::AllocationFailed {
                        component: "table packing copy",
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
    if encode_proof::<P, H, C>(verifier, &native, tag, limits)? != bytes {
        return Err(ArtifactError::NonCanonicalMetadata);
    }
    Ok(native)
}
