//! Canonical proof encoding (spec 04 §4.1 **Proof encoding**, D199).
//!
//! A proof is the serde form of Plonky3's `Proof<Config>` written in the project's wire format
//! ([`wire`]): little-endian, bincode-style variable-length integers for lengths and indices
//! (`v ≤ 250` one byte, else a marker 251 / 252 / 253 and a `u16` / `u32` / `u64`; not
//! LEB128), field elements as their 4 stored bytes (Montgomery form, `< p`, checked on decode).
//! The bytes are exactly those of bincode 1.3.3 with the options this module used until D199
//! (`DefaultOptions` with little-endian, varint encoding, trailing bytes rejected, a limit of
//! [`MAX_PROOF_BYTES`]); bincode is kept only as the test oracle (`tests/codec_differential.rs`).
//!
//! Decoding rejects inputs above [`MAX_PROOF_BYTES`], truncated or trailing bytes, varint
//! markers 254 / 255, values out of their type's range, option tags other than 0 / 1 and
//! lengths beyond the input ([`CodecError::Malformed`]), and accepts only the canonical
//! encoding: a varint longer than its shortest form is [`CodecError::NonCanonical`]. As
//! defence in depth the decoded proof is re-encoded and must reproduce the input.

pub mod wire;

use crate::config::Config;

/// A transaction proof.
pub type TxProof = p3_uni_stark::Proof<Config>;

/// Upper bound on proof bytes accepted by the decoder (consensus applies `WITNESS_MAX`).
pub const MAX_PROOF_BYTES: u64 = kd_core::types::MAX_PROOF_BYTES;

/// Proof decoding errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CodecError {
    /// Malformed or truncated bytes, trailing data, a value out of range.
    #[error("malformed proof: {0}")]
    Malformed(String),
    /// Decodes, but is not the canonical encoding.
    #[error("non-canonical proof encoding")]
    NonCanonical,
}

fn too_long() -> CodecError {
    CodecError::Malformed("too long".into())
}

/// Encodes a proof.
pub fn encode(proof: &TxProof) -> Result<Vec<u8>, CodecError> {
    let bytes = wire::to_bytes(proof).map_err(|e| CodecError::Malformed(e.to_string()))?;
    if bytes.len() as u64 > MAX_PROOF_BYTES {
        return Err(too_long());
    }
    Ok(bytes)
}

/// Encoded length of any part of a proof (size breakdowns); 0 above [`MAX_PROOF_BYTES`].
pub fn encoded_len<T: serde::Serialize + ?Sized>(x: &T) -> u64 {
    match wire::encoded_size(x) {
        Ok(n) if n <= MAX_PROOF_BYTES => n,
        _ => 0,
    }
}

/// Decodes a canonical proof.
pub fn decode(bytes: &[u8]) -> Result<TxProof, CodecError> {
    if bytes.len() as u64 > MAX_PROOF_BYTES {
        return Err(too_long());
    }
    let d = wire::from_bytes::<TxProof>(bytes).map_err(|e| CodecError::Malformed(e.to_string()))?;
    if !d.canonical {
        return Err(CodecError::NonCanonical);
    }
    // Defence in depth: the checks above leave one encoding per proof.
    if encode(&d.value)? != bytes {
        return Err(CodecError::NonCanonical);
    }
    Ok(d.value)
}
