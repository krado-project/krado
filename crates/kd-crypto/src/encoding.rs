//! Field-independent encodings (spec 01 §1.1, M1a brief).
//!
//! * `varint`: unsigned LEB128 over the `u64` range, canonical (shortest) form only.
//! * Byte packing into field elements: 3-byte little-endian chunks, each `< 2^24`,
//!   which is below both candidate primes (KoalaBear and M31).
//! * `u64` → four 16-bit limbs, little-endian limb order.
//! * Canonical check of 4-byte little-endian field-element encodings.

use thiserror::Error;

/// KoalaBear prime `2^31 − 2^24 + 1` (Plonky3).
pub const KOALABEAR_P: u32 = 2_130_706_433;
/// Mersenne-31 prime `2^31 − 1` (Stwo).
pub const M31_P: u32 = 2_147_483_647;

/// Maximum encoded length of a `u64` varint.
pub const MAX_VARINT_LEN: usize = 10;

/// Bytes per packed chunk.
pub const PACK_CHUNK_BYTES: usize = 3;

/// Exclusive upper bound on the byte length accepted by [`pack_bytes_var`]:
/// the length element must itself be `< 2^24`.
pub const PACK_MAX_LEN_EXCLUSIVE: usize = 1 << 24;

/// Number of 16-bit limbs of a `u64`.
pub const LIMB_COUNT: usize = 4;

/// Bytes of a field element encoding.
pub const FIELD_ELEMENT_BYTES: usize = 4;

/// Errors of the encoding module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum EncodingError {
    /// The input ended inside a varint (continuation bit set on the last byte, or empty input).
    #[error("truncated varint")]
    VarintTruncated,
    /// The varint is not in its shortest form (a non-initial terminal byte equal to zero).
    #[error("non-canonical (overlong) varint")]
    VarintOverlong,
    /// The varint encodes a value larger than `u64::MAX` or is longer than 10 bytes.
    #[error("varint exceeds the u64 range")]
    VarintOverflow,
    /// Bytes remain after a value that must end the buffer.
    #[error("trailing bytes")]
    TrailingBytes,
    /// The byte string is too long for variable-length packing (length must be `< 2^24`).
    #[error("byte string of length {len} is too long to pack (must be < 2^24)")]
    PackTooLong {
        /// Length of the rejected input.
        len: usize,
    },
    /// A limb is not `< 2^16`.
    #[error("limb {index} has value {value}, which is not < 2^16")]
    LimbOutOfRange {
        /// Index of the offending limb.
        index: usize,
        /// Its value.
        value: u32,
    },
    /// A 4-byte field element encoding is not `< p`.
    #[error("non-canonical field element encoding")]
    NonCanonicalFieldElement,
    /// The modulus is not one of the supported 31-bit primes.
    #[error("unsupported modulus {p}")]
    UnsupportedModulus {
        /// The rejected modulus.
        p: u32,
    },
    /// The byte length is not a multiple of the field element size.
    #[error("byte length {len} is not a multiple of 4")]
    BadFieldElementLength {
        /// Length of the rejected input.
        len: usize,
    },
}

// ---------------------------------------------------------------------------
// varint
// ---------------------------------------------------------------------------

/// Number of bytes of the canonical varint encoding of `value`.
#[must_use]
pub const fn varint_len(value: u64) -> usize {
    let bits = 64 - value.leading_zeros() as usize;
    if bits == 0 { 1 } else { bits.div_ceil(7) }
}

/// Appends the canonical varint encoding of `value` to `out`.
pub fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let low = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(low);
            return;
        }
        out.push(low | 0x80);
    }
}

/// Returns the canonical varint encoding of `value`.
#[must_use]
pub fn encode_varint(value: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(varint_len(value));
    write_varint(&mut out, value);
    out
}

/// Decodes one canonical varint from the start of `input`.
///
/// Returns the value and the number of bytes consumed. Rejects truncated input,
/// overlong (non-shortest) encodings and values above `u64::MAX`.
pub fn decode_varint(input: &[u8]) -> Result<(u64, usize), EncodingError> {
    let mut value: u64 = 0;
    for (i, &byte) in input.iter().take(MAX_VARINT_LEN).enumerate() {
        let low = u64::from(byte & 0x7f);
        let more = byte & 0x80 != 0;
        if i == MAX_VARINT_LEN - 1 && (low > 1 || more) {
            // The 10th byte carries only bit 63 and must terminate.
            return Err(EncodingError::VarintOverflow);
        }
        value |= low << (7 * i);
        if !more {
            if i > 0 && byte == 0 {
                return Err(EncodingError::VarintOverlong);
            }
            return Ok((value, i + 1));
        }
    }
    Err(EncodingError::VarintTruncated)
}

/// Decodes a buffer that must contain exactly one canonical varint (convenience for
/// callers that frame a lone varint; streams use [`decode_varint`]).
pub fn decode_varint_exact(input: &[u8]) -> Result<u64, EncodingError> {
    let (value, used) = decode_varint(input)?;
    if used != input.len() {
        return Err(EncodingError::TrailingBytes);
    }
    Ok(value)
}

// ---------------------------------------------------------------------------
// Byte packing
// ---------------------------------------------------------------------------

fn pack_chunks_into(out: &mut Vec<u32>, bytes: &[u8]) {
    for chunk in bytes.chunks(PACK_CHUNK_BYTES) {
        let mut v = 0u32;
        for (k, &b) in chunk.iter().enumerate() {
            v |= u32::from(b) << (8 * k);
        }
        out.push(v);
    }
}

/// Number of elements produced by [`pack_bytes_fixed`] for `len` bytes.
#[must_use]
pub const fn packed_fixed_len(len: usize) -> usize {
    len.div_ceil(PACK_CHUNK_BYTES)
}

/// Fixed-length packing: 3-byte little-endian chunks, last chunk zero-padded, no
/// length element. 48 bytes (a `txid`) → 16 elements; the empty string → no elements.
#[must_use]
pub fn pack_bytes_fixed(bytes: &[u8]) -> Vec<u32> {
    let mut out = Vec::with_capacity(packed_fixed_len(bytes.len()));
    pack_chunks_into(&mut out, bytes);
    out
}

/// Variable-length packing: the byte length as one element, then the 3-byte chunks.
///
/// Errors if `bytes.len() >= 2^24` (the length element must be `< 2^24` so that it
/// is a valid element of both candidate fields).
pub fn pack_bytes_var(bytes: &[u8]) -> Result<Vec<u32>, EncodingError> {
    let len = bytes.len();
    let len_elem = u32::try_from(len)
        .ok()
        .filter(|_| len < PACK_MAX_LEN_EXCLUSIVE)
        .ok_or(EncodingError::PackTooLong { len })?;
    let mut out = Vec::with_capacity(1 + packed_fixed_len(len));
    out.push(len_elem);
    pack_chunks_into(&mut out, bytes);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Limbs
// ---------------------------------------------------------------------------

/// Splits a `u64` into four 16-bit limbs, least significant first.
#[must_use]
pub const fn u64_to_limbs(value: u64) -> [u32; LIMB_COUNT] {
    [
        (value & 0xffff) as u32,
        ((value >> 16) & 0xffff) as u32,
        ((value >> 32) & 0xffff) as u32,
        ((value >> 48) & 0xffff) as u32,
    ]
}

/// Recombines four 16-bit limbs (least significant first); every limb must be `< 2^16`.
pub fn limbs_to_u64(limbs: &[u32; LIMB_COUNT]) -> Result<u64, EncodingError> {
    let mut value = 0u64;
    for (index, &limb) in limbs.iter().enumerate() {
        if limb > 0xffff {
            return Err(EncodingError::LimbOutOfRange { index, value: limb });
        }
        value |= u64::from(limb) << (16 * index);
    }
    Ok(value)
}

// ---------------------------------------------------------------------------
// Field elements
// ---------------------------------------------------------------------------

/// Checks that `p` is one of the supported moduli ([`KOALABEAR_P`] or [`M31_P`]).
pub fn check_modulus(p: u32) -> Result<(), EncodingError> {
    if p == KOALABEAR_P || p == M31_P {
        Ok(())
    } else {
        Err(EncodingError::UnsupportedModulus { p })
    }
}

/// Encodes a field element as 4 little-endian bytes. The caller guarantees `x < p`.
#[must_use]
pub const fn encode_field_element(x: u32) -> [u8; FIELD_ELEMENT_BYTES] {
    x.to_le_bytes()
}

/// Decodes a 4-byte little-endian field element, rejecting values `>= p`.
pub fn decode_field_element(
    bytes: [u8; FIELD_ELEMENT_BYTES],
    p: u32,
) -> Result<u32, EncodingError> {
    check_modulus(p)?;
    let x = u32::from_le_bytes(bytes);
    if x < p {
        Ok(x)
    } else {
        Err(EncodingError::NonCanonicalFieldElement)
    }
}

/// Decodes a sequence of 4-byte little-endian field elements, all of which must be `< p`.
pub fn decode_field_elements(bytes: &[u8], p: u32) -> Result<Vec<u32>, EncodingError> {
    check_modulus(p)?;
    if !bytes.len().is_multiple_of(FIELD_ELEMENT_BYTES) {
        return Err(EncodingError::BadFieldElementLength { len: bytes.len() });
    }
    bytes
        .chunks_exact(FIELD_ELEMENT_BYTES)
        .map(|c| {
            let x = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
            if x < p {
                Ok(x)
            } else {
                Err(EncodingError::NonCanonicalFieldElement)
            }
        })
        .collect()
}

/// Canonical digest check: `bytes` is a canonical encoding iff its length is a
/// multiple of 4 and every 4-byte little-endian chunk is `< p`.
///
/// Used for 32-byte digests (8 elements) and 40-byte wide digests (10 elements).
/// Returns `false` for an unsupported modulus.
#[must_use]
pub fn is_canonical(bytes: &[u8], p: u32) -> bool {
    decode_field_elements(bytes, p).is_ok()
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip_edges() {
        let values = [
            0u64,
            1,
            127,
            128,
            255,
            300,
            16_383,
            16_384,
            (1 << 21) - 1,
            1 << 21,
            u64::from(u32::MAX),
            (1 << 63) - 1,
            1 << 63,
            u64::MAX - 1,
            u64::MAX,
        ];
        for v in values {
            let enc = encode_varint(v);
            assert_eq!(enc.len(), varint_len(v), "len of {v}");
            assert_eq!(decode_varint(&enc), Ok((v, enc.len())));
            assert_eq!(decode_varint_exact(&enc), Ok(v));
        }
        assert_eq!(encode_varint(300), vec![0xac, 0x02]);
        assert_eq!(encode_varint(u64::MAX).len(), 10);
    }

    #[test]
    fn varint_rejects() {
        use EncodingError::*;
        let cases: &[(&[u8], EncodingError)] = &[
            (&[], VarintTruncated),
            (&[0x80], VarintTruncated),
            (&[0xff, 0xff], VarintTruncated),
            (&[0x80, 0x00], VarintOverlong),
            (&[0xff, 0x00], VarintOverlong),
            (&[0x81, 0x80, 0x00], VarintOverlong),
            (&[0xff; 9], VarintTruncated),
            (
                &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02],
                VarintOverflow,
            ),
            (
                &[
                    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x81, 0x00,
                ],
                VarintOverflow,
            ),
            (
                &[
                    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
                ],
                VarintOverflow,
            ),
            (
                &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00],
                VarintOverlong,
            ),
        ];
        for (input, err) in cases {
            assert_eq!(decode_varint(input), Err(*err), "input {input:02x?}");
        }
        // Prefix decoding consumes exactly one varint.
        assert_eq!(decode_varint(&[0x05, 0xff]), Ok((5, 1)));
        assert_eq!(decode_varint_exact(&[0x05, 0xff]), Err(TrailingBytes));
    }

    #[test]
    fn varint_exhaustive_two_bytes() {
        // Every 1- and 2-byte string decodes iff it is the canonical encoding of its value.
        for a in 0u8..=255 {
            if let Ok((v, 1)) = decode_varint(&[a]) {
                assert_eq!(encode_varint(v), vec![a]);
            }
            for b in 0u8..=255 {
                if let Ok(v) = decode_varint_exact(&[a, b]) {
                    assert_eq!(encode_varint(v), vec![a, b]);
                }
            }
        }
    }

    #[test]
    fn packing() {
        assert_eq!(pack_bytes_fixed(&[]), Vec::<u32>::new());
        assert_eq!(pack_bytes_var(&[]), Ok(vec![0]));
        assert_eq!(pack_bytes_fixed(&[1]), vec![1]);
        assert_eq!(pack_bytes_fixed(&[1, 2, 3]), vec![0x030201]);
        assert_eq!(pack_bytes_fixed(&[1, 2, 3, 4]), vec![0x030201, 4]);
        assert_eq!(pack_bytes_var(&[0xff; 4]), Ok(vec![4, 0xffffff, 0xff]));
        assert_eq!(pack_bytes_fixed(&[0u8; 32]).len(), 11);
        for len in 0..40 {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let packed = pack_bytes_fixed(&data);
            assert_eq!(packed.len(), packed_fixed_len(len));
            assert!(packed.iter().all(|&e| e < (1 << 24)));
            // Unpack and compare.
            let mut back = Vec::new();
            for e in &packed {
                back.extend_from_slice(&e.to_le_bytes()[..3]);
            }
            back.truncate(len);
            assert_eq!(back, data);
        }
    }

    #[test]
    fn pack_var_length_limit() {
        let big = vec![0u8; PACK_MAX_LEN_EXCLUSIVE];
        assert_eq!(
            pack_bytes_var(&big),
            Err(EncodingError::PackTooLong {
                len: PACK_MAX_LEN_EXCLUSIVE
            })
        );
        let ok = pack_bytes_var(&big[..PACK_MAX_LEN_EXCLUSIVE - 1]).expect("max length");
        assert_eq!(ok[0], (1 << 24) - 1);
    }

    #[test]
    fn limbs() {
        for v in [0u64, 1, 0xffff, 0x1_0000, 0x1234_5678_9abc_def0, u64::MAX] {
            let l = u64_to_limbs(v);
            assert!(l.iter().all(|&x| x <= 0xffff));
            assert_eq!(limbs_to_u64(&l), Ok(v));
        }
        assert_eq!(u64_to_limbs(u64::MAX), [0xffff; 4]);
        assert_eq!(u64_to_limbs(0x0004_0003_0002_0001), [1, 2, 3, 4]);
        assert_eq!(
            limbs_to_u64(&[0, 0x1_0000, 0, 0]),
            Err(EncodingError::LimbOutOfRange {
                index: 1,
                value: 0x1_0000
            })
        );
    }

    #[test]
    fn canonical() {
        for p in [KOALABEAR_P, M31_P] {
            let mut d = [0u8; 32];
            assert!(is_canonical(&d, p));
            d[28..32].copy_from_slice(&(p - 1).to_le_bytes());
            assert!(is_canonical(&d, p));
            d[28..32].copy_from_slice(&p.to_le_bytes());
            assert!(!is_canonical(&d, p));
            let mut w = [0u8; 40];
            w[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
            assert!(!is_canonical(&w, p));
            assert!(is_canonical(&[0u8; 40], p));
            assert!(!is_canonical(&[0u8; 31], p));
            assert_eq!(decode_field_element((p - 1).to_le_bytes(), p), Ok(p - 1));
            assert_eq!(
                decode_field_element(p.to_le_bytes(), p),
                Err(EncodingError::NonCanonicalFieldElement)
            );
            assert_eq!(encode_field_element(p - 1), (p - 1).to_le_bytes());
        }
        // A value valid for M31 but not for KoalaBear.
        let x = KOALABEAR_P.to_le_bytes();
        assert!(is_canonical(&x, M31_P));
        assert!(!is_canonical(&x, KOALABEAR_P));
        assert!(!is_canonical(&[0u8; 4], 7));
    }
}
