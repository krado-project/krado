//! Canonical byte reader/writer for consensus encodings (spec 01 §1.1, 05 §5.2).
//!
//! Every decoder works on a [`Reader`] and the caller finishes with [`Reader::finish`], which
//! rejects trailing bytes. Lengths read from untrusted input are bounded before allocation.

use crate::field::P;

/// Decoding error.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    /// Input ended early.
    #[error("unexpected end of input")]
    Eof,
    /// Bytes left after the structure.
    #[error("{0} trailing bytes")]
    Trailing(usize),
    /// Non-canonical or out-of-range varint.
    #[error("non-canonical varint")]
    Varint,
    /// A field element or digest is not canonical (value ≥ p).
    #[error("non-canonical field element")]
    NonCanonical,
    /// A length or count exceeds its bound.
    #[error("{what} too large: {got} > {max}")]
    TooLarge {
        /// What was being decoded.
        what: &'static str,
        /// Value read.
        got: u64,
        /// Allowed maximum.
        max: u64,
    },
    /// Any other invalid value.
    #[error("invalid {0}")]
    Invalid(&'static str),
}

/// Result alias.
pub type Result<T> = core::result::Result<T, DecodeError>;

/// Cursor over a byte slice.
#[derive(Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// New reader.
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Bytes not yet consumed.
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Fail unless all bytes were consumed.
    pub fn finish(self) -> Result<()> {
        match self.remaining() {
            0 => Ok(()),
            n => Err(DecodeError::Trailing(n)),
        }
    }

    /// Read `n` bytes.
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.remaining() < n {
            return Err(DecodeError::Eof);
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    /// Read a fixed-size array.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.bytes(N)?);
        Ok(out)
    }

    /// Read one byte.
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.bytes(1)?[0])
    }

    /// Read a little-endian u64.
    pub fn u64_le(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    /// Read a canonical unsigned LEB128 varint (u64), via `kd_crypto::encoding`.
    pub fn varint(&mut self) -> Result<u64> {
        let (v, n) =
            kd_crypto::encoding::decode_varint(&self.buf[self.pos..]).map_err(|e| match e {
                kd_crypto::encoding::EncodingError::VarintTruncated => DecodeError::Eof,
                _ => DecodeError::Varint,
            })?;
        self.pos += n;
        Ok(v)
    }

    /// Read a canonical unsigned LEB128 varint of a u128 (at most 19 bytes; the 19th byte
    /// carries bits 126–127 only and terminates; spec 05 §5.2).
    pub fn varint_u128(&mut self) -> Result<u128> {
        let mut value: u128 = 0;
        for i in 0..MAX_VARINT_U128_LEN {
            let byte = self.u8()?;
            let low = u128::from(byte & 0x7f);
            let more = byte & 0x80 != 0;
            if i == MAX_VARINT_U128_LEN - 1 && (low > 3 || more) {
                return Err(DecodeError::Varint);
            }
            value |= low << (7 * i);
            if !more {
                if i > 0 && byte == 0 {
                    return Err(DecodeError::Varint);
                }
                return Ok(value);
            }
        }
        Err(DecodeError::Varint)
    }

    /// Read a varint bounded by `max`.
    pub fn varint_max(&mut self, what: &'static str, max: u64) -> Result<u64> {
        let v = self.varint()?;
        if v > max {
            return Err(DecodeError::TooLarge { what, got: v, max });
        }
        Ok(v)
    }

    /// Read a varint-length-prefixed byte string of at most `max` bytes.
    pub fn var_bytes(&mut self, what: &'static str, max: usize) -> Result<&'a [u8]> {
        let n = self.varint_max(what, max as u64)?;
        let n = usize::try_from(n).map_err(|_| DecodeError::Invalid(what))?;
        self.bytes(n)
    }

    /// Read `N` bytes that must encode canonical field elements (4-byte LE chunks < p).
    pub fn canonical<const N: usize>(&mut self) -> Result<[u8; N]> {
        let a: [u8; N] = self.array()?;
        if !is_canonical(&a) {
            return Err(DecodeError::NonCanonical);
        }
        Ok(a)
    }
}

/// Longest canonical varint of a u128 (`ceil(128 / 7)`).
pub const MAX_VARINT_U128_LEN: usize = 19;

/// Number of bytes of the canonical varint encoding of a u64.
#[must_use]
pub const fn varint_len(v: u64) -> usize {
    kd_crypto::encoding::varint_len(v)
}

/// Number of bytes of the canonical varint encoding of a u128.
#[must_use]
pub const fn varint_len_u128(v: u128) -> usize {
    let bits = 128 - v.leading_zeros() as usize;
    if bits == 0 { 1 } else { bits.div_ceil(7) }
}

/// True iff every 4-byte little-endian chunk is `< p` and the length is a multiple of 4.
pub fn is_canonical(bytes: &[u8]) -> bool {
    bytes.len().is_multiple_of(4) && kd_crypto::encoding::is_canonical(bytes, P)
}

/// Growable output buffer.
#[derive(Debug, Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    /// New writer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Finished bytes.
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    /// Append raw bytes.
    pub fn bytes(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }

    /// Append one byte.
    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    /// Append a little-endian u64.
    pub fn u64_le(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    /// Append a canonical varint.
    pub fn varint(&mut self, v: u64) {
        kd_crypto::encoding::write_varint(&mut self.buf, v);
    }

    /// Append a canonical varint of a u128.
    pub fn varint_u128(&mut self, mut v: u128) {
        loop {
            let low = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                self.buf.push(low);
                return;
            }
            self.buf.push(low | 0x80);
        }
    }

    /// Append a varint length followed by the bytes.
    pub fn var_bytes(&mut self, b: &[u8]) {
        self.varint(b.len() as u64);
        self.bytes(b);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(v: u64) -> Vec<u8> {
        let mut w = Writer::new();
        w.varint(v);
        w.into_bytes()
    }

    #[test]
    fn varint_roundtrip_and_canonical() {
        for v in [
            0u64,
            1,
            127,
            128,
            300,
            16_383,
            16_384,
            u32::MAX as u64,
            u64::MAX,
        ] {
            let b = enc(v);
            let mut r = Reader::new(&b);
            assert_eq!(r.varint(), Ok(v));
            assert_eq!(r.finish(), Ok(()));
        }
        assert_eq!(enc(300), vec![0xac, 0x02]);
        for bad in [
            &[0x80u8, 0x00][..],
            &[0x80],
            &[0xff; 10],
            &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02],
        ] {
            assert!(Reader::new(bad).varint().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn varint_u128_roundtrip_and_canonical() {
        for v in [
            0u128,
            1,
            127,
            128,
            u128::from(u64::MAX),
            u128::from(u64::MAX) + 1,
            1u128 << 126,
            u128::MAX,
        ] {
            let mut w = Writer::new();
            w.varint_u128(v);
            let b = w.into_bytes();
            assert_eq!(b.len(), varint_len_u128(v));
            if let Ok(small) = u64::try_from(v) {
                let mut w = Writer::new();
                w.varint(small);
                assert_eq!(w.into_bytes(), b, "u64 and u128 varints agree");
            }
            let mut r = Reader::new(&b);
            assert_eq!(r.varint_u128(), Ok(v));
            assert_eq!(r.finish(), Ok(()));
        }
        let mut max = vec![0xffu8; 18];
        max.push(0x03);
        assert_eq!(Reader::new(&max).varint_u128(), Ok(u128::MAX));
        let mut over = vec![0xffu8; 18];
        over.push(0x04); // bit 128
        assert_eq!(Reader::new(&over).varint_u128(), Err(DecodeError::Varint));
        let mut long = vec![0x80u8; 19];
        long.push(0);
        assert_eq!(Reader::new(&long).varint_u128(), Err(DecodeError::Varint));
        assert_eq!(
            Reader::new(&[0x80, 0x00]).varint_u128(),
            Err(DecodeError::Varint)
        );
        assert_eq!(Reader::new(&[0x80]).varint_u128(), Err(DecodeError::Eof));
    }

    #[test]
    fn trailing_bytes_rejected() {
        let mut r = Reader::new(&[1, 2]);
        assert_eq!(r.u8(), Ok(1));
        assert_eq!(r.finish(), Err(DecodeError::Trailing(1)));
    }

    #[test]
    fn canonical_digest_check() {
        let mut ok = [0u8; 36];
        ok[..4].copy_from_slice(&(P - 1).to_le_bytes());
        assert!(is_canonical(&ok));
        let mut bad = ok;
        bad[..4].copy_from_slice(&P.to_le_bytes());
        assert!(!is_canonical(&bad));
        assert_eq!(
            Reader::new(&bad).canonical::<36>(),
            Err(DecodeError::NonCanonical)
        );
    }

    #[test]
    fn bounded_lengths_do_not_allocate() {
        let mut w = Writer::new();
        w.varint(u64::MAX);
        let b = w.into_bytes();
        assert!(matches!(
            Reader::new(&b).var_bytes("x", 16),
            Err(DecodeError::TooLarge { .. })
        ));
    }
}
