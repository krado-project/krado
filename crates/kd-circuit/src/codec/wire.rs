//! The proof wire format (spec 04 §4.1 **Proof encoding**, D199): a serde data format of the
//! project's own that writes exactly the bytes of bincode 1.3.3 under the options
//! `DefaultOptions::new().with_little_endian().with_varint_encoding().reject_trailing_bytes()`,
//! which defined the transaction proof encoding until D199, and decodes only the canonical
//! form of them.
//!
//! * `u8` / `i8`: one byte. `bool`: one byte, 0 or 1.
//! * `u16`, `u32`, `u64`, `usize` and every length: a **bincode varint**, *not* LEB128:
//!   `v ≤ 250` is the single byte `v`; otherwise a marker byte followed by `v` little-endian in
//!   the smallest of `251` + `u16`, `252` + `u32`, `253` + `u64` that holds it (254 and 255
//!   are invalid). `i16`, `i32`, `i64`: the varint of the zigzag map (`0, −1, 1, −2, …` →
//!   `0, 1, 2, 3, …`).
//! * `Option`: the byte 0 (`None`) or 1 followed by the value.
//! * Sequences and maps: the length, then the elements (map: key, value). Tuples, arrays,
//!   structs: the fields in declaration order, no length. Unit, unit structs and `PhantomData`:
//!   nothing. Newtype structs: the inner value. Enums: the variant index (`u32` varint), then
//!   the fields. Strings and byte strings: the length, then the bytes (UTF-8 checked).
//! * Not supported (never used by proofs): floats, `char`, 128-bit integers, self-describing
//!   input (`deserialize_any`), identifiers and ignored values.
//!
//! Decoding is canonical-only by explicit checks: every varint must use its shortest form
//! (bincode accepted longer forms; such an input decodes, but [`from_bytes`] reports it as
//! not canonical), integers must fit their type, booleans and option tags must be 0 or 1,
//! lengths may not exceed the remaining input (every element of a proof sequence takes at
//! least one byte), and no byte may follow the value. Range checks of the values themselves
//! (field elements `< p`, power-of-two Merkle caps) belong to Plonky3's `Deserialize`
//! implementations, which this format drives exactly as bincode did (`is_human_readable` is
//! false, so a field element is its four Montgomery-form bytes, little-endian).

use std::fmt;

use serde::de::{self, DeserializeSeed, IntoDeserializer, Visitor};
use serde::ser::{self, Serialize};

const SINGLE_BYTE_MAX: u8 = 250;
const U16_MARKER: u8 = 251;
const U32_MARKER: u8 = 252;
const U64_MARKER: u8 = 253;

/// Errors of the wire format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The input ended inside a value.
    Eof,
    /// A varint marker byte that encodes nothing (254: 128-bit, 255: reserved).
    VarintMarker(u8),
    /// An integer or length out of its type's range.
    IntRange,
    /// A boolean byte other than 0 or 1.
    Bool(u8),
    /// An option tag other than 0 or 1.
    OptionTag(u8),
    /// A length larger than the remaining input.
    Length,
    /// A string that is not UTF-8.
    Utf8,
    /// Bytes after the value.
    Trailing,
    /// A sequence or map serialized without a known length.
    UnknownLength,
    /// A part of the serde data model this format does not support.
    Unsupported(&'static str),
    /// An error raised by a type's own `Serialize` / `Deserialize` implementation.
    Custom(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Eof => f.write_str("unexpected end of input"),
            Error::VarintMarker(b) => write!(f, "invalid varint marker {b}"),
            Error::IntRange => f.write_str("integer out of range"),
            Error::Bool(b) => write!(f, "invalid bool byte {b}"),
            Error::OptionTag(b) => write!(f, "invalid option tag {b}"),
            Error::Length => f.write_str("length exceeds the input"),
            Error::Utf8 => f.write_str("invalid UTF-8"),
            Error::Trailing => f.write_str("trailing bytes"),
            Error::UnknownLength => f.write_str("sequence without a length"),
            Error::Unsupported(what) => write!(f, "unsupported: {what}"),
            Error::Custom(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for Error {}

impl ser::Error for Error {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Error::Custom(msg.to_string())
    }
}

impl de::Error for Error {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Error::Custom(msg.to_string())
    }
}

type Result<T> = std::result::Result<T, Error>;

/// The zigzag map of signed integers (bincode's).
fn zigzag(n: i64) -> u64 {
    ((n << 1) ^ (n >> 63)).cast_unsigned()
}

fn unzigzag(n: u64) -> i64 {
    (n >> 1).cast_signed() ^ (n & 1).cast_signed().wrapping_neg()
}

// ---------------------------------------------------------------------------------------------
// Encoding

/// Where the encoder writes: a buffer, or a byte counter.
trait Sink {
    fn put(&mut self, b: &[u8]);
}

impl Sink for Vec<u8> {
    fn put(&mut self, b: &[u8]) {
        self.extend_from_slice(b);
    }
}

struct Counter(u64);

impl Sink for Counter {
    fn put(&mut self, b: &[u8]) {
        self.0 = self.0.saturating_add(b.len() as u64);
    }
}

struct Encoder<S> {
    out: S,
}

impl<S: Sink> Encoder<S> {
    fn varint(&mut self, n: u64) {
        match (u8::try_from(n), u16::try_from(n), u32::try_from(n)) {
            (Ok(b), _, _) if b <= SINGLE_BYTE_MAX => self.out.put(&[b]),
            (_, Ok(v), _) => {
                self.out.put(&[U16_MARKER]);
                self.out.put(&v.to_le_bytes());
            }
            (_, _, Ok(v)) => {
                self.out.put(&[U32_MARKER]);
                self.out.put(&v.to_le_bytes());
            }
            _ => {
                self.out.put(&[U64_MARKER]);
                self.out.put(&n.to_le_bytes());
            }
        }
    }

    fn length(&mut self, len: usize) {
        self.varint(len as u64);
    }

    fn variant(&mut self, index: u32) {
        self.varint(u64::from(index));
    }
}

/// Encodes `value`.
pub fn to_bytes<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>> {
    let mut e = Encoder { out: Vec::new() };
    value.serialize(&mut e)?;
    Ok(e.out)
}

/// The length of the encoding of `value`.
pub fn encoded_size<T: Serialize + ?Sized>(value: &T) -> Result<u64> {
    let mut e = Encoder { out: Counter(0) };
    value.serialize(&mut e)?;
    Ok(e.out.0)
}

impl<S: Sink> ser::Serializer for &mut Encoder<S> {
    type Ok = ();
    type Error = Error;
    type SerializeSeq = Self;
    type SerializeTuple = Self;
    type SerializeTupleStruct = Self;
    type SerializeTupleVariant = Self;
    type SerializeMap = Self;
    type SerializeStruct = Self;
    type SerializeStructVariant = Self;

    fn is_human_readable(&self) -> bool {
        false
    }

    fn serialize_bool(self, v: bool) -> Result<()> {
        self.out.put(&[u8::from(v)]);
        Ok(())
    }

    fn serialize_i8(self, v: i8) -> Result<()> {
        self.out.put(&v.to_le_bytes());
        Ok(())
    }

    fn serialize_i16(self, v: i16) -> Result<()> {
        self.varint(zigzag(i64::from(v)));
        Ok(())
    }

    fn serialize_i32(self, v: i32) -> Result<()> {
        self.varint(zigzag(i64::from(v)));
        Ok(())
    }

    fn serialize_i64(self, v: i64) -> Result<()> {
        self.varint(zigzag(v));
        Ok(())
    }

    fn serialize_u8(self, v: u8) -> Result<()> {
        self.out.put(&[v]);
        Ok(())
    }

    fn serialize_u16(self, v: u16) -> Result<()> {
        self.varint(u64::from(v));
        Ok(())
    }

    fn serialize_u32(self, v: u32) -> Result<()> {
        self.varint(u64::from(v));
        Ok(())
    }

    fn serialize_u64(self, v: u64) -> Result<()> {
        self.varint(v);
        Ok(())
    }

    // Floats are refused; no floating-point value is ever formed here. These two signatures are
    // the only exemptions in the consensus crates' no-floating-point gate
    // (`kd-consensus/tests/no_float.rs`, `SIGNATURE_EXEMPTIONS`).
    fn serialize_f32(self, _: f32) -> Result<()> {
        Err(Error::Unsupported("f32"))
    }

    fn serialize_f64(self, _: f64) -> Result<()> {
        Err(Error::Unsupported("f64"))
    }

    fn serialize_char(self, _: char) -> Result<()> {
        Err(Error::Unsupported("char"))
    }

    fn serialize_str(self, v: &str) -> Result<()> {
        self.serialize_bytes(v.as_bytes())
    }

    fn serialize_bytes(self, v: &[u8]) -> Result<()> {
        self.length(v.len());
        self.out.put(v);
        Ok(())
    }

    fn serialize_none(self) -> Result<()> {
        self.out.put(&[0]);
        Ok(())
    }

    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<()> {
        self.out.put(&[1]);
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<()> {
        Ok(())
    }

    fn serialize_unit_struct(self, _: &'static str) -> Result<()> {
        Ok(())
    }

    fn serialize_unit_variant(self, _: &'static str, index: u32, _: &'static str) -> Result<()> {
        self.variant(index);
        Ok(())
    }

    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        value: &T,
    ) -> Result<()> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        index: u32,
        _: &'static str,
        value: &T,
    ) -> Result<()> {
        self.variant(index);
        value.serialize(self)
    }

    fn serialize_seq(self, len: Option<usize>) -> Result<Self> {
        self.length(len.ok_or(Error::UnknownLength)?);
        Ok(self)
    }

    fn serialize_tuple(self, _: usize) -> Result<Self> {
        Ok(self)
    }

    fn serialize_tuple_struct(self, _: &'static str, _: usize) -> Result<Self> {
        Ok(self)
    }

    fn serialize_tuple_variant(
        self,
        _: &'static str,
        index: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self> {
        self.variant(index);
        Ok(self)
    }

    fn serialize_map(self, len: Option<usize>) -> Result<Self> {
        self.length(len.ok_or(Error::UnknownLength)?);
        Ok(self)
    }

    fn serialize_struct(self, _: &'static str, _: usize) -> Result<Self> {
        Ok(self)
    }

    fn serialize_struct_variant(
        self,
        _: &'static str,
        index: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self> {
        self.variant(index);
        Ok(self)
    }
}

/// The compound serializers: the elements one after the other.
macro_rules! compound {
    ($trait:ident, $method:ident $(, $key:ident)?) => {
        impl<S: Sink> ser::$trait for &mut Encoder<S> {
            type Ok = ();
            type Error = Error;

            fn $method<T: Serialize + ?Sized>(
                &mut self,
                $($key: &'static str,)?
                value: &T,
            ) -> Result<()> {
                $(let _ = $key;)?
                value.serialize(&mut **self)
            }

            fn end(self) -> Result<()> {
                Ok(())
            }
        }
    };
}

compound!(SerializeSeq, serialize_element);
compound!(SerializeTuple, serialize_element);
compound!(SerializeTupleStruct, serialize_field);
compound!(SerializeTupleVariant, serialize_field);
compound!(SerializeStruct, serialize_field, key);
compound!(SerializeStructVariant, serialize_field, key);

impl<S: Sink> ser::SerializeMap for &mut Encoder<S> {
    type Ok = ();
    type Error = Error;

    fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<()> {
        key.serialize(&mut **self)
    }

    fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<()> {
        value.serialize(&mut **self)
    }

    fn end(self) -> Result<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Decoding

/// A decoded value and whether its input was the canonical encoding.
#[derive(Debug)]
pub struct Decoded<T> {
    /// The value.
    pub value: T,
    /// `false` if a varint of the input was longer than its shortest form (the only
    /// alternative encoding the other checks leave).
    pub canonical: bool,
}

/// Decodes one value that must take all of `bytes`.
pub fn from_bytes<T: de::DeserializeOwned>(bytes: &[u8]) -> Result<Decoded<T>> {
    let mut d = Decoder {
        input: bytes,
        canonical: true,
    };
    let value = T::deserialize(&mut d)?;
    if !d.input.is_empty() {
        return Err(Error::Trailing);
    }
    Ok(Decoded {
        value,
        canonical: d.canonical,
    })
}

struct Decoder<'de> {
    input: &'de [u8],
    canonical: bool,
}

impl<'de> Decoder<'de> {
    fn take(&mut self, n: usize) -> Result<&'de [u8]> {
        if n > self.input.len() {
            return Err(Error::Eof);
        }
        let (head, rest) = self.input.split_at(n);
        self.input = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }

    fn byte(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    /// A varint; a longer form than needed decodes but marks the input non-canonical.
    fn varint(&mut self) -> Result<u64> {
        let (v, shortest) = match self.byte()? {
            b @ 0..=SINGLE_BYTE_MAX => return Ok(u64::from(b)),
            U16_MARKER => {
                let v = u16::from_le_bytes(self.array()?);
                (u64::from(v), v > u16::from(SINGLE_BYTE_MAX))
            }
            U32_MARKER => {
                let v = u32::from_le_bytes(self.array()?);
                (u64::from(v), v > u32::from(u16::MAX))
            }
            U64_MARKER => {
                let v = u64::from_le_bytes(self.array()?);
                (v, v > u64::from(u32::MAX))
            }
            b => return Err(Error::VarintMarker(b)),
        };
        if !shortest {
            self.canonical = false;
        }
        Ok(v)
    }

    fn signed(&mut self) -> Result<i64> {
        Ok(unzigzag(self.varint()?))
    }

    /// A length: a varint that fits `usize` and does not exceed the remaining input. Every
    /// element of a sequence in a proof encodes to at least one byte, so a longer sequence
    /// cannot decode.
    fn length(&mut self) -> Result<usize> {
        let n = usize::try_from(self.varint()?).map_err(|_| Error::IntRange)?;
        if n > self.input.len() {
            return Err(Error::Length);
        }
        Ok(n)
    }
}

impl<'de> de::Deserializer<'de> for &mut Decoder<'de> {
    type Error = Error;

    fn is_human_readable(&self) -> bool {
        false
    }

    fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value> {
        Err(Error::Unsupported("deserialize_any"))
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        match self.byte()? {
            0 => visitor.visit_bool(false),
            1 => visitor.visit_bool(true),
            b => Err(Error::Bool(b)),
        }
    }

    fn deserialize_i8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_i8(i8::from_le_bytes(self.array()?))
    }

    fn deserialize_i16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        let v = i16::try_from(self.signed()?).map_err(|_| Error::IntRange)?;
        visitor.visit_i16(v)
    }

    fn deserialize_i32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        let v = i32::try_from(self.signed()?).map_err(|_| Error::IntRange)?;
        visitor.visit_i32(v)
    }

    fn deserialize_i64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_i64(self.signed()?)
    }

    fn deserialize_u8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_u8(self.byte()?)
    }

    fn deserialize_u16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        let v = u16::try_from(self.varint()?).map_err(|_| Error::IntRange)?;
        visitor.visit_u16(v)
    }

    fn deserialize_u32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        let v = u32::try_from(self.varint()?).map_err(|_| Error::IntRange)?;
        visitor.visit_u32(v)
    }

    fn deserialize_u64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_u64(self.varint()?)
    }

    fn deserialize_f32<V: Visitor<'de>>(self, _: V) -> Result<V::Value> {
        Err(Error::Unsupported("f32"))
    }

    fn deserialize_f64<V: Visitor<'de>>(self, _: V) -> Result<V::Value> {
        Err(Error::Unsupported("f64"))
    }

    fn deserialize_char<V: Visitor<'de>>(self, _: V) -> Result<V::Value> {
        Err(Error::Unsupported("char"))
    }

    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        let n = self.length()?;
        let s = std::str::from_utf8(self.take(n)?).map_err(|_| Error::Utf8)?;
        visitor.visit_borrowed_str(s)
    }

    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        self.deserialize_str(visitor)
    }

    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        let n = self.length()?;
        visitor.visit_borrowed_bytes(self.take(n)?)
    }

    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        self.deserialize_bytes(visitor)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        match self.byte()? {
            0 => visitor.visit_none(),
            1 => visitor.visit_some(self),
            b => Err(Error::OptionTag(b)),
        }
    }

    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_unit()
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        visitor: V,
    ) -> Result<V::Value> {
        visitor.visit_unit()
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        visitor: V,
    ) -> Result<V::Value> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        let len = self.length()?;
        visitor.visit_seq(Elements { d: self, left: len })
    }

    fn deserialize_tuple<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value> {
        visitor.visit_seq(Elements { d: self, left: len })
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        len: usize,
        visitor: V,
    ) -> Result<V::Value> {
        self.deserialize_tuple(len, visitor)
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        let len = self.length()?;
        visitor.visit_map(Elements { d: self, left: len })
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value> {
        self.deserialize_tuple(fields.len(), visitor)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value> {
        visitor.visit_enum(self)
    }

    fn deserialize_identifier<V: Visitor<'de>>(self, _: V) -> Result<V::Value> {
        Err(Error::Unsupported("identifier"))
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value> {
        Err(Error::Unsupported("ignored value"))
    }
}

/// The elements of a sequence, tuple, struct or map.
struct Elements<'a, 'de> {
    d: &'a mut Decoder<'de>,
    left: usize,
}

impl<'de> de::SeqAccess<'de> for Elements<'_, 'de> {
    type Error = Error;

    fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>> {
        if self.left == 0 {
            return Ok(None);
        }
        self.left -= 1;
        seed.deserialize(&mut *self.d).map(Some)
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.left)
    }
}

impl<'de> de::MapAccess<'de> for Elements<'_, 'de> {
    type Error = Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>> {
        if self.left == 0 {
            return Ok(None);
        }
        self.left -= 1;
        seed.deserialize(&mut *self.d).map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value> {
        seed.deserialize(&mut *self.d)
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.left)
    }
}

impl<'de> de::EnumAccess<'de> for &mut Decoder<'de> {
    type Error = Error;
    type Variant = Self;

    fn variant_seed<V: DeserializeSeed<'de>>(self, seed: V) -> Result<(V::Value, Self)> {
        let index = u32::try_from(self.varint()?).map_err(|_| Error::IntRange)?;
        let value: Result<V::Value> = seed.deserialize(index.into_deserializer());
        Ok((value?, self))
    }
}

impl<'de> de::VariantAccess<'de> for &mut Decoder<'de> {
    type Error = Error;

    fn unit_variant(self) -> Result<()> {
        Ok(())
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value> {
        seed.deserialize(self)
    }

    fn tuple_variant<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value> {
        de::Deserializer::deserialize_tuple(self, len, visitor)
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value> {
        de::Deserializer::deserialize_tuple(self, fields.len(), visitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints_and_zigzag() {
        let cases: [(u64, &[u8]); 8] = [
            (0, &[0]),
            (250, &[250]),
            (251, &[251, 251, 0]),
            (65_535, &[251, 255, 255]),
            (65_536, &[252, 0, 0, 1, 0]),
            (u64::from(u32::MAX), &[252, 255, 255, 255, 255]),
            (1 << 32, &[253, 0, 0, 0, 0, 1, 0, 0, 0]),
            (u64::MAX, &[253, 255, 255, 255, 255, 255, 255, 255, 255]),
        ];
        for (v, enc) in cases {
            assert_eq!(to_bytes(&v).expect("encode"), enc, "{v}");
            let d = from_bytes::<u64>(enc).expect("decode");
            assert_eq!((d.value, d.canonical), (v, true));
        }
        for (v, z) in [
            (0i64, 0u64),
            (-1, 1),
            (1, 2),
            (-2, 3),
            (i64::MAX, u64::MAX - 1),
        ] {
            assert_eq!(zigzag(v), z);
            assert_eq!(unzigzag(z), v);
        }
        assert_eq!(zigzag(i64::MIN), u64::MAX);
        assert_eq!(unzigzag(u64::MAX), i64::MIN);
    }

    #[test]
    fn non_canonical_and_invalid_inputs() {
        // Longer forms than needed decode but are not canonical.
        for enc in [
            &[251, 7, 0][..],
            &[252, 255, 255, 0, 0],
            &[253, 255, 255, 255, 255, 0, 0, 0, 0],
        ] {
            assert!(!from_bytes::<u64>(enc).expect("decode").canonical);
        }
        assert_eq!(
            from_bytes::<u64>(&[254]).expect_err("rejected"),
            Error::VarintMarker(254)
        );
        assert_eq!(
            from_bytes::<u64>(&[255]).expect_err("rejected"),
            Error::VarintMarker(255)
        );
        assert_eq!(
            from_bytes::<u16>(&[252, 0, 0, 1, 0]).expect_err("rejected"),
            Error::IntRange
        );
        assert_eq!(
            from_bytes::<bool>(&[2]).expect_err("rejected"),
            Error::Bool(2)
        );
        assert_eq!(
            from_bytes::<Option<u8>>(&[2, 0]).expect_err("rejected"),
            Error::OptionTag(2)
        );
        assert_eq!(
            from_bytes::<Vec<u8>>(&[3, 1, 2]).expect_err("rejected"),
            Error::Length
        );
        assert_eq!(
            from_bytes::<u8>(&[1, 2]).expect_err("rejected"),
            Error::Trailing
        );
        assert_eq!(
            from_bytes::<u32>(&[252, 1]).expect_err("rejected"),
            Error::Eof
        );
        assert_eq!(
            to_bytes(&'x').expect_err("rejected"),
            Error::Unsupported("char")
        );
    }
}
