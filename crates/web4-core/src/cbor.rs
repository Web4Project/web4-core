//! Minimal deterministic CBOR (spec 4.1).
//!
//! Web4 records use only five CBOR types: unsigned integers, byte strings, text
//! strings, arrays and `null`. This module encodes exactly those, always in the
//! shortest form with definite lengths, and its decoder **rejects** anything else:
//! non-shortest integers, indefinite lengths, maps, tags, negative numbers, floats,
//! invalid UTF-8, trailing bytes or excessive nesting. A value that decodes
//! therefore re-encodes to the identical bytes.
//!
//! This is a deliberate, tiny alternative to a general CBOR library: a general
//! decoder accepts many encodings of the same value, which is exactly what
//! signed records must not do.

/// Deepest array nesting accepted by the decoder.
pub const MAX_DEPTH: usize = 8;

/// A decoded CBOR value. Byte and text strings borrow from the input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value<'a> {
    /// Unsigned integer (major type 0).
    Uint(u64),
    /// Byte string (major type 2).
    Bytes(&'a [u8]),
    /// UTF-8 text string (major type 3).
    Text(&'a str),
    /// Array (major type 4).
    Array(Vec<Value<'a>>),
    /// `null` (simple value 22).
    Null,
}

/// Why a decode failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Input ended in the middle of a value.
    Truncated,
    /// Bytes left over after the value.
    TrailingBytes,
    /// An integer or length was not in its shortest form, or was indefinite.
    NonCanonical,
    /// A CBOR type Web4 does not use.
    Unsupported,
    /// A text string was not valid UTF-8.
    BadUtf8,
    /// Arrays nested deeper than [`MAX_DEPTH`].
    TooDeep,
    /// The value had the wrong shape for the record being decoded.
    Shape,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Error::Truncated => "CBOR input truncated",
            Error::TrailingBytes => "trailing bytes after CBOR value",
            Error::NonCanonical => "non-canonical CBOR encoding",
            Error::Unsupported => "unsupported CBOR type",
            Error::BadUtf8 => "invalid UTF-8 in CBOR text",
            Error::TooDeep => "CBOR nesting too deep",
            Error::Shape => "CBOR value has the wrong shape",
        })
    }
}

impl std::error::Error for Error {}

// ---------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    if n < 24 {
        out.push(m | n as u8);
    } else if n <= 0xff {
        out.extend_from_slice(&[m | 24, n as u8]);
    } else if n <= 0xffff {
        out.push(m | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n <= 0xffff_ffff {
        out.push(m | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

/// Append an unsigned integer.
pub fn uint(out: &mut Vec<u8>, n: u64) {
    head(out, 0, n);
}

/// Append a byte string.
pub fn bytes(out: &mut Vec<u8>, b: &[u8]) {
    head(out, 2, b.len() as u64);
    out.extend_from_slice(b);
}

/// Append a text string.
pub fn text(out: &mut Vec<u8>, s: &str) {
    head(out, 3, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

/// Append an array header; the caller then appends exactly `len` items.
pub fn array(out: &mut Vec<u8>, len: usize) {
    head(out, 4, len as u64);
}

/// Append `null`.
pub fn null(out: &mut Vec<u8>) {
    out.push(0xf6);
}

/// Append any [`Value`].
pub fn value(out: &mut Vec<u8>, v: &Value<'_>) {
    match v {
        Value::Uint(n) => uint(out, *n),
        Value::Bytes(b) => bytes(out, b),
        Value::Text(s) => text(out, s),
        Value::Null => null(out),
        Value::Array(items) => {
            array(out, items.len());
            for i in items {
                value(out, i);
            }
        }
    }
}

/// Encode a [`Value`] into a new buffer.
#[must_use]
pub fn to_vec(v: &Value<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    value(&mut out, v);
    out
}

// ---------------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------------

/// Decode exactly one value occupying all of `input`.
pub fn decode(input: &[u8]) -> Result<Value<'_>, Error> {
    let mut pos = 0;
    let v = item(input, &mut pos, 0)?;
    if pos != input.len() {
        return Err(Error::TrailingBytes);
    }
    Ok(v)
}

fn take<'a>(input: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8], Error> {
    let end = pos.checked_add(n).ok_or(Error::Truncated)?;
    let s = input.get(*pos..end).ok_or(Error::Truncated)?;
    *pos = end;
    Ok(s)
}

fn argument(input: &[u8], pos: &mut usize, info: u8) -> Result<u64, Error> {
    let (n, min) = match info {
        0..=23 => return Ok(u64::from(info)),
        24 => (u64::from(take(input, pos, 1)?[0]), 24),
        25 => (u64::from(u16::from_be_bytes(take(input, pos, 2)?.try_into().unwrap())), 0x100),
        26 => (u64::from(u32::from_be_bytes(take(input, pos, 4)?.try_into().unwrap())), 0x1_0000),
        27 => (u64::from_be_bytes(take(input, pos, 8)?.try_into().unwrap()), 0x1_0000_0000),
        _ => return Err(Error::NonCanonical), // 28..30 reserved, 31 indefinite
    };
    if n < min {
        return Err(Error::NonCanonical);
    }
    Ok(n)
}

fn item<'a>(input: &'a [u8], pos: &mut usize, depth: usize) -> Result<Value<'a>, Error> {
    let ib = *take(input, pos, 1)?.first().ok_or(Error::Truncated)?;
    let (major, info) = (ib >> 5, ib & 0x1f);
    match major {
        0 => Ok(Value::Uint(argument(input, pos, info)?)),
        2 | 3 => {
            let len = usize::try_from(argument(input, pos, info)?).map_err(|_| Error::Truncated)?;
            let b = take(input, pos, len)?;
            if major == 2 {
                Ok(Value::Bytes(b))
            } else {
                std::str::from_utf8(b).map(Value::Text).map_err(|_| Error::BadUtf8)
            }
        }
        4 => {
            if depth >= MAX_DEPTH {
                return Err(Error::TooDeep);
            }
            let len = argument(input, pos, info)?;
            // Every item takes at least one byte: refuse lengths the input can't hold,
            // so a hostile length can't trigger a huge allocation.
            if len > (input.len() - *pos) as u64 {
                return Err(Error::Truncated);
            }
            let mut items = Vec::with_capacity(len as usize);
            for _ in 0..len {
                items.push(item(input, pos, depth + 1)?);
            }
            Ok(Value::Array(items))
        }
        7 if info == 22 => Ok(Value::Null),
        _ => Err(Error::Unsupported),
    }
}

// ---------------------------------------------------------------------------
// Helpers for decoding records
// ---------------------------------------------------------------------------

impl<'a> Value<'a> {
    /// The items of an array with exactly `n` elements.
    pub fn array_of(&self, n: usize) -> Result<&[Value<'a>], Error> {
        match self {
            Value::Array(items) if items.len() == n => Ok(items),
            _ => Err(Error::Shape),
        }
    }

    /// The items of an array of any length.
    pub fn as_array(&self) -> Result<&[Value<'a>], Error> {
        match self {
            Value::Array(items) => Ok(items),
            _ => Err(Error::Shape),
        }
    }

    /// An unsigned integer.
    pub fn as_uint(&self) -> Result<u64, Error> {
        match self {
            Value::Uint(n) => Ok(*n),
            _ => Err(Error::Shape),
        }
    }

    /// A byte string of any length.
    pub fn as_bytes(&self) -> Result<&'a [u8], Error> {
        match self {
            Value::Bytes(b) => Ok(b),
            _ => Err(Error::Shape),
        }
    }

    /// A byte string of exactly `N` bytes.
    pub fn as_fixed<const N: usize>(&self) -> Result<[u8; N], Error> {
        self.as_bytes()?.try_into().map_err(|_| Error::Shape)
    }

    /// A text string.
    pub fn as_text(&self) -> Result<&'a str, Error> {
        match self {
            Value::Text(s) => Ok(s),
            _ => Err(Error::Shape),
        }
    }

    /// `None` for `null`, otherwise a 32-byte string.
    pub fn as_opt_hash(&self) -> Result<Option<[u8; 32]>, Error> {
        match self {
            Value::Null => Ok(None),
            v => v.as_fixed().map(Some),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn rfc8949_examples() {
        // Examples from RFC 8949 Appendix A.
        let cases: &[(Value<'_>, &str)] = &[
            (Value::Uint(0), "00"),
            (Value::Uint(23), "17"),
            (Value::Uint(24), "1818"),
            (Value::Uint(100), "1864"),
            (Value::Uint(1000), "1903e8"),
            (Value::Uint(1_000_000), "1a000f4240"),
            (Value::Uint(1_000_000_000_000), "1b000000e8d4a51000"),
            (Value::Uint(u64::MAX), "1bffffffffffffffff"),
            (Value::Bytes(&[1, 2, 3, 4]), "4401020304"),
            (Value::Text("IETF"), "6449455446"),
            (Value::Text("\u{00fc}"), "62c3bc"),
            (Value::Null, "f6"),
            (Value::Array(vec![]), "80"),
            (
                Value::Array(vec![
                    Value::Uint(1),
                    Value::Array(vec![Value::Uint(2), Value::Uint(3)]),
                ]),
                "8201820203",
            ),
        ];
        for (v, h) in cases {
            let enc = to_vec(v);
            assert_eq!(enc, hex(h), "encode {v:?}");
            assert_eq!(&decode(&enc).unwrap(), v, "decode {h}");
        }
    }

    #[test]
    fn rejects_non_canonical() {
        for h in [
            "1817",               // 23 in one extra byte
            "190017",             // 23 in two bytes
            "1900ff",             // 255 in two bytes
            "1a0000ffff",         // 65535 in four bytes
            "1b00000000ffffffff", // u32::MAX in eight bytes
            "5801ff",             // bytes length 1 in long form
            "9f01ff",             // indefinite array
            "5f4101ff",           // indefinite bytes
            "1c",                 // reserved additional info
        ] {
            assert_eq!(decode(&hex(h)), Err(Error::NonCanonical), "{h}");
        }
    }

    #[test]
    fn rejects_unsupported_and_broken() {
        assert_eq!(decode(&hex("20")), Err(Error::Unsupported)); // -1
        assert_eq!(decode(&hex("a0")), Err(Error::Unsupported)); // map
        assert_eq!(decode(&hex("c000")), Err(Error::Unsupported)); // tag
        assert_eq!(decode(&hex("f4")), Err(Error::Unsupported)); // false
        assert_eq!(decode(&hex("f93c00")), Err(Error::Unsupported)); // float
        assert_eq!(decode(&hex("62c3")), Err(Error::Truncated));
        assert_eq!(decode(&hex("61ff")), Err(Error::BadUtf8));
        assert_eq!(decode(&hex("0000")), Err(Error::TrailingBytes));
        assert_eq!(decode(&[]), Err(Error::Truncated));
        // Array claiming 2^32 items in a 5-byte input: refused without allocating.
        assert_eq!(decode(&hex("9affffffff")), Err(Error::Truncated));
        // Nesting limit.
        let deep = vec![0x81u8; MAX_DEPTH + 1].into_iter().chain([0x00]).collect::<Vec<_>>();
        assert_eq!(decode(&deep), Err(Error::TooDeep));
        let ok = vec![0x81u8; MAX_DEPTH].into_iter().chain([0x00]).collect::<Vec<_>>();
        assert!(decode(&ok).is_ok());
    }
}
