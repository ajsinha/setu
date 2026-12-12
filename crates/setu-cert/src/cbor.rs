//! A strict subset of CBOR in RFC 8949 core deterministic encoding (§4.2.1).
//!
//! Supported: unsigned and negative integers, byte strings, text strings,
//! arrays and maps, all with definite lengths. No tags, no simple values, no
//! floats. Map keys are sorted by the bytewise order of their encodings and
//! must be unique.
//!
//! [`decode`] accepts only input that is exactly the canonical encoding of the
//! value it decodes to: it re-encodes and compares.

use thiserror::Error;

/// A CBOR value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// Major type 0.
    Uint(u64),
    /// Major type 1: the value is `-1 - n`.
    Nint(u64),
    /// Major type 2.
    Bytes(Vec<u8>),
    /// Major type 3.
    Text(String),
    /// Major type 4.
    Array(Vec<Value>),
    /// Major type 5. Entries are sorted on encode.
    Map(Vec<(Value, Value)>),
}

/// CBOR decode failure.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CborError {
    /// Input ended early.
    #[error("cbor: truncated")]
    Truncated,
    /// Unsupported major type, additional info or indefinite length.
    #[error("cbor: unsupported item")]
    Unsupported,
    /// Text string is not UTF-8.
    #[error("cbor: invalid utf-8")]
    Utf8,
    /// Nesting deeper than the limit.
    #[error("cbor: nesting too deep")]
    TooDeep,
    /// Bytes remained after the top-level item.
    #[error("cbor: trailing bytes")]
    Trailing,
    /// Input is not the canonical encoding (non-shortest form, unsorted or
    /// duplicate map keys).
    #[error("cbor: not canonical")]
    NotCanonical,
}

const MAX_DEPTH: usize = 16;

impl Value {
    /// A signed integer.
    #[must_use]
    pub fn int(v: i64) -> Self {
        if v >= 0 {
            Value::Uint(v.unsigned_abs())
        } else {
            Value::Nint((-1 - v).unsigned_abs())
        }
    }

    /// A text value.
    #[must_use]
    pub fn text(s: &str) -> Self {
        Value::Text(s.to_owned())
    }

    /// The unsigned integer, if this is one.
    #[must_use]
    pub fn as_uint(&self) -> Option<u64> {
        match self {
            Value::Uint(v) => Some(*v),
            _ => None,
        }
    }

    /// The signed integer, if this is an integer that fits in i64.
    #[must_use]
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Uint(v) => i64::try_from(*v).ok(),
            Value::Nint(n) => i64::try_from(*n).ok().map(|n| -1 - n),
            _ => None,
        }
    }

    /// The byte string, if this is one.
    #[must_use]
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }

    /// The text, if this is a text string.
    #[must_use]
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(s) => Some(s),
            _ => None,
        }
    }

    /// The array, if this is one.
    #[must_use]
    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }

    /// The map entries, if this is a map.
    #[must_use]
    pub fn as_map(&self) -> Option<&[(Value, Value)]> {
        match self {
            Value::Map(m) => Some(m),
            _ => None,
        }
    }

    /// Looks up a text key in a map.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.as_map()?
            .iter()
            .find(|(k, _)| k.as_text() == Some(key))
            .map(|(_, v)| v)
    }
}

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    if n < 24 {
        out.push(m | u8::try_from(n).unwrap_or(0));
    } else if let Ok(b) = u8::try_from(n) {
        out.push(m + 24);
        out.push(b);
    } else if let Ok(s) = u16::try_from(n) {
        out.push(m + 25);
        out.extend_from_slice(&s.to_be_bytes());
    } else if let Ok(w) = u32::try_from(n) {
        out.push(m + 26);
        out.extend_from_slice(&w.to_be_bytes());
    } else {
        out.push(m + 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

fn len_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Appends the canonical encoding of `v`.
pub fn encode_into(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Uint(n) => head(out, 0, *n),
        Value::Nint(n) => head(out, 1, *n),
        Value::Bytes(b) => {
            head(out, 2, len_u64(b.len()));
            out.extend_from_slice(b);
        }
        Value::Text(s) => {
            head(out, 3, len_u64(s.len()));
            out.extend_from_slice(s.as_bytes());
        }
        Value::Array(a) => {
            head(out, 4, len_u64(a.len()));
            for x in a {
                encode_into(x, out);
            }
        }
        Value::Map(m) => {
            let mut entries: Vec<(Vec<u8>, &Value)> = m
                .iter()
                .map(|(k, val)| {
                    let mut kb = Vec::new();
                    encode_into(k, &mut kb);
                    (kb, val)
                })
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            head(out, 5, len_u64(entries.len()));
            for (kb, val) in entries {
                out.extend_from_slice(&kb);
                encode_into(val, out);
            }
        }
    }
}

/// The canonical encoding of `v`.
#[must_use]
pub fn encode(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(v, &mut out);
    out
}

struct Dec<'a> {
    b: &'a [u8],
    pos: usize,
}

impl Dec<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], CborError> {
        let end = self.pos.checked_add(n).ok_or(CborError::Truncated)?;
        let s = self.b.get(self.pos..end).ok_or(CborError::Truncated)?;
        self.pos = end;
        Ok(s)
    }

    fn arg(&mut self, info: u8) -> Result<u64, CborError> {
        Ok(match info {
            0..=23 => u64::from(info),
            24 => u64::from(self.take(1)?[0]),
            25 => {
                let s = self.take(2)?;
                u64::from(u16::from_be_bytes([s[0], s[1]]))
            }
            26 => {
                let s = self.take(4)?;
                u64::from(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
            }
            27 => {
                let s = self.take(8)?;
                let mut a = [0u8; 8];
                a.copy_from_slice(s);
                u64::from_be_bytes(a)
            }
            _ => return Err(CborError::Unsupported),
        })
    }

    fn remaining(&self) -> usize {
        self.b.len() - self.pos
    }

    fn item(&mut self, depth: usize) -> Result<Value, CborError> {
        if depth > MAX_DEPTH {
            return Err(CborError::TooDeep);
        }
        let ib = self.take(1)?[0];
        let (major, info) = (ib >> 5, ib & 31);
        let arg = self.arg(info)?;
        let count = |len: u64, min_item: usize, me: &Self| -> Result<usize, CborError> {
            let c = usize::try_from(len).map_err(|_| CborError::Truncated)?;
            if c.checked_mul(min_item)
                .is_none_or(|need| need > me.remaining())
            {
                return Err(CborError::Truncated);
            }
            Ok(c)
        };
        Ok(match major {
            0 => Value::Uint(arg),
            1 => Value::Nint(arg),
            2 => {
                let c = count(arg, 1, self)?;
                Value::Bytes(self.take(c)?.to_vec())
            }
            3 => {
                let c = count(arg, 1, self)?;
                let s = self.take(c)?;
                Value::Text(String::from_utf8(s.to_vec()).map_err(|_| CborError::Utf8)?)
            }
            4 => {
                let c = count(arg, 1, self)?;
                let mut a = Vec::with_capacity(c);
                for _ in 0..c {
                    a.push(self.item(depth + 1)?);
                }
                Value::Array(a)
            }
            5 => {
                let c = count(arg, 2, self)?;
                let mut m = Vec::with_capacity(c);
                for _ in 0..c {
                    let k = self.item(depth + 1)?;
                    let v = self.item(depth + 1)?;
                    m.push((k, v));
                }
                Value::Map(m)
            }
            _ => return Err(CborError::Unsupported),
        })
    }
}

/// Decodes exactly one canonical item spanning all of `bytes`.
///
/// # Errors
/// Any [`CborError`] when the input is malformed or not canonical.
pub fn decode(bytes: &[u8]) -> Result<Value, CborError> {
    let mut d = Dec { b: bytes, pos: 0 };
    let v = d.item(0)?;
    if d.pos != bytes.len() {
        return Err(CborError::Trailing);
    }
    // Canonical check: shortest heads, sorted unique keys. Re-encoding sorts
    // keys, so duplicates or misordering change the bytes; duplicates are
    // caught separately because they would re-encode identically.
    if encode(&v) != bytes || has_duplicate_keys(&v) {
        return Err(CborError::NotCanonical);
    }
    Ok(v)
}

fn has_duplicate_keys(v: &Value) -> bool {
    match v {
        Value::Array(a) => a.iter().any(has_duplicate_keys),
        Value::Map(m) => {
            let mut keys: Vec<Vec<u8>> = m.iter().map(|(k, _)| encode(k)).collect();
            keys.sort();
            keys.windows(2).any(|w| w[0] == w[1])
                || m.iter()
                    .any(|(k, val)| has_duplicate_keys(k) || has_duplicate_keys(val))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_order() {
        let v = Value::Map(vec![
            (Value::text("bb"), Value::int(-5)),
            (Value::text("a"), Value::Bytes(vec![1, 2, 3])),
            (Value::Uint(1000), Value::Array(vec![Value::Uint(0)])),
        ]);
        let b = encode(&v);
        let d = decode(&b).unwrap();
        assert_eq!(encode(&d), b);
        assert_eq!(d.get("bb").and_then(Value::as_int), Some(-5));
    }

    #[test]
    fn rejects_non_canonical() {
        // 0x18 0x05: 5 encoded in two bytes.
        assert_eq!(decode(&[0x18, 0x05]), Err(CborError::NotCanonical));
        // Map with unsorted keys "b","a".
        assert_eq!(
            decode(&[0xa2, 0x61, b'b', 0x00, 0x61, b'a', 0x00]),
            Err(CborError::NotCanonical)
        );
        // Duplicate keys.
        assert_eq!(
            decode(&[0xa2, 0x61, b'a', 0x00, 0x61, b'a', 0x00]),
            Err(CborError::NotCanonical)
        );
        assert_eq!(decode(&[0x00, 0x00]), Err(CborError::Trailing));
        assert_eq!(decode(&[0xf9, 0, 0]), Err(CborError::Unsupported));
        assert_eq!(decode(&[0x9f]), Err(CborError::Unsupported));
        assert_eq!(
            decode(&[0x5a, 0xff, 0xff, 0xff, 0xff]),
            Err(CborError::Truncated)
        );
    }
}
