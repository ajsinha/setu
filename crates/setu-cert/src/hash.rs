//! BLAKE3 helpers (C.1). BLAKE3's internal tree mode is never exposed.

/// A 32-byte BLAKE3 digest.
pub type Digest32 = [u8; 32];

/// Plain BLAKE3 of `data`.
#[must_use]
pub fn blake3(data: &[u8]) -> Digest32 {
    *blake3::hash(data).as_bytes()
}

/// BLAKE3 derive-key mode over the concatenation of `parts`.
#[must_use]
pub fn derive_key(context: &str, parts: &[&[u8]]) -> Digest32 {
    let mut h = blake3::Hasher::new_derive_key(context);
    for p in parts {
        h.update(p);
    }
    *h.finalize().as_bytes()
}

/// Keyed BLAKE3 over the concatenation of `parts`.
#[must_use]
pub fn keyed(key: &[u8; 32], parts: &[&[u8]]) -> Digest32 {
    let mut h = blake3::Hasher::new_keyed(key);
    for p in parts {
        h.update(p);
    }
    *h.finalize().as_bytes()
}

/// First 16 bytes of a digest.
#[must_use]
pub fn trunc16(d: &Digest32) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

/// First 8 bytes of a digest.
#[must_use]
pub fn trunc8(d: &Digest32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out.copy_from_slice(&d[..8]);
    out
}

/// Incremental derive-key hasher, for large inputs.
pub struct DeriveHasher(blake3::Hasher);

impl DeriveHasher {
    /// Starts a derive-key hash with `context`.
    #[must_use]
    pub fn new(context: &str) -> Self {
        Self(blake3::Hasher::new_derive_key(context))
    }

    /// Feeds bytes.
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// Finishes the hash.
    #[must_use]
    pub fn finish(&self) -> Digest32 {
        *self.0.finalize().as_bytes()
    }
}

/// Lowercase hex of bytes.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(DIGITS[usize::from(b >> 4)]));
        s.push(char::from(DIGITS[usize::from(b & 15)]));
    }
    s
}

/// Parses exactly 64 lowercase hex characters into 32 bytes.
#[must_use]
pub fn parse_hex32(s: &str) -> Option<Digest32> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = (nib(b[2 * i])? << 4) | nib(b[2 * i + 1])?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trip() {
        let d = blake3(b"x");
        assert_eq!(parse_hex32(&hex(&d)), Some(d));
        assert_eq!(parse_hex32(&hex(&d).to_uppercase()), None);
    }

    #[test]
    fn derive_parts_equal_concat() {
        assert_eq!(
            derive_key("setu.v1.t", &[b"ab", b"c"]),
            blake3::derive_key("setu.v1.t", b"abc")
        );
    }
}
