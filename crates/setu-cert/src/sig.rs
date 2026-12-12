//! Ed25519 signatures over 32-byte identifiers (C.2).
//!
//! The signed message is `context ‖ id`, where `context` is an ASCII string
//! such as [`SEGMENT_SIG_CONTEXT`]. A signature file is a CBOR array of maps
//! `{key_id, alg: "ed25519", sig}`, sorted by `(key_id, sig)`.

use crate::cbor::{self, Value};
use crate::hash::{blake3, trunc8};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use thiserror::Error;

/// Context prefix for segment signatures.
pub const SEGMENT_SIG_CONTEXT: &[u8] = b"setu.v1.segment.sig";
/// Context prefix for generation manifest signatures.
pub const GENERATION_SIG_CONTEXT: &[u8] = b"setu.v1.generation.sig";

const ALG: &str = "ed25519";

/// One signature entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigEntry {
    /// First 8 bytes of BLAKE3 of the public key.
    pub key_id: [u8; 8],
    /// The 64-byte Ed25519 signature.
    pub sig: [u8; 64],
}

/// Signature failures.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SigError {
    /// The signature file is not a valid canonical encoding.
    #[error("signature file malformed: {0}")]
    Malformed(&'static str),
    /// No signature verified against any trusted key.
    #[error("no signature verifies against a trusted key")]
    NoTrustedSignature,
}

/// `key_id` of a public key.
#[must_use]
pub fn key_id(vk: &VerifyingKey) -> [u8; 8] {
    trunc8(&blake3(vk.as_bytes()))
}

fn message(context: &[u8], id: &[u8; 32]) -> Vec<u8> {
    let mut m = Vec::with_capacity(context.len() + 32);
    m.extend_from_slice(context);
    m.extend_from_slice(id);
    m
}

/// Signs `context ‖ id`. Ed25519 is deterministic, so equal inputs give
/// equal signatures.
#[must_use]
pub fn sign(key: &SigningKey, context: &[u8], id: &[u8; 32]) -> SigEntry {
    let sig = key.sign(&message(context, id));
    SigEntry {
        key_id: key_id(&key.verifying_key()),
        sig: sig.to_bytes(),
    }
}

/// Encodes a signature file. Entries are sorted and exact duplicates dropped.
#[must_use]
pub fn encode_sig_file(entries: &[SigEntry]) -> Vec<u8> {
    let mut e: Vec<&SigEntry> = entries.iter().collect();
    e.sort_by_key(|s| (s.key_id, s.sig));
    e.dedup();
    let arr = e
        .into_iter()
        .map(|s| {
            Value::Map(vec![
                (Value::text("key_id"), Value::Bytes(s.key_id.to_vec())),
                (Value::text("alg"), Value::text(ALG)),
                (Value::text("sig"), Value::Bytes(s.sig.to_vec())),
            ])
        })
        .collect();
    cbor::encode(&Value::Array(arr))
}

/// Decodes a signature file strictly: canonical CBOR, at least one entry,
/// every entry exactly `{key_id, alg, sig}` with `alg = "ed25519"`, entries
/// strictly ascending.
///
/// # Errors
/// [`SigError::Malformed`] on any deviation.
pub fn decode_sig_file(bytes: &[u8]) -> Result<Vec<SigEntry>, SigError> {
    let v = cbor::decode(bytes).map_err(|_| SigError::Malformed("not canonical cbor"))?;
    let arr = v.as_array().ok_or(SigError::Malformed("not an array"))?;
    if arr.is_empty() {
        return Err(SigError::Malformed("no entries"));
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let m = item
            .as_map()
            .ok_or(SigError::Malformed("entry not a map"))?;
        if m.len() != 3 {
            return Err(SigError::Malformed("entry has wrong field count"));
        }
        if item.get("alg").and_then(Value::as_text) != Some(ALG) {
            return Err(SigError::Malformed("unsupported alg"));
        }
        let key_id: [u8; 8] = item
            .get("key_id")
            .and_then(Value::as_bytes)
            .and_then(|b| b.try_into().ok())
            .ok_or(SigError::Malformed("bad key_id"))?;
        let sig: [u8; 64] = item
            .get("sig")
            .and_then(Value::as_bytes)
            .and_then(|b| b.try_into().ok())
            .ok_or(SigError::Malformed("bad sig"))?;
        out.push(SigEntry { key_id, sig });
    }
    if out
        .windows(2)
        .any(|w| (w[0].key_id, w[0].sig) >= (w[1].key_id, w[1].sig))
    {
        return Err(SigError::Malformed("entries not strictly ascending"));
    }
    Ok(out)
}

/// Succeeds iff at least one entry verifies (strict Ed25519) against a
/// trusted key with a matching `key_id`.
///
/// # Errors
/// [`SigError::NoTrustedSignature`] otherwise.
pub fn verify_any(
    entries: &[SigEntry],
    trusted: &[VerifyingKey],
    context: &[u8],
    id: &[u8; 32],
) -> Result<(), SigError> {
    let msg = message(context, id);
    for e in entries {
        for vk in trusted {
            if key_id(vk) == e.key_id
                && vk
                    .verify_strict(&msg, &Signature::from_bytes(&e.sig))
                    .is_ok()
            {
                return Ok(());
            }
        }
    }
    Err(SigError::NoTrustedSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_and_tamper() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let id = [3u8; 32];
        let e = sign(&sk, SEGMENT_SIG_CONTEXT, &id);
        assert_eq!(e, sign(&sk, SEGMENT_SIG_CONTEXT, &id));
        let file = encode_sig_file(std::slice::from_ref(&e));
        let back = decode_sig_file(&file).unwrap();
        let vk = sk.verifying_key();
        assert!(verify_any(&back, &[vk], SEGMENT_SIG_CONTEXT, &id).is_ok());
        assert!(verify_any(&back, &[vk], GENERATION_SIG_CONTEXT, &id).is_err());
        assert!(verify_any(&back, &[vk], SEGMENT_SIG_CONTEXT, &[4u8; 32]).is_err());
        let other = SigningKey::from_bytes(&[8u8; 32]).verifying_key();
        assert!(verify_any(&back, &[other], SEGMENT_SIG_CONTEXT, &id).is_err());
        for i in 0..file.len() * 8 {
            let mut f = file.clone();
            f[i / 8] ^= 1 << (i % 8);
            let ok =
                decode_sig_file(&f).and_then(|es| verify_any(&es, &[vk], SEGMENT_SIG_CONTEXT, &id));
            assert!(ok.is_err(), "bit {i} flip accepted");
        }
    }
}
