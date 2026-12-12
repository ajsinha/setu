//! Segment reader open/validate path. The input is a bundle:
//! repeated `[name_len u8][name][len u32 LE][bytes]`. Every entry except the
//! two reserved names is written as a file of a segment directory named by the
//! hash of `manifest.core.cbor`; `dict.bin` (16-byte keys) is the node
//! dictionary and `trusted.pub` (64 hex chars) the trusted verifying key.
//! `open` must return Ok or Err, never panic or read out of bounds.
//! Limitation: random mutation of a signed payload is rejected at the hash or
//! signature check; reaching the C.4 checks needs a re-signing harness.
#![no_main]
use libfuzzer_sys::fuzz_target;
use setu_cert::VerifyingKey;
use setu_cert::hash::{derive_key, hex};
use setu_segment::types::VecNodeKeys;
use setu_segment::{OpenOptions, Segment};
use std::path::PathBuf;

fn split(mut b: &[u8]) -> Vec<(String, &[u8])> {
    let mut out = Vec::new();
    while let Some((&n, rest)) = b.split_first() {
        let n = usize::from(n);
        if rest.len() < n + 4 {
            break;
        }
        let name = String::from_utf8_lossy(&rest[..n]).into_owned();
        let l = u32::from_le_bytes(rest[n..n + 4].try_into().unwrap()) as usize;
        let rest = &rest[n + 4..];
        if rest.len() < l {
            break;
        }
        out.push((name, &rest[..l]));
        b = &rest[l..];
    }
    out
}

fn unhex(s: &[u8]) -> Option<[u8; 32]> {
    let s = std::str::from_utf8(s).ok()?.trim();
    if s.len() != 64 {
        return None;
    }
    let mut o = [0u8; 32];
    for (i, c) in o.iter_mut().enumerate() {
        *c = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(o)
}

fuzz_target!(|data: &[u8]| {
    let files = split(data);
    let mut dict = VecNodeKeys::default();
    let mut keys: Vec<VerifyingKey> = Vec::new();
    let mut manifest: Option<&[u8]> = None;
    for (n, b) in &files {
        match n.as_str() {
            "dict.bin" => {
                dict.entities = b
                    .chunks_exact(16)
                    .map(|c| <[u8; 16]>::try_from(c).unwrap())
                    .collect();
            }
            "trusted.pub" => {
                if let Some(k) = unhex(b).and_then(|k| VerifyingKey::from_bytes(&k).ok()) {
                    keys.push(k);
                }
            }
            "manifest.core.cbor" => manifest = Some(b),
            _ => {}
        }
    }
    let id = derive_key("setu.v1.segment", &[manifest.unwrap_or(&[])]);
    let root: PathBuf = std::env::temp_dir().join(format!("setu-fuzz-{}", std::process::id()));
    let dir = root.join(hex(&id));
    let _ = std::fs::remove_dir_all(&root);
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    for (n, b) in &files {
        if n == "dict.bin" || n == "trusted.pub" || n.is_empty() || n.contains(['/', '\\', '\0']) || n.starts_with('.') {
            continue;
        }
        let _ = std::fs::write(dir.join(n), b);
    }
    let _ = Segment::open(
        &dir,
        &OpenOptions { trusted_keys: &keys, dict: &dict, blind_key: &[0u8; 32] },
    );
    let _ = std::fs::remove_dir_all(&root);
});
