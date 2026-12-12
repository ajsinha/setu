//! Forging structurally invalid segments that are correctly hashed and
//! signed: decompose a built segment, let a test edit payloads, header
//! fields or manifest fields, then recompute every file header (CRC-64 and
//! BLAKE3), every manifest file entry, the `segment_id` and the signature.
//! What `Segment::open` then rejects, it rejects through the C.4 checks in
//! `validate`, not through a hash or signature mismatch.
#![allow(dead_code)]

use super::signing_key;
use setu_cert::cbor;
use setu_cert::crc64::crc64_xz;
use setu_cert::hash::{blake3, derive_key, hex};
use setu_cert::sig::{SEGMENT_SIG_CONTEXT, encode_sig_file, sign};
use setu_segment::{BuiltSegment, Manifest};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const MANIFEST: &str = "manifest.core.cbor";
const SIG: &str = "manifest.sig";

/// One segment file: header fields a test may change, and the payload.
#[derive(Clone, Debug)]
pub struct File {
    pub kind: u16,
    pub count: u64,
    pub param: u32,
    pub payload: Vec<u8>,
}

/// An editable segment.
#[derive(Clone, Debug)]
pub struct Forge {
    pub manifest: Manifest,
    /// Every non-manifest file by name.
    pub files: BTreeMap<String, File>,
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

/// C.1 header plus payload.
pub fn encode(f: &File) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + f.payload.len());
    out.extend_from_slice(b"SETU");
    out.extend_from_slice(&0x0100u16.to_le_bytes());
    out.extend_from_slice(&f.kind.to_le_bytes());
    out.extend_from_slice(&f.count.to_le_bytes());
    out.extend_from_slice(&crc64_xz(&f.payload).to_le_bytes());
    out.extend_from_slice(&blake3(&f.payload));
    out.extend_from_slice(&f.param.to_le_bytes());
    out.extend_from_slice(&[0u8; 4]);
    out.extend_from_slice(&f.payload);
    out
}

impl Forge {
    pub fn new(built: &BuiltSegment) -> Self {
        let mut manifest = None;
        let mut files = BTreeMap::new();
        for (name, bytes) in &built.files {
            match name.as_str() {
                MANIFEST => manifest = Some(Manifest::parse(bytes).unwrap()),
                SIG => {}
                _ => {
                    files.insert(
                        name.clone(),
                        File {
                            kind: u16_at(bytes, 6),
                            count: u64_at(bytes, 8),
                            param: u32_at(bytes, 56),
                            payload: bytes[64..].to_vec(),
                        },
                    );
                }
            }
        }
        Forge {
            manifest: manifest.unwrap(),
            files,
        }
    }

    pub fn file(&mut self, name: &str) -> &mut File {
        self.files.get_mut(name).unwrap_or_else(|| panic!("{name}"))
    }

    pub fn payload(&mut self, name: &str) -> &mut Vec<u8> {
        &mut self.file(name).payload
    }

    /// Re-encodes files, refreshes manifest entries that name an existing
    /// file, recomputes `segment_id`, re-signs. Returns (id, files).
    pub fn seal(&self) -> ([u8; 32], Vec<(String, Vec<u8>)>) {
        let mut m = self.manifest.clone();
        let mut out = Vec::new();
        for (name, f) in &self.files {
            let bytes = encode(f);
            if let Some(e) = m.files.iter_mut().find(|e| &e.name == name) {
                e.len = bytes.len() as u64;
                e.payload_hash = blake3(&f.payload);
            }
            out.push((name.clone(), bytes));
        }
        let mb = m.to_cbor();
        // The forged manifest must still be canonical CBOR.
        cbor::decode(&mb).unwrap();
        let id = derive_key("setu.v1.segment", &[&mb]);
        let sig = encode_sig_file(&[sign(&signing_key(), SEGMENT_SIG_CONTEXT, &id)]);
        out.push((MANIFEST.into(), mb));
        out.push((SIG.into(), sig));
        (id, out)
    }

    /// Writes the forged segment as `parent/<segment_id hex>`.
    pub fn write(&self, parent: &Path) -> PathBuf {
        let (id, files) = self.seal();
        let dir = parent.join(hex(&id));
        std::fs::create_dir_all(&dir).unwrap();
        for (n, b) in files {
            std::fs::write(dir.join(n), b).unwrap();
        }
        dir
    }
}

/// Value `i` of width `w` in an LSB-first bit-packed payload.
pub fn get_bits(b: &[u8], i: usize, w: u32) -> u64 {
    (0..w as usize).fold(0u64, |acc, k| {
        let bit = i * w as usize + k;
        acc | (u64::from((b[bit / 8] >> (bit % 8)) & 1) << k)
    })
}

/// Sets value `i` of width `w`.
pub fn set_bits(b: &mut [u8], i: usize, w: u32, v: u64) {
    for k in 0..w as usize {
        let bit = i * w as usize + k;
        let mask = 1u8 << (bit % 8);
        if (v >> k) & 1 == 1 {
            b[bit / 8] |= mask;
        } else {
            b[bit / 8] &= !mask;
        }
    }
}

/// Reads / writes little-endian fixed-width fields.
pub fn rd64(b: &[u8], o: usize) -> u64 {
    u64_at(b, o)
}
pub fn wr64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}
pub fn rd32(b: &[u8], o: usize) -> u32 {
    u32_at(b, o)
}
pub fn wr32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
