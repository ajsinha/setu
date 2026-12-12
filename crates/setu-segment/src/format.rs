//! Byte-level pieces of format v1.0: file header (C.1), file kinds (C.3),
//! fixed-width bit-packing, portable Roaring, row core and Merkle tree (C.6).

use setu_cert::crc64::crc64_xz;
use setu_cert::hash::{blake3, derive_key, keyed, trunc16};

/// Format version written by this crate: v1.0.
pub const FORMAT_VERSION: u16 = 0x0100;
/// Header length; payload starts here.
pub const HEADER_LEN: usize = 64;
/// Header magic.
pub const MAGIC: &[u8; 4] = b"SETU";
/// File-kind bit marking an optional file.
pub const KIND_OPTIONAL_BIT: u16 = 1 << 15;

pub(crate) const MANIFEST_NAME: &str = "manifest.core.cbor";
pub(crate) const SIG_NAME: &str = "manifest.sig";

/// File kinds this crate writes (C.3 subset).
pub mod kind {
    pub const FWD_ROWS: u16 = 0x10;
    pub const FWD_INDPTR: u16 = 0x11;
    pub const FWD_PREDPTR: u16 = 0x12;
    pub const FWD_PRED: u16 = 0x13;
    pub const FWD_ADJ: u16 = 0x14;
    pub const EDGE_TIME: u16 = 0x20;
    pub const EDGE_TIMEX: u16 = 0x21;
    pub const EDGE_CLOSED: u16 = 0x22;
    pub const EDGE_META: u16 = 0x23;
    pub const META_TAB: u16 = 0x24;
    pub const EDGE_GEN: u16 = 0x25;
    pub const GEN_TAB: u16 = 0x26;
    pub const EDGE_QUAL: u16 = 0x28;
    pub const LIT_TAB: u16 = 0x29;
    pub const PROV_DAT: u16 = 0x30;
    pub const DOCS_TAB: u16 = 0x31;
    pub const MERKLE_NODES: u16 = 0x40;
    pub const MERKLE_POS: u16 = 0x41;
}

/// (kind, name) of every file kind defined by C.3, including those this
/// version never writes (reverse CSR).
pub(crate) const KNOWN_FILES: &[(u16, &str)] = &[
    (kind::FWD_ROWS, "fwd.rows"),
    (kind::FWD_INDPTR, "fwd.indptr"),
    (kind::FWD_PREDPTR, "fwd.predptr"),
    (kind::FWD_PRED, "fwd.pred"),
    (kind::FWD_ADJ, "fwd.adj"),
    (0x18, "rev.rows"),
    (0x19, "rev.indptr"),
    (0x1A, "rev.predptr"),
    (0x1B, "rev.pred"),
    (0x1C, "rev.adj"),
    (0x1D, "rev.eid"),
    (kind::EDGE_TIME, "edge.time"),
    (kind::EDGE_TIMEX, "edge.timex"),
    (kind::EDGE_CLOSED, "edge.closed"),
    (kind::EDGE_META, "edge.meta"),
    (kind::META_TAB, "meta.tab"),
    (kind::EDGE_GEN, "edge.gen"),
    (kind::GEN_TAB, "gen.tab"),
    (kind::EDGE_QUAL, "edge.qual"),
    (kind::LIT_TAB, "lit.tab"),
    (kind::PROV_DAT, "prov.dat"),
    (kind::DOCS_TAB, "docs.tab"),
    (kind::MERKLE_NODES, "merkle.nodes"),
    (kind::MERKLE_POS, "merkle.pos"),
];

pub(crate) fn file_name(k: u16) -> Option<&'static str> {
    KNOWN_FILES.iter().find(|(x, _)| *x == k).map(|(_, n)| *n)
}

/// Parsed header.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Header {
    pub version: u16,
    pub kind: u16,
    pub count: u64,
    pub crc: u64,
    pub hash: [u8; 32],
    pub param: u32,
}

/// Header plus payload.
pub(crate) fn encode_file(kind: u16, count: u64, param: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&crc64_xz(payload).to_le_bytes());
    out.extend_from_slice(&blake3(payload));
    out.extend_from_slice(&param.to_le_bytes());
    out.extend_from_slice(&[0u8; 4]);
    debug_assert_eq!(out.len(), HEADER_LEN);
    out.extend_from_slice(payload);
    out
}

/// Parses the fixed fields; checks magic and reserved bytes only.
pub(crate) fn parse_header(b: &[u8]) -> Result<Header, &'static str> {
    let h = b.get(..HEADER_LEN).ok_or("short header")?;
    if &h[..4] != MAGIC {
        return Err("bad magic");
    }
    if h[60..64] != [0, 0, 0, 0] {
        return Err("reserved bytes not zero");
    }
    Ok(Header {
        version: rd_u16(h, 4),
        kind: rd_u16(h, 6),
        count: rd_u64(h, 8),
        crc: rd_u64(h, 16),
        hash: h[24..56].try_into().map_err(|_| "short header")?,
        param: rd_u32(h, 56),
    })
}

// Little-endian readers. Callers have already bounds-checked `off`; a bad
// offset panics rather than reading garbage.
pub(crate) fn rd_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
pub(crate) fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
pub(crate) fn rd_i32(b: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
pub(crate) fn rd_u64(b: &[u8], off: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(a)
}

/// ⌈log₂ n⌉, with ⌈log₂ 0⌉ = ⌈log₂ 1⌉ = 0.
pub(crate) fn ceil_log2(n: u64) -> u32 {
    if n <= 1 {
        0
    } else {
        64 - (n - 1).leading_zeros()
    }
}

/// Payload bytes for `n` values of `w` bits: rounded up to a multiple of 8.
pub(crate) fn packed_len(n: u64, w: u32) -> Option<u64> {
    let bits = n.checked_mul(u64::from(w))?;
    Some(bits.div_ceil(64) * 8)
}

/// Fixed-width bit-packing, LSB first, zero-padded to a multiple of 8 bytes.
/// Every value must fit in `w ≤ 64` bits.
pub(crate) fn pack(values: impl Iterator<Item = u64>, n: usize, w: u32) -> Vec<u8> {
    let total = usize::try_from(packed_len(n as u64, w).expect("size")).expect("size");
    let mut out = Vec::with_capacity(total);
    let mut acc: u128 = 0;
    let mut nbits = 0u32;
    for v in values {
        debug_assert!(w == 64 || v >> w == 0, "value does not fit width");
        acc |= u128::from(v) << nbits;
        nbits += w;
        while nbits >= 8 {
            out.push(acc.to_le_bytes()[0]);
            acc >>= 8;
            nbits -= 8;
        }
    }
    if nbits > 0 {
        out.push(acc.to_le_bytes()[0]);
    }
    out.resize(total, 0);
    out
}

/// Value `i` of width `w` from a packed payload. `i` must be in range.
pub(crate) fn unpack(b: &[u8], i: u64, w: u32) -> u64 {
    if w == 0 {
        return 0;
    }
    let bit = i * u64::from(w);
    let byte = usize::try_from(bit / 8).expect("index");
    let shift = u32::try_from(bit % 8).expect("shift");
    let mut buf = [0u8; 16];
    let end = (byte + 9).min(b.len());
    buf[..end - byte].copy_from_slice(&b[byte..end]);
    let x = u128::from_le_bytes(buf) >> shift;
    let mask = if w == 64 {
        u128::from(u64::MAX)
    } else {
        (1u128 << w) - 1
    };
    u64::try_from(x & mask).expect("masked")
}

/// True iff every bit after `n` values of `w` bits is zero.
pub(crate) fn padding_is_zero(b: &[u8], n: u64, w: u32) -> bool {
    let used = n * u64::from(w);
    let full = usize::try_from(used / 8).unwrap_or(usize::MAX);
    let rem = used % 8;
    let mut start = full;
    if rem != 0 {
        match b.get(full) {
            Some(&x) if x >> rem == 0 => start += 1,
            _ => return false,
        }
    }
    b.get(start..).is_some_and(|t| t.iter().all(|&x| x == 0))
}

// ---- Portable Roaring (32-bit, no run containers) ----

const ROARING_COOKIE_NO_RUN: u32 = 12346;
const ARRAY_MAX: usize = 4096;

/// Serialises sorted, unique values in the portable Roaring format. The
/// encoding is canonical: array containers iff cardinality ≤ 4096, bitmap
/// otherwise, never run containers.
pub(crate) fn roaring_encode(values: &[u32]) -> Vec<u8> {
    debug_assert!(values.windows(2).all(|w| w[0] < w[1]));
    let mut groups: Vec<(u16, Vec<u16>)> = Vec::new();
    for &v in values {
        let hi = u16::try_from(v >> 16).expect("hi");
        let lo = u16::try_from(v & 0xFFFF).expect("lo");
        match groups.last_mut() {
            Some((k, g)) if *k == hi => g.push(lo),
            _ => groups.push((hi, vec![lo])),
        }
    }
    let n = groups.len();
    let mut out = Vec::new();
    out.extend_from_slice(&ROARING_COOKIE_NO_RUN.to_le_bytes());
    out.extend_from_slice(&u32::try_from(n).expect("n").to_le_bytes());
    for (k, g) in &groups {
        out.extend_from_slice(&k.to_le_bytes());
        out.extend_from_slice(&u16::try_from(g.len() - 1).expect("card").to_le_bytes());
    }
    let mut off = 8 + 8 * n;
    for (_, g) in &groups {
        out.extend_from_slice(&u32::try_from(off).expect("off").to_le_bytes());
        off += if g.len() <= ARRAY_MAX {
            2 * g.len()
        } else {
            8192
        };
    }
    for (_, g) in &groups {
        if g.len() <= ARRAY_MAX {
            for lo in g {
                out.extend_from_slice(&lo.to_le_bytes());
            }
        } else {
            let mut bm = [0u64; 1024];
            for &lo in g {
                bm[usize::from(lo >> 6)] |= 1u64 << (lo & 63);
            }
            for w in bm {
                out.extend_from_slice(&w.to_le_bytes());
            }
        }
    }
    out
}

/// Strictly decodes a canonical portable Roaring bitmap from the front of
/// `b`. Returns the values (ascending) and the bytes consumed.
pub(crate) fn roaring_decode(b: &[u8]) -> Result<(Vec<u32>, usize), &'static str> {
    const E: &str = "bad roaring bitmap";
    if b.len() < 8 || rd_u32(b, 0) != ROARING_COOKIE_NO_RUN {
        return Err(E);
    }
    let n = usize::try_from(rd_u32(b, 4)).map_err(|_| E)?;
    if n > 65536 || b.len() < 8 + 8 * n {
        return Err(E);
    }
    let mut values = Vec::new();
    let mut off = 8 + 8 * n;
    let mut prev_key: Option<u16> = None;
    for i in 0..n {
        let key = rd_u16(b, 8 + 4 * i);
        let card = usize::from(rd_u16(b, 10 + 4 * i)) + 1;
        if prev_key.is_some_and(|p| p >= key) {
            return Err(E);
        }
        prev_key = Some(key);
        if usize::try_from(rd_u32(b, 8 + 4 * n + 4 * i)).map_err(|_| E)? != off {
            return Err(E);
        }
        let base = u32::from(key) << 16;
        if card <= ARRAY_MAX {
            let s = b.get(off..off + 2 * card).ok_or(E)?;
            let mut prev: Option<u16> = None;
            for c in s.as_chunks::<2>().0 {
                let lo = u16::from_le_bytes([c[0], c[1]]);
                if prev.is_some_and(|p| p >= lo) {
                    return Err(E);
                }
                prev = Some(lo);
                values.push(base | u32::from(lo));
            }
            off += 2 * card;
        } else {
            let s = b.get(off..off + 8192).ok_or(E)?;
            let before = values.len();
            for (wi, c) in s.as_chunks::<8>().0.iter().enumerate() {
                let mut w = u64::from_le_bytes(*c);
                while w != 0 {
                    let bit = w.trailing_zeros();
                    w &= w - 1;
                    values.push(base | (u32::try_from(wi).map_err(|_| E)? << 6) | bit);
                }
            }
            if values.len() - before != card {
                return Err(E);
            }
            off += 8192;
        }
    }
    Ok((values, off))
}

// ---- Row core and Merkle tree (C.6) ----

/// Length of the row core.
pub(crate) const ROW_CORE_LEN: usize = 109;

/// Fields of the row core, in order.
pub(crate) struct CoreFields<'a> {
    pub src_kind: u8,
    pub src_key: [u8; 16],
    pub pred: u16,
    pub dst_kind: u8,
    pub dst_key: [u8; 16],
    pub vf: i32,
    pub vt: i32,
    pub assert: u8,
    pub method: u8,
    pub flags: u8,
    pub qual_digest: [u8; 16],
    pub doc_hash: &'a [u8; 32],
    pub span_start: u32,
    pub span_len: u16,
    pub rule_id: u32,
    pub born_gen: u32,
}

pub(crate) fn row_core(f: &CoreFields<'_>) -> [u8; ROW_CORE_LEN] {
    let mut c = [0u8; ROW_CORE_LEN];
    let mut p = 0;
    let mut put = |b: &[u8]| {
        c[p..p + b.len()].copy_from_slice(b);
        p += b.len();
    };
    put(&[f.src_kind]);
    put(&f.src_key);
    put(&f.pred.to_le_bytes());
    put(&[f.dst_kind]);
    put(&f.dst_key);
    put(&f.vf.to_le_bytes());
    put(&f.vt.to_le_bytes());
    put(&[f.assert, f.method, f.flags]);
    put(&f.qual_digest);
    put(f.doc_hash);
    put(&f.span_start.to_le_bytes());
    put(&f.span_len.to_le_bytes());
    put(&f.rule_id.to_le_bytes());
    put(&f.born_gen.to_le_bytes());
    debug_assert_eq!(p, ROW_CORE_LEN);
    c
}

/// `fact_core_hash`: derive-key(`setu.v1.fact`, first 105 bytes).
#[must_use]
pub fn fact_core_hash(core: &[u8; ROW_CORE_LEN]) -> [u8; 32] {
    derive_key("setu.v1.fact", &[&core[..105]])
}

/// Leaf = `fact_id` (C.6).
pub(crate) fn leaf(core: &[u8; ROW_CORE_LEN], blind_key: &[u8; 32]) -> [u8; 32] {
    let row_hash = derive_key("setu.v1.row", &[core]);
    let salt = trunc16(&keyed(blind_key, &[b"salt", &row_hash]));
    derive_key("setu.v1.leaf", &[&salt, &row_hash])
}

/// `blind_key_id`: first 8 bytes of BLAKE3 of the key.
pub(crate) fn blind_key_id(key: &[u8; 32]) -> [u8; 8] {
    setu_cert::hash::trunc8(&blake3(key))
}

/// Builds the tree over leaves already sorted ascending. Returns all levels
/// bottom-up: chunk hashes, then each higher level. A level with an odd
/// count promotes its last node unchanged, which yields the RFC 6962 shape
/// (split at the largest power of two below n). The last level has one
/// node, the root. `leaves` must be non-empty.
pub(crate) fn merkle_levels(leaves: &[[u8; 32]]) -> Vec<Vec<[u8; 32]>> {
    let chunks: Vec<[u8; 32]> = leaves
        .chunks(16)
        .map(|c| {
            let mut h = setu_cert::hash::DeriveHasher::new("setu.v1.chunk");
            for l in c {
                h.update(l);
            }
            h.finish()
        })
        .collect();
    let mut levels = vec![chunks];
    while levels.last().is_some_and(|l| l.len() > 1) {
        let prev = levels.last().expect("non-empty");
        let next = prev
            .chunks(2)
            .map(|p| match p {
                [l, r] => derive_key("setu.v1.node", &[l, r]),
                [only] => *only,
                _ => unreachable!(),
            })
            .collect();
        levels.push(next);
    }
    levels
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_round_trip() {
        for w in [0u32, 1, 5, 8, 13, 16, 31, 32, 48, 64] {
            let mask = if w == 64 { u64::MAX } else { (1u64 << w) - 1 };
            let vals: Vec<u64> = (0..37u64)
                .map(|i| i.wrapping_mul(0x9E37_79B9_7F4A_7C15) & mask)
                .collect();
            let b = pack(vals.iter().copied(), vals.len(), w);
            assert_eq!(b.len() as u64, packed_len(37, w).unwrap());
            assert_eq!(b.len() % 8, 0);
            for (i, v) in vals.iter().enumerate() {
                assert_eq!(unpack(&b, i as u64, w), *v);
            }
            assert!(padding_is_zero(&b, 37, w));
        }
    }

    #[test]
    fn roaring_round_trip() {
        let mut v: Vec<u32> = (0..5000).map(|i| i * 3).collect();
        v.extend([70_000, 70_001, 1 << 31]);
        let b = roaring_encode(&v);
        assert_eq!(roaring_decode(&b), Ok((v, b.len())));
        let e = roaring_encode(&[]);
        assert_eq!(roaring_decode(&e), Ok((vec![], 8)));
    }

    #[test]
    fn rfc6962_shape() {
        let n = |x: u8| [x; 32];
        // 3 chunks: node(node(a,b), c).
        let leaves: Vec<[u8; 32]> = (0..40u8).map(n).collect();
        let lv = merkle_levels(&leaves);
        let c = &lv[0];
        assert_eq!(c.len(), 3);
        let ab = derive_key("setu.v1.node", &[&c[0], &c[1]]);
        assert_eq!(
            lv.last().unwrap()[0],
            derive_key("setu.v1.node", &[&ab, &c[2]])
        );
    }

    #[test]
    fn ceil_log2_values() {
        assert_eq!(
            [0, 1, 2, 3, 4, 5, 1 << 20].map(ceil_log2),
            [0, 0, 1, 2, 2, 3, 20]
        );
    }
}
