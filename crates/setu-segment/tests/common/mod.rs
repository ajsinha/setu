//! Shared test fixtures: deterministic synthetic rows, dictionary, keys.
#![allow(dead_code)]

pub mod forge;

use setu_cert::SigningKey;
use setu_segment::{
    BuildInputs, BuiltSegment, DocInfo, Dst, NodeRef, OpenOptions, Row, Segment, SegmentError,
    TypedValue, VecNodeKeys, build,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub const BLIND: [u8; 32] = [0u8; 32];

pub fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[1u8; 32])
}

/// Small deterministic generator (`SplitMix64`).
pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

pub fn key16(tag: u8, i: u32) -> [u8; 16] {
    let mut k = [0u8; 16];
    k.copy_from_slice(&setu_cert::hash::blake3(&[&[tag][..], &i.to_le_bytes()].concat())[..16]);
    k
}

pub fn dict(entities: u32, csets: u32) -> VecNodeKeys {
    VecNodeKeys {
        entities: (0..entities).map(|i| key16(0, i)).collect(),
        csets: (0..csets).map(|i| key16(1, i)).collect(),
    }
}

pub fn doc_hash(i: u32) -> [u8; 32] {
    setu_cert::hash::blake3(&[&b"doc"[..], &i.to_le_bytes()].concat())
}

pub fn docs(n: u32) -> Vec<DocInfo> {
    (0..n)
        .map(|i| DocInfo {
            doc_hash: doc_hash(i),
            source_id: i % 7,
            acl_class: u16::try_from(i % 3).unwrap(),
            pub_day: 18_000 + i32::try_from(i).unwrap(),
            uri_digest: key16(2, i),
            sketch: [u8::try_from(i % 251).unwrap(); 32],
        })
        .collect()
}

pub struct Fixture {
    pub rows: Vec<Row>,
    pub docs: Vec<DocInfo>,
    pub dict: VecNodeKeys,
}

/// A varied fixture: entity and candidate-set sources, node and literal
/// destinations, closed and open rows, far valid-from days (timex),
/// qualifiers, several generations, methods and ACL classes.
pub fn rich_fixture(n: usize, seed: u64) -> Fixture {
    let ne = 200u32;
    let nc = 10u32;
    let nd = 30u32;
    let mut g = Rng(seed);
    let mut rows = Vec::with_capacity(n);
    for _ in 0..n {
        let src = if g.below(10) == 0 {
            NodeRef::cset(u32::try_from(g.below(u64::from(nc))).unwrap())
        } else {
            NodeRef::entity(u32::try_from(g.below(u64::from(ne))).unwrap())
        };
        let dst = match g.below(8) {
            0 => Dst::Literal(TypedValue::Integer(i64::try_from(g.below(20)).unwrap() - 5)),
            1 => Dst::Literal(TypedValue::String(format!("s{}", g.below(10)))),
            2 => Dst::Literal(TypedValue::Date(i32::try_from(g.below(100)).unwrap())),
            3 => Dst::Node(NodeRef::cset(
                u32::try_from(g.below(u64::from(nc))).unwrap(),
            )),
            _ => Dst::Node(NodeRef::entity(
                u32::try_from(g.below(u64::from(ne))).unwrap(),
            )),
        };
        let vf = match g.below(10) {
            0 => 10_000 + 70_000 + i32::try_from(g.below(100)).unwrap(), // needs timex
            1 => -1000 + i32::try_from(g.below(100)).unwrap(),
            _ => 10_000 + i32::try_from(g.below(5000)).unwrap(),
        };
        let vt = if g.below(3) == 0 {
            vf + 1 + i32::try_from(g.below(400)).unwrap()
        } else {
            i32::MAX
        };
        let qual = if g.below(6) == 0 {
            vec![
                (
                    1u16,
                    TypedValue::Enumeration(u16::try_from(g.below(4)).unwrap()),
                ),
                (
                    4u16,
                    TypedValue::Decimal {
                        mantissa: i64::try_from(g.below(1000)).unwrap(),
                        scale: 2,
                        unit: 3,
                    },
                ),
            ]
        } else {
            vec![]
        };
        let flags = u8::try_from(g.below(4)).unwrap() | if qual.is_empty() { 0 } else { 4 };
        let d = u32::try_from(g.below(u64::from(nd))).unwrap();
        rows.push(Row {
            src,
            pred: u16::try_from(g.below(12)).unwrap(),
            dst,
            vf,
            vt,
            assert: u8::try_from(g.below(2)).unwrap(),
            method: u8::try_from(g.below(4)).unwrap(),
            flags,
            qual,
            acl_class: u16::try_from(d % 3).unwrap(),
            born_gen: 1 + u32::try_from(g.below(3)).unwrap(),
            doc_hash: doc_hash(d),
            span_start: u32::try_from(g.below(10_000)).unwrap(),
            span_len: u16::try_from(g.below(300)).unwrap(),
            rule_id: u32::try_from(g.below(50)).unwrap(),
        });
    }
    Fixture {
        rows,
        docs: docs(nd),
        dict: dict(ne, nc),
    }
}

pub fn inputs() -> BuildInputs {
    BuildInputs {
        id_epoch: 1,
        compiler_version: "test-0".into(),
        target_gen: 3,
        ..BuildInputs::default()
    }
}

pub fn build_fixture(f: &Fixture) -> BuiltSegment {
    build(
        &f.rows,
        &f.docs,
        &inputs(),
        &f.dict,
        &BLIND,
        &[signing_key()],
    )
    .expect("build")
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// A fresh empty scratch directory under the cargo test tmpdir.
pub fn scratch(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("seg-{tag}-{}-{n}", std::process::id()));
    if p.exists() {
        std::fs::remove_dir_all(&p).unwrap();
    }
    std::fs::create_dir_all(&p).unwrap();
    p
}

pub fn open(dir: &Path, f: &Fixture) -> Result<Segment, SegmentError> {
    let vk = signing_key().verifying_key();
    Segment::open(
        dir,
        &OpenOptions {
            trusted_keys: &[vk],
            dict: &f.dict,
            blind_key: &BLIND,
        },
    )
}
