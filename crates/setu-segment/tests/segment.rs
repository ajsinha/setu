//! Format v1.0 writer/reader tests.
#![allow(clippy::items_after_statements, clippy::many_single_char_names)]

mod common;

use common::*;
use setu_cert::SigningKey;
use setu_segment::{
    BuildError, Dst, ErrorCode, NodeRef, OpenOptions, Row, Segment, SegmentError, TypedValue, build,
};
use std::collections::HashSet;
use std::path::Path;

fn read_all(seg: &Segment) -> Vec<Row> {
    (0..seg.row_count()).map(|e| seg.row(e)).collect()
}

#[test]
fn double_build_is_byte_identical() {
    let f = rich_fixture(500, 1);
    let a = build_fixture(&f);
    let b = build_fixture(&f);
    assert_eq!(a, b);
    // Input order must not matter.
    let mut rev = f.rows.clone();
    rev.reverse();
    let mut docs = f.docs.clone();
    docs.reverse();
    let c = build(&rev, &docs, &inputs(), &f.dict, &BLIND, &[signing_key()]).unwrap();
    assert_eq!(a, c);
    // On disk too.
    let (d1, d2) = (scratch("dbl1"), scratch("dbl2"));
    let p1 = a.write_to(&d1).unwrap();
    let p2 = c.write_to(&d2).unwrap();
    for (name, _) in &a.files {
        assert_eq!(
            std::fs::read(p1.join(name)).unwrap(),
            std::fs::read(p2.join(name)).unwrap()
        );
    }
}

#[test]
fn round_trip() {
    let f = rich_fixture(800, 2);
    let built = build_fixture(&f);
    let dir = built.write_to(&scratch("rt")).unwrap();
    let seg = open(&dir, &f).expect("open");
    assert_eq!(seg.segment_id(), built.segment_id);
    assert_eq!(seg.manifest().merkle_root, built.merkle_root);
    let got = read_all(&seg);
    let want: HashSet<Row> = f.rows.iter().cloned().collect();
    assert_eq!(
        got.len(),
        want.len(),
        "exact duplicates dropped, nothing else"
    );
    assert_eq!(got.iter().cloned().collect::<HashSet<_>>(), want);
    // Accessors agree with the rows.
    for src in (0..200)
        .map(NodeRef::entity)
        .chain((0..10).map(NodeRef::cset))
    {
        let all = seg.out_edges_all(src);
        assert_eq!(
            all.clone().count(),
            got.iter().filter(|r| r.src == src).count()
        );
        for pred in 0..12u16 {
            let r = seg.out_edges(src, pred);
            assert_eq!(
                r.clone().count(),
                got.iter()
                    .filter(|x| x.src == src && x.pred == pred)
                    .count()
            );
            for e in r {
                let row = seg.row(e);
                assert_eq!((row.src, row.pred), (src, pred));
                match &row.dst {
                    Dst::Node(n) => assert_eq!(seg.dst(e), *n),
                    Dst::Literal(v) => assert_eq!(seg.literal(seg.dst(e)), Some(v)),
                }
            }
        }
    }
    assert!(seg.out_edges(NodeRef::entity(10_000), 0).is_empty());
}

#[test]
fn duplicates_dropped_conflicts_rejected() {
    let f = rich_fixture(50, 3);
    let mut rows = f.rows.clone();
    rows.extend(f.rows.iter().take(10).cloned());
    let a = build(&rows, &f.docs, &inputs(), &f.dict, &BLIND, &[signing_key()]).unwrap();
    assert_eq!(a, build_fixture(&f));
    let mut c = f.rows[0].clone();
    c.born_gen += 10;
    rows.push(c);
    assert!(matches!(
        build(&rows, &f.docs, &inputs(), &f.dict, &BLIND, &[signing_key()]),
        Err(BuildError::ConflictingDuplicate { .. })
    ));
}

#[test]
fn build_rejects_bad_input() {
    let f = rich_fixture(20, 4);
    let k = [signing_key()];
    let b = |rows: &[Row]| build(rows, &f.docs, &inputs(), &f.dict, &BLIND, &k);
    assert_eq!(b(&[]), Err(BuildError::Empty));
    let mut r = f.rows[0].clone();
    r.vt = r.vf;
    assert!(matches!(b(&[r]), Err(BuildError::Row { .. })));
    let mut r = f.rows[0].clone();
    r.src = NodeRef::entity(99_999);
    assert!(matches!(b(&[r]), Err(BuildError::Row { .. })));
    let mut r = f.rows[0].clone();
    r.flags ^= 4;
    assert!(matches!(b(&[r]), Err(BuildError::Row { .. })));
    let mut r = f.rows[0].clone();
    r.doc_hash = [0xEE; 32];
    assert!(matches!(b(&[r]), Err(BuildError::Doc(_))));
    assert_eq!(
        build(&f.rows, &f.docs, &inputs(), &f.dict, &BLIND, &[]),
        Err(BuildError::NoSigner)
    );
}

/// Visibility table for valid time (B.3, D14): `vf ≤ t < vt`.
#[test]
fn valid_time_visibility_table() {
    let d = dict(10, 0);
    let docs = docs(1);
    let mk = |i: u32, vf: i32, vt: i32| Row {
        src: NodeRef::entity(i),
        pred: 0,
        dst: Dst::Node(NodeRef::entity(0)),
        vf,
        vt,
        assert: 0,
        method: 0,
        flags: 0,
        qual: vec![],
        acl_class: 0,
        born_gen: 1,
        doc_hash: doc_hash(0),
        span_start: 0,
        span_len: 1,
        rule_id: 0,
    };
    let cases = [
        (1, 100, 200),         // closed
        (2, 100, i32::MAX),    // open-ended
        (3, -50, 0),           // before the epoch day 0
        (4, 100, 101),         // one day
        (5, 100_000, 100_005), // needs edge.timex (> 0xFFFF days after epoch)
        (6, i32::MIN, i32::MAX),
    ];
    let rows: Vec<Row> = cases.iter().map(|&(i, a, b)| mk(i, a, b)).collect();
    let built = build(&rows, &docs, &inputs(), &d, &BLIND, &[signing_key()]).unwrap();
    let dir = built.write_to(&scratch("vt")).unwrap();
    let vk = signing_key().verifying_key();
    let seg = Segment::open(
        &dir,
        &OpenOptions {
            trusted_keys: &[vk],
            dict: &d,
            blind_key: &BLIND,
        },
    )
    .unwrap();
    // (node, t, visible)
    let table: &[(u32, i32, bool)] = &[
        (1, 99, false),
        (1, 100, true),
        (1, 199, true),
        (1, 200, false),
        (2, 99, false),
        (2, 100, true),
        (2, i32::MAX - 1, true),
        (3, -51, false),
        (3, -50, true),
        (3, -1, true),
        (3, 0, false),
        (4, 100, true),
        (4, 101, false),
        (5, 99_999, false),
        (5, 100_000, true),
        (5, 100_004, true),
        (5, 100_005, false),
        (6, i32::MIN, true),
        (6, 0, true),
    ];
    for &(n, t, vis) in table {
        let r = seg.out_edges_all(NodeRef::entity(n));
        assert_eq!(r.clone().count(), 1);
        assert_eq!(seg.visible(r.start, t), vis, "node {n} at {t}");
    }
    for &(i, a, b) in &cases {
        let e = seg.out_edges_all(NodeRef::entity(i)).start;
        assert_eq!((seg.vf(e), seg.vt(e)), (a, b));
    }
}

fn expect_invalid(r: Result<Segment, SegmentError>, ctx: &str) -> SegmentError {
    match r {
        Ok(_) => panic!("{ctx}: corrupt segment accepted"),
        Err(e) => {
            assert_eq!(e.code(), ErrorCode::SegmentInvalid);
            assert_eq!(e.code().as_str(), "SEGMENT_INVALID");
            e
        }
    }
}

fn fixture_dir(
    tag: &str,
    n: usize,
) -> (
    common::Fixture,
    setu_segment::BuiltSegment,
    std::path::PathBuf,
) {
    let f = rich_fixture(n, 7);
    let built = build_fixture(&f);
    let dir = built.write_to(&scratch(tag)).unwrap();
    open(&dir, &f).expect("pristine segment opens");
    (f, built, dir)
}

fn with_file<R>(
    dir: &Path,
    name: &str,
    edit: impl FnOnce(&mut Vec<u8>),
    check: impl FnOnce() -> R,
) -> R {
    let p = dir.join(name);
    let orig = std::fs::read(&p).unwrap();
    let mut b = orig.clone();
    edit(&mut b);
    std::fs::write(&p, &b).unwrap();
    let r = check();
    std::fs::write(&p, &orig).unwrap();
    r
}

#[test]
fn truncation_at_every_section_boundary_rejected() {
    let (f, built, dir) = fixture_dir("trunc", 300);
    for (name, bytes) in &built.files {
        let len = bytes.len();
        let mut cuts = vec![0, 1, len / 2, len - 1];
        if len > 64 {
            // Header/payload boundary and the end of each header field.
            cuts.extend([4, 6, 8, 16, 24, 56, 60, 63, 64]);
        }
        cuts.sort_unstable();
        cuts.dedup();
        for cut in cuts.into_iter().filter(|&c| c < len) {
            with_file(
                &dir,
                name,
                |b| b.truncate(cut),
                || {
                    expect_invalid(open(&dir, &f), &format!("{name} cut at {cut}"));
                },
            );
        }
        // Removing the file entirely.
        let p = dir.join(name);
        std::fs::rename(&p, dir.join("moved.tmp")).unwrap();
        expect_invalid(open(&dir, &f), &format!("{name} missing"));
        std::fs::rename(dir.join("moved.tmp"), &p).unwrap();
    }
    open(&dir, &f).expect("restored");
}

#[test]
fn single_bit_flips_rejected() {
    let (f, built, dir) = fixture_dir("flip", 120);
    for (name, bytes) in &built.files {
        let len = bytes.len();
        let bits: Vec<usize> = if name.starts_with("manifest") {
            (0..len * 8).collect() // manifest and signature: every bit
        } else {
            // Every header bit, plus payload bits at the start, middle, end.
            let mut v: Vec<usize> = (0..64 * 8).collect();
            for byte in [64, 65, 64 + (len - 64) / 2, len - 1] {
                if byte < len && byte >= 64 {
                    v.extend((0..8).map(|k| byte * 8 + k));
                }
            }
            v
        };
        for bit in bits {
            with_file(
                &dir,
                name,
                |b| b[bit / 8] ^= 1 << (bit % 8),
                || {
                    expect_invalid(open(&dir, &f), &format!("{name} bit {bit}"));
                },
            );
        }
    }
    open(&dir, &f).expect("restored");
}

#[test]
fn wrong_keys_dictionary_and_extra_files_rejected() {
    let (f, _built, dir) = fixture_dir("keys", 60);
    let other = SigningKey::from_bytes(&[9u8; 32]).verifying_key();
    fn opts<'a>(
        keys: &'a [setu_cert::VerifyingKey],
        bk: &'a [u8; 32],
        dict: &'a setu_segment::VecNodeKeys,
    ) -> OpenOptions<'a> {
        OpenOptions {
            trusted_keys: keys,
            dict,
            blind_key: bk,
        }
    }
    let e = expect_invalid(
        Segment::open(&dir, &opts(&[other], &BLIND, &f.dict)),
        "untrusted key",
    );
    assert!(matches!(e, SegmentError::Signature(_)));
    let vk = signing_key().verifying_key();
    let e = expect_invalid(
        Segment::open(&dir, &opts(&[vk], &[1u8; 32], &f.dict)),
        "blind key",
    );
    assert!(matches!(e, SegmentError::BlindKey));
    let mut d2 = f.dict.clone();
    d2.entities[0][0] ^= 1;
    let e = expect_invalid(Segment::open(&dir, &opts(&[vk], &BLIND, &d2)), "dictionary");
    assert!(matches!(e, SegmentError::Dictionary(_)));
    std::fs::write(dir.join("extra"), b"x").unwrap();
    let e = expect_invalid(open(&dir, &f), "extra file");
    assert!(matches!(e, SegmentError::UnexpectedFile(_)));
    std::fs::remove_file(dir.join("extra")).unwrap();
    // Renamed directory.
    let moved = dir.with_file_name("0".repeat(64));
    std::fs::rename(&dir, &moved).unwrap();
    let e = expect_invalid(open(&moved, &f), "renamed");
    assert!(matches!(e, SegmentError::SegmentIdMismatch));
}

#[test]
fn multiple_signers_any_trusted_key_opens() {
    let f = rich_fixture(40, 11);
    let k2 = SigningKey::from_bytes(&[2u8; 32]);
    let built = build(
        &f.rows,
        &f.docs,
        &inputs(),
        &f.dict,
        &BLIND,
        &[signing_key(), k2.clone()],
    )
    .unwrap();
    let dir = built.write_to(&scratch("multi")).unwrap();
    let vk2 = k2.verifying_key();
    Segment::open(
        &dir,
        &OpenOptions {
            trusted_keys: &[vk2],
            dict: &f.dict,
            blind_key: &BLIND,
        },
    )
    .unwrap();
    // Signatures do not affect segment_id.
    assert_eq!(built.segment_id, build_fixture(&f).segment_id);
}

#[test]
fn literal_and_qualifier_values_survive() {
    let f = rich_fixture(300, 12);
    let built = build_fixture(&f);
    let dir = built.write_to(&scratch("lit")).unwrap();
    let seg = open(&dir, &f).unwrap();
    let rows = read_all(&seg);
    assert!(
        rows.iter()
            .any(|r| matches!(r.dst, Dst::Literal(TypedValue::String(_))))
    );
    assert!(rows.iter().any(|r| !r.qual.is_empty()));
    assert!(rows.iter().any(|r| r.born_gen != rows[0].born_gen));
}

/// C.2 / H.3: `build_id` covers every supplied input document (not only
/// those rows reference), the compiler version and the pack list; packs
/// and sidecars are recorded in the signed manifest.
#[test]
fn build_id_covers_all_inputs_and_manifest_carries_packs() {
    use setu_segment::{PackRef, SidecarEntry};
    let f = rich_fixture(80, 13);
    let k = [signing_key()];
    let base = build_fixture(&f);
    // An extra, unreferenced document changes build_id but not docs.tab.
    let mut docs = f.docs.clone();
    let mut extra = docs[0].clone();
    extra.doc_hash = [0xAB; 32];
    docs.push(extra);
    let more = build(&f.rows, &docs, &inputs(), &f.dict, &BLIND, &k).unwrap();
    assert_ne!(more.build_id, base.build_id);
    // Compiler identity is a build input.
    let mut i2 = inputs();
    i2.compiler_version = "test-1".into();
    let c = build(&f.rows, &f.docs, &i2, &f.dict, &BLIND, &k).unwrap();
    assert_ne!(c.build_id, base.build_id);
    assert_ne!(c.segment_id, base.segment_id);
    // Packs are in build_id and the manifest, sorted.
    let pk = |n: &str, h: u8| PackRef {
        name: n.into(),
        version: "1.0.0".into(),
        pack_hash: [h; 32],
    };
    let mut i3 = inputs();
    i3.packs = vec![pk("b", 2), pk("a", 1)];
    i3.sidecars = vec![SidecarEntry {
        name: "dict.bin".into(),
        len: 16,
        hash: [5; 32],
    }];
    let p = build(&f.rows, &f.docs, &i3, &f.dict, &BLIND, &k).unwrap();
    assert_ne!(p.build_id, base.build_id);
    let dir = p.write_to(&scratch("packs")).unwrap();
    let seg = open(&dir, &f).unwrap();
    assert_eq!(seg.manifest().packs, vec![pk("a", 1), pk("b", 2)]);
    assert_eq!(seg.manifest().sidecars.len(), 1);
    // Sidecars are in the manifest, so also in build_id: equal build_id
    // must imply equal segment_id.
    let mut i4 = i3.clone();
    i4.sidecars[0].hash = [6; 32];
    let q = build(&f.rows, &f.docs, &i4, &f.dict, &BLIND, &k).unwrap();
    assert_ne!(q.build_id, p.build_id);
    assert_ne!(q.segment_id, p.segment_id);
    // Malformed inputs are refused.
    let mut bad = i3.clone();
    bad.packs.push(pk("a", 1));
    assert_eq!(
        build(&f.rows, &f.docs, &bad, &f.dict, &BLIND, &k),
        Err(BuildError::Input("duplicate pack entry"))
    );
    let mut bad = i3.clone();
    bad.sidecars[0].name = "../x".into();
    assert!(build(&f.rows, &f.docs, &bad, &f.dict, &BLIND, &k).is_err());
}

/// Bytes per edge on a 1M-row synthetic run. Run with
/// `cargo test -p setu-segment --release -- --ignored --nocapture`.
#[test]
#[ignore = "slow; measurement only"]
fn bytes_per_edge_1m() {
    let n = 1_000_000usize;
    let ne = 100_000u32;
    let d = dict(ne, 0);
    let docs = docs(10_000);
    let mut g = Rng(42);
    let rows: Vec<Row> = (0..n)
        .map(|_| {
            let vf = 15_000 + i32::try_from(g.below(3000)).unwrap();
            Row {
                src: NodeRef::entity(u32::try_from(g.below(u64::from(ne))).unwrap()),
                pred: u16::try_from(g.below(40)).unwrap(),
                dst: Dst::Node(NodeRef::entity(
                    u32::try_from(g.below(u64::from(ne))).unwrap(),
                )),
                vf,
                vt: if g.below(5) == 0 { vf + 365 } else { i32::MAX },
                assert: 0,
                method: u8::try_from(g.below(4)).unwrap(),
                flags: 0,
                qual: vec![],
                acl_class: u16::try_from(g.below(3)).unwrap(),
                born_gen: 1,
                doc_hash: doc_hash(u32::try_from(g.below(10_000)).unwrap()),
                span_start: u32::try_from(g.below(100_000)).unwrap(),
                span_len: u16::try_from(g.below(300)).unwrap(),
                rule_id: u32::try_from(g.below(100)).unwrap(),
            }
        })
        .collect();
    let t0 = std::time::Instant::now();
    let built = build(&rows, &docs, &inputs(), &d, &BLIND, &[signing_key()]).unwrap();
    let t_build = t0.elapsed();
    let dir = built.write_to(&scratch("1m")).unwrap();
    let vk = signing_key().verifying_key();
    let t1 = std::time::Instant::now();
    let seg = Segment::open(
        &dir,
        &OpenOptions {
            trusted_keys: &[vk],
            dict: &d,
            blind_key: &BLIND,
        },
    )
    .unwrap();
    let t_open = t1.elapsed();
    let m = seg.row_count();
    println!(
        "rows={m} total_bytes={} bytes_per_edge={} build={t_build:?} open+validate={t_open:?}",
        built.total_bytes(),
        hundredths(built.total_bytes(), m)
    );
    for (name, b) in &built.files {
        println!(
            "  {name:20} {:>10} B  {} B/row",
            b.len(),
            hundredths(b.len() as u64, m)
        );
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `a / b` printed with two decimals, integer-only.
fn hundredths(a: u64, b: u64) -> String {
    let x = (a * 100 + b / 2) / b;
    format!("{}.{:02}", x / 100, x % 100)
}
