//! One negative test per C.4 structural invariant. Each forged segment is
//! correctly hashed and signed (see `common::forge`), so the rejection can
//! only come from `validate`, never from a payload hash or signature check.
#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::doc_markdown
)]

mod common;

use common::forge::{Forge, get_bits, rd32, rd64, set_bits, wr32, wr64};
use common::*;
use setu_segment::manifest::FileEntry;
use setu_segment::{BuiltSegment, Dst, NodeKind, NodeRef, Row, SegmentError, build};

fn rich() -> (Fixture, BuiltSegment) {
    let f = rich_fixture(300, 7);
    let b = build_fixture(&f);
    (f, b)
}

/// Opens the forged segment and expects a structural rejection whose
/// message contains `want`.
fn reject(f: &Fixture, forge: &Forge, tag: &str, want: &str) {
    let dir = forge.write(&scratch(tag));
    match open(&dir, f) {
        Ok(_) => panic!("{tag}: structurally invalid segment accepted"),
        Err(e) => {
            assert!(
                !matches!(
                    e,
                    SegmentError::PayloadHash { .. }
                        | SegmentError::Crc { .. }
                        | SegmentError::Signature(_)
                        | SegmentError::SegmentIdMismatch
                        | SegmentError::BadDirName
                ),
                "{tag}: rejected by hash/signature, not by validate: {e}"
            );
            assert!(
                e.to_string().contains(want),
                "{tag}: got `{e}`, want `{want}`"
            );
        }
    }
}

/// (source position, pred, first eid, len) for every predicate run.
fn runs(fg: &Forge) -> Vec<(usize, u16, u64, u64)> {
    let pp = fg.files["fwd.predptr"].payload.clone();
    let ind = fg.files["fwd.indptr"].payload.clone();
    let pr = &fg.files["fwd.pred"].payload;
    let r = fg.manifest.fwd_rows as usize;
    let mut out = Vec::new();
    for i in 0..r {
        let mut eid = rd64(&ind, 8 * i);
        for run in rd64(&pp, 8 * i)..rd64(&pp, 8 * i + 8) {
            let o = 8 * run as usize;
            let pred = u16::from_le_bytes([pr[o], pr[o + 1]]);
            let len = u64::from(rd32(pr, o + 4));
            out.push((i, pred, eid, len));
            eid += len;
        }
    }
    out
}

fn adj(fg: &Forge, e: usize) -> u32 {
    u32::try_from(get_bits(&fg.files["fwd.adj"].payload, e, 32)).unwrap()
}

fn set_adj(fg: &mut Forge, e: usize, v: u32) {
    set_bits(fg.payload("fwd.adj"), e, 32, u64::from(v));
}

#[test]
fn unmodified_forge_round_trips() {
    let (f, b) = rich();
    let fg = Forge::new(&b);
    assert_eq!(fg.seal().0, b.segment_id);
    let dir = fg.write(&scratch("forge-noop"));
    open(&dir, &f).expect("a resealed, unmodified segment opens");
}

/// C.4.1: every listed file exists; no unlisted file is present.
#[test]
fn c4_1_file_list() {
    let (f, b) = rich();
    let mut fg = Forge::new(&b);
    fg.manifest.files.retain(|e| e.name != "edge.timex");
    reject(&f, &fg, "c41-unlisted", "unexpected file edge.timex");
    fg.files.remove("edge.timex");
    reject(&f, &fg, "c41-missing", "missing file edge.timex");
}

/// C.4.2: `fwd.rows` strictly ascending; every NodeRef within the prefix.
#[test]
fn c4_2_rows_ascending_and_in_prefix() {
    let (f, b) = rich();
    let mut fg = Forge::new(&b);
    let p = fg.payload("fwd.rows");
    let (a, c) = (rd32(p, 0), rd32(p, 4));
    wr32(p, 0, c);
    wr32(p, 4, a);
    reject(&f, &fg, "c42-order", "not strictly ascending");

    let mut fg = Forge::new(&b);
    let (de, dc) = fg.manifest.dict_len;
    let r = fg.manifest.fwd_rows as usize;
    let last = NodeRef(rd32(&fg.files["fwd.rows"].payload, 4 * (r - 1)));
    let beyond = match last.kind() {
        NodeKind::Cset => NodeRef::cset(dc),
        _ => NodeRef::entity(de),
    };
    wr32(fg.payload("fwd.rows"), 4 * (r - 1), beyond.0);
    reject(&f, &fg, "c42-prefix", "source outside dictionary prefix");

    let mut fg = Forge::new(&b);
    wr32(fg.payload("fwd.rows"), 4 * (r - 1), 2 << 30);
    reject(&f, &fg, "c42-kind", "source outside dictionary prefix");
}

/// C.4.3: pointer arrays non-decreasing, first 0, last = target length.
#[test]
fn c4_3_pointers() {
    let (f, b) = rich();
    let mut fg = Forge::new(&b);
    // Row 0 becomes empty: indptr[1] = indptr[0].
    wr64(fg.payload("fwd.indptr"), 8, 0);
    reject(&f, &fg, "c43-indptr", "not strictly increasing");

    let mut fg = Forge::new(&b);
    let r = fg.manifest.fwd_rows as usize;
    let p = fg.payload("fwd.indptr");
    let last = rd64(p, 8 * r);
    wr64(p, 8 * r, last - 1);
    reject(&f, &fg, "c43-last", "last offset wrong");

    let mut fg = Forge::new(&b);
    wr64(fg.payload("fwd.predptr"), 0, 1);
    reject(&f, &fg, "c43-first", "first offset not 0");
}

/// C.4.4: predicate runs ascending within a row; lengths sum to the row.
#[test]
fn c4_4_predicate_runs() {
    let (f, b) = rich();
    let fg0 = Forge::new(&b);
    let rs = runs(&fg0);
    let k = rs
        .windows(2)
        .position(|w| w[0].0 == w[1].0)
        .expect("a row with two runs");
    let mut fg = fg0.clone();
    let p = fg.payload("fwd.pred");
    let (x, y) = (
        p[8 * k..8 * k + 8].to_vec(),
        p[8 * k + 8..8 * k + 16].to_vec(),
    );
    p[8 * k..8 * k + 8].copy_from_slice(&y);
    p[8 * k + 8..8 * k + 16].copy_from_slice(&x);
    reject(&f, &fg, "c44-order", "runs not ascending");

    let mut fg = fg0.clone();
    let p = fg.payload("fwd.pred");
    let len = rd32(p, 8 * k + 4);
    wr32(p, 8 * k + 4, len + 1);
    reject(&f, &fg, "c44-sum", "run lengths do not sum to row length");
}

/// C.4.5: canonical order, and no two adjacent rows equal on all sort fields.
#[test]
fn c4_5_canonical_order() {
    let (f, b) = rich();
    let mut fg = Forge::new(&b);
    let (_, _, start, _) = *runs(&fg)
        .iter()
        .find(|r| {
            r.3 >= 2 && {
                let e = r.2 as usize;
                adj(&fg, e) != adj(&fg, e + 1)
            }
        })
        .expect("a run with two distinct destinations");
    let e = usize::try_from(start).unwrap();
    let (x, y) = (adj(&fg, e), adj(&fg, e + 1));
    set_adj(&mut fg, e, y);
    set_adj(&mut fg, e + 1, x);
    reject(&f, &fg, "c45-swap", "rows not in canonical order");

    // Rows that differ only in dst: making two dsts equal duplicates a row.
    let d = dict(10, 0);
    let mk = |dst: u32| Row {
        src: NodeRef::entity(0),
        pred: 0,
        dst: Dst::Node(NodeRef::entity(dst)),
        vf: 100,
        vt: i32::MAX,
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
    let rows: Vec<Row> = (1..5).map(mk).collect();
    let small = Fixture {
        rows: rows.clone(),
        docs: docs(1),
        dict: d,
    };
    let sb = build(
        &rows,
        &small.docs,
        &inputs(),
        &small.dict,
        &BLIND,
        &[signing_key()],
    )
    .unwrap();
    let mut fg = Forge::new(&sb);
    let first = adj(&fg, 0);
    set_adj(&mut fg, 1, first);
    reject(&small, &fg, "c45-dup", "rows not in canonical order");
}

/// C.4.6: literal destinations index `lit.tab`; node destinations are in
/// the dictionary prefix.
#[test]
fn c4_6_destinations() {
    let (f, b) = rich();
    let fg0 = Forge::new(&b);
    let m = usize::try_from(fg0.manifest.row_count).unwrap();
    let nlit = u32::try_from(fg0.files["lit.tab"].count).unwrap();
    let lit_e = (0..m)
        .find(|&e| NodeRef(adj(&fg0, e)).kind() == NodeKind::Literal)
        .unwrap();
    let mut fg = fg0.clone();
    set_adj(&mut fg, lit_e, (2 << 30) | nlit);
    reject(&f, &fg, "c46-lit", "destination out of range");

    let ent_e = (0..m)
        .find(|&e| NodeRef(adj(&fg0, e)).kind() == NodeKind::Entity)
        .unwrap();
    let mut fg = fg0.clone();
    let de = fg.manifest.dict_len.0;
    set_adj(&mut fg, ent_e, NodeRef::entity(de).0);
    reject(&f, &fg, "c46-node", "destination out of range");

    let mut fg = fg0.clone();
    set_adj(&mut fg, ent_e, 3 << 30);
    reject(&f, &fg, "c46-reserved", "destination out of range");
}

/// C.4.7: codes within their tables; every table entry used; ACL classes
/// and methods agree with the manifest.
#[test]
fn c4_7_codes_and_tables() {
    let (f, b) = rich();
    let fg0 = Forge::new(&b);
    let nmeta = fg0.files["meta.tab"].count;
    let mut fg = fg0.clone();
    let w = fg.files["edge.meta"].param;
    set_bits(fg.payload("edge.meta"), 0, w, nmeta);
    reject(&f, &fg, "c47-meta-code", "code out of range");

    let mut fg = fg0.clone();
    let t = fg.file("meta.tab");
    let mut extra = t.payload[t.payload.len() - 8..].to_vec();
    let acl = u16::from_le_bytes([extra[4], extra[5]]) + 1;
    extra[4..6].copy_from_slice(&acl.to_le_bytes());
    t.payload.extend_from_slice(&extra);
    t.count += 1;
    assert!(t.count <= 256, "width unchanged");
    reject(&f, &fg, "c47-meta-unused", "unused entry");

    let mut fg = fg0.clone();
    fg.manifest.acl_classes.pop();
    reject(&f, &fg, "c47-acl", "derived fields differ from rows");

    let mut fg = fg0.clone();
    fg.manifest.methods.pop();
    reject(&f, &fg, "c47-methods", "derived fields differ from rows");

    let mut fg = fg0.clone();
    let n = fg.files["gen.tab"].count;
    let w = fg.files["edge.gen"].param;
    assert!(n < 1 << w, "out-of-range code fits the width");
    set_bits(fg.payload("edge.gen"), 0, w, n);
    reject(&f, &fg, "c47-gen-code", "code out of range");
}

/// C.4.8: `vf < vt` for every row; `gen_min ≤ born_gen ≤ gen_max`.
#[test]
fn c4_8_valid_time_and_generations() {
    let (f, b) = rich();
    let fg0 = Forge::new(&b);
    let mut fg = fg0.clone();
    let c = fg.file("edge.closed");
    let at = c.payload.len() - 4 * usize::try_from(c.count).unwrap();
    wr32(&mut c.payload, at, i32::MIN.cast_unsigned());
    reject(&f, &fg, "c48-vt", "bad closed row");

    let mut fg = fg0.clone();
    fg.manifest.gen_max += 1;
    reject(&f, &fg, "c48-genmax", "range differs from manifest");

    let mut fg = fg0.clone();
    fg.manifest.gen_min = 0;
    reject(&f, &fg, "c48-genmin", "gen range invalid");
}

/// C.4.9: reverse entries. Format v1.0 lean writes no reverse CSR, so the
/// invariant reduces to "no reverse rows and no reverse files".
#[test]
fn c4_9_reverse_absent() {
    let (f, b) = rich();
    let mut fg = Forge::new(&b);
    fg.manifest.rev_rows = 1;
    reject(&f, &fg, "c49-count", "counts inconsistent");

    let mut fg = Forge::new(&b);
    let mut file = fg.files["fwd.rows"].clone();
    file.kind = 0x18;
    fg.files.insert("rev.rows".into(), file);
    fg.manifest.files.push(FileEntry {
        kind: 0x18,
        name: "rev.rows".into(),
        len: 0,
        payload_hash: [0; 32],
    });
    fg.manifest.files.sort_by_key(|e| e.kind);
    reject(&f, &fg, "c49-file", "unexpected file rev.rows");
}

/// C.4.10: `merkle.pos` is a permutation; recomputation gives the root.
#[test]
fn c4_10_merkle() {
    let (f, b) = rich();
    let fg0 = Forge::new(&b);
    let w = fg0.files["merkle.pos"].param;
    let mut fg = fg0.clone();
    let p0 = get_bits(&fg.files["merkle.pos"].payload, 0, w);
    set_bits(fg.payload("merkle.pos"), 1, w, p0);
    reject(&f, &fg, "c410-dup", "not a permutation");

    let mut fg = fg0.clone();
    let p1 = get_bits(&fg.files["merkle.pos"].payload, 1, w);
    set_bits(fg.payload("merkle.pos"), 0, w, p1);
    set_bits(fg.payload("merkle.pos"), 1, w, p0);
    reject(&f, &fg, "c410-swap", "merkle tree mismatch");

    let mut fg = fg0.clone();
    fg.manifest.merkle_root[0] ^= 1;
    reject(&f, &fg, "c410-root", "merkle tree mismatch");

    let mut fg = fg0.clone();
    fg.payload("merkle.nodes")[0] ^= 1;
    reject(&f, &fg, "c410-nodes", "merkle tree mismatch");
}

/// C.4.11: every `doc_idx` < docs count; `docs.tab` strictly ascending.
#[test]
fn c4_11_documents() {
    let (f, b) = rich();
    let fg0 = Forge::new(&b);
    let ndocs = u32::try_from(fg0.files["docs.tab"].count).unwrap();
    let mut fg = fg0.clone();
    wr32(fg.payload("prov.dat"), 0, ndocs);
    reject(&f, &fg, "c411-idx", "bad doc_idx");

    let mut fg = fg0.clone();
    let p = fg.payload("docs.tab");
    let (x, y) = (p[..96].to_vec(), p[96..192].to_vec());
    p[..96].copy_from_slice(&y);
    p[96..192].copy_from_slice(&x);
    reject(&f, &fg, "c411-order", "not strictly ascending by doc_hash");

    let mut fg = fg0.clone();
    let t = fg.file("docs.tab");
    let mut extra = vec![0u8; 96];
    extra[..32].copy_from_slice(&[0xFF; 32]);
    t.payload.extend_from_slice(&extra);
    t.count += 1;
    reject(&f, &fg, "c411-unused", "unused document");
}

/// Manifest fields derived from rows (C.2) and the dictionary prefix.
#[test]
fn derived_manifest_fields() {
    let (f, b) = rich();
    let fg0 = Forge::new(&b);
    let mut fg = fg0.clone();
    fg.manifest.group_count += 1;
    reject(&f, &fg, "der-groups", "derived fields differ from rows");

    let mut fg = fg0.clone();
    fg.manifest.stats_pred[0].1 += 1;
    reject(&f, &fg, "der-stats", "derived fields differ from rows");

    let mut fg = fg0.clone();
    fg.manifest.vt_epoch_day -= 1;
    reject(&f, &fg, "der-epoch", "merkle tree mismatch");

    let mut fg = fg0.clone();
    fg.manifest.dict_len.0 -= 1;
    reject(&f, &fg, "der-dict", "dictionary");
}
