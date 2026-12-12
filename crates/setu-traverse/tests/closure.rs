use setu_cert::SigningKey;
use setu_segment::{
    BuildInputs, DocInfo, Dst, NodeRef, OpenOptions, Row, Segment, VecNodeKeys, build,
};
use setu_traverse::closure;

const BLIND: [u8; 32] = [0; 32];

fn row(src: u32, pred: u16, dst: u32, vf: i32, vt: i32) -> Row {
    Row {
        src: NodeRef::entity(src),
        pred,
        dst: Dst::Node(NodeRef::entity(dst)),
        vf,
        vt,
        assert: 0,
        method: 0,
        flags: 0,
        qual: vec![],
        acl_class: 0,
        born_gen: 1,
        doc_hash: [7; 32],
        span_start: 0,
        span_len: 0,
        rule_id: 1,
    }
}

fn open(rows: &[Row], n: u8) -> (tempfile::TempDir, Segment) {
    let dict = VecNodeKeys {
        entities: (0..n).map(|i| [i + 1; 16]).collect(),
        csets: vec![],
    };
    let docs = [DocInfo {
        doc_hash: [7; 32],
        source_id: 1,
        acl_class: 0,
        pub_day: 0,
        uri_digest: [0; 16],
        sketch: [0; 32],
    }];
    let sk = SigningKey::from_bytes(&[3; 32]);
    let b = build(
        rows,
        &docs,
        &BuildInputs {
            target_gen: 1,
            ..BuildInputs::default()
        },
        &dict,
        &BLIND,
        std::slice::from_ref(&sk),
    )
    .unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let dir = b.write_to(tmp.path()).unwrap();
    let vk = [sk.verifying_key()];
    let seg = Segment::open(
        &dir,
        &OpenOptions {
            trusted_keys: &vk,
            dict: &dict,
            blind_key: &BLIND,
        },
    )
    .unwrap();
    (tmp, seg)
}

fn ids(seg: &Segment, start: u32, pred: u16, at: i32, depth: u32) -> Vec<Vec<u32>> {
    closure(seg, NodeRef::entity(start), pred, at, depth)
        .iter()
        .map(|c| c.nodes().iter().map(|n| n.index()).collect())
        .collect()
}

#[test]
fn chains_visibility_depth_and_predicates() {
    let rows = [
        row(0, 1, 1, 0, i32::MAX),
        row(1, 1, 2, 10, 20),       // ended before day 20
        row(1, 1, 3, 30, i32::MAX), // starts after day 25
        row(0, 1, 2, 0, i32::MAX),  // second route to 2
        row(2, 1, 0, 0, i32::MAX),  // cycle back to the start
        row(0, 2, 3, 0, i32::MAX),  // other predicate
    ];
    let (_t, seg) = open(&rows, 4);
    assert_eq!(
        ids(&seg, 0, 1, 15, 9),
        vec![vec![0, 1], vec![0, 1, 2], vec![0, 2]]
    );
    assert_eq!(ids(&seg, 0, 1, 25, 9), vec![vec![0, 1], vec![0, 2]]);
    assert_eq!(
        ids(&seg, 0, 1, 35, 9),
        vec![vec![0, 1], vec![0, 1, 3], vec![0, 2]]
    );
    assert_eq!(ids(&seg, 0, 1, 15, 1), vec![vec![0, 1], vec![0, 2]]);
    assert!(ids(&seg, 0, 1, 15, 0).is_empty());
    assert_eq!(ids(&seg, 0, 2, 0, 5), vec![vec![0, 3]]);
    assert!(ids(&seg, 3, 1, 0, 5).is_empty());
}

#[test]
fn half_open_valid_time() {
    let (_t, seg) = open(&[row(0, 1, 1, 10, 20)], 2);
    assert!(ids(&seg, 0, 1, 9, 3).is_empty());
    assert_eq!(ids(&seg, 0, 1, 10, 3).len(), 1);
    assert_eq!(ids(&seg, 0, 1, 19, 3).len(), 1);
    assert!(ids(&seg, 0, 1, 20, 3).is_empty());
}
