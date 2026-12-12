use std::path::PathBuf;

use setu_ingest::date::{days_from_civil, format_iso, parse_iso, parse_with};
use setu_ingest::{IngestError, Object, RawStore, execute, find_source_file};
use setu_ontology::Pack;

fn pack_dir() -> PathBuf {
    let packs = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../packs");
    let mut found: Vec<PathBuf> = std::fs::read_dir(packs)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.join("fixtures/input").is_dir())
        .collect();
    found.sort();
    found.remove(0)
}

#[test]
fn dates() {
    assert_eq!(days_from_civil(1970, 1, 1), 0);
    assert_eq!(parse_iso("2000-03-01").unwrap(), 11_017);
    assert_eq!(format_iso(11_017), "2000-03-01");
    for d in [-600_000, -1, 0, 59, 60, 19_000, 2_900_000] {
        assert_eq!(parse_iso(&format_iso(d)).unwrap(), d);
    }
    assert_eq!(
        parse_with("12/31/2019", "MM/DD/YYYY").unwrap(),
        parse_iso("2019-12-31").unwrap()
    );
    assert_eq!(
        parse_with("12/31/2019 00:00:00", "MM/DD/YYYY").unwrap(),
        parse_iso("2019-12-31").unwrap()
    );
    for bad in [
        "2019-02-30",
        "2019-13-01",
        "2019/01/01",
        "19-01-01",
        "2019-01-01x",
        "",
    ] {
        assert!(parse_iso(bad).is_err(), "{bad}");
    }
}

#[test]
fn raw_store_is_content_addressed() {
    let tmp = tempfile::tempdir().unwrap();
    let store = RawStore::open(tmp.path()).unwrap();
    let a = store.put(b"hello", "/some/path", "T1").unwrap();
    assert_eq!(a.hash, *blake3::hash(b"hello").as_bytes());
    // Same bytes again: same ref, first sidecar kept.
    let b = store.put(b"hello", "/other/path", "T2").unwrap();
    assert_eq!(a, b);
    let side = store.sidecar(&a).unwrap();
    assert!(side.contains("/some/path") && side.contains("T1") && !side.contains("T2"));
    assert_eq!(store.get(&a).unwrap(), b"hello");
    // Tamper with the blob.
    let hex = a.hex();
    let blob = tmp.path().join(&hex[..2]).join(&hex);
    std::fs::write(&blob, b"hellO").unwrap();
    assert!(matches!(store.get(&a), Err(IngestError::Corrupt(_))));
}

#[test]
fn fixture_records() {
    let dir = pack_dir();
    let pack = Pack::load(&dir).unwrap();
    let input = dir.join("fixtures/input");
    let (mut entities, mut edges) = (0, 0);
    for s in &pack.sources {
        let resource = s.record.resource.as_deref().unwrap();
        let file = find_source_file(&input, &s.source_id, resource, "csv").unwrap();
        let records = execute(s, &std::fs::read(file).unwrap()).unwrap();
        entities += records.entities.len();
        edges += records.edges.len();
        for e in &records.edges {
            assert!(matches!(e.object, Object::Iri(_)));
            assert!(e.span_len > 0);
            if let (Some(a), Some(b)) = (e.vf, e.vt) {
                assert!(a < b);
            }
        }
    }
    // 9 rows in the first entity mapping, 3 and 6 matching the conditional
    // ones, and 7 flagged relationships emitted by two mappings each.
    assert_eq!(entities, 9 + 3 + 6);
    assert_eq!(edges, 14);
}

#[test]
fn missing_input_and_column() {
    let dir = pack_dir();
    let pack = Pack::load(&dir).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let s = &pack.sources[0];
    let res = s.record.resource.as_deref().unwrap();
    assert!(matches!(
        find_source_file(tmp.path(), &s.source_id, res, "csv"),
        Err(IngestError::NoInput { .. })
    ));
    assert!(matches!(
        execute(s, b"X,Y\n1,2\n"),
        Err(IngestError::Unsupported(_))
    ));
}
