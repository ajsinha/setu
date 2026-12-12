use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use setu_build::keys::{generate, read_signing_key, read_verifying_key};
use setu_build::{CompileOptions, NodeStore, entity_key, open_segment};
use setu_cert::SigningKey;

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

fn files_of(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            if p.file_name().unwrap() == "raw" {
                continue;
            }
            for (k, v) in files_of(&p) {
                out.insert(
                    format!("{}/{k}", p.file_name().unwrap().to_string_lossy()),
                    v,
                );
            }
        } else {
            out.insert(
                p.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read(&p).unwrap(),
            );
        }
    }
    out
}

fn run(key: &SigningKey, out: &Path, import_time: &str) -> setu_build::CompileReport {
    let dir = pack_dir();
    let pack = setu_ontology::Pack::load(&dir).unwrap();
    let raw = out.join("raw");
    setu_build::compile(
        &pack,
        &CompileOptions {
            input_dir: &dir.join("fixtures/input"),
            out_dir: out,
            raw_dir: &raw,
            key,
            import_time,
            pub_day: 0,
        },
    )
    .unwrap()
}

#[test]
fn two_independent_compiles_are_byte_identical() {
    let tmp = tempfile::tempdir().unwrap();
    let kf = tmp.path().join("key");
    generate(&kf).unwrap();
    let key = read_signing_key(&kf).unwrap();
    let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
    // Different import times: only raw sidecars may differ.
    let ra = run(&key, &a, "2026-01-01T00:00:00Z");
    let rb = run(&key, &b, "2030-05-05T05:05:05Z");
    assert_eq!(ra.segment_id, rb.segment_id);
    assert_eq!(ra.rows, 14);
    assert_eq!(ra.entities, 9);
    let (fa, fb) = (files_of(&a), files_of(&b));
    assert!(
        fa.keys()
            .any(|k| k.ends_with("manifest.sig") || k.contains("manifest"))
    );
    assert_eq!(fa, fb);
    // The raw stores differ only in the sidecar import time.
    let side = |d: &Path| -> Vec<String> {
        let mut v = Vec::new();
        for e in walk(&d.join("raw")) {
            if e.extension().is_some_and(|x| x == "meta") {
                v.push(std::fs::read_to_string(e).unwrap());
            }
        }
        v.sort();
        v
    };
    assert_ne!(side(&a), side(&b));
}

fn walk(p: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(p).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}

#[test]
fn opens_with_trusted_key_and_resolves_names() {
    let tmp = tempfile::tempdir().unwrap();
    let kf = tmp.path().join("key");
    generate(&kf).unwrap();
    let key = read_signing_key(&kf).unwrap();
    let out = tmp.path().join("o");
    let r = run(&key, &out, "t");
    let vk = read_verifying_key(&setu_build::keys::pub_path(&kf)).unwrap();
    let (seg, store) = open_segment(&r.segment_dir, &[vk]).unwrap();
    assert_eq!(seg.row_count(), 14);
    let ns = setu_ontology::Pack::load(&pack_dir())
        .unwrap()
        .manifest
        .iri_namespace;
    let ns = ns.as_str();
    let table = std::fs::read_to_string(pack_dir().join("fixtures/expected_queries.tsv")).unwrap();
    let iri = table
        .lines()
        .find(|l| !l.starts_with('#'))
        .unwrap()
        .split('\t')
        .next()
        .unwrap();
    let by_iri = store.resolve(iri, ns).unwrap();
    let by_name = store.resolve("Alder Ridge Capital Corp", ns).unwrap();
    assert_eq!(by_iri, by_name);
    let hexkey = setu_cert::hash::hex(&entity_key(iri));
    assert_eq!(store.resolve(&hexkey, ns).unwrap(), by_iri);
    assert!(store.resolve("No Such Name", ns).is_err());
    assert!(store.resolve(&format!("{ns}unknown:1"), ns).is_err());
    // A different key is not trusted.
    let other = SigningKey::from_bytes(&[9; 32]).verifying_key();
    assert!(open_segment(&r.segment_dir, &[other]).is_err());
    let _ = NodeStore::read(&out).unwrap();
}
