#![allow(clippy::many_single_char_names)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use setu_build::keys::{generate, read_signing_key, read_verifying_key};
use setu_build::{CompileOptions, NodeStore, check_pack, entity_key, open_segment};
use setu_cert::SigningKey;

fn pack_dir() -> PathBuf {
    // H.1.4: core tests run only against the toy pack in the test tree.
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/packs/toy")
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

fn try_run(
    key: &SigningKey,
    out: &Path,
    import_time: &str,
    force: bool,
) -> Result<setu_build::CompileReport, setu_build::BuildError> {
    let dir = pack_dir();
    let pack = setu_ontology::Pack::load(&dir).unwrap();
    let raw = out.join("raw");
    setu_build::compile(
        &pack,
        &CompileOptions {
            input_dir: &dir.join("fixtures/input"),
            out_dir: out,
            raw_dir: &raw,
            force,
            key,
            import_time,
            pub_day: 0,
        },
    )
}

fn run(key: &SigningKey, out: &Path, import_time: &str) -> setu_build::CompileReport {
    try_run(key, out, import_time, false).unwrap()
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
    let pack = setu_ontology::Pack::load(&pack_dir()).unwrap();
    let (seg, store) = open_segment(&r.segment_dir, &[vk], Some(&pack)).unwrap();
    assert!(seg.manifest().compiler_version.contains(" src:"));
    assert_eq!(seg.manifest().packs.len(), 1);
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
    let by_name = store.resolve("Widget Alpha", ns).unwrap();
    assert_eq!(by_iri, by_name);
    let hexkey = setu_cert::hash::hex(&entity_key(iri));
    assert_eq!(store.resolve(&hexkey, ns).unwrap(), by_iri);
    assert!(store.resolve("No Such Name", ns).is_err());
    assert!(store.resolve(&format!("{ns}unknown:1"), ns).is_err());
    // A different key is not trusted.
    let other = SigningKey::from_bytes(&[9; 32]).verifying_key();
    assert!(open_segment(&r.segment_dir, &[other], None).is_err());
    let _ = NodeStore::read(&out).unwrap();
}

fn first_names(out: &Path) -> (String, String) {
    let store = NodeStore::read(out).unwrap();
    let named: Vec<&str> = store
        .info
        .iter()
        .filter(|n| !n.name.is_empty())
        .map(|n| n.name.as_str())
        .collect();
    (named[0].to_owned(), named[1].to_owned())
}

fn setup() -> (
    tempfile::TempDir,
    setu_cert::VerifyingKey,
    setu_build::CompileReport,
) {
    let tmp = tempfile::tempdir().unwrap();
    let kf = tmp.path().join("key");
    generate(&kf).unwrap();
    let key = read_signing_key(&kf).unwrap();
    let r = run(&key, &tmp.path().join("o"), "t");
    let vk = read_verifying_key(&setu_build::keys::pub_path(&kf)).unwrap();
    (tmp, vk, r)
}

/// B1: names.tsv steers which entity a query starts from. Swapping two
/// names (keys and IRIs untouched) must fail closed.
#[test]
fn swapped_names_are_rejected() {
    let (tmp, vk, r) = setup();
    let out = tmp.path().join("o");
    let (a, b) = first_names(&out);
    let p = out.join("names.tsv");
    let text = std::fs::read_to_string(&p).unwrap();
    let swapped = text
        .replace(&a, "\u{1}")
        .replace(&b, &a)
        .replace('\u{1}', &b);
    assert_ne!(swapped, text);
    std::fs::write(&p, &swapped).unwrap();
    // The parse alone accepts it (keys and IRIs still agree) ...
    NodeStore::read(&out).unwrap();
    // ... but the signed manifest does not.
    let Err(e) = open_segment(&r.segment_dir, &[vk], None) else {
        panic!("swapped names accepted")
    };
    assert!(e.to_string().contains("names.tsv"), "{e}");
}

/// B1: a names line whose IRI does not hash to its key is rejected even
/// before the manifest check; dict.bin edits break the manifest binding.
#[test]
fn iri_swaps_and_dict_edits_are_rejected() {
    let (tmp, vk, r) = setup();
    let out = tmp.path().join("o");
    let p = out.join("names.tsv");
    let text = std::fs::read_to_string(&p).unwrap();
    let lines: Vec<Vec<&str>> = text.lines().map(|l| l.split('\t').collect()).collect();
    let mut edited: Vec<String> = Vec::new();
    for (i, f) in lines.iter().enumerate() {
        let iri = match i {
            0 => lines[1][1],
            1 => lines[0][1],
            _ => f[1],
        };
        edited.push(format!("{}\t{}\t{}\t{}\n", f[0], iri, f[2], f[3]));
    }
    std::fs::write(&p, edited.concat()).unwrap();
    let e = NodeStore::read(&out).unwrap_err();
    assert!(e.to_string().contains("key does not match IRI"), "{e}");
    assert!(open_segment(&r.segment_dir, &[vk], None).is_err());
    std::fs::write(&p, &text).unwrap();
    open_segment(&r.segment_dir, &[vk], None).unwrap();
    // Appending a valid-looking entity to both files.
    let d = out.join("dict.bin");
    let dict = std::fs::read(&d).unwrap();
    let iri = format!("{}zz", lines[0][1]);
    let k = entity_key(&iri);
    if dict.as_chunks::<16>().0.last().is_some_and(|l| *l < k) {
        std::fs::write(&d, [dict.clone(), k.to_vec()].concat()).unwrap();
        std::fs::write(
            &p,
            format!("{text}{}\t{iri}\tX\t\n", setu_cert::hash::hex(&k)),
        )
        .unwrap();
        NodeStore::read(&out).unwrap();
        assert!(open_segment(&r.segment_dir, &[vk], None).is_err());
        std::fs::write(&d, &dict).unwrap();
        std::fs::write(&p, &text).unwrap();
    }
    // Missing sidecar.
    std::fs::remove_file(&d).unwrap();
    assert!(open_segment(&r.segment_dir, &[vk], None).is_err());
}

/// B2: a copy of the pack with two predicate ids swapped and a fresh
/// `pack.lock` has a different `pack_hash` and is refused.
#[test]
fn relocked_pack_with_swapped_ids_is_rejected() {
    let (tmp, vk, r) = setup();
    let copy = tmp.path().join("pack");
    copy_dir(&pack_dir(), &copy);
    swap_two_predicate_ids(&copy.join("ids.lock"));
    setu_ontology::write_lock(&copy).unwrap();
    let forged = setu_ontology::Pack::load(&copy).unwrap();
    let orig = setu_ontology::Pack::load(&pack_dir()).unwrap();
    assert_ne!(forged.pack_hash, orig.pack_hash);
    let Err(e) = open_segment(&r.segment_dir, &[vk], Some(&forged)) else {
        panic!("re-locked pack accepted")
    };
    assert!(e.to_string().contains("not the pack"), "{e}");
    let (seg, _) = open_segment(&r.segment_dir, &[vk], None).unwrap();
    assert!(check_pack(seg.manifest(), &forged).is_err());
    check_pack(seg.manifest(), &orig).unwrap();
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let p = e.unwrap().path();
        let t = to.join(p.file_name().unwrap());
        if p.is_dir() {
            copy_dir(&p, &t);
        } else {
            std::fs::copy(&p, &t).unwrap();
        }
    }
}

/// Swaps the ids of the first two predicates in an ids.lock file.
fn swap_two_predicate_ids(lock: &Path) {
    let pack = setu_ontology::Pack::load(lock.parent().unwrap()).unwrap();
    let mut preds: Vec<(&String, &u32)> = pack.ids.predicates.iter().collect();
    preds.sort_by_key(|p| *p.1);
    let ((a, ia), (b, ib)) = (preds[0], preds[1]);
    let text = std::fs::read_to_string(lock).unwrap();
    let mut out = String::new();
    let mut hits = 0;
    for line in text.lines() {
        let t = line.trim_start();
        let swapped = [(a, ia, ib), (b, ib, ia)]
            .into_iter()
            .find_map(|(n, from, to)| {
                let rest = t.strip_prefix(n.as_str())?;
                let rest = rest.trim_start_matches(['"', ' ']);
                let rest = rest.strip_prefix(['=', ':'])?.trim();
                (rest == from.to_string()).then(|| line.replace(&from.to_string(), &to.to_string()))
            });
        if let Some(l) = swapped {
            hits += 1;
            out.push_str(&l);
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    assert_eq!(hits, 2, "ids.lock layout not understood:\n{text}");
    std::fs::write(lock, out).unwrap();
}

/// M1: no trust anchor is written beside the data, a non-empty output is
/// refused without force, and force replaces it as a whole.
#[test]
fn output_directory_rules() {
    let tmp = tempfile::tempdir().unwrap();
    let kf = tmp.path().join("key");
    generate(&kf).unwrap();
    let key = read_signing_key(&kf).unwrap();
    let out = tmp.path().join("o");
    let r1 = run(&key, &out, "t");
    assert!(!out.join("trusted.pub").exists());
    let before = files_of(&out);
    let k2 = SigningKey::from_bytes(&[7; 32]);
    let e = try_run(&k2, &out, "t", false).unwrap_err();
    assert!(e.to_string().contains("--force"), "{e}");
    assert_eq!(files_of(&out), before, "refused compile changed nothing");
    // An empty existing directory is fine.
    let empty = tmp.path().join("empty");
    std::fs::create_dir(&empty).unwrap();
    run(&key, &empty, "t");
    // Force replaces a Setu output directory as a whole.
    let r2 = try_run(&k2, &out, "t", true).unwrap();
    assert_eq!(
        r1.segment_id, r2.segment_id,
        "signatures are not in segment_id"
    );
    let vk1 = read_verifying_key(&setu_build::keys::pub_path(&kf)).unwrap();
    assert!(open_segment(&r2.segment_dir, &[vk1], None).is_err());
    open_segment(&r2.segment_dir, &[k2.verifying_key()], None).unwrap();
    let leftovers: Vec<_> = std::fs::read_dir(tmp.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with('.'))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

/// `--force` only replaces something that looks like a Setu output: it
/// refuses any other directory and leaves it untouched.
#[test]
fn force_refuses_foreign_directories() {
    let tmp = tempfile::tempdir().unwrap();
    let kf = tmp.path().join("key");
    generate(&kf).unwrap();
    let key = read_signing_key(&kf).unwrap();
    let before_of = |d: &Path| {
        let mut v: Vec<_> = walk(d)
            .into_iter()
            .map(|p| (p.clone(), std::fs::read(&p).unwrap()))
            .collect();
        v.sort();
        v
    };
    // An unrelated directory with data in it.
    let other = tmp.path().join("other");
    std::fs::create_dir_all(other.join("sub")).unwrap();
    std::fs::write(other.join("sub/precious.txt"), b"keep").unwrap();
    let snap = before_of(&other);
    let e = try_run(&key, &other, "t", true).unwrap_err();
    assert!(e.to_string().contains("not a Setu output"), "{e}");
    assert_eq!(before_of(&other), snap);

    // A real output directory plus one stray file, and one with a stray dir.
    let out = tmp.path().join("o");
    run(&key, &out, "t");
    let good = before_of(&out);
    std::fs::write(out.join("stray"), b"x").unwrap();
    let e = try_run(&key, &out, "t", true).unwrap_err();
    assert!(e.to_string().contains("not a Setu output"), "{e}");
    assert!(out.join("stray").exists());
    std::fs::remove_file(out.join("stray")).unwrap();
    std::fs::create_dir(out.join("notes")).unwrap();
    assert!(try_run(&key, &out, "t", true).is_err());
    std::fs::remove_dir(out.join("notes")).unwrap();
    assert_eq!(before_of(&out), good, "refusals changed nothing");

    // A sidecar-only directory (no segment) is not an output either.
    let partial = tmp.path().join("partial");
    std::fs::create_dir(&partial).unwrap();
    std::fs::write(partial.join("dict.bin"), b"").unwrap();
    std::fs::write(partial.join("names.tsv"), b"").unwrap();
    assert!(try_run(&key, &partial, "t", true).is_err());

    // The genuine output is replaced.
    try_run(&key, &out, "t", true).unwrap();
    let leftovers: Vec<_> = std::fs::read_dir(tmp.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with('.'))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}
