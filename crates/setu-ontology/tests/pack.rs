#![allow(clippy::semicolon_if_nothing_returned)]
//! Pack loader tests. Fixture packs are generated into temp dirs from toy
//! content, so core tests never depend on a shipped pack's vocabulary.

use std::fs;
use std::path::{Path, PathBuf};

use setu_ontology::{Pack, PackError, assign_ids, compute_lock, write_lock};

const MANIFEST: &str = r#"
name = "toy"
version = "0.1.0"
kind = "domain"
pack_format = 1
iri_namespace = "urn:toy:"
licence = "MIT"
"#;

const ONTOLOGY: &str = r#"
classes:
  Thing: {}
  Widget:
    is_a: Thing
slots:
  linked_to:
    domain: Thing
    range: Thing
    annotations:
      setu:valid_time: true
      setu:render: "{subject} is linked to {object}"
      setu:claims: ["{subject} was linked to {object}"]
"#;

const SOURCE: &str = r#"
source_id = "toy.src"
trust = "official"
[fetch]
base_urls = ["https://example.invalid/"]
max_requests_per_second = 1.0
user_agent_template = "toy/{version}"
snapshot_cadence = "daily"
[fetch.backoff]
initial_ms = 1
factor = 2.0
max_ms = 10
max_retries = 1
[record]
format = "csv"
columns = ["a", "b", "start"]
[[mapping]]
kind = "edge"
rule_id = "toy.rule"
subject = "urn:toy:{a}"
predicate = "linked_to"
object = { type = "iri", template = "urn:toy:{b}" }
valid_from = "start"
"#;

fn write(dir: &Path, rel: &str, text: &str) {
    let p = dir.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, text).unwrap();
}

/// Write a pack, assign ids and lock it. `edit` may alter files first.
fn pack_with(edit: impl FnOnce(&Path)) -> (tempfile::TempDir, PathBuf) {
    let t = tempfile::tempdir().unwrap();
    let d = t.path().join("p");
    write(&d, "pack.toml", MANIFEST);
    write(&d, "ontology/o.yaml", ONTOLOGY);
    write(&d, "sources/s.toml", SOURCE);
    edit(&d);
    if !d.join("ids.lock").exists() {
        assign_ids(&d).unwrap();
    }
    write_lock(&d).unwrap();
    (t, d)
}

fn load_err(edit: impl FnOnce(&Path)) -> PackError {
    let (_t, d) = pack_with(edit);
    Pack::load(&d).expect_err("expected failure")
}

#[test]
fn toy_pack_loads() {
    let (_t, d) = pack_with(|_| {});
    let p = Pack::load(&d).unwrap();
    assert_eq!(p.ontology.classes.len(), 2);
    assert_eq!(p.ontology.predicates.len(), 1);
    assert!(p.ontology.predicates[0].valid_time);
    assert_eq!(p.ontology.permissions.len(), 1);
    assert_eq!(p.pack_hash.len(), 64);
}

#[test]
fn every_shipped_pack_validates() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs");
    let mut n = 0;
    for e in fs::read_dir(root).unwrap() {
        let d = e.unwrap().path();
        if d.join("pack.toml").exists() {
            Pack::load(&d).unwrap_or_else(|e| panic!("{}: {e}", d.display()));
            n += 1;
        }
    }
    assert!(n >= 1, "no shipped pack found");
}

#[test]
fn unknown_parent_class() {
    let e = load_err(|d| {
        write(
            d,
            "ontology/o.yaml",
            &ONTOLOGY.replace("is_a: Thing", "is_a: Nope"),
        );
    });
    assert!(
        matches!(e, PackError::UnknownReference { kind: "class", ref name, .. } if name == "Nope"),
        "{e}"
    );
}

#[test]
fn unknown_domain_and_range() {
    let e = load_err(|d| {
        write(
            d,
            "ontology/o.yaml",
            &ONTOLOGY.replace("domain: Thing", "domain: Nope"),
        );
    });
    assert!(
        matches!(e, PackError::UnknownReference { kind: "class", .. }),
        "{e}"
    );
    let e = load_err(|d| {
        write(
            d,
            "ontology/o.yaml",
            &ONTOLOGY.replace("range: Thing", "range: Nope"),
        );
    });
    assert!(
        matches!(
            e,
            PackError::UnknownReference {
                kind: "class or literal type",
                ..
            }
        ),
        "{e}"
    );
}

#[test]
fn unknown_mapping_predicate() {
    let e = load_err(|d| {
        write(d, "sources/s.toml", &SOURCE.replace("linked_to", "nope"));
    });
    assert!(
        matches!(
            e,
            PackError::UnknownReference {
                kind: "predicate",
                ..
            }
        ),
        "{e}"
    );
}

#[test]
fn unknown_mapping_field() {
    let e = load_err(|d| {
        write(d, "sources/s.toml", &SOURCE.replace("{b}", "{zzz}"));
    });
    assert!(
        matches!(
            e,
            PackError::UnknownReference {
                kind: "source field",
                ..
            }
        ),
        "{e}"
    );
}

#[test]
fn duplicate_ids() {
    let e = load_err(|d| {
        write(
            d,
            "ids.lock",
            "[classes]\nThing = 1\nWidget = 1\n[predicates]\nlinked_to = 1\n",
        );
    });
    assert!(
        matches!(
            e,
            PackError::DuplicateId {
                kind: "class",
                id: 1,
                ..
            }
        ),
        "{e}"
    );
}

#[test]
fn duplicate_class_name_across_files() {
    let e = load_err(|d| write(d, "ontology/o2.yaml", "classes:\n  Thing: {}\n"));
    assert!(
        matches!(e, PackError::DuplicateName { kind: "class", .. }),
        "{e}"
    );
}

#[test]
fn is_a_cycle() {
    let e = load_err(|d| {
        write(
            d,
            "ontology/o.yaml",
            &ONTOLOGY.replace("Thing: {}", "Thing:\n    is_a: Widget"),
        );
    });
    assert!(matches!(e, PackError::Cycle { .. }), "{e}");
}

#[test]
fn missing_templates() {
    let e = load_err(|d| {
        write(
            d,
            "ontology/o.yaml",
            &ONTOLOGY.replace(
                "      setu:claims: [\"{subject} was linked to {object}\"]\n",
                "",
            ),
        );
    });
    assert!(matches!(e, PackError::MissingTemplate { .. }), "{e}");
    let e = load_err(|d| {
        write(
            d,
            "ontology/o.yaml",
            &ONTOLOGY.replace(
                "      setu:render: \"{subject} is linked to {object}\"\n",
                "",
            ),
        );
    });
    assert!(matches!(e, PackError::MissingTemplate { .. }), "{e}");
}

#[test]
fn id_missing_and_removed() {
    // ids.lock lacks a declared class.
    let e = load_err(|d| {
        write(
            d,
            "ids.lock",
            "[classes]\nThing = 1\n[predicates]\nlinked_to = 1\n",
        )
    });
    assert!(
        matches!(e, PackError::MissingId { kind: "class", .. }),
        "{e}"
    );
    // ids.lock keeps an id whose class vanished without deprecation.
    let e = load_err(|d| {
        write(
            d,
            "ids.lock",
            "[classes]\nThing = 1\nWidget = 2\nGone = 3\n[predicates]\nlinked_to = 1\n[rules]\n\"toy.rule\" = 1\n[sources]\n\"toy.src\" = 1\n",
        );
    });
    assert!(
        matches!(
            e,
            PackError::RemovedWithoutDeprecation { kind: "class", .. }
        ),
        "{e}"
    );
}

#[test]
fn ids_are_append_only() {
    let (_t, d) = pack_with(|_| {});
    let before = Pack::load(&d).unwrap().ids;
    write(&d, "ontology/o2.yaml", "classes:\n  Aardvark: {}\n");
    assign_ids(&d).unwrap();
    write_lock(&d).unwrap();
    let after = Pack::load(&d).unwrap().ids;
    for (k, v) in &before.classes {
        assert_eq!(after.classes[k], *v);
    }
    assert_eq!(after.classes["Aardvark"], 3);
}

#[test]
fn hash_mismatch_when_file_changes_after_lock() {
    let (_t, d) = pack_with(|_| {});
    write(&d, "ontology/o.yaml", &ONTOLOGY.replace("Widget", "Gadget"));
    let e = Pack::load(&d).unwrap_err();
    assert!(matches!(e, PackError::FileHashMismatch { .. }), "{e}");
}

#[test]
fn pack_hash_mismatch_when_lock_header_forged() {
    let (_t, d) = pack_with(|_| {});
    let lock = fs::read_to_string(d.join("pack.lock")).unwrap();
    let forged: String = lock
        .lines()
        .map(|l| {
            if l.starts_with("pack_hash") {
                format!("pack_hash = \"{}\"", "0".repeat(64))
            } else {
                l.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(d.join("pack.lock"), forged).unwrap();
    let e = Pack::load(&d).unwrap_err();
    assert!(matches!(e, PackError::HashMismatch { .. }), "{e}");
}

#[test]
fn unlocked_and_missing_locked_files() {
    let (_t, d) = pack_with(|_| {});
    write(&d, "gold/g.jsonl", "{}\n");
    assert!(matches!(
        Pack::load(&d).unwrap_err(),
        PackError::UnlockedFile { .. }
    ));
    write_lock(&d).unwrap();
    fs::remove_file(d.join("gold/g.jsonl")).unwrap();
    assert!(matches!(
        Pack::load(&d).unwrap_err(),
        PackError::LockedFileMissing { .. }
    ));
}

#[test]
fn unsupported_pack_format() {
    let e = load_err(|d| {
        write(
            d,
            "pack.toml",
            &MANIFEST.replace("pack_format = 1", "pack_format = 99"),
        )
    });
    assert!(
        matches!(e, PackError::UnsupportedPackFormat { found: 99, .. }),
        "{e}"
    );
}

#[test]
fn iri_outside_namespace() {
    let e = load_err(|d| {
        write(
            d,
            "sources/s.toml",
            &SOURCE.replace("urn:toy:{a}", "urn:other:{a}"),
        )
    });
    assert!(matches!(e, PackError::IriOutsideNamespace { .. }), "{e}");
}

#[test]
fn bad_template_syntax() {
    let e = load_err(|d| {
        write(
            d,
            "sources/s.toml",
            &SOURCE.replace("urn:toy:{a}", "urn:toy:{a"),
        )
    });
    assert!(matches!(e, PackError::TemplateSyntax { .. }), "{e}");
}

#[test]
fn valid_time_on_timeless_predicate() {
    let e = load_err(|d| {
        write(
            d,
            "ontology/o.yaml",
            &ONTOLOGY.replace("setu:valid_time: true", "setu:valid_time: false"),
        );
    });
    assert!(matches!(e, PackError::ValidTimeMismatch { .. }), "{e}");
}

#[test]
fn missing_manifest() {
    let t = tempfile::tempdir().unwrap();
    assert!(matches!(
        Pack::load(t.path()).unwrap_err(),
        PackError::MissingFile { .. }
    ));
}

#[test]
fn hash_stable_under_reformatting() {
    let (_t, d) = pack_with(|_| {});
    let h1 = compute_lock(&d).unwrap().pack_hash;

    // Same manifest: keys reordered, comments and odd spacing.
    write(
        &d,
        "pack.toml",
        "# reordered\nlicence   =   \"MIT\"\n\niri_namespace = 'urn:toy:'\npack_format=1\nkind = \"domain\"\nversion = \"0.1.0\"\nname = \"toy\"\n",
    );
    // Same ontology in flow style, keys reordered, with comments.
    write(
        &d,
        "ontology/o.yaml",
        "# c\nslots:\n  linked_to:\n    range: Thing\n    domain: Thing\n    annotations:\n      setu:claims:\n        - '{subject} was linked to {object}'\n      setu:render: '{subject} is linked to {object}'\n      setu:valid_time: true\nclasses:\n  Widget: {is_a: Thing}\n  Thing: {}\n",
    );
    let h2 = compute_lock(&d).unwrap().pack_hash;
    assert_eq!(h1, h2);

    // A real change moves the hash.
    write(&d, "ontology/o.yaml", &ONTOLOGY.replace("Widget", "Gadget"));
    assert_ne!(h1, compute_lock(&d).unwrap().pack_hash);

    // Non-structured files hash their raw bytes, so whitespace there matters.
    write(&d, "ontology/o.yaml", ONTOLOGY);
    write(&d, "lexicon/l.tsv", "a\tb\n");
    let h3 = compute_lock(&d).unwrap().pack_hash;
    write(&d, "lexicon/l.tsv", "a\tb \n");
    assert_ne!(h3, compute_lock(&d).unwrap().pack_hash);
}

#[test]
fn canonical_cbor_ignores_map_order() {
    use setu_ontology::value::Value;
    use std::collections::BTreeMap;
    let a = Value::Map(BTreeMap::from([
        ("bb".into(), Value::Int(1)),
        ("a".into(), Value::Int(-3)),
    ]));
    let b = Value::Map(BTreeMap::from([
        ("a".into(), Value::Int(-3)),
        ("bb".into(), Value::Int(1)),
    ]));
    assert_eq!(a.canonical_cbor(), b.canonical_cbor());
    // Known vector: {"a": 1} = a1 61 61 01
    let v = Value::Map(BTreeMap::from([("a".into(), Value::Int(1))]));
    assert_eq!(v.canonical_cbor(), vec![0xa1, 0x61, 0x61, 0x01]);
}
