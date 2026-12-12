//! Pack directory loader, content hashing (H.3) and validation.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::PackError;
use crate::manifest::{Manifest, SUPPORTED_PACK_FORMATS};
use crate::mapping::SourceMapping;
use crate::ontology::{self, IdsLock, Ontology};
use crate::value::Value;

const LOCK_FILE: &str = "pack.lock";
const IDS_FILE: &str = "ids.lock";
const MANIFEST_FILE: &str = "pack.toml";
const HASH_CONTEXT: &str = "setu.v1.pack";

/// A fully loaded and validated pack.
#[derive(Debug)]
pub struct Pack {
    pub dir: PathBuf,
    pub manifest: Manifest,
    pub ontology: Ontology,
    pub ids: IdsLock,
    pub sources: Vec<SourceMapping>,
    /// Hex `pack_hash`.
    pub pack_hash: String,
}

/// Contents of `pack.lock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackLock {
    pub pack_hash: String,
    /// Relative path to content hash (hex). TOML and YAML files hash their
    /// canonical CBOR form; every other file hashes its raw bytes.
    pub files: BTreeMap<String, String>,
}

fn read(dir: &Path, rel: &str) -> Result<Vec<u8>, PackError> {
    let p = dir.join(rel);
    fs::read(&p).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            PackError::MissingFile {
                path: rel.to_owned(),
            }
        } else {
            PackError::io(p, &e)
        }
    })
}

fn read_str(dir: &Path, rel: &str) -> Result<String, PackError> {
    String::from_utf8(read(dir, rel)?).map_err(|e| PackError::parse(rel, e))
}

fn parse_toml_value(rel: &str, text: &str) -> Result<toml::Value, PackError> {
    toml::from_str(text).map_err(|e| PackError::parse(rel, e))
}

fn parse_yaml_value(rel: &str, text: &str) -> Result<serde_yaml_ng::Value, PackError> {
    serde_yaml_ng::from_str(text).map_err(|e| PackError::parse(rel, e))
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn list_files(dir: &Path) -> Result<Vec<String>, PackError> {
    fn walk(root: &Path, cur: &Path, out: &mut Vec<String>) -> Result<(), PackError> {
        let rd = fs::read_dir(cur).map_err(|e| PackError::io(cur, &e))?;
        for entry in rd {
            let entry = entry.map_err(|e| PackError::io(cur, &e))?;
            let path = entry.path();
            if path.is_dir() {
                // Test fixtures are not part of the pack's content.
                if cur == root && entry.file_name() == "fixtures" {
                    continue;
                }
                walk(root, &path, out)?;
            } else {
                let rel = path
                    .strip_prefix(root)
                    .map_err(|e| PackError::parse(&path.display().to_string(), e))?;
                let rel: Vec<String> = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect();
                out.push(rel.join("/"));
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out)?;
    out.retain(|p| p != LOCK_FILE);
    out.sort();
    Ok(out)
}

fn file_hash(dir: &Path, rel: &str) -> Result<String, PackError> {
    let ext = Path::new(rel)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");
    let digest = match ext {
        "toml" => {
            let v = Value::from_toml(&parse_toml_value(rel, &read_str(dir, rel)?)?);
            blake3::hash(&v.canonical_cbor())
        }
        "yaml" | "yml" => {
            let y = parse_yaml_value(rel, &read_str(dir, rel)?)?;
            let v = Value::from_yaml(&y)
                .ok_or_else(|| PackError::parse(rel, "non-string key or integer out of range"))?;
            blake3::hash(&v.canonical_cbor())
        }
        _ => blake3::hash(&read(dir, rel)?),
    };
    Ok(digest.to_hex().to_string())
}

fn manifest_value(dir: &Path) -> Result<Value, PackError> {
    Ok(Value::from_toml(&parse_toml_value(
        MANIFEST_FILE,
        &read_str(dir, MANIFEST_FILE)?,
    )?))
}

fn derive_pack_hash(manifest: &Value, files: &BTreeMap<String, String>) -> String {
    let list = files
        .iter()
        .map(|(p, h)| Value::Array(vec![Value::Str(p.clone()), Value::Str(h.clone())]))
        .collect();
    let root = Value::Map(BTreeMap::from([
        ("manifest".to_owned(), manifest.clone()),
        ("files".to_owned(), Value::Array(list)),
    ]));
    hex(&blake3::derive_key(HASH_CONTEXT, &root.canonical_cbor()))
}

/// Hash every file of the pack directory (except `pack.lock`).
///
/// # Errors
/// I/O or parse failure on any file.
pub fn compute_lock(dir: &Path) -> Result<PackLock, PackError> {
    let manifest = manifest_value(dir)?;
    let mut files = BTreeMap::new();
    for rel in list_files(dir)? {
        let h = file_hash(dir, &rel)?;
        files.insert(rel, h);
    }
    Ok(PackLock {
        pack_hash: derive_pack_hash(&manifest, &files),
        files,
    })
}

/// Write `pack.lock`. Returns the `pack_hash`.
///
/// # Errors
/// I/O or parse failure.
pub fn write_lock(dir: &Path) -> Result<String, PackError> {
    use std::fmt::Write;
    let lock = compute_lock(dir)?;
    let mut text = format!(
        "# Generated by `setu pack lock`. Do not edit.\npack_hash = \"{}\"\n\n[files]\n",
        lock.pack_hash
    );
    for (p, h) in &lock.files {
        let _ = writeln!(text, "{p:?} = \"{h}\"");
    }
    let path = dir.join(LOCK_FILE);
    fs::write(&path, text).map_err(|e| PackError::io(path, &e))?;
    Ok(lock.pack_hash)
}

fn read_ids(dir: &Path) -> Result<IdsLock, PackError> {
    match read_str(dir, IDS_FILE) {
        Ok(t) => toml::from_str(&t).map_err(|e| PackError::parse(IDS_FILE, e)),
        Err(PackError::MissingFile { .. }) => Ok(IdsLock::default()),
        Err(e) => Err(e),
    }
}

fn files_with_ext(dir: &Path, sub: &str, ext: &[&str]) -> Result<Vec<String>, PackError> {
    let prefix = format!("{sub}/");
    Ok(list_files(dir)?
        .into_iter()
        .filter(|p| {
            p.strip_prefix(&prefix).is_some_and(|rest| {
                !rest.contains('/') && ext.iter().any(|e| rest.ends_with(&format!(".{e}")))
            })
        })
        .collect())
}

fn load_ontology_files(dir: &Path) -> Result<Vec<(String, ontology::OntologyFile)>, PackError> {
    let mut out = Vec::new();
    for rel in files_with_ext(dir, "ontology", &["yaml", "yml"])? {
        let y = parse_yaml_value(&rel, &read_str(dir, &rel)?)?;
        out.push((rel.clone(), ontology::parse_file(&rel, y)?));
    }
    Ok(out)
}

fn load_sources(dir: &Path) -> Result<Vec<SourceMapping>, PackError> {
    let mut out = Vec::new();
    for rel in files_with_ext(dir, "sources", &["toml"])? {
        out.push(toml::from_str(&read_str(dir, &rel)?).map_err(|e| PackError::parse(&rel, e))?);
    }
    Ok(out)
}

/// Append new class, predicate, rule and source ids to `ids.lock`. Existing
/// ids never change. Names are assigned in sorted order, from `max + 1`.
///
/// # Errors
/// Parse or I/O failure.
pub fn assign_ids(dir: &Path) -> Result<(), PackError> {
    let mut ids = read_ids(dir)?;
    let before = ids.clone();
    let mut classes = BTreeSet::new();
    let mut preds = BTreeSet::new();
    for (_, f) in load_ontology_files(dir)? {
        let (c, p) = f.names();
        classes.extend(c);
        preds.extend(p);
    }
    let mut rules = BTreeSet::new();
    let mut sources = BTreeSet::new();
    for s in load_sources(dir)? {
        sources.insert(s.source_id.clone());
        rules.extend(s.mapping.iter().map(|m| m.rule_id().to_owned()));
    }
    for (section, names) in [
        (&mut ids.classes, classes),
        (&mut ids.predicates, preds),
        (&mut ids.rules, rules),
        (&mut ids.sources, sources),
    ] {
        let mut next = section.values().max().map_or(1, |m| m + 1);
        for n in names {
            section.entry(n).or_insert_with(|| {
                next += 1;
                next - 1
            });
        }
    }
    if ids != before || !dir.join(IDS_FILE).exists() {
        let text = toml::to_string(&ids).map_err(|e| PackError::parse(IDS_FILE, e))?;
        let path = dir.join(IDS_FILE);
        fs::write(
            &path,
            format!("# Append-only. Ids are never reused.\n{text}"),
        )
        .map_err(|e| PackError::io(path, &e))?;
    }
    Ok(())
}

impl Pack {
    /// Load and fully validate a pack directory.
    ///
    /// # Errors
    /// The first [`PackError`] found.
    pub fn load(dir: &Path) -> Result<Pack, PackError> {
        let manifest_text = read_str(dir, MANIFEST_FILE)?;
        let manifest: Manifest =
            toml::from_str(&manifest_text).map_err(|e| PackError::parse(MANIFEST_FILE, e))?;
        if !SUPPORTED_PACK_FORMATS.contains(&manifest.pack_format) {
            return Err(PackError::UnsupportedPackFormat {
                found: manifest.pack_format,
                min: *SUPPORTED_PACK_FORMATS.start(),
                max: *SUPPORTED_PACK_FORMATS.end(),
            });
        }

        // Hashes first: a tampered or stale pack fails before semantics are read.
        let lock: PackLock = toml::from_str(&read_str(dir, LOCK_FILE)?)
            .map_err(|e| PackError::parse(LOCK_FILE, e))?;
        let actual = compute_lock(dir)?;
        for (path, expected) in &lock.files {
            match actual.files.get(path) {
                None => return Err(PackError::LockedFileMissing { path: path.clone() }),
                Some(got) if got != expected => {
                    return Err(PackError::FileHashMismatch {
                        path: path.clone(),
                        expected: expected.clone(),
                        actual: got.clone(),
                    });
                }
                Some(_) => {}
            }
        }
        if let Some(path) = actual.files.keys().find(|p| !lock.files.contains_key(*p)) {
            return Err(PackError::UnlockedFile { path: path.clone() });
        }
        if actual.pack_hash != lock.pack_hash {
            return Err(PackError::HashMismatch {
                expected: lock.pack_hash,
                actual: actual.pack_hash,
            });
        }

        let ids = read_ids(dir)?;
        ids.check_unique()?;
        let ontology = ontology::build(load_ontology_files(dir)?, &ids)?;

        let sources = load_sources(dir)?;
        let mut source_ids = BTreeSet::new();
        let mut rule_ids = BTreeSet::new();
        for s in &sources {
            if !source_ids.insert(s.source_id.clone()) {
                return Err(PackError::DuplicateName {
                    kind: "source",
                    name: s.source_id.clone(),
                });
            }
            if !ids.sources.contains_key(&s.source_id) {
                return Err(PackError::MissingId {
                    kind: "source",
                    name: s.source_id.clone(),
                });
            }
            for m in &s.mapping {
                let r = m.rule_id();
                if !rule_ids.insert(r.to_owned()) {
                    return Err(PackError::DuplicateName {
                        kind: "rule",
                        name: r.to_owned(),
                    });
                }
                if !ids.rules.contains_key(r) {
                    return Err(PackError::MissingId {
                        kind: "rule",
                        name: r.to_owned(),
                    });
                }
            }
        }
        for s in &sources {
            s.validate(&ontology, &manifest.iri_namespace, &source_ids)?;
        }
        Ok(Pack {
            dir: dir.to_path_buf(),
            manifest,
            ontology,
            ids,
            sources,
            pack_hash: lock.pack_hash,
        })
    }
}
