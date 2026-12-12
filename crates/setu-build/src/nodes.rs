//! The node store: the dictionary and display names that live beside a
//! segment, not inside it (B.4 places them outside the segment).
//!
//! Both files sit in the directory that contains the segment directory and
//! are bound to the segment by length and BLAKE3 in the signed manifest's
//! `sidecars` list. [`open_segment`] refuses any mismatch.
//!
//! - `dict.bin`: entity keys, 16 bytes each, strictly ascending; the entity
//!   index is the position.
//! - `names.tsv`: `key_hex <TAB> iri <TAB> name <TAB> classes` per entity;
//!   every key must equal the entity key of its IRI.
//!
//! No trust anchor is ever written here: the caller supplies trusted keys.

use std::path::Path;

use setu_cert::VerifyingKey;
use setu_cert::hash::{blake3, hex, parse_hex32};
use setu_ontology::Pack;
use setu_segment::{
    Manifest, NodeKeys, NodeRef, OpenOptions, PackRef, Segment, SidecarEntry, VecNodeKeys,
};

use crate::compile::{BLIND_KEY, entity_key};
use crate::error::BuildError;

/// File names of the sidecars.
pub const DICT_FILE: &str = "dict.bin";
/// Names file.
pub const NAMES_FILE: &str = "names.tsv";

/// One entity's display data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeInfo {
    /// Entity key.
    pub key: [u8; 16],
    /// Source IRI.
    pub iri: String,
    /// Name, possibly empty.
    pub name: String,
    /// Class names, sorted.
    pub classes: Vec<String>,
}

/// Dictionary and names.
#[derive(Clone, Debug, Default)]
pub struct NodeStore {
    /// The dense key dictionary.
    pub dict: VecNodeKeys,
    /// Per-entity info, parallel to `dict.entities`.
    pub info: Vec<NodeInfo>,
}

fn parse_key16(h: &str) -> Option<[u8; 16]> {
    if h.len() != 32 || !h.is_ascii() {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn clean(s: &str) -> String {
    s.replace(['\t', '\n', '\r'], " ")
}

impl NodeStore {
    /// Serialised `dict.bin`.
    #[must_use]
    pub fn dict_bytes(&self) -> Vec<u8> {
        self.dict.entities.concat()
    }

    /// Serialised `names.tsv`.
    #[must_use]
    pub fn names_text(&self) -> String {
        use std::fmt::Write;
        let mut s = String::new();
        for n in &self.info {
            let _ = writeln!(
                s,
                "{}	{}	{}	{}",
                hex(&n.key),
                clean(&n.iri),
                clean(&n.name),
                n.classes.join(",")
            );
        }
        s
    }

    /// The manifest `sidecars` entries for this store's two files.
    #[must_use]
    pub fn sidecar_entries(&self) -> Vec<SidecarEntry> {
        let entry = |name: &str, b: &[u8]| SidecarEntry {
            name: name.to_owned(),
            len: b.len() as u64,
            hash: blake3(b),
        };
        vec![
            entry(DICT_FILE, &self.dict_bytes()),
            entry(NAMES_FILE, self.names_text().as_bytes()),
        ]
    }

    /// Reads the sidecars from `dir` without checking them against any
    /// manifest. Use [`open_segment`] to read them for a segment.
    ///
    /// # Errors
    /// I/O failure or malformed content.
    pub fn read(dir: &Path) -> Result<Self, BuildError> {
        let (d, n) = read_files(dir)?;
        Self::parse(&d, &n)
    }

    /// Parses `dict.bin` and `names.tsv` bytes. Every names line must carry
    /// the key of the matching dictionary entry, and that key must be the
    /// entity key of the line's IRI.
    ///
    /// # Errors
    /// Malformed content.
    pub fn parse(dict: &[u8], names: &[u8]) -> Result<Self, BuildError> {
        let bad = |w: &str| BuildError::Other(w.to_owned());
        if !dict.len().is_multiple_of(16) {
            return Err(bad("dict.bin: length not a multiple of 16"));
        }
        let entities: Vec<[u8; 16]> = dict.as_chunks::<16>().0.to_vec();
        if entities.windows(2).any(|w| w[0] >= w[1]) {
            return Err(bad("dict.bin: keys not strictly ascending"));
        }
        let text = std::str::from_utf8(names).map_err(|_| bad("names.tsv: not UTF-8"))?;
        let mut info = Vec::new();
        for line in text.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            let key = f.first().and_then(|k| parse_key16(k));
            let (Some(key), 4) = (key, f.len()) else {
                return Err(bad("names.tsv: malformed line"));
            };
            if entity_key(f[1]) != key {
                return Err(bad("names.tsv: key does not match IRI"));
            }
            info.push(NodeInfo {
                key,
                iri: f[1].to_owned(),
                name: f[2].to_owned(),
                classes: f[3]
                    .split(',')
                    .filter(|c| !c.is_empty())
                    .map(str::to_owned)
                    .collect(),
            });
        }
        if info.len() != entities.len() || info.iter().zip(&entities).any(|(i, k)| i.key != *k) {
            return Err(bad("names.tsv does not match dict.bin"));
        }
        Ok(NodeStore {
            dict: VecNodeKeys {
                entities,
                csets: vec![],
            },
            info,
        })
    }

    /// Entity index of a key.
    #[must_use]
    pub fn index_of(&self, key: &[u8; 16]) -> Option<u32> {
        self.dict
            .entities
            .binary_search(key)
            .ok()
            .and_then(|i| u32::try_from(i).ok())
    }

    /// Info of an entity node.
    #[must_use]
    pub fn info_of(&self, n: NodeRef) -> Option<&NodeInfo> {
        self.info.get(n.index() as usize)
    }

    /// Resolves user text to an entity: 32 hex digits (a key), an IRI
    /// starting with `namespace`, or an exact name from `names.tsv`.
    ///
    /// # Errors
    /// Unknown or ambiguous input.
    pub fn resolve(&self, text: &str, namespace: &str) -> Result<NodeRef, BuildError> {
        let text = text.trim();
        let key = if let Some(k) = parse_key16(text) {
            k
        } else if text.starts_with(namespace) {
            entity_key(text)
        } else {
            let hits: Vec<&NodeInfo> = self.info.iter().filter(|n| n.name == text).collect();
            match hits.as_slice() {
                [one] => one.key,
                [] => return Err(BuildError::Other(format!("no entity named `{text}`"))),
                many => {
                    let iris: Vec<&str> = many.iter().map(|n| n.iri.as_str()).collect();
                    return Err(BuildError::Other(format!(
                        "name `{text}` is ambiguous: {}",
                        iris.join(", ")
                    )));
                }
            }
        };
        self.index_of(&key).map(NodeRef::entity).ok_or_else(|| {
            BuildError::Other(format!(
                "entity {} is not in the segment dictionary",
                hex(&key)
            ))
        })
    }
}

fn read_files(dir: &Path) -> Result<(Vec<u8>, Vec<u8>), BuildError> {
    let rd = |name: &str| {
        let p = dir.join(name);
        std::fs::read(&p).map_err(|e| BuildError::io(&p, &e))
    };
    Ok((rd(DICT_FILE)?, rd(NAMES_FILE)?))
}

/// Checks that the bytes read are exactly the sidecars the signed manifest
/// lists: same names, lengths and BLAKE3, nothing missing, nothing extra.
fn check_sidecars(m: &Manifest, dict: &[u8], names: &[u8]) -> Result<(), BuildError> {
    let got = [(DICT_FILE, dict), (NAMES_FILE, names)];
    if m.sidecars.len() != got.len() {
        return Err(BuildError::Other(
            "segment manifest does not list exactly the node sidecars".to_owned(),
        ));
    }
    for (name, bytes) in got {
        let ok = m
            .sidecars
            .iter()
            .find(|e| e.name == name)
            .is_some_and(|e| e.len == bytes.len() as u64 && e.hash == blake3(bytes));
        if !ok {
            return Err(BuildError::Other(format!(
                "{name} does not match the signed segment manifest"
            )));
        }
    }
    Ok(())
}

fn hash_of(s: &str) -> Result<[u8; 32], BuildError> {
    parse_hex32(s).ok_or_else(|| BuildError::Other(format!("pack_hash `{s}` is not 64 hex digits")))
}

/// The manifest `packs` entries for `pack` and its declared dependencies,
/// sorted and unique.
///
/// # Errors
/// A `pack_hash` that is not 64 hex digits.
pub fn pack_refs(pack: &Pack) -> Result<Vec<PackRef>, BuildError> {
    let mut v = vec![PackRef {
        name: pack.manifest.name.clone(),
        version: pack.manifest.version.clone(),
        pack_hash: hash_of(&pack.pack_hash)?,
    }];
    for d in &pack.manifest.depends {
        v.push(PackRef {
            name: d.name.clone(),
            version: d.version.clone(),
            pack_hash: hash_of(&d.pack_hash)?,
        });
    }
    v.sort();
    v.dedup();
    Ok(v)
}

/// Fails unless `pack` (name, version and `pack_hash`) is one of the packs
/// the segment was built from (H.3). Ids in the segment mean nothing under
/// any other pack.
///
/// # Errors
/// The pack is not recorded in the manifest.
pub fn check_pack(m: &Manifest, pack: &Pack) -> Result<(), BuildError> {
    let me = PackRef {
        name: pack.manifest.name.clone(),
        version: pack.manifest.version.clone(),
        pack_hash: hash_of(&pack.pack_hash)?,
    };
    if m.packs.contains(&me) {
        return Ok(());
    }
    Err(BuildError::Other(format!(
        "pack {} {} (pack_hash {}) is not the pack this segment was built from",
        pack.manifest.name, pack.manifest.version, pack.pack_hash
    )))
}

/// Opens and fully validates the segment directory `seg_dir`, reading the
/// node store from its parent directory and checking it against the signed
/// manifest. With `pack`, also fails unless the pack is the one the
/// segment was built from.
///
/// # Errors
/// Any read or validation failure.
pub fn open_segment(
    seg_dir: &Path,
    trusted: &[VerifyingKey],
    pack: Option<&Pack>,
) -> Result<(Segment, NodeStore), BuildError> {
    let seg_dir = seg_dir
        .canonicalize()
        .map_err(|e| BuildError::io(seg_dir, &e))?;
    let parent = seg_dir
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| BuildError::Other("segment directory has no parent".to_owned()))?;
    // The same bytes are parsed, used to open and hash-checked.
    let (dict, names) = read_files(&parent)?;
    let store = NodeStore::parse(&dict, &names)?;
    let opts = OpenOptions {
        trusted_keys: trusted,
        dict: &store.dict as &dyn NodeKeys,
        blind_key: &BLIND_KEY,
    };
    let seg = Segment::open(&seg_dir, &opts)?;
    check_sidecars(seg.manifest(), &dict, &names)?;
    if let Some(p) = pack {
        check_pack(seg.manifest(), p)?;
    }
    Ok((seg, store))
}
