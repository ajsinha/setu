//! The node store: the dictionary and display names that live beside a
//! segment, not inside it.
//!
//! The segment (lean v1.0) carries entity keys only through the dictionary
//! prefix digest, and no names at all. Opening a segment needs the
//! dictionary, so it is written next to the segment directory:
//!
//! - `dict.bin`: entity keys, 16 bytes each, strictly ascending; the entity
//!   index is the position.
//! - `names.tsv`: `key_hex <TAB> iri <TAB> name <TAB> classes` per entity.
//! - `trusted.pub`: the dev public key that signed the segment.

use std::path::Path;

use setu_cert::VerifyingKey;
use setu_cert::hash::hex;
use setu_segment::{NodeKeys, NodeRef, OpenOptions, Segment, VecNodeKeys};

use crate::compile::{BLIND_KEY, entity_key};
use crate::error::BuildError;

/// File names of the sidecars.
pub const DICT_FILE: &str = "dict.bin";
/// Names file.
pub const NAMES_FILE: &str = "names.tsv";
/// Trusted public key file.
pub const TRUSTED_FILE: &str = "trusted.pub";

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

    /// Reads the sidecars from `dir`.
    ///
    /// # Errors
    /// I/O failure or malformed content.
    pub fn read(dir: &Path) -> Result<Self, BuildError> {
        let p = dir.join(DICT_FILE);
        let bytes = std::fs::read(&p).map_err(|e| BuildError::io(&p, &e))?;
        if bytes.len() % 16 != 0 {
            return Err(BuildError::Other(format!(
                "{}: length not a multiple of 16",
                p.display()
            )));
        }
        let mut entities: Vec<[u8; 16]> = Vec::new();
        for c in bytes.chunks(16) {
            entities.push(
                <[u8; 16]>::try_from(c)
                    .map_err(|_| BuildError::Other("bad dictionary".to_owned()))?,
            );
        }
        if entities.windows(2).any(|w| w[0] >= w[1]) {
            return Err(BuildError::Other(format!(
                "{}: keys not strictly ascending",
                p.display()
            )));
        }
        let p = dir.join(NAMES_FILE);
        let text = std::fs::read_to_string(&p).map_err(|e| BuildError::io(&p, &e))?;
        let mut info = Vec::new();
        for line in text.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            let key = f.first().and_then(|k| parse_key16(k));
            let (Some(key), 4) = (key, f.len()) else {
                return Err(BuildError::Other(format!(
                    "{}: malformed line",
                    p.display()
                )));
            };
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
            return Err(BuildError::Other(
                "names.tsv does not match dict.bin".to_owned(),
            ));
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

/// Opens and fully validates the segment directory `seg_dir`, reading the
/// node store from its parent directory.
///
/// # Errors
/// Any read or validation failure.
pub fn open_segment(
    seg_dir: &Path,
    trusted: &[VerifyingKey],
) -> Result<(Segment, NodeStore), BuildError> {
    let seg_dir = seg_dir
        .canonicalize()
        .map_err(|e| BuildError::io(seg_dir, &e))?;
    let parent = seg_dir
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| BuildError::Other("segment directory has no parent".to_owned()))?;
    let store = NodeStore::read(&parent)?;
    let opts = OpenOptions {
        trusted_keys: trusted,
        dict: &store.dict as &dyn NodeKeys,
        blind_key: &BLIND_KEY,
    };
    let seg = Segment::open(&seg_dir, &opts)?;
    Ok((seg, store))
}
