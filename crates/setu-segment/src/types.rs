//! Domain-free input types: node references, typed values, rows (B.1, B.2,
//! C.5). Nodes and predicates are integers; no names appear here.

use crate::error::BuildError;
use setu_cert::hash::{derive_key, trunc16};

/// Kind of a [`NodeRef`] (top two bits).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NodeKind {
    /// `00`: entity.
    Entity = 0,
    /// `01`: candidate set.
    Cset = 1,
    /// `10`: literal (segment-local index into `lit.tab`).
    Literal = 2,
    /// `11`: reserved, never valid.
    Reserved = 3,
}

/// A 32-bit node reference: 2-bit kind, 30-bit dense index. Never exposed
/// outside the server (B.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeRef(pub u32);

/// Largest index a [`NodeRef`] can carry.
pub const MAX_NODE_INDEX: u32 = (1 << 30) - 1;

impl NodeRef {
    /// Entity `index`.
    ///
    /// # Panics
    /// If `index > MAX_NODE_INDEX`.
    #[must_use]
    pub fn entity(index: u32) -> Self {
        assert!(index <= MAX_NODE_INDEX, "node index out of range");
        NodeRef(index)
    }

    /// Candidate set `index`.
    ///
    /// # Panics
    /// If `index > MAX_NODE_INDEX`.
    #[must_use]
    pub fn cset(index: u32) -> Self {
        assert!(index <= MAX_NODE_INDEX, "node index out of range");
        NodeRef((1 << 30) | index)
    }

    pub(crate) fn literal(index: u32) -> Self {
        NodeRef((2 << 30) | index)
    }

    /// The kind bits.
    #[must_use]
    pub fn kind(self) -> NodeKind {
        match self.0 >> 30 {
            0 => NodeKind::Entity,
            1 => NodeKind::Cset,
            2 => NodeKind::Literal,
            _ => NodeKind::Reserved,
        }
    }

    /// The low 30 bits.
    #[must_use]
    pub fn index(self) -> u32 {
        self.0 & MAX_NODE_INDEX
    }
}

/// A typed value (C.5). No floating point.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TypedValue {
    /// Tag 1.
    Integer(i64),
    /// Tag 2: `mantissa × 10^−scale`, with a unit code.
    Decimal {
        /// Mantissa.
        mantissa: i64,
        /// Decimal scale.
        scale: i8,
        /// Unit code from the ontology.
        unit: u16,
    },
    /// Tag 3: days since 1970-01-01.
    Date(i32),
    /// Tag 4: UTF-8 text. The caller supplies NFC; this crate does not
    /// normalise.
    String(String),
    /// Tag 5: an `EntityKey`.
    EntityRef([u8; 16]),
    /// Tag 6: an ontology enumeration code.
    Enumeration(u16),
}

impl TypedValue {
    /// Appends the encoding: tag byte then body.
    ///
    /// # Panics
    /// If a string exceeds `u32::MAX` bytes; [`Row::check`] rejects that first.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            TypedValue::Integer(v) => {
                out.push(1);
                out.extend_from_slice(&v.to_le_bytes());
            }
            TypedValue::Decimal {
                mantissa,
                scale,
                unit,
            } => {
                out.push(2);
                out.extend_from_slice(&mantissa.to_le_bytes());
                out.extend_from_slice(&scale.to_le_bytes());
                out.extend_from_slice(&unit.to_le_bytes());
            }
            TypedValue::Date(d) => {
                out.push(3);
                out.extend_from_slice(&d.to_le_bytes());
            }
            TypedValue::String(s) => {
                out.push(4);
                let len = u32::try_from(s.len()).expect("string length checked");
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(s.as_bytes());
            }
            TypedValue::EntityRef(k) => {
                out.push(5);
                out.extend_from_slice(k);
            }
            TypedValue::Enumeration(c) => {
                out.push(6);
                out.extend_from_slice(&c.to_le_bytes());
            }
        }
    }

    /// The encoding.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        self.encode_into(&mut v);
        v
    }

    /// Decodes one value from the front of `b`; returns it and its length.
    #[must_use]
    pub fn decode(b: &[u8]) -> Option<(TypedValue, usize)> {
        let (&tag, body) = b.split_first()?;
        let arr = |n: usize| body.get(..n);
        Some(match tag {
            1 => (
                TypedValue::Integer(i64::from_le_bytes(arr(8)?.try_into().ok()?)),
                9,
            ),
            2 => {
                let s = arr(11)?;
                (
                    TypedValue::Decimal {
                        mantissa: i64::from_le_bytes(s[..8].try_into().ok()?),
                        scale: i8::from_le_bytes([s[8]]),
                        unit: u16::from_le_bytes([s[9], s[10]]),
                    },
                    12,
                )
            }
            3 => (
                TypedValue::Date(i32::from_le_bytes(arr(4)?.try_into().ok()?)),
                5,
            ),
            4 => {
                let len = usize::try_from(u32::from_le_bytes(arr(4)?.try_into().ok()?)).ok()?;
                let end = len.checked_add(4)?;
                let s = std::str::from_utf8(body.get(4..end)?).ok()?;
                (TypedValue::String(s.to_owned()), end + 1)
            }
            5 => (TypedValue::EntityRef(arr(16)?.try_into().ok()?), 17),
            6 => (
                TypedValue::Enumeration(u16::from_le_bytes(arr(2)?.try_into().ok()?)),
                3,
            ),
            _ => return None,
        })
    }

    /// Literal digest: first 16 bytes of derive-key(`setu.v1.lit`, encoding).
    #[must_use]
    pub fn literal_digest(&self) -> [u8; 16] {
        literal_digest(&self.encode())
    }
}

pub(crate) fn literal_digest(encoded: &[u8]) -> [u8; 16] {
    trunc16(&derive_key("setu.v1.lit", &[encoded]))
}

/// Encodes a qualifier record: count u16, then (id u16, value) pairs.
pub(crate) fn encode_qual(qual: &[(u16, TypedValue)]) -> Vec<u8> {
    let mut out = Vec::new();
    let n = u16::try_from(qual.len()).expect("qualifier count checked");
    out.extend_from_slice(&n.to_le_bytes());
    for (id, v) in qual {
        out.extend_from_slice(&id.to_le_bytes());
        v.encode_into(&mut out);
    }
    out
}

/// Decodes a whole qualifier record; `None` unless it is non-empty, sorted
/// strictly by id and spans exactly `b`.
pub(crate) fn decode_qual(b: &[u8]) -> Option<Vec<(u16, TypedValue)>> {
    let n = u16::from_le_bytes(b.get(..2)?.try_into().ok()?);
    if n == 0 {
        return None;
    }
    let mut pos = 2usize;
    let mut out = Vec::with_capacity(usize::from(n));
    for _ in 0..n {
        let id = u16::from_le_bytes(b.get(pos..pos + 2)?.try_into().ok()?);
        let (v, len) = TypedValue::decode(b.get(pos + 2..)?)?;
        if out.last().is_some_and(|(prev, _)| *prev >= id) {
            return None;
        }
        out.push((id, v));
        pos += 2 + len;
    }
    (pos == b.len()).then_some(out)
}

/// `qual_digest`: 16 zero bytes when there are no qualifiers (C.5).
pub(crate) fn qual_digest(record: Option<&[u8]>) -> [u8; 16] {
    match record {
        None => [0u8; 16],
        Some(r) => trunc16(&derive_key("setu.v1.qual", &[r])),
    }
}

/// Destination of a row.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Dst {
    /// An entity or candidate set.
    Node(NodeRef),
    /// A literal value; the segment interns it into `lit.tab`.
    Literal(TypedValue),
}

/// `method` values (B.2).
pub const METHOD_MAX: u8 = 3;
/// `flags` bit 2: the row has qualifiers.
pub const FLAG_HAS_QUAL: u8 = 1 << 2;
/// Bits of `flags` that may be set.
pub const FLAGS_DEFINED: u8 = 0b111;

/// One support record (B.2). Domain-free: `src`, `pred` and node `dst` are
/// ontology integers.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Row {
    /// Entity or candidate set.
    pub src: NodeRef,
    /// Predicate id.
    pub pred: u16,
    /// Destination.
    pub dst: Dst,
    /// Valid from, days since 1970-01-01, inclusive.
    pub vf: i32,
    /// Valid to, exclusive. `i32::MAX` = open-ended.
    pub vt: i32,
    /// Assertion bits.
    pub assert: u8,
    /// 0 structured, 1 hard, 2 table, 3 soft.
    pub method: u8,
    /// bit0 inferred valid time, bit1 via coreference, bit2 has qualifiers.
    pub flags: u8,
    /// Qualifiers sorted strictly by id. Non-empty iff `flags` bit 2.
    pub qual: Vec<(u16, TypedValue)>,
    /// Interned ACL class.
    pub acl_class: u16,
    /// Generation that introduced the row (≥ 1).
    pub born_gen: u32,
    /// Supporting document.
    pub doc_hash: [u8; 32],
    /// Span start in the normalised text.
    pub span_start: u32,
    /// Span length.
    pub span_len: u16,
    /// Producing rule.
    pub rule_id: u32,
}

impl Row {
    /// Checks the row against B.2 and C.5 on its own (dictionary checks are
    /// done by the builder).
    ///
    /// # Errors
    /// [`BuildError::Row`] naming the first violation.
    pub fn check(&self, index: usize) -> Result<(), BuildError> {
        let err = |what| Err(BuildError::Row { index, what });
        if !matches!(self.src.kind(), NodeKind::Entity | NodeKind::Cset) {
            return err("src must be an entity or candidate set");
        }
        if let Dst::Node(d) = &self.dst
            && !matches!(d.kind(), NodeKind::Entity | NodeKind::Cset)
        {
            return err("node dst must be an entity or candidate set");
        }
        if self.vf >= self.vt {
            return err("vf must be < vt");
        }
        if self.method > METHOD_MAX {
            return err("unknown method");
        }
        if self.flags & !FLAGS_DEFINED != 0 {
            return err("reserved flag bits set");
        }
        if (self.flags & FLAG_HAS_QUAL != 0) == self.qual.is_empty() {
            return err("flags bit 2 must equal 'has qualifiers'");
        }
        if u16::try_from(self.qual.len()).is_err() {
            return err("too many qualifiers");
        }
        if self.qual.windows(2).any(|w| w[0].0 >= w[1].0) {
            return err("qualifiers not strictly ascending by id");
        }
        if self.born_gen == 0 {
            return err("born_gen must be >= 1");
        }
        let long =
            |v: &TypedValue| matches!(v, TypedValue::String(s) if u32::try_from(s.len()).is_err());
        if self.qual.iter().any(|(_, v)| long(v)) || matches!(&self.dst, Dst::Literal(v) if long(v))
        {
            return err("string too long");
        }
        Ok(())
    }
}

/// Document metadata for `docs.tab` (C.3).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DocInfo {
    /// Document hash.
    pub doc_hash: [u8; 32],
    /// Source id.
    pub source_id: u32,
    /// ACL class of the document.
    pub acl_class: u16,
    /// Publication day.
    pub pub_day: i32,
    /// URI digest.
    pub uri_digest: [u8; 16],
    /// Similarity sketch.
    pub sketch: [u8; 32],
}

/// Read access to the node dictionary (B.4): index → `EntityKey` or
/// `CsetKey`. Indices are dense from 0.
pub trait NodeKeys {
    /// Number of entities.
    fn entity_count(&self) -> u32;
    /// Number of candidate sets.
    fn cset_count(&self) -> u32;
    /// Key of entity `i`.
    fn entity_key(&self, i: u32) -> Option<[u8; 16]>;
    /// Key of candidate set `i`.
    fn cset_key(&self, i: u32) -> Option<[u8; 16]>;
}

/// A [`NodeKeys`] backed by vectors.
#[derive(Clone, Debug, Default)]
pub struct VecNodeKeys {
    /// Entity keys by index.
    pub entities: Vec<[u8; 16]>,
    /// Candidate-set keys by index.
    pub csets: Vec<[u8; 16]>,
}

impl NodeKeys for VecNodeKeys {
    fn entity_count(&self) -> u32 {
        u32::try_from(self.entities.len()).unwrap_or(u32::MAX)
    }
    fn cset_count(&self) -> u32 {
        u32::try_from(self.csets.len()).unwrap_or(u32::MAX)
    }
    fn entity_key(&self, i: u32) -> Option<[u8; 16]> {
        self.entities.get(usize::try_from(i).ok()?).copied()
    }
    fn cset_key(&self, i: u32) -> Option<[u8; 16]> {
        self.csets.get(usize::try_from(i).ok()?).copied()
    }
}

/// Digest of a dictionary prefix: derive-key(`setu.v1.dict`, entity count
/// u32 ‖ cset count u32 ‖ entity keys ‖ cset keys). `None` if the dictionary
/// is shorter than the prefix.
pub fn dict_digest(dict: &dyn NodeKeys, entities: u32, csets: u32) -> Option<[u8; 32]> {
    let mut h = setu_cert::hash::DeriveHasher::new("setu.v1.dict");
    h.update(&entities.to_le_bytes());
    h.update(&csets.to_le_bytes());
    for i in 0..entities {
        h.update(&dict.entity_key(i)?);
    }
    for i in 0..csets {
        h.update(&dict.cset_key(i)?);
    }
    Some(h.finish())
}

/// The 16-byte key of a node, or `None` if outside the dictionary.
pub(crate) fn node_key(dict: &dyn NodeKeys, n: NodeRef) -> Option<[u8; 16]> {
    match n.kind() {
        NodeKind::Entity => dict.entity_key(n.index()),
        NodeKind::Cset => dict.cset_key(n.index()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_value_round_trip() {
        let vals = [
            TypedValue::Integer(-3),
            TypedValue::Decimal {
                mantissa: 12345,
                scale: -2,
                unit: 7,
            },
            TypedValue::Date(19_000),
            TypedValue::String("héllo".into()),
            TypedValue::EntityRef([9; 16]),
            TypedValue::Enumeration(4),
        ];
        for v in vals {
            let e = v.encode();
            assert_eq!(TypedValue::decode(&e), Some((v.clone(), e.len())));
            assert_eq!(TypedValue::decode(&e[..e.len() - 1]), None);
        }
        assert_eq!(TypedValue::decode(&[7]), None);
        assert_eq!(TypedValue::decode(&[4, 1, 0, 0, 0, 0xff]), None);
    }

    #[test]
    fn noderef_bits() {
        assert_eq!(NodeRef::cset(5).kind(), NodeKind::Cset);
        assert_eq!(NodeRef::cset(5).index(), 5);
        assert_eq!(NodeRef(u32::MAX).kind(), NodeKind::Reserved);
    }
}
