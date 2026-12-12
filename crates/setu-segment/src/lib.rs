//! Setu segment format v1.0, lean uncompressed subset (design resolutions,
//! Part C).
//!
//! Implemented: forward CSR with predicate runs, valid-time columns
//! (`edge.time`, `edge.timex`, `edge.closed`), per-row metadata, generation
//! codes, qualifiers, literal table, provenance, document table, the Merkle
//! tree (C.6), the deterministic CBOR manifest and Ed25519 signatures (C.2).
//!
//! Not implemented in this version: compression, reverse CSR, deltas,
//! tombstones, entitlement masks, inclusion proofs, compaction. A reader
//! rejects any segment that contains reverse files or a non-base kind.
//!
//! The crate opts out of `unsafe_code = deny` in exactly one function,
//! `reader::map_file`, for the read-only mmap call.

// The validator and builder are long linear checklists that mirror C.3/C.4
// item by item; splitting them would scatter the spec mapping. Short
// binding names follow the spec's notation (m, r, e for M, R, eid).
#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::similar_names
)]

pub mod error;
pub mod format;
pub mod manifest;
pub mod reader;
pub mod types;
pub mod writer;

pub use error::{BuildError, ErrorCode, SegmentError};
pub use manifest::{Manifest, PackRef, SidecarEntry, StageA};
pub use reader::{Meta, OpenOptions, Segment};
pub use types::{
    DocInfo, Dst, NodeKeys, NodeKind, NodeRef, Row, TypedValue, VecNodeKeys, dict_digest,
};
pub use writer::{BuildInputs, BuiltSegment, build};
