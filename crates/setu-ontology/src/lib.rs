//! Setu ontology crate: pack loader and a domain-free ontology IR.
//!
//! A pack is a directory of data files (H.2). This crate parses the manifest,
//! the ontology and the structured-source mappings into one IR, assigns stable
//! ids (B.9), computes the deterministic `pack_hash` (H.3) and validates it all.

pub mod error;
pub mod manifest;
pub mod mapping;
pub mod ontology;
pub mod pack;
pub mod value;

pub use error::PackError;
pub use manifest::Manifest;
pub use ontology::Ontology;
pub use pack::{Pack, assign_ids, compute_lock, write_lock};
