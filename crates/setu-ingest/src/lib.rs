//! Setu ingest crate: a content-addressed raw store, a local-file front-end
//! and the executor for declarative structured-source mappings (H.4).
//!
//! Nothing here fetches over the network and nothing knows a domain: every
//! column name, template and predicate name comes from the pack mappings.

#![allow(clippy::too_many_lines, clippy::many_single_char_names)]

pub mod date;
pub mod error;
pub mod exec;
pub mod store;

pub use error::IngestError;
pub use exec::{EdgeRecord, EntityRecord, Object, Records, execute};
pub use store::{RawRef, RawStore, find_source_file};
