//! Setu build crate: turns canonical records into a signed segment.
//!
//! Resolves entity IRIs to stable 16-byte keys, interns them into a dense
//! sorted dictionary, produces domain-free rows and calls the segment
//! writer. No wall-clock time ever reaches segment bytes.

pub mod compile;
pub mod error;
pub mod keys;
pub mod nodes;

pub use compile::{CompileOptions, CompileReport, compile, entity_key};
pub use error::BuildError;
pub use nodes::{NodeStore, check_pack, open_segment, pack_refs};
