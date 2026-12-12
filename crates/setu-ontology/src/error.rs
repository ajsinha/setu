//! Typed errors for pack loading and validation.

use std::path::PathBuf;

/// Every way loading or validating a pack can fail.
#[derive(Debug, thiserror::Error)]
pub enum PackError {
    #[error("{path}: i/o error: {message}")]
    Io { path: PathBuf, message: String },
    #[error("{path}: required file is missing")]
    MissingFile { path: String },
    #[error("{path}: parse error: {message}")]
    Parse { path: String, message: String },
    #[error("unsupported pack_format {found}; this core supports {min}..={max}")]
    UnsupportedPackFormat { found: i64, min: i64, max: i64 },
    #[error("{referrer}: unknown {kind} `{name}`")]
    UnknownReference {
        kind: &'static str,
        name: String,
        referrer: String,
    },
    #[error("duplicate {kind} name `{name}`")]
    DuplicateName { kind: &'static str, name: String },
    #[error("duplicate {kind} id {id}: `{first}` and `{second}`")]
    DuplicateId {
        kind: &'static str,
        id: u32,
        first: String,
        second: String,
    },
    #[error("{kind} `{name}` has no id in ids.lock")]
    MissingId { kind: &'static str, name: String },
    #[error("{kind} `{name}` is in ids.lock but gone from the pack and not deprecated")]
    RemovedWithoutDeprecation { kind: &'static str, name: String },
    #[error("is_a cycle among classes: {}", .chain.join(" -> "))]
    Cycle { chain: Vec<String> },
    #[error("predicate `{predicate}` needs a render template and at least one claim template")]
    MissingTemplate { predicate: String },
    #[error("pack_hash mismatch: pack.lock says {expected}, files hash to {actual}")]
    HashMismatch { expected: String, actual: String },
    #[error("{path}: content hash differs from pack.lock (expected {expected}, got {actual})")]
    FileHashMismatch {
        path: String,
        expected: String,
        actual: String,
    },
    #[error("{path}: listed in pack.lock but missing on disk")]
    LockedFileMissing { path: String },
    #[error("{path}: present on disk but not listed in pack.lock")]
    UnlockedFile { path: String },
    #[error("{referrer}: IRI template `{template}` is outside namespace `{namespace}`")]
    IriOutsideNamespace {
        referrer: String,
        template: String,
        namespace: String,
    },
    #[error("{referrer}: bad template `{template}`: {message}")]
    TemplateSyntax {
        referrer: String,
        template: String,
        message: String,
    },
    #[error("{referrer}: predicate `{predicate}` has no valid time but the mapping sets {field}")]
    ValidTimeMismatch {
        referrer: String,
        predicate: String,
        field: String,
    },
}

impl PackError {
    pub(crate) fn io(path: impl Into<PathBuf>, e: &std::io::Error) -> Self {
        PackError::Io {
            path: path.into(),
            message: e.to_string(),
        }
    }
    pub(crate) fn parse(path: &str, e: impl std::fmt::Display) -> Self {
        PackError::Parse {
            path: path.to_owned(),
            message: e.to_string(),
        }
    }
}
