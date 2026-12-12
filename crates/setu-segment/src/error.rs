//! Errors. Reader failures map to the B.11 catalogue code `SEGMENT_INVALID`
//! (C.8); the variant says why, for logs and tests.

use setu_cert::SigError;
use std::io;
use thiserror::Error;

/// Error codes from the B.11 catalogue that this crate can produce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    /// `SEGMENT_INVALID`.
    SegmentInvalid,
}

impl ErrorCode {
    /// The catalogue spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorCode::SegmentInvalid => "SEGMENT_INVALID",
        }
    }
}

/// Why opening a segment failed. Every variant has code `SEGMENT_INVALID`.
#[derive(Debug, Error)]
pub enum SegmentError {
    /// I/O failure reading a file.
    #[error("{file}: io error {kind:?}")]
    Io {
        /// File name.
        file: String,
        /// Underlying error kind.
        kind: io::ErrorKind,
    },
    /// Directory name is not 64 lowercase hex characters.
    #[error("segment directory name is not a segment id")]
    BadDirName,
    /// Recomputed `segment_id` differs from the directory name.
    #[error("segment id does not match directory name")]
    SegmentIdMismatch,
    /// Signature file malformed or no trusted signature.
    #[error("signature: {0}")]
    Signature(#[from] SigError),
    /// Manifest malformed or inconsistent.
    #[error("manifest: {0}")]
    Manifest(&'static str),
    /// Major format version not supported.
    #[error("unsupported format version {0:#06x}")]
    UnsupportedVersion(u16),
    /// A required file is absent.
    #[error("missing file {0}")]
    MissingFile(String),
    /// A file is present that the manifest does not list, or a listed file
    /// is not allowed in this segment.
    #[error("unexpected file {0}")]
    UnexpectedFile(String),
    /// Unknown file kind without the optional bit.
    #[error("unknown required file kind {0:#06x}")]
    UnknownKind(u16),
    /// File shorter than its header or than the manifest says.
    #[error("{file}: truncated or wrong length")]
    Length {
        /// File name.
        file: String,
    },
    /// Header field wrong.
    #[error("{file}: header: {what}")]
    Header {
        /// File name.
        file: String,
        /// Which check failed.
        what: &'static str,
    },
    /// CRC-64 of the payload differs from the header.
    #[error("{file}: CRC-64 mismatch")]
    Crc {
        /// File name.
        file: String,
    },
    /// BLAKE3 of the payload differs from the header or manifest.
    #[error("{file}: payload hash mismatch")]
    PayloadHash {
        /// File name.
        file: String,
    },
    /// A structural invariant of C.4 failed.
    #[error("{file}: invariant violated: {what}")]
    Invariant {
        /// File name.
        file: &'static str,
        /// Which invariant.
        what: &'static str,
    },
    /// The supplied node dictionary does not match the manifest.
    #[error("dictionary: {0}")]
    Dictionary(&'static str),
    /// The supplied blind key does not match `blind_key_id`.
    #[error("blind key does not match manifest")]
    BlindKey,
    /// Recomputed Merkle tree differs.
    #[error("merkle tree mismatch")]
    Merkle,
}

impl SegmentError {
    /// The B.11 catalogue code.
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        ErrorCode::SegmentInvalid
    }
}

/// Why a build was refused. Builds fail closed: nothing is written.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum BuildError {
    /// No rows.
    #[error("no rows")]
    Empty,
    /// A row violates B.2.
    #[error("row {index}: {what}")]
    Row {
        /// Input index.
        index: usize,
        /// What is wrong.
        what: &'static str,
    },
    /// Two rows are equal on every sort field but differ elsewhere
    /// (`flags`, `born_gen` or qualifier values).
    #[error("rows {a} and {b} share all sort fields but differ")]
    ConflictingDuplicate {
        /// Input index.
        a: usize,
        /// Input index.
        b: usize,
    },
    /// Document table problem.
    #[error("documents: {0}")]
    Doc(&'static str),
    /// A size limit of format v1.0 is exceeded.
    #[error("limit exceeded: {0}")]
    Limit(&'static str),
    /// No signing key given.
    #[error("no signing key")]
    NoSigner,
    /// A non-row build input is malformed.
    #[error("build inputs: {0}")]
    Input(&'static str),
}
