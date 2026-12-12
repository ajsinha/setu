//! Ingest errors.

use std::path::PathBuf;

/// Everything that can go wrong while ingesting.
#[derive(Debug, thiserror::Error)]
pub enum IngestError {
    /// I/O failure.
    #[error("i/o error on {path}: {message}")]
    Io {
        /// Path involved.
        path: PathBuf,
        /// Error text.
        message: String,
    },
    /// A raw blob does not hash to its name.
    #[error("raw store blob {0} is corrupt")]
    Corrupt(String),
    /// No blob with this hash.
    #[error("raw store has no blob {0}")]
    Missing(String),
    /// No input file for a source.
    #[error("no input file for source `{source_id}` (looked for `{want}` in {dir})")]
    NoInput {
        /// Source id.
        source_id: String,
        /// File stem wanted.
        want: String,
        /// Directory searched.
        dir: PathBuf,
    },
    /// Several input files match.
    #[error("several input files for source `{0}`")]
    AmbiguousInput(String),
    /// A date does not match its declared format.
    #[error("bad date `{value}` for format `{format}`")]
    BadDate {
        /// Offending text.
        value: String,
        /// Declared format.
        format: String,
    },
    /// The mapping asks for something this milestone does not do.
    #[error("unsupported: {0}")]
    Unsupported(String),
    /// The data does not fit the mapping.
    #[error("{what} (record at byte {pos})")]
    Record {
        /// Message.
        what: String,
        /// Byte offset of the record.
        pos: u64,
    },
    /// CSV syntax error.
    #[error("csv error: {0}")]
    Csv(String),
}

impl IngestError {
    pub(crate) fn io(path: &std::path::Path, e: &std::io::Error) -> Self {
        IngestError::Io {
            path: path.to_path_buf(),
            message: e.to_string(),
        }
    }
}
