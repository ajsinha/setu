//! Build errors.

/// Everything that can go wrong while compiling or opening a segment.
#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    /// Ingest failure.
    #[error(transparent)]
    Ingest(#[from] setu_ingest::IngestError),
    /// Segment writer failure.
    #[error("segment build failed: {0}")]
    Segment(#[from] setu_segment::BuildError),
    /// Segment reader failure.
    #[error("segment invalid: {0}")]
    Open(#[from] setu_segment::SegmentError),
    /// I/O failure.
    #[error("i/o error on {path}: {message}")]
    Io {
        /// Path involved.
        path: String,
        /// Error text.
        message: String,
    },
    /// Anything else, with a message.
    #[error("{0}")]
    Other(String),
}

impl BuildError {
    pub(crate) fn io(path: &std::path::Path, e: &std::io::Error) -> Self {
        BuildError::Io {
            path: path.display().to_string(),
            message: e.to_string(),
        }
    }
}
