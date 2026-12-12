//! Content-addressed raw store and the local-file front-end.
//!
//! A blob lives at `<dir>/<hh>/<hex>` where `hex` is the BLAKE3 hash of its
//! bytes and `hh` its first two characters. Next to it, `<hex>.meta` records
//! the source path and the import time (supplied by the caller). The sidecar
//! is never part of any segment.

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::IngestError;

/// A stored blob.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawRef {
    /// BLAKE3 hash of the bytes.
    pub hash: [u8; 32],
}

impl RawRef {
    /// Lowercase hex of the hash.
    #[must_use]
    pub fn hex(&self) -> String {
        use std::fmt::Write;
        self.hash.iter().fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
    }
}

/// The raw store.
#[derive(Clone, Debug)]
pub struct RawStore {
    dir: PathBuf,
}

impl RawStore {
    /// Opens (creating if needed) a store under `dir`.
    ///
    /// # Errors
    /// I/O failure.
    pub fn open(dir: &Path) -> Result<Self, IngestError> {
        fs::create_dir_all(dir).map_err(|e| IngestError::io(dir, &e))?;
        Ok(RawStore {
            dir: dir.to_path_buf(),
        })
    }

    fn blob_path(&self, hex: &str) -> PathBuf {
        self.dir.join(&hex[..2]).join(hex)
    }

    /// Stores `bytes`; an existing blob and its sidecar are left untouched.
    ///
    /// # Errors
    /// I/O failure.
    pub fn put(
        &self,
        bytes: &[u8],
        source_path: &str,
        import_time: &str,
    ) -> Result<RawRef, IngestError> {
        let r = RawRef {
            hash: *blake3::hash(bytes).as_bytes(),
        };
        let hex = r.hex();
        let path = self.blob_path(&hex);
        if path.exists() {
            return Ok(r);
        }
        let parent = path.parent().unwrap_or(&self.dir);
        fs::create_dir_all(parent).map_err(|e| IngestError::io(parent, &e))?;
        let tmp = parent.join(format!(".tmp-{hex}"));
        fs::write(&tmp, bytes).map_err(|e| IngestError::io(&tmp, &e))?;
        fs::rename(&tmp, &path).map_err(|e| IngestError::io(&path, &e))?;
        let meta = path.with_extension("meta");
        let text = format!("source_path = {source_path:?}\nimport_time = {import_time:?}\n");
        fs::write(&meta, text).map_err(|e| IngestError::io(&meta, &e))?;
        Ok(r)
    }

    /// Imports a local file.
    ///
    /// # Errors
    /// I/O failure.
    pub fn import_file(&self, file: &Path, import_time: &str) -> Result<RawRef, IngestError> {
        let bytes = fs::read(file).map_err(|e| IngestError::io(file, &e))?;
        self.put(&bytes, &file.display().to_string(), import_time)
    }

    /// Reads a blob back and checks its hash.
    ///
    /// # Errors
    /// [`IngestError::Missing`] or [`IngestError::Corrupt`].
    pub fn get(&self, r: &RawRef) -> Result<Vec<u8>, IngestError> {
        let hex = r.hex();
        let path = self.blob_path(&hex);
        let bytes = fs::read(&path).map_err(|_| IngestError::Missing(hex.clone()))?;
        if blake3::hash(&bytes).as_bytes() != &r.hash {
            return Err(IngestError::Corrupt(hex));
        }
        Ok(bytes)
    }

    /// The sidecar text of a blob.
    ///
    /// # Errors
    /// [`IngestError::Missing`].
    pub fn sidecar(&self, r: &RawRef) -> Result<String, IngestError> {
        let hex = r.hex();
        fs::read_to_string(self.blob_path(&hex).with_extension("meta"))
            .map_err(|_| IngestError::Missing(hex))
    }
}

/// Finds the input file for a source: the pack names a `resource` such as
/// `NAME.ZIP`; the local-file front-end accepts a file in `dir` whose stem
/// equals the resource stem (case-insensitive) and whose extension is the
/// source format (`csv`), or the resource name itself.
///
/// # Errors
/// [`IngestError::NoInput`], [`IngestError::AmbiguousInput`] or I/O failure.
pub fn find_source_file(
    dir: &Path,
    source_id: &str,
    resource: &str,
    ext: &str,
) -> Result<PathBuf, IngestError> {
    let stem = Path::new(resource)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(resource)
        .to_lowercase();
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| IngestError::io(dir, &e))? {
        let path = entry.map_err(|e| IngestError::io(dir, &e))?.path();
        if !path.is_file() {
            continue;
        }
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let fstem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_lowercase();
        let fext = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_lowercase();
        if name == resource || (fstem == stem && fext == ext) {
            found.push(path);
        }
    }
    found.sort();
    match found.len() {
        0 => Err(IngestError::NoInput {
            source_id: source_id.to_owned(),
            want: stem,
            dir: dir.to_path_buf(),
        }),
        1 => Ok(found.remove(0)),
        _ => Err(IngestError::AmbiguousInput(source_id.to_owned())),
    }
}
