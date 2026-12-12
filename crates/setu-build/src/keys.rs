//! Dev signing keys: 32-byte Ed25519 seeds stored as hex. Not for production
//! use; a real deployment uses an HSM or KMS.

use std::path::{Path, PathBuf};

use setu_cert::hash::{hex, parse_hex32};
use setu_cert::{SigningKey, VerifyingKey};

use crate::error::BuildError;

/// Path of the public half written next to a secret key file.
#[must_use]
pub fn pub_path(secret: &Path) -> PathBuf {
    let mut s = secret.as_os_str().to_owned();
    s.push(".pub");
    PathBuf::from(s)
}

/// Generates a key from the OS random source and writes `out` (secret, mode
/// 0600 on unix) and `out.pub`. Returns the public key.
///
/// # Errors
/// I/O failure, or `out` already exists.
pub fn generate(out: &Path) -> Result<VerifyingKey, BuildError> {
    use std::io::{Read, Write};
    let mut seed = [0u8; 32];
    let mut f = std::fs::File::open("/dev/urandom").map_err(|e| BuildError::io(out, &e))?;
    f.read_exact(&mut seed)
        .map_err(|e| BuildError::io(out, &e))?;
    let sk = SigningKey::from_bytes(&seed);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(out).map_err(|e| BuildError::io(out, &e))?;
    writeln!(file, "{}", hex(&seed)).map_err(|e| BuildError::io(out, &e))?;
    let vk = sk.verifying_key();
    let p = pub_path(out);
    std::fs::write(&p, format!("{}\n", hex(vk.as_bytes()))).map_err(|e| BuildError::io(&p, &e))?;
    Ok(vk)
}

fn read_hex32(path: &Path) -> Result<[u8; 32], BuildError> {
    let t = std::fs::read_to_string(path).map_err(|e| BuildError::io(path, &e))?;
    parse_hex32(t.trim())
        .ok_or_else(|| BuildError::Other(format!("{}: not a 64-digit hex key", path.display())))
}

/// Reads a secret key file.
///
/// # Errors
/// I/O failure or bad contents.
pub fn read_signing_key(path: &Path) -> Result<SigningKey, BuildError> {
    Ok(SigningKey::from_bytes(&read_hex32(path)?))
}

/// Reads a public key file.
///
/// # Errors
/// I/O failure or bad contents.
pub fn read_verifying_key(path: &Path) -> Result<VerifyingKey, BuildError> {
    VerifyingKey::from_bytes(&read_hex32(path)?)
        .map_err(|e| BuildError::Other(format!("{}: {e}", path.display())))
}
