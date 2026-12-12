//! Setu cert crate: hashing, deterministic CBOR and signing primitives.
//!
//! This crate depends on no other Setu crate. It provides:
//!
//! - BLAKE3 helpers with `setu.v1.<name>` domain separation (C.1),
//! - CRC-64/XZ (file headers, C.1),
//! - a strict RFC 8949 core-deterministic CBOR subset (C.2),
//! - Ed25519 signing and verification of 32-byte identifiers with a context
//!   prefix, and the `manifest.sig` encoding (C.2).

pub mod cbor;
pub mod crc64;
pub mod hash;
pub mod sig;

pub use ed25519_dalek::{SigningKey, VerifyingKey};
pub use sig::{SigEntry, SigError};
