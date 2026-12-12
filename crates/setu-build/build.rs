//! Computes the compiler identity recorded as `compiler_version` (C.2):
//! BLAKE3 over the sources of every crate whose code decides segment bytes,
//! the workspace lock file and the rustc version. Any change to them gives a
//! new identity, so equal `build_id` implies equal `segment_id` across
//! commits.

use std::path::{Path, PathBuf};

/// Crates whose code decides the rows and bytes of a segment.
const CRATES: &[&str] = &[
    "setu-cert",
    "setu-ingest",
    "setu-ontology",
    "setu-segment",
    "setu-build",
];

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            walk(&p, out);
        } else {
            out.push(p);
        }
    }
}

fn main() {
    let here = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let crates_dir = here.parent().expect("crates dir").to_path_buf();
    let root = crates_dir.parent().expect("workspace root").to_path_buf();
    let mut files = Vec::new();
    for c in CRATES {
        let d = crates_dir.join(c);
        for f in ["Cargo.toml", "build.rs"] {
            if d.join(f).is_file() {
                files.push(d.join(f));
            }
        }
        walk(&d.join("src"), &mut files);
        println!("cargo:rerun-if-changed={}", d.join("src").display());
        println!("cargo:rerun-if-changed={}", d.join("Cargo.toml").display());
    }
    let lock = root.join("Cargo.lock");
    if lock.is_file() {
        files.push(lock.clone());
    }
    println!("cargo:rerun-if-changed={}", lock.display());
    println!("cargo:rerun-if-changed=build.rs");
    let mut rel: Vec<(String, PathBuf)> = files
        .into_iter()
        .map(|p| {
            let r = p
                .strip_prefix(&root)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            (r, p)
        })
        .collect();
    rel.sort();
    let mut h = blake3::Hasher::new_derive_key("setu.v1.compiler");
    for (r, p) in &rel {
        let bytes = std::fs::read(p).expect("read source file");
        h.update(&(r.len() as u64).to_le_bytes());
        h.update(r.as_bytes());
        h.update(&(bytes.len() as u64).to_le_bytes());
        h.update(&bytes);
    }
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned());
    let rustc_v = std::process::Command::new(rustc)
        .arg("-V")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default();
    h.update(rustc_v.as_bytes());
    println!(
        "cargo:rustc-env=SETU_COMPILER_SOURCE_HASH={}",
        h.finalize().to_hex()
    );
}
