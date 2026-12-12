//! Property-based corruption test (stands in for a `cargo fuzz` target,
//! which would need a nightly toolchain): any single-byte change or
//! truncation of any segment file is rejected with `SEGMENT_INVALID`.
#![allow(clippy::many_single_char_names)]

mod common;

use common::*;
use proptest::prelude::*;
use setu_segment::ErrorCode;
use std::sync::OnceLock;

struct Shared {
    fixture: Fixture,
    files: Vec<(String, Vec<u8>)>,
    dir: std::path::PathBuf,
}

fn shared() -> &'static std::sync::Mutex<Shared> {
    static S: OnceLock<std::sync::Mutex<Shared>> = OnceLock::new();
    S.get_or_init(|| {
        let fixture = rich_fixture(150, 21);
        let built = build_fixture(&fixture);
        let dir = built.write_to(&scratch("prop")).unwrap();
        std::sync::Mutex::new(Shared {
            fixture,
            files: built.files,
            dir,
        })
    })
}

fn check(file: usize, mutate: impl FnOnce(&mut Vec<u8>)) {
    let s = shared().lock().unwrap();
    let (name, orig) = &s.files[file % s.files.len()];
    let mut b = orig.clone();
    mutate(&mut b);
    if &b == orig {
        return;
    }
    let p = s.dir.join(name);
    std::fs::write(&p, &b).unwrap();
    let r = open(&s.dir, &s.fixture);
    std::fs::write(&p, orig).unwrap();
    match r {
        Ok(_) => panic!("{name}: corruption accepted"),
        Err(e) => assert_eq!(e.code(), ErrorCode::SegmentInvalid),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(400))]

    #[test]
    fn byte_change_rejected(file in 0usize..64, at in any::<prop::sample::Index>(), x in 1u8..=255) {
        check(file, |b| { let i = at.index(b.len()); b[i] ^= x; });
    }

    #[test]
    fn truncation_rejected(file in 0usize..64, at in any::<prop::sample::Index>()) {
        check(file, |b| { let i = at.index(b.len()); b.truncate(i); });
    }

    #[test]
    fn append_rejected(file in 0usize..64, tail in prop::collection::vec(any::<u8>(), 1..32)) {
        check(file, |b| b.extend_from_slice(&tail));
    }
}
