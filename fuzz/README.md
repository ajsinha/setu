# Fuzzing

Needs nightly and cargo-fuzz; not part of `tools/ci.sh` or the workspace. Run `tools/fuzz.sh [SECONDS]`. Seeds come from `tools/fuzz_seed.sh`. Targets: `unsigned_parsers` (manifest, CBOR, signature file, typed value) and `segment_open` (bundle of files, `Segment::open`). Raw mutation of a signed file fails at the hash or signature check, so C.4 checks need a re-signing harness (see review M3).
