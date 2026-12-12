//! Parsers that see unsigned bytes: manifest, CBOR, signature file, typed
//! values. Must never panic on any input.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = setu_segment::Manifest::parse(data);
    let _ = setu_cert::cbor::decode(data);
    let _ = setu_cert::sig::decode_sig_file(data);
    let _ = setu_segment::TypedValue::decode(data);
});
