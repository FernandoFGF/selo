#![no_main]

use libfuzzer_sys::fuzz_target;

use selo_core::decode_strict;

fuzz_target!(|data: &[u8]| {
    // Must never panic; accepted inputs must be canonical (checked by the
    // proptest suite in selo-core).
    let _ = decode_strict(data);
});
