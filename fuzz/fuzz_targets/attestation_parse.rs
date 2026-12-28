#![no_main]

use libfuzzer_sys::fuzz_target;

use selo_core::parse_attestation;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_attestation(text);
    }
});
