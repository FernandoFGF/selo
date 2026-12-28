#![no_main]

use libfuzzer_sys::fuzz_target;

use selo_core::base32::decode_alias_id;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = decode_alias_id(text);
    }
});
