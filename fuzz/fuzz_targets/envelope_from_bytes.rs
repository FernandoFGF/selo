#![no_main]

use libfuzzer_sys::fuzz_target;

use selo_core::Envelope;

fuzz_target!(|data: &[u8]| {
    let _ = Envelope::from_bytes(data);
});
