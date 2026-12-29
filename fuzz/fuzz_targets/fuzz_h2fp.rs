#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(fp) = guardkit_core::h2fp::parse_h2_initial_frames(data) {
        let _ = guardkit_core::h2fp::classify_h2fp(&fp);
        assert!(fp.hash.starts_with("h2_"));
    }
});
