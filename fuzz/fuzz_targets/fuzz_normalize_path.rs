#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let s = String::from_utf8_lossy(data);
    let n1 = guardkit_core::obs::normalize_path(&s);
    let n2 = guardkit_core::obs::normalize_path(&n1);
    assert_eq!(n1, n2, "normalize_path must be idempotent");
    assert!(!n1.contains('\0'), "normalize_path must strip null bytes");
});
