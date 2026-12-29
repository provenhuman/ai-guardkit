#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let mut lines = text.split('\n');
    let method = lines.next().unwrap_or("GET");
    let proto = lines.next().unwrap_or("h2");
    let headers: Vec<(&str, &str)> = lines
        .take(64)
        .filter_map(|l| l.split_once(':'))
        .collect();
    let fp = guardkit_core::ja4h::compute_ja4h(method, proto, headers);
    assert!(!fp.is_empty());
});
