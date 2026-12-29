#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = guardkit_core::ja4::tls_handshake_record_len(data);
    let _ = guardkit_core::ja4::client_hello_needs_more_records(data);
    if let Some(info) = guardkit_core::ja4::parse_client_hello(data) {
        let cfg = guardkit_core::ja4::TlsCfg::default();
        let _ = guardkit_core::ja4::classify_tls(&info, &cfg);
    }
});
