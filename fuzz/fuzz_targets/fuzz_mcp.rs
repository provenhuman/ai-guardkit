#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut insp = guardkit_core::mcp::McpInspector::new();
    let cfg = guardkit_core::mcp::McpCfg {
        enabled: true,
        ..Default::default()
    };
    let _ = insp.inspect_request(&cfg, data, "fuzz-sid", None);
    let _ = insp.inspect_tools_list_response(&cfg, data);
    let _ = insp.inspect_tools_list_sse(&cfg, data);
    let _ = guardkit_core::mcp::extract_tools_list_next_cursor(data, false);
    let _ = guardkit_core::mcp::extract_tools_list_next_cursor(data, true);
});
