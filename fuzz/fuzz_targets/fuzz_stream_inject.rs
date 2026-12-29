#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let tokens = vec!["tok1".to_string(), "tok2".to_string()];
    let ctx = guardkit_core::traplib::TrapContext {
        prefix: "/__ghp",
        tokens: &tokens,
        density: 0.3,
        prompt_injection: false,
        watermark: Some("wm"),
        canary_id: Some("cid"),
        labyrinth_seed: Some("seed"),
    };
    let mut inj = guardkit_core::stream_inject::HtmlStreamInjector::new(&ctx);
    let chunk_size = data.first().copied().unwrap_or(7).max(1) as usize;
    for chunk in data.chunks(chunk_size) {
        let _ = inj.push_chunk(chunk);
    }
    let _ = inj.finish();
});
