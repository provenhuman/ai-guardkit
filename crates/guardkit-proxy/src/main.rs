//! guardkit proxy CLI: `guardkit --listen 0.0.0.0:8080 --upstream http://127.0.0.1:3000`
mod proxy;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut listen = "0.0.0.0:8080".to_string();
    let mut upstream = "http://127.0.0.1:3000".to_string();
    let mut config = None;

    let mut it = args.into_iter().skip(1).peekable();
    while let Some(x) = it.next() {
        match x.as_str() {
            "--listen" => listen = it.next().unwrap_or("0.0.0.0:8080".into()),
            "--upstream" => upstream = it.next().unwrap_or("http://127.0.0.1:3000".into()),
            "--config" => config = it.next(),
            _ => {}
        }
    }

    let cfg_txt = config.as_deref().and_then(|c| std::fs::read_to_string(c).ok());
    let core_cfg = cfg_txt.map(|t| guardkit_core::Config::from_json(&t));
    let core = std::sync::Arc::new(std::sync::Mutex::new(proxy::GuardCore::new(core_cfg)));

    let addr: std::net::SocketAddr = listen.parse().unwrap();
    println!("guardkit proxy listening on {addr} -> {upstream}");

    // Simple single-threaded runtime for now (TCP listener + serve_connection)
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(proxy::serve(addr, upstream, core));
}