//! guardkit proxy CLI:
//! `guardkit --listen 0.0.0.0:8080 --upstream http://127.0.0.1:3000 [--config guard.json] [--trust-proxy]`

use guardkit_proxy::proxy;

fn print_usage() {
    eprintln!(
        "Usage: guardkit [--listen ADDR] [--upstream URL] [--config PATH] [--trust-proxy]\n\
         \n\
         Options:\n\
         \x20 --listen ADDR    Bind address (default: 0.0.0.0:8080)\n\
         \x20 --upstream URL   Upstream HTTP base URL (default: http://127.0.0.1:3000)\n\
         \x20 --config PATH    Optional JSON config file for guardkit-core\n\
         \x20 --trust-proxy    Trust X-Real-IP / X-Forwarded-For headers for client IP"
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut listen = "0.0.0.0:8080".to_string();
    let mut upstream = "http://127.0.0.1:3000".to_string();
    let mut config: Option<String> = None;
    let mut trust_proxy = false;

    let mut it = args.into_iter().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--listen" => {
                listen = it.next().unwrap_or_else(|| {
                    eprintln!("error: --listen requires a value");
                    std::process::exit(2);
                });
            }
            "--upstream" => {
                upstream = it.next().unwrap_or_else(|| {
                    eprintln!("error: --upstream requires a value");
                    std::process::exit(2);
                });
            }
            "--config" => {
                config = Some(it.next().unwrap_or_else(|| {
                    eprintln!("error: --config requires a value");
                    std::process::exit(2);
                }));
            }
            "--trust-proxy" => trust_proxy = true,
            "-h" | "--help" => {
                print_usage();
                return;
            }
            other => {
                eprintln!("error: unknown argument: {other}");
                print_usage();
                std::process::exit(2);
            }
        }
    }

    let core_cfg = config.as_deref().map(|path| match std::fs::read_to_string(path) {
        Ok(txt) => guardkit_core::Config::from_json(&txt),
        Err(e) => {
            eprintln!("warning: failed to read config {path}: {e}; using defaults");
            guardkit_core::Config::default()
        }
    });
    let core = proxy::GuardCore::new(core_cfg);

    let addr: std::net::SocketAddr = listen.parse().unwrap_or_else(|e| {
        eprintln!("error: invalid --listen address '{listen}': {e}");
        std::process::exit(2);
    });

    println!(
        "guardkit proxy listening on {addr} -> {upstream} (trust_proxy={trust_proxy})"
    );

    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    if let Err(e) = rt.block_on(proxy::serve(addr, upstream, core, trust_proxy)) {
        eprintln!("fatal: {e}");
        std::process::exit(1);
    }
}
