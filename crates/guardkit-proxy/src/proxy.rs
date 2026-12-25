//! Standalone guard front: scoring middleware + traplib injection.
use std::sync::{Arc, Mutex};
use http_body_util::{combinators::BoxBody, BodyExt, Full};
use hyper::body::Bytes;
use hyper::service::service_fn;
use hyper_util::{rt::TokioIo, server::conn::auto::Builder};
use tokio::net::TcpListener;

pub type GuardCore = guardkit_core::GuardCore;

fn bok(b: Vec<u8>) -> BoxBody<Bytes, std::convert::Infallible> {
    Full::new(Bytes::from(b)).boxed()
}

#[derive(Clone)]
struct Handler { upstream: String, core: Arc<Mutex<GuardCore>> }

pub async fn serve(addr: std::net::SocketAddr, upstream: String, core: Arc<Mutex<GuardCore>>) {
    let lst = TcpListener::bind(addr).await.unwrap();
    
    loop {
        let (sock, _peer) = match lst.accept().await { Ok(x) => x, Err(_) => continue };
        
        let h = Handler { upstream: upstream.clone(), core: core.clone() };
        
        tokio::spawn(async move {
            let conn_result = Builder::new(hyper_util::rt::TokioExecutor::new())
                .serve_connection(
                    TokioIo::new(sock),
                    // service_fn captures h by value; each call clones it (Handler is Clone)
                    service_fn(move |req| -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<hyper::Response<BoxBody<Bytes, std::convert::Infallible>>, std::convert::Infallible>> + Send + 'static>> {
                        let hh = h.clone();  // owned clone per request
                        handle_owned(hh, req) as _
                    })
                )
                .await;
            
            if let Err(e) = conn_result { eprintln!("connection error: {e}"); }
        });
    }
}

fn hmap<B>(req: &hyper::Request<B>) -> std::collections::HashMap<String, String> {
    req.headers().iter().filter_map(|(k, v)| v.to_str().ok().map(|s| (k.as_str().to_lowercase(), s.to_string()))).collect()
}

// Wrapper that takes owned Handler to avoid lifetime issues in service_fn closure
fn handle_owned<B: hyper::body::Body + Unpin + Send + 'static>(h: Handler, req: hyper::Request<B>) 
-> std::pin::Pin<Box<dyn std::future::Future<Output = Result<hyper::Response<BoxBody<Bytes, std::convert::Infallible>>, std::convert::Infallible>> + Send + 'static>>
{
    Box::pin(async move {
        let hh = h.clone();  // owned clone inside async block
        handle(req, &hh).await
    })
}

async fn handle<B: hyper::body::Body + Unpin>(
    req: hyper::Request<B>,  // owned Request (no mut needed)
    h: &Handler,             // borrowed from the cloned hh in closure above
) -> Result<hyper::Response<BoxBody<Bytes, std::convert::Infallible>>, std::convert::Infallible> {
    let method_owned: hyper::Method = req.method().clone();  // owned Method
    let uri = req.uri().clone();
    let headers = hmap(&req);

    // --- guard routes ---
    if let Some(path) = uri.path().strip_prefix("/__ghp") {
        return Ok(guard_route(path, h).await.unwrap());
    }

    // --- inspect ---
    let ua = headers.get("user-agent").cloned().unwrap_or_default();
    let ip = headers.get("x-real-ip").or(headers.get("x-forwarded-for")).cloned().unwrap_or("-".into());
    let sid = { let g = h.core.lock().unwrap();
        let ctx = guardkit_core::Ctx { headers: &headers, method: method_owned.as_ref(), ua: &ua, ip: &ip, session: None, ja3_browser: None };
        g.resolve_sid(&ctx) };
    let verdict = {
        let mut g = h.core.lock().unwrap();
        let ctx = guardkit_core::Ctx { headers: &headers, method: method_owned.as_ref(), ua: &ua, ip: &ip, session: Some(&sid), ja3_browser: None };
        g.inspect(ctx)
    };
    let sid = verdict.session_id.clone();

    match verdict.action {
        "block" => return Ok(hyper::Response::builder().status(403).body(bok(Vec::new())).unwrap()),
        "warn" => {} // forward as-is
        "tarpit" => tokio::time::sleep(std::time::Duration::from_millis(400)).await,
        "challenge" => return Ok(challenge(h, &sid).await.unwrap()),
        "trap" => {} // forward with injection below
        _ => {} // allow
    }

    // --- forward upstream via direct TcpStream (no legacy client) ---
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    
    let up_url = format!("{}{}", h.upstream.clone(), uri.path());
    let mut parts = up_url.split("://");
    let _proto = parts.next();
    let host_port = parts.next().unwrap_or("127.0.0.1:3000");
    
    // Build raw HTTP/1.1 request
    let mut http_req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\n",
        method_owned.as_ref(), uri.path(), host_port.split('/').next().unwrap_or(host_port)
    );
    for (k, v) in &headers {
        if !k.starts_with("content-length") && !k.starts_with("host") {
            http_req.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    http_req.push_str("\r\n");
    
    // Connect and send
    let mut stream = match tokio::net::TcpStream::connect(host_port).await {
        Ok(s) => s,
        Err(_) => return Ok(hyper::Response::builder().status(502).body(bok(Vec::new())).unwrap()),
    };
    
    // Write request + read response (buffered proxy approach)
    let _ = stream.write_all(http_req.as_bytes()).await;
    let mut buf = vec![0u8; 64 * 1024]; // 64KB buffer
    let mut total_read = 0;
    
    loop {
        match stream.read(&mut buf[total_read..]).await {
            Ok(0) => break, // EOF
            Ok(n) => { total_read += n; if total_read >= buf.len() { break; } },
            Err(_) => break,
        }
    }
    
    // Minimal parse: extract status code + headers (good enough for buffered proxy)
    let resp_str = String::from_utf8_lossy(&buf[..total_read]);
    
    // Extract status line  
    let mut lines = resp_str.lines();
    let status_line = lines.next().unwrap_or("HTTP/1.1 200 OK");
    let status_code: u16 = status_line.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(200);
    
    // Simple header extraction (skip body parsing complexity)
    let mut headers_out = hyper::header::HeaderMap::new();
    for line in lines {
        if line.is_empty() { break; } // end of headers
        if let Some((key, val)) = line.split_once(':') {
            if let (Ok(k), Ok(v)) = (key.trim().parse::<hyper::header::HeaderName>(), val.trim().parse::<hyper::header::HeaderValue>()) {
                headers_out.insert(k, v);
            }
        }
    }
    
    // Get body portion (after empty line separating headers from body)
    let body_start = resp_str.find("\r\n\r\n").map(|i| i + 4).unwrap_or(resp_str.len());
    let body_bytes = buf[body_start..total_read].to_vec();
    
    // html injection on trap action
    if verdict.action == "trap" {
        let ct = headers_out.get("content-type").and_then(|c| c.to_str().ok()).unwrap_or("").to_string();
        if ct.contains("text/html") {
            let toks = guardkit_core::traplib::probe_tokens(&sid, 2);
            h.core.lock().unwrap().register_probes(&sid, &toks);
            let html = String::from_utf8_lossy(&body_bytes).to_string();
            return Ok(hyper::Response::builder()
                .status(status_code)
                .body(bok(guardkit_core::traplib::inject_html(&html, &toks, 0.3, true).into_bytes()))
                .unwrap());
        }
    }

    // pass-through (buffered) — add headers via header() loop instead of headers()
    let mut resp_builder = hyper::Response::builder();
    for (k, v) in &headers_out {
        if let Ok(kv) = v.to_str() {
            resp_builder = resp_builder.header(k.as_str(), kv);
        }
    }

    Ok(resp_builder.status(status_code).body(bok(body_bytes)).unwrap())
}

async fn guard_route(path: &str, h: &Handler) -> Result<hyper::Response<BoxBody<Bytes, std::convert::Infallible>>, std::convert::Infallible> {
    if path == "/beacon" { return Ok(hyper::Response::new(bok(Vec::new()))); }
    if path.starts_with("/probe/") {
        let tok = path[7..].to_string();
        let _ = h.core.lock().unwrap().note_probe_hit(&sid_of(h), &tok);
    }
    Ok(hyper::Response::new(bok(Vec::new())))
}

fn sid_of(_h: &Handler) -> String { "sid".into() } // simplified; real impl resolves from headers/context

async fn challenge(h: &Handler, sid: &str) -> Result<hyper::Response<BoxBody<Bytes, std::convert::Infallible>>, std::convert::Infallible> {
    let tok = h.core.lock().unwrap().pow_issue(sid, "/");
    Ok(hyper::Response::new(bok(format!(r#"<script>await fetch("/__ghp/solve",{{body:"{tok}"}})</script>"#).into_bytes())))
}
