//! End-to-end TLS + JA4 fingerprinting tests against guardkit-proxy over real TLS 1.3.

#![cfg(feature = "tls")]

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use guardkit_core::{Config, GuardCore};
use guardkit_proxy::{proxy, tls};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{header, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

struct TestCert {
    cert_pem: Vec<u8>,
    key_pem: Vec<u8>,
    cert_der: CertificateDer<'static>,
}

fn generate_test_cert() -> TestCert {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_pem = certified.cert.pem().into_bytes();
    let key_pem = certified.key_pair.serialize_pem().into_bytes();
    let cert_der = certified.cert.der().clone();
    TestCert {
        cert_pem,
        key_pem,
        cert_der,
    }
}

async fn spawn_header_echo_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let (sock, _) = match listener.accept().await {
                Ok(x) => x,
                Err(_) => break,
            };
            tokio::spawn(async move {
                let _ = Builder::new(TokioExecutor::new())
                    .serve_connection(
                        TokioIo::new(sock),
                        service_fn(|req: Request<Incoming>| async move {
                            let ja4 = req
                                .headers()
                                .get("x-guard-ja4")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();
                            let is_browser = req
                                .headers()
                                .get("x-guard-tls-browser")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();
                            let score = req
                                .headers()
                                .get("x-guard-score")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();
                            let proto = req
                                .headers()
                                .get("x-guard-proto")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();
                            let h2fp = req
                                .headers()
                                .get("x-guard-h2fp")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();
                            let body = format!("ja4={ja4}|browser={is_browser}|score={score}|proto={proto}|h2fp={h2fp}");
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(header::CONTENT_TYPE, "text/plain")
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap(),
                            )
                        }),
                    )
                    .await;
            });
        }
    });

    addr
}

async fn spawn_tls_proxy(
    upstream: SocketAddr,
    cert: &TestCert,
    cfg: Option<Config>,
) -> SocketAddr {
    let acceptor = tls::build_tls_acceptor_from_pem(&cert.cert_pem, &cert.key_pem).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let core = GuardCore::new(cfg);

    tokio::spawn(async move {
        proxy::serve_tls_listener(listener, format!("http://{upstream}"), core, false, acceptor)
            .await;
    });
    addr
}

async fn https_get(
    addr: SocketAddr,
    cert: &TestCert,
    path: &str,
) -> (StatusCode, String) {
    let mut roots = RootCertStore::empty();
    roots.add(cert.cert_der.clone()).unwrap();

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut client_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

    let connector = TlsConnector::from(Arc::new(client_cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let server_name = ServerName::try_from("localhost".to_string()).unwrap();
    let tls = connector.connect(server_name, tcp).await.unwrap();

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // Spoof perfect browser HTTP headers; only TLS/JA4 distinguishes this rustls client.
    let req = Request::builder()
        .uri(path)
        .header(header::HOST, "localhost")
        .header(
            header::USER_AGENT,
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36",
        )
        .header(header::ACCEPT_LANGUAGE, "en-US,en;q=0.9")
        .header("sec-fetch-mode", "navigate")
        .header("x-guard-ja4", "spoofed_attempt") // must be stripped by proxy!
        .body(Full::new(Bytes::new()))
        .unwrap();

    let res = sender.send_request(req).await.unwrap();
    let status = res.status();
    let body = String::from_utf8_lossy(&res.into_body().collect().await.unwrap().to_bytes())
        .into_owned();
    (status, body)
}

#[tokio::test]
async fn tls_rustls_client_is_fingerprinted_with_ja4_and_flagged_as_non_browser() {
    let cert = generate_test_cert();
    let upstream = spawn_header_echo_upstream().await;
    let proxy_addr = spawn_tls_proxy(upstream, &cert, None).await;

    let (status, body) = https_get(proxy_addr, &cert, "/").await;
    assert_eq!(status, StatusCode::OK);

    // Parse echoed `ja4=...|browser=...|score=...|proto=...|h2fp=...`
    let parts: Vec<&str> = body.split('|').collect();
    assert_eq!(parts.len(), 5, "unexpected upstream echo: {body}");
    let ja4 = parts[0].strip_prefix("ja4=").unwrap();
    let browser = parts[1].strip_prefix("browser=").unwrap();
    let score = parts[2].strip_prefix("score=").unwrap();
    let proto = parts[3].strip_prefix("proto=").unwrap();
    let h2fp = parts[4].strip_prefix("h2fp=").unwrap();
    assert_eq!(h2fp, "", "http/1.1 connection must not emit h2fp");

    // Must be a real 36-char FoxIO JA4 for TLS 1.3 + domain SNI + http/1.1 ALPN
    assert_eq!(ja4.len(), 36, "invalid JA4 length: {ja4}");
    assert!(ja4.starts_with("t13d"), "expected TLS 1.3 domain SNI JA4, got {ja4}");
    assert!(ja4[8..10].eq("h1"), "expected h1 ALPN in JA4_a, got {ja4}");
    assert_eq!(proto, "http/1.1");
    // rustls ClientHello fails browser heuristic -> triggers ja4_mismatch (weight 15)
    assert_eq!(browser, "false");
    assert_eq!(score, "15");

    // Now put that exact JA4 into `known_browser_ja4` allowlist and verify score drops to 0!
    let mut cfg = Config::default();
    cfg.tls.known_browser_ja4.push(ja4.to_string());
    let proxy_addr2 = spawn_tls_proxy(upstream, &cert, Some(cfg)).await;

    let (status2, body2) = https_get(proxy_addr2, &cert, "/").await;
    assert_eq!(status2, StatusCode::OK);
    assert!(body2.contains("browser=true"), "expected allowlisted browser=true, got {body2}");
    assert!(body2.contains("score=0"), "expected score=0, got {body2}");
}

#[tokio::test]
async fn tls_non_browser_ja4_can_block_even_with_spoofed_browser_headers() {
    let cert = generate_test_cert();
    let upstream = spawn_header_echo_upstream().await;
    let mut cfg = Config::default();
    cfg.signals.ja3_mismatch = 90; // strict TLS policy: non-browser JA4 => block
    let proxy_addr = spawn_tls_proxy(upstream, &cert, Some(cfg)).await;

    let (status, _body) = https_get(proxy_addr, &cert, "/").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn tls_http2_alpn_negotiation_and_ja4_work() {
    let cert = generate_test_cert();
    let upstream = spawn_header_echo_upstream().await;
    let proxy_addr = spawn_tls_proxy(upstream, &cert, None).await;

    let mut roots = RootCertStore::empty();
    roots.add(cert.cert_der.clone()).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut client_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let connector = TlsConnector::from(Arc::new(client_cfg));
    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let server_name = ServerName::try_from("localhost".to_string()).unwrap();
    let tls = connector.connect(server_name, tcp).await.unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));

    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .uri("https://localhost/")
        .header(
            header::USER_AGENT,
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0",
        )
        .header(header::ACCEPT_LANGUAGE, "en-US,en;q=0.9")
        .header("sec-fetch-mode", "navigate")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let res = sender.send_request(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body =
        String::from_utf8_lossy(&res.into_body().collect().await.unwrap().to_bytes()).into_owned();
    assert!(body.contains("proto=h2"), "expected proto=h2, got {body}");
    assert!(
        body.contains("ja4=t13d") && body.contains("h2_"),
        "expected h2 JA4, got {body}"
    );
    assert!(
        body.contains("|h2fp=h2_"),
        "expected forwarded x-guard-h2fp header, got {body}"
    );
}

#[tokio::test]
async fn proxy_forwards_to_https_upstream_with_custom_ca() {
    let cert = generate_test_cert();
    let acceptor = tls::build_tls_acceptor_from_pem(&cert.cert_pem, &cert.key_pem).unwrap();

    // Local HTTPS upstream server on 127.0.0.1:<port> (cert SAN = localhost)
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_port = up_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (sock, _) = match up_listener.accept().await {
                Ok(x) => x,
                Err(_) => break,
            };
            let acc = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(tls_stream) = acc.accept(sock).await {
                    let _ = Builder::new(TokioExecutor::new())
                        .serve_connection(
                            TokioIo::new(tls_stream),
                            service_fn(|_req: Request<Incoming>| async move {
                                Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(header::CONTENT_TYPE, "text/plain")
                                        .body(Full::new(Bytes::from("https-upstream-ok")))
                                        .unwrap(),
                                )
                            }),
                        )
                        .await;
                }
            });
        }
    });

    // GuardKit HTTP listener forwarding to https://localhost:{up_port} using custom CA bundle
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let core = GuardCore::new(None);
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let opts = proxy::ProxyOptions {
        trust_proxy_headers: false,
        upstream_ca_pem: Some(cert.cert_pem.clone()),
    };
    tokio::spawn(async move {
        let _ = proxy::serve_listener_with_options(
            proxy_listener,
            format!("https://localhost:{up_port}"),
            core,
            opts,
            rx,
        )
        .await;
    });

    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .uri("/")
        .header(header::HOST, proxy_addr.to_string())
        .header(
            header::USER_AGENT,
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0",
        )
        .header(header::ACCEPT_LANGUAGE, "en-US,en;q=0.9")
        .header("sec-fetch-mode", "navigate")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let res = sender.send_request(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"https-upstream-ok");
}

#[tokio::test]
async fn tls_hot_reload_replaces_certificate_without_restart() {
    let cert1 = generate_test_cert();
    let cert2 = generate_test_cert();
    let upstream = spawn_header_echo_upstream().await;

    let acc1 = tls::build_tls_acceptor_from_pem(&cert1.cert_pem, &cert1.key_pem).unwrap();
    let shared_acc = Arc::new(std::sync::RwLock::new(acc1));

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let core = GuardCore::new(None);
    let (_tx, rx) = tokio::sync::watch::channel(false);

    let acc_srv = shared_acc.clone();
    let core_srv = core.clone();
    tokio::spawn(async move {
        let _ = proxy::serve_tls_listener_with_reload(
            proxy_listener,
            format!("http://{upstream}"),
            core_srv,
            proxy::ProxyOptions::default(),
            acc_srv,
            rx,
        )
        .await;
    });

    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();
    tokio::spawn(async move {
        proxy::serve_admin_listener_with_options(
            admin_listener,
            core,
            proxy::AdminOptions {
                token: None,
                config_path: None,
                tls_acceptor: Some(shared_acc),
                tls_cert_path: None,
                tls_key_path: None,
            },
        )
        .await;
    });

    // 1) Before reload: cert1 succeeds
    let (st1, _) = https_get(proxy_addr, &cert1, "/").await;
    assert_eq!(st1, StatusCode::OK);

    // 2) POST /reload-tls with cert2 PEM
    let tcp = TcpStream::connect(admin_addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let payload = serde_json::json!({
        "cert_pem": String::from_utf8(cert2.cert_pem.clone()).unwrap(),
        "key_pem": String::from_utf8(cert2.key_pem.clone()).unwrap(),
    })
    .to_string();
    let rel_res = sender
        .send_request(
            Request::builder()
                .method("POST")
                .uri("/reload-tls")
                .header(header::HOST, admin_addr.to_string())
                .body(Full::new(Bytes::from(payload)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rel_res.status(), StatusCode::OK);

    // 3) After reload: cert2 succeeds on the SAME live TLS listener!
    let (st2, _) = https_get(proxy_addr, &cert2, "/").await;
    assert_eq!(st2, StatusCode::OK);
}
