//! Upstream HTTP/HTTPS connector supporting both plaintext `http://` and TLS `https://`
//! upstreams (with SNI, webpki roots, optional custom CA bundle, and connect timeouts).

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use hyper::rt::{Read, ReadBufCursor, Write};
use hyper::Uri;
use hyper_util::client::legacy::connect::{Connected, Connection, HttpConnector};
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tower_service::Service;

#[cfg(feature = "tls")]
use std::sync::Arc;
#[cfg(feature = "tls")]
use rustls::pki_types::pem::PemObject;
#[cfg(feature = "tls")]
use rustls::pki_types::{CertificateDer, ServerName};
#[cfg(feature = "tls")]
use tokio_rustls::TlsConnector;

/// Stream returned by `UpstreamConnector`, unifying plaintext TCP and TLS streams.
pub enum UpstreamStream {
    Http(TokioIo<TcpStream>),
    #[cfg(feature = "tls")]
    Https(Box<TokioIo<tokio_rustls::client::TlsStream<TcpStream>>>),
}

impl Read for UpstreamStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Http(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(feature = "tls")]
            UpstreamStream::Https(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl Write for UpstreamStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            UpstreamStream::Http(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(feature = "tls")]
            UpstreamStream::Https(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Http(s) => Pin::new(s).poll_flush(cx),
            #[cfg(feature = "tls")]
            UpstreamStream::Https(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Http(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(feature = "tls")]
            UpstreamStream::Https(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            UpstreamStream::Http(s) => s.is_write_vectored(),
            #[cfg(feature = "tls")]
            UpstreamStream::Https(s) => s.is_write_vectored(),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            UpstreamStream::Http(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            #[cfg(feature = "tls")]
            UpstreamStream::Https(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
        }
    }
}

impl Connection for UpstreamStream {
    fn connected(&self) -> Connected {
        match self {
            UpstreamStream::Http(s) => s.connected(),
            #[cfg(feature = "tls")]
            UpstreamStream::Https(s) => {
                let (tcp, _) = s.inner().get_ref();
                let mut c = Connected::new();
                if let (Ok(local), Ok(remote)) = (tcp.local_addr(), tcp.peer_addr()) {
                    c = c.extra((local, remote));
                }
                c
            }
        }
    }
}

#[derive(Clone)]
pub struct UpstreamConnector {
    http: HttpConnector,
    connect_timeout: Duration,
    #[cfg(feature = "tls")]
    tls: TlsConnector,
}

impl UpstreamConnector {
    pub fn new(connect_timeout: Duration, extra_ca_pem: Option<&[u8]>) -> Result<Self, String> {
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        http.set_nodelay(true);
        http.set_connect_timeout(Some(connect_timeout));

        #[cfg(feature = "tls")]
        let tls = build_tls_connector(extra_ca_pem)?;
        #[cfg(not(feature = "tls"))]
        let _ = extra_ca_pem;

        Ok(Self {
            http,
            connect_timeout,
            #[cfg(feature = "tls")]
            tls,
        })
    }
}

#[cfg(feature = "tls")]
fn build_tls_connector(extra_ca_pem: Option<&[u8]>) -> Result<TlsConnector, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    if let Some(pem) = extra_ca_pem {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("invalid upstream CA PEM: {e}"))?;
        if certs.is_empty() {
            return Err("no CA certificates found in upstream CA PEM".into());
        }
        let (added, _) = roots.add_parsable_certificates(certs);
        if added == 0 {
            return Err("failed to parse any upstream CA certificate".into());
        }
    }

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("rustls client protocol config error: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // Upstream client uses HTTP/1.1 framing
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsConnector::from(Arc::new(cfg)))
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

impl Service<Uri> for UpstreamConnector {
    type Response = UpstreamStream;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.http.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let is_https = uri.scheme_str().is_some_and(|s| s.eq_ignore_ascii_case("https"));
        let mut http = self.http.clone();
        let timeout = self.connect_timeout;
        #[cfg(feature = "tls")]
        let tls = self.tls.clone();

        Box::pin(async move {
            if !is_https {
                let io = http.call(uri).await.map_err(|e| Box::new(e) as BoxError)?;
                return Ok(UpstreamStream::Http(io));
            }

            #[cfg(feature = "tls")]
            {
                let host = uri
                    .host()
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing HTTPS host"))?
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_string();
                let server_name = ServerName::try_from(host.clone()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, format!("invalid SNI host: {host}"))
                })?;

                let io = http.call(uri).await.map_err(|e| Box::new(e) as BoxError)?;
                let tcp = io.into_inner();
                let tls_stream = tokio::time::timeout(timeout, tls.connect(server_name, tcp))
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "upstream TLS handshake timeout"))??;
                Ok(UpstreamStream::Https(Box::new(TokioIo::new(tls_stream))))
            }

            #[cfg(not(feature = "tls"))]
            {
                let _ = (http, timeout);
                Err(Box::new(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "https:// upstream requires guardkit-proxy compiled with the 'tls' feature",
                )) as BoxError)
            }
        })
    }
}
