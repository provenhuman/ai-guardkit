//! TLS termination with pre-handshake ClientHello capture for FoxIO JA4 fingerprinting.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use guardkit_core::ja4::tls_handshake_record_len;
use guardkit_core::GuardCore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;

use crate::proxy::ConnTlsMeta;

/// Maximum TLS ClientHello record size buffered before handing off to rustls (16 KiB).
const MAX_CLIENT_HELLO_BYTES: usize = 16 * 1024;
const CLIENT_HELLO_TIMEOUT: Duration = Duration::from_secs(5);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Replays already-read ClientHello bytes to `rustls` before reading from the underlying stream.
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let avail = &self.prefix[self.pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Build a `TlsAcceptor` from PEM files on disk.
pub fn load_tls_acceptor(cert_path: &str, key_path: &str) -> Result<TlsAcceptor, String> {
    let cert_pem = std::fs::read(cert_path)
        .map_err(|e| format!("failed to read TLS cert '{cert_path}': {e}"))?;
    let key_pem = std::fs::read(key_path)
        .map_err(|e| format!("failed to read TLS key '{key_path}': {e}"))?;
    build_tls_acceptor_from_pem(&cert_pem, &key_pem)
}

/// Build a `TlsAcceptor` directly from PEM byte slices (useful for tests & embedded configs).
pub fn build_tls_acceptor_from_pem(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<TlsAcceptor, String> {
    let mut cert_reader = io::Cursor::new(cert_pem);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid PEM certificate: {e}"))?;
    if certs.is_empty() {
        return Err("no certificates found in PEM".into());
    }

    let mut key_reader = io::Cursor::new(key_pem);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| format!("invalid PEM private key: {e}"))?
        .ok_or_else(|| "no private key found in PEM".to_string())?;

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("rustls protocol config error: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("rustls cert/key mismatch: {e}"))?;

    // Negotiate HTTP/2 (preferred) or HTTP/1.1; hyper auto::Builder serves both seamlessly.
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

/// Capture the initial TLS ClientHello record, compute JA4 + classification, and complete the
/// TLS handshake via `rustls` without losing a single byte.
pub async fn accept_with_ja4(
    mut sock: TcpStream,
    acceptor: &TlsAcceptor,
    core: &GuardCore,
) -> Result<(TlsStream<PrefixedStream<TcpStream>>, Option<ConnTlsMeta>), String> {
    let buf = tokio::time::timeout(CLIENT_HELLO_TIMEOUT, read_client_hello_record(&mut sock))
        .await
        .map_err(|_| "timeout reading TLS ClientHello".to_string())?
        .map_err(|e| format!("error reading TLS ClientHello: {e}"))?;

    let meta = core.classify_client_hello(&buf).map(|(info, cls)| ConnTlsMeta {
        ja4: info.ja4,
        is_browser: cls.is_browser,
        reason: cls.reason,
        sni: info.sni,
        alpn: info.alpn,
        negotiated_alpn: None,
    });

    let prefixed = PrefixedStream::new(buf, sock);
    let tls_stream = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(prefixed))
        .await
        .map_err(|_| "TLS handshake timeout".to_string())?
        .map_err(|e| format!("TLS handshake failed: {e}"))?;

    let negotiated_alpn = tls_stream
        .get_ref()
        .1
        .alpn_protocol()
        .and_then(|b| std::str::from_utf8(b).ok())
        .map(str::to_string);

    let meta = meta.map(|mut m| {
        m.negotiated_alpn = negotiated_alpn;
        m
    });

    Ok((tls_stream, meta))
}

async fn read_client_hello_record(sock: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut hdr = [0u8; 5];
    let mut read = 0;
    while read < 5 {
        let n = sock.read(&mut hdr[read..]).await?;
        if n == 0 {
            return Ok(hdr[..read].to_vec());
        }
        read += n;
    }

    let Some(total_len) = tls_handshake_record_len(&hdr) else {
        return Ok(hdr.to_vec());
    };
    let target_len = total_len.min(MAX_CLIENT_HELLO_BYTES);
    let mut buf = Vec::with_capacity(target_len);
    buf.extend_from_slice(&hdr);

    while buf.len() < target_len {
        let mut chunk = [0u8; 2048];
        let want = (target_len - buf.len()).min(chunk.len());
        let n = sock.read(&mut chunk[..want]).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(buf)
}
