//! TLS termination with pre-handshake ClientHello capture for FoxIO JA4 fingerprinting.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use guardkit_core::ja4::{client_hello_needs_more_records, tls_handshake_record_len};
use guardkit_core::GuardCore;
use rustls::pki_types::pem::PemObject;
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
const H2_PEEK_TIMEOUT: Duration = Duration::from_secs(2);
const H2_PREFACE_FOLLOWUP_TIMEOUT: Duration = Duration::from_millis(25);
const H2_PEEK_MAX_BYTES: usize = 1024;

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
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid PEM certificate: {e}"))?;
    if certs.is_empty() {
        return Err("no certificates found in PEM".into());
    }

    let key: PrivateKeyDer<'static> = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|e| format!("invalid PEM private key: {e}"))?;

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
/// When ALPN negotiates `h2`, performs a single bounded peek (no loop, avoiding any handshake
/// deadlock) to extract the client's HTTP/2 `SETTINGS`/`WINDOW_UPDATE`/`PRIORITY` fingerprint.
pub async fn accept_with_ja4(
    mut sock: TcpStream,
    acceptor: &TlsAcceptor,
    core: &GuardCore,
) -> Result<(PrefixedStream<TlsStream<PrefixedStream<TcpStream>>>, Option<ConnTlsMeta>), String> {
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
        h2fp: None,
    });

    let prefixed = PrefixedStream::new(buf, sock);
    let mut tls_stream = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(prefixed))
        .await
        .map_err(|_| "TLS handshake timeout".to_string())?
        .map_err(|e| format!("TLS handshake failed: {e}"))?;

    let negotiated_alpn = tls_stream
        .get_ref()
        .1
        .alpn_protocol()
        .and_then(|b| std::str::from_utf8(b).ok())
        .map(str::to_string);

    let mut h2_prefix = Vec::new();
    let mut h2fp_hash: Option<String> = None;
    if negotiated_alpn.as_deref() == Some("h2") {
        // Single bounded read ONLY — never loop for a second read so HTTP/2 clients waiting
        // on the server SETTINGS frame can never deadlock.
        let mut peek_buf = [0u8; H2_PEEK_MAX_BYTES];
        if let Ok(Ok(n)) = tokio::time::timeout(H2_PEEK_TIMEOUT, tls_stream.read(&mut peek_buf)).await
        {
            if n > 0 {
                let mut filled = n;
                // If the client delivered only the 24-byte HTTP/2 preface in its first TLS
                // record without SETTINGS yet, attempt at most ONE short bounded follow-up read.
                if filled <= guardkit_core::h2fp::H2_CLIENT_PREFACE.len()
                    && filled < H2_PEEK_MAX_BYTES
                {
                    if let Ok(Ok(n2)) = tokio::time::timeout(
                        H2_PREFACE_FOLLOWUP_TIMEOUT,
                        tls_stream.read(&mut peek_buf[filled..]),
                    )
                    .await
                    {
                        filled += n2;
                    }
                }
                h2fp_hash = guardkit_core::h2fp::parse_h2_initial_frames(&peek_buf[..filled])
                    .map(|fp| fp.hash);
                h2_prefix.extend_from_slice(&peek_buf[..filled]);
            }
        }
    }

    let meta = meta.map(|mut m| {
        m.negotiated_alpn = negotiated_alpn;
        m.h2fp = h2fp_hash;
        m
    });

    Ok((PrefixedStream::new(h2_prefix, tls_stream), meta))
}

async fn read_client_hello_record(sock: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(512);
    for _record_idx in 0..16 {
        let mut hdr = [0u8; 5];
        let mut read = 0;
        while read < 5 {
            let n = sock.read(&mut hdr[read..]).await?;
            if n == 0 {
                buf.extend_from_slice(&hdr[..read]);
                return Ok(buf);
            }
            read += n;
        }
        buf.extend_from_slice(&hdr);

        let Some(rec_total) = tls_handshake_record_len(&hdr) else {
            return Ok(buf);
        };
        let payload_len = rec_total.saturating_sub(5);
        let remaining_cap = MAX_CLIENT_HELLO_BYTES.saturating_sub(buf.len());
        let to_read = payload_len.min(remaining_cap);
        let mut read_payload = 0;
        while read_payload < to_read {
            let mut chunk = [0u8; 2048];
            let want = (to_read - read_payload).min(chunk.len());
            let n = sock.read(&mut chunk[..want]).await?;
            if n == 0 {
                return Ok(buf);
            }
            buf.extend_from_slice(&chunk[..n]);
            read_payload += n;
        }
        if buf.len() >= MAX_CLIENT_HELLO_BYTES || !client_hello_needs_more_records(&buf) {
            break;
        }
    }
    Ok(buf)
}
