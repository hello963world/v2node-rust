//! Shared QUIC helpers for the QUIC-based inbounds (Hysteria2, TUIC).
//!
//! Research record (see `PHASE_QUIC.md`):
//! * Hysteria2 — QUIC + HTTP/3 (`h3` crate) auth, raw QUIC bidi streams
//!   for TCP, QUIC datagrams for UDP. ALPN `h3`.
//! * TUIC v5 — QUIC, commands on uni/bidi streams + datagrams, auth via
//!   the TLS keying-material exporter. ALPN `h3` (Go/xray default) and
//!   `tuic` both offered.
//!
//! The `quinn` crate (0.11) is the QUIC transport. Two things it does
//! NOT provide, which shapes this module:
//! * No "Brutal" congestion controller (only BBR/Cubic/NewReno) — a
//!   Hysteria2 node that negotiates a fixed bandwidth falls back to BBR
//!   and advertises the panel rate to the client, which paces itself.
//! * No packet-level obfuscation hook — Hysteria2 "Salamander" obfs
//!   cannot be layered under quinn's public API, so a node configured
//!   with `obfs` is refused at startup (see `node.rs`).

use crate::error::Error;
use bytes::Buf;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

// ---------------------------------------------------------------------------
// QUIC varints (RFC 9000 §16)
// ---------------------------------------------------------------------------

/// Encode a QUIC variable-length integer (big-endian, 2-bit length prefix).
pub fn encode_varint(value: u64, out: &mut Vec<u8>) {
    if value < (1 << 6) {
        out.push(value as u8);
    } else if value < (1 << 14) {
        out.extend_from_slice(&((0x4000 | value) as u16).to_be_bytes());
    } else if value < (1 << 30) {
        out.extend_from_slice(&(0x8000_0000 | value as u32).to_be_bytes());
    } else if value < (1 << 62) {
        out.extend_from_slice(&(0xc000_0000_0000_0000 | value).to_be_bytes());
    } else {
        // Values >= 2^62 are not encodable as QUIC varints.
        debug_assert!(false, "varint out of range: {value}");
        out.extend_from_slice(&0xc000_0000_0000_0000u64.to_be_bytes());
    }
}

/// Decode a QUIC varint from the head of `buf`.
/// Returns `(value, bytes_consumed)`.
pub fn decode_varint(buf: &[u8]) -> Result<(u64, usize), Error> {
    if buf.is_empty() {
        return Err(Error::Proxy("varint: empty buffer".into()));
    }
    let len = 1usize << (buf[0] >> 6);
    if buf.len() < len {
        return Err(Error::Proxy("varint: truncated".into()));
    }
    let mut value: u64 = (buf[0] & 0x3f) as u64;
    for &b in &buf[1..len] {
        value = (value << 8) | b as u64;
    }
    Ok((value, len))
}

/// Read one QUIC varint from an async stream.
pub async fn read_varint<R>(reader: &mut R) -> Result<u64, Error>
where
    R: AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut first = [0u8; 1];
    reader.read_exact(&mut first).await?;
    let len = 1usize << (first[0] >> 6);
    let mut value: u64 = (first[0] & 0x3f) as u64;
    if len > 1 {
        let mut rest = [0u8; 7];
        reader.read_exact(&mut rest[..len - 1]).await?;
        for &b in &rest[..len - 1] {
            value = (value << 8) | b as u64;
        }
    }
    Ok(value)
}

// ---------------------------------------------------------------------------
// Congestion control
// ---------------------------------------------------------------------------

/// Congestion controller selectable from panel config.
/// quinn 0.11 ships BBR, Cubic and NewReno. There is no Brutal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Congestion {
    Bbr,
    Cubic,
    NewReno,
}

impl Congestion {
    /// Parse a panel `congestion_control` string.
    /// Unknown/empty values fall back to Cubic (quinn's default).
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "bbr" => Congestion::Bbr,
            "new_reno" | "newreno" | "reno" => Congestion::NewReno,
            _ => Congestion::Cubic,
        }
    }

    pub fn factory(self) -> Arc<dyn quinn::congestion::ControllerFactory + Send + Sync> {
        match self {
            Congestion::Bbr => Arc::new(quinn::congestion::BbrConfig::default()),
            Congestion::Cubic => Arc::new(quinn::congestion::CubicConfig::default()),
            Congestion::NewReno => Arc::new(quinn::congestion::NewRenoConfig::default()),
        }
    }
}

// ---------------------------------------------------------------------------
// Server config
// ---------------------------------------------------------------------------

/// Build a `quinn::ServerConfig` from a rustls server config:
/// ALPN is set on the rustls config, then it is converted to quinn's
/// crypto config and paired with a `TransportConfig` (datagrams on,
/// 1024 concurrent bidi streams, 30 s idle timeout, 15 s keep-alive).
pub fn server_config(
    rustls_config: Arc<rustls::ServerConfig>,
    alpn: &[&[u8]],
    congestion: Congestion,
) -> Result<quinn::ServerConfig, Error> {
    let mut rustls_config = (*rustls_config).clone();
    rustls_config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(rustls_config))
        .map_err(|e| Error::Config(format!("quic: invalid TLS config for QUIC: {e}")))?;
    let mut transport = quinn::TransportConfig::default();
    transport
        .congestion_controller_factory(congestion.factory())
        .max_concurrent_bidi_streams(quinn::VarInt::from_u32(1024))
        .max_idle_timeout(Some(
            quinn::IdleTimeout::try_from(Duration::from_secs(30))
                .expect("30 s idle timeout fits in a QUIC varint"),
        ))
        .keep_alive_interval(Some(Duration::from_secs(15)));
    // Datagrams are enabled by default in quinn 0.11
    // (`datagram_receive_buffer_size` defaults to `Some`), but set
    // explicit buffers so UDP relay (Hysteria2/TUIC) is not silently
    // limited by a future default change.
    transport
        .datagram_receive_buffer_size(Some(4 * 1024 * 1024))
        .datagram_send_buffer_size(4 * 1024 * 1024);
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    server_config.transport_config(Arc::new(transport));
    Ok(server_config)
}

/// Load the node's TLS cert/key and build a quinn server config for
/// one protocol. `alpn` is the negotiated list (e.g. `&[b"h3"]`).
pub fn server_config_for_node(
    cert_file: &str,
    key_file: &str,
    alpn: &[&[u8]],
    congestion: Congestion,
) -> Result<quinn::ServerConfig, Error> {
    let rustls_config = crate::tls::load_server_config(cert_file, key_file)?;
    server_config(rustls_config, alpn, congestion)
}

// ---------------------------------------------------------------------------
// A QUIC bidirectional stream as one AsyncRead + AsyncWrite value
// ---------------------------------------------------------------------------

/// A QUIC bidirectional stream usable with the shared `relay()` in
/// `proxy.rs`: the receive half (with an optional already-read prefix
/// — see Hysteria2's stream-type peek) plus the send half.
pub struct QuicStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    prefix: Option<bytes::Bytes>,
}

impl QuicStream {
    pub fn new(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self {
            send,
            recv,
            prefix: None,
        }
    }

    pub fn with_prefix(
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        prefix: bytes::Bytes,
    ) -> Self {
        Self {
            send,
            recv,
            prefix: Some(prefix),
        }
    }

    /// Reset both halves of the stream (used to signal a failed request).
    pub fn reset(&mut self, error_code: u64) {
        let _ = self
            .send
            .reset(quinn::VarInt::from_u64(error_code).unwrap_or(quinn::VarInt::MAX));
        let _ = self
            .recv
            .stop(quinn::VarInt::from_u64(error_code).unwrap_or(quinn::VarInt::MAX));
    }
}

impl AsyncRead for QuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(prefix) = self.prefix.as_mut() {
            if !prefix.is_empty() {
                let n = prefix.len().min(buf.remaining());
                buf.put_slice(&prefix[..n]);
                prefix.advance(n);
                if prefix.is_empty() {
                    self.prefix = None;
                }
                return Poll::Ready(Ok(()));
            }
            self.prefix = None;
        }
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // quinn's SendStream has an inherent `poll_write` returning
        // `WriteError`; the tokio `AsyncWrite` impl (which maps it to
        // `io::Error`) must be called explicitly.
        <quinn::SendStream as tokio::io::AsyncWrite>::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// Endpoint accept loop
// ---------------------------------------------------------------------------

/// Per-node QUIC settings, selected by protocol.
#[derive(Debug, Clone)]
pub enum QuicProtocolConfig {
    Hysteria2(crate::hysteria2::Hysteria2Config),
    Tuic(crate::tuic::TuicConfig),
}

/// Serve one QUIC inbound on an already-bound endpoint: spawn one
/// task per accepted QUIC connection. Runs until the endpoint errors.
/// This is the QUIC analogue of `proxy::serve_inbound` — TCP/TLS
/// inbounds and QUIC inbounds have different accept loops because
/// QUIC multiplexes many streams (and datagrams) per connection.
pub async fn serve_quic_inbound(
    protocol: &str,
    endpoint: quinn::Endpoint,
    ctx: Arc<crate::proxy::InboundCtx>,
    quic_config: QuicProtocolConfig,
) -> Result<(), Error> {
    let proto = protocol.to_string();
    loop {
        let Some(incoming) = endpoint.accept().await else {
            return Ok(());
        };
        let ctx = Arc::clone(&ctx);
        let proto = proto.clone();
        let quic_config = quic_config.clone();
        tokio::spawn(async move {
            let conn = match incoming.await {
                Ok(c) => c,
                Err(e) => {
                    tracing::debug!(error = %e, protocol = %proto, "QUIC handshake failed");
                    return;
                }
            };
            let res = match &quic_config {
                QuicProtocolConfig::Hysteria2(cfg) => {
                    crate::hysteria2::handle_connection(conn, ctx, Arc::new(cfg.clone())).await
                }
                QuicProtocolConfig::Tuic(cfg) => {
                    crate::tuic::handle_connection(conn, ctx, Arc::new(cfg.clone())).await
                }
            };
            if let Err(e) = res {
                tracing::debug!(error = %e, protocol = %proto, "QUIC connection failed");
            }
        });
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::net::SocketAddr;

    #[test]
    fn varint_round_trips() {
        for v in [0u64, 1, 63, 64, 16383, 16384, 1 << 30, (1 << 62) - 1] {
            let mut buf = Vec::new();
            encode_varint(v, &mut buf);
            let (decoded, n) = decode_varint(&buf).unwrap();
            assert_eq!(decoded, v);
            assert_eq!(n, buf.len());
            // QUIC varint lengths: 1/2/4/8 bytes.
            assert!(
                matches!(buf.len(), 1 | 2 | 4 | 8),
                "len {} for {v}",
                buf.len()
            );
        }
        // 0x401 (Hysteria2 TCPRequest frame type) is a 2-byte varint.
        let mut buf = Vec::new();
        encode_varint(0x401, &mut buf);
        assert_eq!(buf, vec![0x44, 0x01]);
        assert!(decode_varint(&[]).is_err());
        assert!(decode_varint(&[0x44]).is_err());
    }

    #[test]
    fn congestion_parses() {
        assert_eq!(Congestion::parse("bbr"), Congestion::Bbr);
        assert_eq!(Congestion::parse("cubic"), Congestion::Cubic);
        assert_eq!(Congestion::parse("new_reno"), Congestion::NewReno);
        assert_eq!(Congestion::parse(""), Congestion::Cubic);
        assert_eq!(Congestion::parse("brutal"), Congestion::Cubic);
    }

    #[tokio::test]
    async fn read_varint_from_stream() {
        let mut buf: &[u8] = &[0x44, 0x01, 0x40, 0x25];
        assert_eq!(read_varint(&mut buf).await.unwrap(), 0x401);
        assert_eq!(read_varint(&mut buf).await.unwrap(), 37);
    }

    /// Test-only verifier that accepts any server certificate.
    /// The server under test presents an rcgen self-signed cert, so
    /// there is no trust anchor to verify against. Never use this
    /// outside tests.
    #[derive(Debug)]
    pub(crate) struct AcceptAnyCert;

    impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::CryptoProvider::get_default()
                .map(|p| p.signature_verification_algorithms.supported_schemes())
                .unwrap_or_default()
        }
    }

    /// Write an rcgen self-signed cert/key to a fresh temp dir;
    /// returns `(cert_path, key_path, dir)`. The caller removes the
    /// dir. The dir is unique per call: tests run in parallel in
    /// one process, so a per-process name would let one test's
    /// cleanup delete another test's cert mid-read.
    pub(crate) fn test_cert_files() -> (String, String, std::path::PathBuf) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("v2node-quic-test-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("rcgen self-signed cert");
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, certified.cert.pem()).unwrap();
        std::fs::write(&key_path, certified.signing_key.serialize_pem()).unwrap();
        (
            cert_path.to_str().unwrap().to_string(),
            key_path.to_str().unwrap().to_string(),
            dir,
        )
    }

    /// Probe whether this environment permits UDP loopback traffic.
    /// This sandbox blocks UDP `sendto` with EPERM, which makes
    /// every QUIC handshake time out for environmental reasons, not
    /// because of a code bug (TCP loopback works fine). Tests that
    /// need a real QUIC connection call this first and skip loudly
    /// when it returns false, instead of failing after a 10 s
    /// handshake timeout each.
    pub(crate) fn udp_loopback_available() -> bool {
        use std::net::UdpSocket;
        let Ok(sock) = UdpSocket::bind("127.0.0.1:0") else {
            return false;
        };
        sock.send_to(&[0], "127.0.0.1:9").is_ok()
    }

    /// Build a quinn client endpoint and connect to `server_addr`
    /// with the given ALPN list, accepting any server certificate.
    pub(crate) async fn test_quinn_client(
        server_addr: SocketAddr,
        alpn: &[&[u8]],
    ) -> quinn::Connection {
        let mut client_config = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
            .with_no_client_auth();
        client_config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(client_config))
            .expect("quinn client crypto config");
        let quinn_client_config = quinn::ClientConfig::new(Arc::new(crypto));
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(quinn_client_config);
        endpoint
            .connect(server_addr, "localhost")
            .unwrap()
            .await
            .unwrap()
    }
}
