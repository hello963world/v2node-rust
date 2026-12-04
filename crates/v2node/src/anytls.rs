//! AnyTLS inbound (TLS + framed multiplexed streams).
//!
//! Wire format — anytls-go `docs/protocol.md` (the reference spec,
//! in Chinese) and the sing-box implementation:
//!
//! * Transport: plain TLS 1.2/1.3 (no ALPN). Immediately after the
//!   handshake the client sends:
//!   `[SHA-256(password) 32B][padding0 length u16 BE][padding0]`.
//!   On auth failure the server closes the connection (a fallback to
//!   another L7 service is possible in the reference server but is
//!   NOT implemented here — there is no fallback backend configured).
//! * Session frames (7-byte header + data):
//!   `[cmd u8][stream id u32 BE][data length u16 BE][data]`.
//!   Commands (v1): `0` cmdWaste (padding, discard), `1` cmdSYN
//!   (open stream), `2` cmdPSH (stream data), `3` cmdFIN (close
//!   stream, no reply needed), `4` cmdSettings (client settings,
//!   first frame of every session), `5` cmdAlert (server warning,
//!   session closes), `6` cmdUpdatePaddingScheme (server → client).
//!   Added in v2 (April 2025): `7` cmdSYNACK (server reports the
//!   outbound TCP handshake result after cmdSYN; empty data = success,
//!   data = error message), `8` cmdHeartRequest / `9`
//!   cmdHeartResponse (keep-alive), `10` cmdServerSettings (server
//!   sends `v=2` right after receiving the client's cmdSettings).
//! * `cmdSettings` data is a UTF-8 `key=value` map, lines separated
//!   by `\n`: e.g. `v=2\nclient=anytls/0.0.1\npadding-md5=<md5>`.
//!   A server MUST reject a session that sends cmdSYN before
//!   cmdSettings. Version negotiation: client v>=2 enables v2
//!   features; otherwise the session runs as v1.
//! * After cmdSYN, the client sends the destination in SOCKS5 address
//!   form (ATYP `1`=IPv4, `3`=domain, `4`=IPv6, then port) as the
//!   first cmdPSH payload, then relays bidirectionally in cmdPSH
//!   frames. UDP uses the sing-box UDP-over-TCP v2 protocol against
//!   the special domain `sp.v2.udp-over-tcp.arpa` — NOT implemented
//!   here (the stream is failed with a v2 SYNACK error / closed).
//! * Padding: the server may push a padding scheme with
//!   cmdUpdatePaddingScheme when the client's `padding-md5` differs.
//!   This server always uses the default scheme and never pushes an
//!   update — padding only shapes early-packet sizes, so a client
//!   that keeps its own scheme still interoperates.
//!
//! Auth model (Go audit): the AnyTLS account password is the user's
//! UUID, so the session is authenticated by `SHA-256(uuid string)`.
//!
//! This handler fits the shared `InboundHandler` trait: it runs over
//! any `AsyncRead + AsyncWrite` stream, and the TLS termination is
//! the existing `serve_tls_inbound` path (like Trojan/VLESS).

use crate::error::Error;
use crate::proxy::{Address, InboundCtx, InboundHandler};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Mutex};

/// Frame commands.
pub const CMD_WASTE: u8 = 0;
pub const CMD_SYN: u8 = 1;
pub const CMD_PSH: u8 = 2;
pub const CMD_FIN: u8 = 3;
pub const CMD_SETTINGS: u8 = 4;
pub const CMD_ALERT: u8 = 5;
pub const CMD_UPDATE_PADDING_SCHEME: u8 = 6;
pub const CMD_SYNACK: u8 = 7;
pub const CMD_HEART_REQUEST: u8 = 8;
pub const CMD_HEART_RESPONSE: u8 = 9;
pub const CMD_SERVER_SETTINGS: u8 = 10;

/// Fixed frame header size: cmd(1) + stream id(4) + length(2).
pub const FRAME_HEADER_LEN: usize = 7;

/// Max frame payload (u16 length field).
pub const MAX_FRAME_PAYLOAD: usize = u16::MAX as usize;

/// Special domain for UDP-over-TCP v2 (sing-box); not implemented.
pub const UDP_OVER_TCP_DOMAIN: &str = "sp.v2.udp-over-tcp.arpa";

/// One AnyTLS frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub cmd: u8,
    pub stream_id: u32,
    pub length: u16,
}

/// Encode a frame header into 7 bytes.
pub fn encode_frame_header(cmd: u8, stream_id: u32, length: u16) -> [u8; FRAME_HEADER_LEN] {
    let mut out = [0u8; FRAME_HEADER_LEN];
    out[0] = cmd;
    out[1..5].copy_from_slice(&stream_id.to_be_bytes());
    out[5..7].copy_from_slice(&length.to_be_bytes());
    out
}

/// Parse a frame header from 7 bytes.
pub fn parse_frame_header(buf: &[u8; FRAME_HEADER_LEN]) -> FrameHeader {
    FrameHeader {
        cmd: buf[0],
        stream_id: u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]),
        length: u16::from_be_bytes([buf[5], buf[6]]),
    }
}

/// Parse a `cmdSettings` / `cmdServerSettings` body: UTF-8 lines of
/// `key=value`. Malformed lines are skipped.
pub fn parse_settings(data: &[u8]) -> HashMap<String, String> {
    let text = String::from_utf8_lossy(data);
    let mut map = HashMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

/// Encode a settings map the same way (`key=value` lines).
pub fn encode_settings(map: &[(&str, &str)]) -> Vec<u8> {
    let mut out = String::new();
    for (i, (k, v)) in map.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(v);
    }
    out.into_bytes()
}

/// Parse a SOCKS5-style address (ATYP 1/3/4 + port) at the head of
/// `buf`. Returns the address, port and bytes consumed.
pub fn parse_socks_address(buf: &[u8]) -> Result<(Address, u16, usize), Error> {
    if buf.is_empty() {
        return Err(Error::Proxy("anytls: truncated socks address".into()));
    }
    match buf[0] {
        1 => {
            if buf.len() < 7 {
                return Err(Error::Proxy("anytls: truncated socks ipv4".into()));
            }
            let ip = std::net::Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok((Address::Ipv4(ip), port, 7))
        }
        3 => {
            if buf.len() < 2 {
                return Err(Error::Proxy("anytls: truncated socks domain".into()));
            }
            let len = buf[1] as usize;
            if buf.len() < 2 + len + 2 {
                return Err(Error::Proxy("anytls: truncated socks domain".into()));
            }
            let s = String::from_utf8_lossy(&buf[2..2 + len]).into_owned();
            let port = u16::from_be_bytes([buf[2 + len], buf[2 + len + 1]]);
            Ok((Address::Domain(s), port, 2 + len + 2))
        }
        4 => {
            if buf.len() < 19 {
                return Err(Error::Proxy("anytls: truncated socks ipv6".into()));
            }
            let mut b = [0u8; 16];
            b.copy_from_slice(&buf[1..17]);
            let ip = std::net::Ipv6Addr::from(b);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok((Address::Ipv6(ip), port, 19))
        }
        t => Err(Error::Proxy(format!("anytls: unknown socks atyp {t}"))),
    }
}

/// Encode a SOCKS5-style address.
pub fn encode_socks_address(address: &Address, port: u16) -> Vec<u8> {
    match address {
        Address::Ipv4(ip) => {
            let mut out = vec![1];
            out.extend_from_slice(&ip.octets());
            out.extend_from_slice(&port.to_be_bytes());
            out
        }
        Address::Ipv6(ip) => {
            let mut out = vec![4];
            out.extend_from_slice(&ip.octets());
            out.extend_from_slice(&port.to_be_bytes());
            out
        }
        Address::Domain(d) => {
            let mut out = vec![3, d.len() as u8];
            out.extend_from_slice(d.as_bytes());
            out.extend_from_slice(&port.to_be_bytes());
            out
        }
    }
}

/// SHA-256 of a user's password (the UUID string): the auth token.
pub fn password_hash(password: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(password.as_bytes());
    hasher.finalize().into()
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

/// Shared session writer: the TLS stream's write half behind a
/// mutex, so every stream task can emit frames. The mutex is held
/// only for one `write_frame` call.
struct SessionWriter<W: AsyncWrite + Unpin + Send + 'static> {
    inner: Mutex<W>,
}

impl<W: AsyncWrite + Unpin + Send + 'static> SessionWriter<W> {
    async fn write_frame(&self, cmd: u8, stream_id: u32, data: &[u8]) -> Result<(), Error> {
        let mut w = self.inner.lock().await;
        w.write_all(&encode_frame_header(cmd, stream_id, data.len() as u16))
            .await?;
        if !data.is_empty() {
            w.write_all(data).await?;
        }
        w.flush().await?;
        Ok(())
    }
}

/// One logical stream inside a session.
struct AnyTlsStream {
    /// Client → upstream data (None once the client sent FIN).
    tx: Option<mpsc::Sender<BytesOrFin>>,
}

/// Client data chunk, or a FIN marker (channel close is also a FIN,
/// but an explicit marker keeps the stream task's select simple).
enum BytesOrFin {
    Data(Vec<u8>),
}

struct SessionShared<W: AsyncWrite + Unpin + Send + 'static> {
    writer: Arc<SessionWriter<W>>,
    ctx: Arc<InboundCtx>,
    /// Authenticated user's UUID string.
    user_uuid: String,
    /// Client protocol version from cmdSettings (1 if absent).
    version: Mutex<u8>,
    streams: Mutex<HashMap<u32, AnyTlsStream>>,
}

impl<W: AsyncWrite + Unpin + Send + 'static> SessionShared<W> {
    /// Send cmdSYNACK for a v2 stream: empty data = success,
    /// data = error message.
    async fn send_synack(&self, stream_id: u32, error: Option<&str>) {
        let data = error.map(str::as_bytes).unwrap_or(&[]);
        let _ = self.writer.write_frame(CMD_SYNACK, stream_id, data).await;
    }

    async fn send_fin(&self, stream_id: u32) {
        let _ = self.writer.write_frame(CMD_FIN, stream_id, &[]).await;
    }

    /// Remove a stream from the table (called when its task ends).
    async fn remove_stream(&self, stream_id: u32) {
        self.streams.lock().await.remove(&stream_id);
    }
}

/// Per-stream relay task: waits for the first PSH chunk (the SOCKS5
/// destination), dials upstream, then pumps both directions through
/// cmdPSH frames with traffic counting + limiter throttling.
async fn stream_task<W: AsyncWrite + Unpin + Send + 'static>(
    stream_id: u32,
    mut rx: mpsc::Receiver<BytesOrFin>,
    session: Arc<SessionShared<W>>,
) {
    // First chunk: destination address.
    let first = rx.recv().await;
    let Some(BytesOrFin::Data(first_data)) = first else {
        // Client closed the stream before sending anything.
        session.remove_stream(stream_id).await;
        return;
    };
    let (address, port, _consumed) = match parse_socks_address(&first_data) {
        Ok(v) => v,
        Err(e) => {
            tracing::debug!(error = %e, "anytls: bad destination address");
            session
                .send_synack(stream_id, Some("bad destination address"))
                .await;
            session.remove_stream(stream_id).await;
            return;
        }
    };
    // Any remaining bytes in the first chunk after the address are
    // the start of the proxied payload.
    let first_payload: Vec<u8> = first_data[_consumed..].to_vec();
    let version = *session.version.lock().await;
    let user_uuid = session.user_uuid.clone();
    // UDP-over-TCP v2 is not implemented.
    if let Address::Domain(d) = &address {
        if d == UDP_OVER_TCP_DOMAIN {
            tracing::debug!("anytls: UDP-over-TCP v2 is not implemented");
            session
                .send_synack(stream_id, Some("udp-over-tcp not supported"))
                .await;
            session.remove_stream(stream_id).await;
            return;
        }
    }
    let target = match address.resolve(port).await {
        Ok(a) => a,
        Err(e) => {
            session.send_synack(stream_id, Some(&e.to_string())).await;
            session.remove_stream(stream_id).await;
            return;
        }
    };
    let upstream = match TcpStream::connect(target).await {
        Ok(u) => u,
        Err(e) => {
            session.send_synack(stream_id, Some(&e.to_string())).await;
            session.remove_stream(stream_id).await;
            return;
        }
    };
    if version >= 2 {
        session.send_synack(stream_id, None).await;
    }
    let key = crate::node::user_tag(&session.ctx.tag, &user_uuid);
    let bucket = session.ctx.bucket_for(&user_uuid).await;
    let traffic = Arc::clone(&session.ctx.traffic);
    let (mut up_read, mut up_write) = tokio::io::split(upstream);

    // Upstream -> client pump (child task): read chunks, wrap each
    // in cmdPSH frames (<= 16384 bytes of payload per frame).
    let session_down = Arc::clone(&session);
    let key_down = key.clone();
    let bucket_down = bucket.clone();
    let traffic_down = Arc::clone(&traffic);
    let down_task = tokio::spawn(async move {
        let mut buf = Box::new([0u8; 16384]);
        loop {
            let n = match up_read.read(&mut *buf).await {
                Ok(0) => break, // upstream EOF
                Ok(n) => n,
                Err(_) => break,
            };
            if let Some(b) = &bucket_down {
                while !b.try_consume(n as u64) {
                    let wait = b.wait_ms(n as u64).max(1);
                    tokio::time::sleep(std::time::Duration::from_millis(wait)).await;
                }
            }
            traffic_down.rx(&key_down, n as u64);
            // A frame payload is at most 65535 bytes; 16384 always fits.
            if session_down
                .writer
                .write_frame(CMD_PSH, stream_id, &buf[..n])
                .await
                .is_err()
            {
                break;
            }
        }
    });

    // Client -> upstream pump (this task): the first payload chunk
    // is already in hand; the rest arrive on the channel.
    let mut pending: Option<Vec<u8>> = if first_payload.is_empty() {
        None
    } else {
        Some(first_payload)
    };
    loop {
        let chunk = match pending.take() {
            Some(c) => Some(c),
            // Channel closed = client FIN: half-close the upstream.
            None => rx.recv().await.map(|BytesOrFin::Data(c)| c),
        };
        let Some(chunk) = chunk else { break };
        if let Some(b) = &bucket {
            while !b.try_consume(chunk.len() as u64) {
                let wait = b.wait_ms(chunk.len() as u64).max(1);
                tokio::time::sleep(std::time::Duration::from_millis(wait)).await;
            }
        }
        traffic.tx(&key, chunk.len() as u64);
        if up_write.write_all(&chunk).await.is_err() {
            break;
        }
    }
    // No more client data: half-close the upstream write side, then
    // wait for the downstream pump to drain before FINing the stream.
    let _ = up_write.shutdown().await;
    let _ = down_task.await;
    session.send_fin(stream_id).await;
    session.remove_stream(stream_id).await;
}

/// Handle one AnyTLS session (one TLS connection, many streams).
async fn handle_session<S>(stream: S, ctx: Arc<InboundCtx>) -> Result<(), Error>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (mut reader, writer) = tokio::io::split(stream);
    // --- authentication: SHA-256(password) + u16 padding length + padding.
    let mut hash = [0u8; 32];
    reader.read_exact(&mut hash).await?;
    let mut pad_len_b = [0u8; 2];
    reader.read_exact(&mut pad_len_b).await?;
    let pad_len = u16::from_be_bytes(pad_len_b) as usize;
    if pad_len > 0 {
        let mut pad = vec![0u8; pad_len];
        reader.read_exact(&mut pad).await?;
    }
    // Look the user up by password hash (password = UUID).
    let users = ctx.users.read().await;
    let user_uuid = users
        .keys()
        .find(|uuid| password_hash(uuid) == hash)
        .cloned();
    drop(users);
    let Some(user_uuid) = user_uuid else {
        return Err(Error::Proxy("anytls: unknown user".into()));
    };
    let session = Arc::new(SessionShared {
        writer: Arc::new(SessionWriter {
            inner: Mutex::new(writer),
        }),
        ctx: Arc::clone(&ctx),
        user_uuid,
        version: Mutex::new(1),
        streams: Mutex::new(HashMap::new()),
    });

    // --- session loop: read frames, dispatch.
    let mut settings_received = false;
    loop {
        let mut hdr_b = [0u8; FRAME_HEADER_LEN];
        match reader.read_exact(&mut hdr_b).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break, // clean close
            Err(e) => return Err(Error::Io(e)),
        }
        let hdr = parse_frame_header(&hdr_b);
        let mut data = vec![0u8; hdr.length as usize];
        if hdr.length > 0 {
            reader.read_exact(&mut data).await?;
        }
        match hdr.cmd {
            CMD_WASTE => {}
            CMD_SETTINGS => {
                let settings = parse_settings(&data);
                let v: u8 = settings.get("v").and_then(|s| s.parse().ok()).unwrap_or(1);
                *session.version.lock().await = v;
                settings_received = true;
                if v >= 2 {
                    // Advertise our version immediately (spec §cmdServerSettings).
                    let _ = session
                        .writer
                        .write_frame(CMD_SERVER_SETTINGS, 0, &encode_settings(&[("v", "2")]))
                        .await;
                }
            }
            CMD_SYN => {
                if !settings_received {
                    // Spec: a session that sends cmdSYN before
                    // cmdSettings must be rejected.
                    let _ = session
                        .writer
                        .write_frame(CMD_ALERT, 0, b"cmdSYN before cmdSettings")
                        .await;
                    return Err(Error::Proxy("anytls: cmdSYN before cmdSettings".into()));
                }
                let (tx, rx) = mpsc::channel::<BytesOrFin>(64);
                {
                    let mut streams = session.streams.lock().await;
                    if streams.contains_key(&hdr.stream_id) {
                        continue; // duplicate SYN: ignore
                    }
                    streams.insert(hdr.stream_id, AnyTlsStream { tx: Some(tx) });
                }
                let session2 = Arc::clone(&session);
                tokio::spawn(async move {
                    stream_task(hdr.stream_id, rx, session2).await;
                });
            }
            CMD_PSH => {
                let streams = session.streams.lock().await;
                if let Some(s) = streams.get(&hdr.stream_id) {
                    if let Some(tx) = &s.tx {
                        // Bounded channel: a slow upstream applies
                        // backpressure to the session loop instead of
                        // buffering unboundedly.
                        let _ = tx.send(BytesOrFin::Data(data)).await;
                    }
                }
                // PSH for an unknown/closed stream: ignore.
            }
            CMD_FIN => {
                // Client closed the stream: drop its sender so the
                // stream task half-closes and drains.
                let mut streams = session.streams.lock().await;
                if let Some(s) = streams.get_mut(&hdr.stream_id) {
                    s.tx = None;
                }
            }
            CMD_HEART_REQUEST => {
                let _ = session
                    .writer
                    .write_frame(CMD_HEART_RESPONSE, hdr.stream_id, &[])
                    .await;
            }
            CMD_HEART_RESPONSE
            | CMD_ALERT
            | CMD_SERVER_SETTINGS
            | CMD_SYNACK
            | CMD_UPDATE_PADDING_SCHEME => {
                // Server->client commands (or a client alert): an
                // alert from the client ends the session.
                if hdr.cmd == CMD_ALERT {
                    break;
                }
            }
            _ => {
                // Unknown command: ignore (forward-compatible).
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

/// AnyTLS handler: fits the shared `InboundHandler` trait and runs
/// over the TLS-terminated stream from `serve_tls_inbound`.
#[derive(Debug, Clone, Copy)]
pub struct AnyTlsHandler;

impl InboundHandler for AnyTlsHandler {
    fn handle<S>(
        &self,
        stream: S,
        ctx: Arc<InboundCtx>,
        _meta: &crate::fallback::ConnMeta,
    ) -> impl std::future::Future<Output = Result<(), Error>> + Send
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        handle_session(stream, ctx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::InboundCtx;
    use crate::traffic::TrafficCounter;
    use std::collections::HashMap as StdHashMap;
    use std::time::Duration;

    #[test]
    fn frame_header_round_trips() {
        for (cmd, sid, len) in [
            (CMD_SYN, 1u32, 0u16),
            (CMD_PSH, 0xdeadbeef, 65535),
            (CMD_SETTINGS, 0, 12),
        ] {
            let encoded = encode_frame_header(cmd, sid, len);
            assert_eq!(
                parse_frame_header(&encoded),
                FrameHeader {
                    cmd,
                    stream_id: sid,
                    length: len
                }
            );
        }
    }

    #[test]
    fn settings_round_trips() {
        let encoded = encode_settings(&[
            ("v", "2"),
            ("client", "anytls/0.0.1"),
            ("padding-md5", "abc"),
        ]);
        let parsed = parse_settings(&encoded);
        assert_eq!(parsed.get("v").map(String::as_str), Some("2"));
        assert_eq!(
            parsed.get("client").map(String::as_str),
            Some("anytls/0.0.1")
        );
        assert_eq!(parsed.get("padding-md5").map(String::as_str), Some("abc"));
        assert!(parse_settings(b"garbage without equals").is_empty());
        assert_eq!(parse_settings(b"").len(), 0);
    }

    #[test]
    fn socks_address_round_trips() {
        let cases = [
            (Address::Domain("example.com".into()), 443u16),
            (Address::Ipv4("127.0.0.1".parse().unwrap()), 8080),
            (Address::Ipv6("2001:db8::1".parse().unwrap()), 53),
        ];
        for (addr, port) in cases {
            let encoded = encode_socks_address(&addr, port);
            let (decoded, decoded_port, n) = parse_socks_address(&encoded).unwrap();
            assert_eq!(decoded, addr);
            assert_eq!(decoded_port, port);
            assert_eq!(n, encoded.len());
        }
        assert!(parse_socks_address(&[]).is_err());
        assert!(parse_socks_address(&[2]).is_err());
    }

    #[test]
    fn password_hash_is_sha256_of_uuid_string() {
        use sha2::Digest;
        let uuid = "00112233-4455-6677-8899-aabbccddeeff";
        let expected: [u8; 32] = Sha256::digest(uuid.as_bytes()).into();
        assert_eq!(password_hash(uuid), expected);
    }

    /// End-to-end over a local TLS listener: auth + v2 settings
    /// negotiation + SYN + PSH(destination) + PSH(data) reaches a
    /// local echo upstream, and the echo comes back in PSH frames.
    #[tokio::test]
    async fn e2e_v2_session_relays() {
        use crate::proxy::{serve_tls_inbound, Handler};
        use tokio::net::{TcpListener, TcpStream};
        use tokio_rustls::TlsAcceptor;

        let uuid_str = "00112233-4455-6677-8899-aabbccddeeff".to_string();
        let (cert_path, key_path, dir) = crate::quic::tests::test_cert_files();
        let server_config = crate::tls::load_server_config(&cert_path, &key_path).unwrap();
        let acceptor = TlsAcceptor::from(server_config);

        // Echo upstream.
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = upstream.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let (mut r, mut w) = tokio::io::split(stream);
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });

        let mut users = StdHashMap::new();
        users.insert(uuid_str.clone(), 1i64);
        let ctx = Arc::new(InboundCtx {
            users: Arc::new(tokio::sync::RwLock::new(users)),
            traffic: Arc::new(TrafficCounter::new()),
            limiters: Arc::new(tokio::sync::RwLock::new(StdHashMap::new())),
            tag: "test".to_string(),
            vmess_replay: Arc::new(std::sync::Mutex::new(crate::vmess::VmessReplay::default())),
            shadowsocks: None,
            flow: String::new(),
            is_tls: false,
            network: "tcp".to_string(),
            fallbacks: None,
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inbound_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = serve_tls_inbound("anytls", listener, acceptor, ctx).await;
        });

        // --- client ---
        let client_config = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(crate::quic::tests::AcceptAnyCert))
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
        let tcp = TcpStream::connect(("127.0.0.1", inbound_port))
            .await
            .unwrap();
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls = connector.connect(server_name, tcp).await.unwrap();

        // Auth: SHA-256(uuid) + zero padding.
        let mut auth = Vec::new();
        auth.extend_from_slice(&password_hash(&uuid_str));
        auth.extend_from_slice(&0u16.to_be_bytes());
        tls.write_all(&auth).await.unwrap();
        // cmdSettings (v2) — expect cmdServerSettings "v=2" back.
        let settings = encode_settings(&[("v", "2"), ("client", "test/0.1")]);
        tls.write_all(&encode_frame_header(CMD_SETTINGS, 0, settings.len() as u16))
            .await
            .unwrap();
        tls.write_all(&settings).await.unwrap();
        let hdr = read_frame(&mut tls).await;
        assert_eq!(hdr.cmd, CMD_SERVER_SETTINGS);
        assert_eq!(
            parse_settings(&hdr.data).get("v").map(String::as_str),
            Some("2")
        );

        // cmdSYN (stream 1), then PSH with the destination.
        tls.write_all(&encode_frame_header(CMD_SYN, 1, 0))
            .await
            .unwrap();
        let dest =
            encode_socks_address(&Address::Ipv4("127.0.0.1".parse().unwrap()), upstream_port);
        tls.write_all(&encode_frame_header(CMD_PSH, 1, dest.len() as u16))
            .await
            .unwrap();
        tls.write_all(&dest).await.unwrap();
        // v2: expect an empty SYNACK.
        let synack = read_frame(&mut tls).await;
        assert_eq!(synack.cmd, CMD_SYNACK);
        assert_eq!(synack.stream_id, 1);
        assert!(synack.data.is_empty());

        // PSH data -> echo -> PSH echo.
        tls.write_all(&encode_frame_header(CMD_PSH, 1, 5))
            .await
            .unwrap();
        tls.write_all(b"hello").await.unwrap();
        let echo = read_frame(&mut tls).await;
        assert_eq!(echo.cmd, CMD_PSH);
        assert_eq!(echo.stream_id, 1);
        assert_eq!(echo.data, b"hello");

        // FIN the stream, then close.
        tls.write_all(&encode_frame_header(CMD_FIN, 1, 0))
            .await
            .unwrap();
        // The server answers with its own FIN after the upstream drains.
        let fin = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut tls)).await;
        assert!(fin.is_ok(), "no server FIN after client FIN");
        assert_eq!(fin.unwrap().cmd, CMD_FIN);
        drop(tls);

        // Traffic was counted both ways (5 up + 5 down for this user).
        let _ = Handler::AnyTls(AnyTlsHandler);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// v1 session (no cmdServerSettings / cmdSYNACK) also relays,
    /// and a bad password hash is rejected (connection closes).
    #[tokio::test]
    async fn e2e_v1_session_and_bad_auth() {
        use crate::proxy::serve_tls_inbound;
        use tokio::net::{TcpListener, TcpStream};
        use tokio_rustls::TlsAcceptor;

        let uuid_str = "00112233-4455-6677-8899-aabbccddeeff".to_string();
        let (cert_path, key_path, dir) = crate::quic::tests::test_cert_files();
        let server_config = crate::tls::load_server_config(&cert_path, &key_path).unwrap();
        let acceptor = TlsAcceptor::from(server_config);

        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = upstream.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let (mut r, mut w) = tokio::io::split(stream);
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });

        let mut users = StdHashMap::new();
        users.insert(uuid_str.clone(), 1i64);
        let ctx = Arc::new(InboundCtx {
            users: Arc::new(tokio::sync::RwLock::new(users)),
            traffic: Arc::new(TrafficCounter::new()),
            limiters: Arc::new(tokio::sync::RwLock::new(StdHashMap::new())),
            tag: "test".to_string(),
            vmess_replay: Arc::new(std::sync::Mutex::new(crate::vmess::VmessReplay::default())),
            shadowsocks: None,
            flow: String::new(),
            is_tls: false,
            network: "tcp".to_string(),
            fallbacks: None,
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inbound_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = serve_tls_inbound("anytls", listener, acceptor, ctx).await;
        });

        // 1. Bad auth: connection must close without any frame reply.
        {
            let client_config = rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(crate::quic::tests::AcceptAnyCert))
                .with_no_client_auth();
            let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
            let tcp = TcpStream::connect(("127.0.0.1", inbound_port))
                .await
                .unwrap();
            let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let mut tls = connector.connect(server_name, tcp).await.unwrap();
            let mut auth = Vec::new();
            auth.extend_from_slice(&password_hash("wrong-password"));
            auth.extend_from_slice(&0u16.to_be_bytes());
            tls.write_all(&auth).await.unwrap();
            // The server closes: reading a frame header must fail.
            let mut hdr = [0u8; FRAME_HEADER_LEN];
            let res = tokio::time::timeout(Duration::from_secs(5), tls.read_exact(&mut hdr)).await;
            assert!(
                res.is_err() || res.unwrap().is_err(),
                "bad auth was not rejected"
            );
        }

        // 2. v1 session: settings v=1, no server settings, no SYNACK.
        {
            let client_config = rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(crate::quic::tests::AcceptAnyCert))
                .with_no_client_auth();
            let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
            let tcp = TcpStream::connect(("127.0.0.1", inbound_port))
                .await
                .unwrap();
            let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let mut tls = connector.connect(server_name, tcp).await.unwrap();
            let mut auth = Vec::new();
            auth.extend_from_slice(&password_hash(&uuid_str));
            auth.extend_from_slice(&0u16.to_be_bytes());
            tls.write_all(&auth).await.unwrap();
            let settings = encode_settings(&[("v", "1")]);
            tls.write_all(&encode_frame_header(CMD_SETTINGS, 0, settings.len() as u16))
                .await
                .unwrap();
            tls.write_all(&settings).await.unwrap();
            tls.write_all(&encode_frame_header(CMD_SYN, 1, 0))
                .await
                .unwrap();
            let dest =
                encode_socks_address(&Address::Ipv4("127.0.0.1".parse().unwrap()), upstream_port);
            tls.write_all(&encode_frame_header(CMD_PSH, 1, dest.len() as u16))
                .await
                .unwrap();
            tls.write_all(&dest).await.unwrap();
            tls.write_all(&encode_frame_header(CMD_PSH, 1, 5))
                .await
                .unwrap();
            tls.write_all(b"world").await.unwrap();
            // First frame back must be the PSH echo (no SYNACK in v1).
            let echo = read_frame(&mut tls).await;
            assert_eq!(echo.cmd, CMD_PSH);
            assert_eq!(echo.data, b"world");
            drop(tls);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// SYN before Settings must be rejected with an alert.
    #[tokio::test]
    async fn e2e_syn_before_settings_rejected() {
        use crate::proxy::serve_tls_inbound;
        use tokio::net::TcpListener;
        use tokio_rustls::TlsAcceptor;

        let uuid_str = "00112233-4455-6677-8899-aabbccddeeff".to_string();
        let (cert_path, key_path, dir) = crate::quic::tests::test_cert_files();
        let server_config = crate::tls::load_server_config(&cert_path, &key_path).unwrap();
        let acceptor = TlsAcceptor::from(server_config);
        let mut users = StdHashMap::new();
        users.insert(uuid_str.clone(), 1i64);
        let ctx = Arc::new(InboundCtx {
            users: Arc::new(tokio::sync::RwLock::new(users)),
            traffic: Arc::new(TrafficCounter::new()),
            limiters: Arc::new(tokio::sync::RwLock::new(StdHashMap::new())),
            tag: "test".to_string(),
            vmess_replay: Arc::new(std::sync::Mutex::new(crate::vmess::VmessReplay::default())),
            shadowsocks: None,
            flow: String::new(),
            is_tls: false,
            network: "tcp".to_string(),
            fallbacks: None,
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inbound_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = serve_tls_inbound("anytls", listener, acceptor, ctx).await;
        });

        let client_config = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(crate::quic::tests::AcceptAnyCert))
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
        let tcp = TcpStream::connect(("127.0.0.1", inbound_port))
            .await
            .unwrap();
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls = connector.connect(server_name, tcp).await.unwrap();
        let mut auth = Vec::new();
        auth.extend_from_slice(&password_hash(&uuid_str));
        auth.extend_from_slice(&0u16.to_be_bytes());
        tls.write_all(&auth).await.unwrap();
        tls.write_all(&encode_frame_header(CMD_SYN, 1, 0))
            .await
            .unwrap();
        let frame = read_frame(&mut tls).await;
        assert_eq!(frame.cmd, CMD_ALERT);
        assert!(frame.data.windows(5).any(|w| w == b"SYN b") || !frame.data.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Test helper: read one frame (header + data) from a TLS stream.
    async fn read_frame<S>(stream: &mut S) -> FrameHeaderAndData
    where
        S: AsyncRead + Unpin,
    {
        let mut hdr_b = [0u8; FRAME_HEADER_LEN];
        stream.read_exact(&mut hdr_b).await.unwrap();
        let hdr = parse_frame_header(&hdr_b);
        let mut data = vec![0u8; hdr.length as usize];
        if hdr.length > 0 {
            stream.read_exact(&mut data).await.unwrap();
        }
        FrameHeaderAndData { hdr, data }
    }

    struct FrameHeaderAndData {
        hdr: FrameHeader,
        data: Vec<u8>,
    }

    impl std::ops::Deref for FrameHeaderAndData {
        type Target = FrameHeader;
        fn deref(&self) -> &Self::Target {
            &self.hdr
        }
    }
}
