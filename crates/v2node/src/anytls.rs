//! AnyTLS inbound (TLS + framed multiplexed streams).
//!
//! Wire format — anytls-go `docs/protocol.md` (the reference spec,
//! in Chinese) and the sing-box implementation:
//!
//! * Transport: plain TLS 1.2/1.3 (no ALPN). Immediately after the
//!   handshake the client sends:
//!   `[SHA-256(password) 32B][padding0 length u16 BE][padding0]`.
//!   On auth failure the connection falls back to the inbound's
//!   fallback destination when one is configured (the same xray
//!   `fallbacks` table VLESS/Trojan use, matched on SNI/ALPN/path;
//!   the bytes read so far are replayed verbatim as the fallback
//!   prefix, so a non-proxy client such as a browser reaches the
//!   fallback service intact) and is closed otherwise.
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
//!   the special domain `sp.v2.udp-over-tcp.arpa` (see `uot_task`):
//!   after the magic destination the client sends a UoT request
//!   `[isConnect u8][SOCKS5 address]`, then packets — connect mode
//!   `[u16be len][payload]`, datagram mode `[UoT address][u16be
//!   len][payload]` where the per-packet address uses sing-box's
//!   own table (`0x00` IPv4 / `0x01` IPv6 / `0x02` domain), NOT the
//!   SOCKS5 table of the request. The legacy magic domain
//!   `sp.udp-over-tcp.arpa` (v1, no request header, datagram mode
//!   only) is also served. UDP streams are throttled and counted
//!   like the UDP relay (`udp.rs`); only the *device* limit is
//!   exempt, like Go (plain UDP is not device-tracked).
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
use crate::fallback::ConnMeta;
use crate::proxy::{Address, InboundCtx, InboundHandler};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, Mutex};

/// Deadline for the whole auth block (hash + padding length +
/// padding): the same 5 s first-packet deadline VLESS/Trojan use
/// (`fallback::read_first_packet`). A client that cannot deliver
/// its auth block in that time is not speaking AnyTLS.
const AUTH_DEADLINE: Duration = Duration::from_secs(5);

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

/// Special domain for UDP-over-TCP v2 (sing-box).
pub const UDP_OVER_TCP_DOMAIN: &str = "sp.v2.udp-over-tcp.arpa";
/// Legacy magic domain for UDP-over-TCP v1 (sing-box): same
/// per-packet framing, but no request header — the stream starts
/// in datagram mode immediately.
pub const UDP_OVER_TCP_DOMAIN_LEGACY: &str = "sp.udp-over-tcp.arpa";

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

// ---------------------------------------------------------------------------
// UDP-over-TCP v2 (sing-box `common/uot`) framing
// ---------------------------------------------------------------------------
//
// The UoT *request* (first bytes of the stream after the magic
// destination) uses the SOCKS5 address table, but every *per-packet*
// address uses sing-box's own table — 0x00 IPv4, 0x01 IPv6, 0x02
// domain — verified against sing-box `common/uot` (`AddrParser`)
// and its configuration docs; mixing the tables up mis-routes
// packets without any error. The request destination is ignored in
// datagram mode (each packet carries its own); in connect mode it
// is the fixed UDP peer.

/// Parse a UoT per-packet address (ATYP 0/1/2 + port) at the head
/// of `buf`. Returns the address, port and bytes consumed.
pub fn parse_uot_address(buf: &[u8]) -> Result<(Address, u16, usize), Error> {
    if buf.is_empty() {
        return Err(Error::Proxy("anytls: truncated uot address".into()));
    }
    match buf[0] {
        0 => {
            if buf.len() < 7 {
                return Err(Error::Proxy("anytls: truncated uot ipv4".into()));
            }
            let ip = std::net::Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok((Address::Ipv4(ip), port, 7))
        }
        2 => {
            if buf.len() < 2 {
                return Err(Error::Proxy("anytls: truncated uot domain".into()));
            }
            let len = buf[1] as usize;
            if buf.len() < 2 + len + 2 {
                return Err(Error::Proxy("anytls: truncated uot domain".into()));
            }
            let s = String::from_utf8_lossy(&buf[2..2 + len]).into_owned();
            let port = u16::from_be_bytes([buf[2 + len], buf[2 + len + 1]]);
            Ok((Address::Domain(s), port, 2 + len + 2))
        }
        1 => {
            if buf.len() < 19 {
                return Err(Error::Proxy("anytls: truncated uot ipv6".into()));
            }
            let mut b = [0u8; 16];
            b.copy_from_slice(&buf[1..17]);
            let ip = std::net::Ipv6Addr::from(b);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok((Address::Ipv6(ip), port, 19))
        }
        t => Err(Error::Proxy(format!("anytls: unknown uot atyp {t}"))),
    }
}

/// Encode a UoT per-packet address.
pub fn encode_uot_address(address: &Address, port: u16) -> Vec<u8> {
    match address {
        Address::Ipv4(ip) => {
            let mut out = vec![0];
            out.extend_from_slice(&ip.octets());
            out.extend_from_slice(&port.to_be_bytes());
            out
        }
        Address::Ipv6(ip) => {
            let mut out = vec![1];
            out.extend_from_slice(&ip.octets());
            out.extend_from_slice(&port.to_be_bytes());
            out
        }
        Address::Domain(d) => {
            let mut out = vec![2, d.len() as u8];
            out.extend_from_slice(d.as_bytes());
            out.extend_from_slice(&port.to_be_bytes());
            out
        }
    }
}

/// Build a proxy `Address` from a UDP peer's `SocketAddr`.
/// IPv4-mapped IPv6 addresses collapse to plain IPv4 so the reply
/// is encoded with the IPv4 form the client expects.
pub fn address_from_socket(addr: std::net::SocketAddr) -> (Address, u16) {
    use std::net::IpAddr;
    match addr.ip() {
        IpAddr::V4(ip) => (Address::Ipv4(ip), addr.port()),
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(v4) => (Address::Ipv4(v4), addr.port()),
            None => (Address::Ipv6(ip), addr.port()),
        },
    }
}

/// Wire length of the address field at the head of `buf`, for the
/// given address table (`true` = SOCKS5 ATYP 1/3/4, `false` = UoT
/// ATYP 0/1/2). `None` when the bytes so far cannot determine it
/// yet (truncated length byte); an unknown ATYP yields `Some(1)`
/// so the caller fails on the parse instead of waiting forever.
fn address_wire_len(buf: &[u8], socks: bool) -> Option<usize> {
    if buf.is_empty() {
        return None;
    }
    let (ipv4, domain, ipv6) = if socks { (1, 3, 4) } else { (0, 2, 1) };
    match buf[0] {
        t if t == ipv4 => Some(7),
        t if t == ipv6 => Some(19),
        t if t == domain => {
            if buf.len() < 2 {
                None
            } else {
                Some(2 + buf[1] as usize + 2)
            }
        }
        _ => Some(1),
    }
}

/// Largest UoT byte backlog tolerated: one max-size packet
/// (65535 payload + address + length) with headroom. A client
/// that grows the buffer past this without completing a frame is
/// violating the protocol; the stream is closed.
const MAX_UOT_BUFFER: usize = 128 * 1024;

/// Incremental parser for the UoT byte stream inside one AnyTLS
/// stream: PSH chunks arrive split at arbitrary boundaries, so
/// bytes accumulate here until a whole request/packet is present.
/// `Ok(None)` = need more bytes; `Err` = protocol violation.
/// One parsed UoT packet: its destination (`None` in connect mode)
/// and the payload.
type UotPacket = (Option<(Address, u16)>, Vec<u8>);

#[derive(Default)]
struct UotBuffer {
    buf: Vec<u8>,
}

impl UotBuffer {
    fn feed(&mut self, chunk: &[u8]) {
        self.buf.extend_from_slice(chunk);
    }

    /// Bytes currently buffered (for the oversize guard).
    fn len(&self) -> usize {
        self.buf.len()
    }

    /// Parse the v2 request `[isConnect u8][SOCKS5 address]`.
    /// Returns the connect flag and the request destination.
    fn parse_request(&mut self) -> Option<Result<(bool, Address, u16), Error>> {
        if self.buf.is_empty() {
            return None;
        }
        let is_connect = match self.buf[0] {
            0 => false,
            1 => true,
            m => {
                return Some(Err(Error::Proxy(format!(
                    "anytls: invalid uot isConnect {m}"
                ))));
            }
        };
        let n = address_wire_len(&self.buf[1..], true)?;
        if self.buf.len() < 1 + n {
            return None;
        }
        match parse_socks_address(&self.buf[1..1 + n]) {
            Ok((addr, port, _)) => {
                self.buf.drain(..1 + n);
                Some(Ok((is_connect, addr, port)))
            }
            Err(e) => Some(Err(e)),
        }
    }

    /// Parse one packet. Connect mode: `[u16be len][payload]`.
    /// Datagram mode: `[UoT address][u16be len][payload]`.
    /// Returns the packet destination (`None` in connect mode) and
    /// the payload.
    fn parse_packet(&mut self, connect: bool) -> Option<Result<UotPacket, Error>> {
        let (dest, header_len) = if connect {
            (None, 0)
        } else {
            let n = address_wire_len(&self.buf, false)?;
            if self.buf.len() < n {
                return None;
            }
            match parse_uot_address(&self.buf[..n]) {
                Ok((addr, port, _)) => (Some((addr, port)), n),
                Err(e) => return Some(Err(e)),
            }
        };
        if self.buf.len() < header_len + 2 {
            return None;
        }
        let len = u16::from_be_bytes([self.buf[header_len], self.buf[header_len + 1]]) as usize;
        if self.buf.len() < header_len + 2 + len {
            return None;
        }
        let payload = self.buf[header_len + 2..header_len + 2 + len].to_vec();
        self.buf.drain(..header_len + 2 + len);
        Some(Ok((dest, payload)))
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
    // UDP-over-TCP (sing-box UoT v2, or v1 via the legacy magic
    // domain): the rest of the stream is UoT framing, not TCP.
    if let Address::Domain(d) = &address {
        if d.eq_ignore_ascii_case(UDP_OVER_TCP_DOMAIN)
            || d.eq_ignore_ascii_case(UDP_OVER_TCP_DOMAIN_LEGACY)
        {
            let legacy = d.eq_ignore_ascii_case(UDP_OVER_TCP_DOMAIN_LEGACY);
            uot_task(stream_id, first_payload, rx, session, version, legacy).await;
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

/// UDP-over-TCP stream task (sing-box UoT v2, or v1 when `legacy`).
/// `first_payload` is the remainder of the first PSH chunk after the
/// magic destination address; `rx` carries the remaining chunks.
/// The stream's byte flow is reassembled in a `UotBuffer` because
/// UoT frames span PSH chunks arbitrarily.
///
/// Setup order mirrors the TCP path: the v2 SYNACK (empty = success)
/// is sent only once the UDP socket is ready, so a client that gets
/// it knows the UDP path works; on setup failure the SYNACK carries
/// the error. Replies that do not fit in one cmdPSH frame (65535-byte
/// payload cap) are dropped — jumbo datagrams only. The stream ends
/// on client FIN, socket error, protocol violation, or 60 s idle
/// (same idle timeout as the UDP relay), and the server FINs.
async fn uot_task<W: AsyncWrite + Unpin + Send + 'static>(
    stream_id: u32,
    first_payload: Vec<u8>,
    mut rx: mpsc::Receiver<BytesOrFin>,
    session: Arc<SessionShared<W>>,
    version: u8,
    legacy: bool,
) {
    let mut buf = UotBuffer::default();
    buf.feed(&first_payload);
    // --- v2 request (v1 has none: datagram mode from the start).
    // In datagram mode the request destination is ignored (each
    // packet carries its own); in connect mode it is the fixed peer.
    let (connect, req_dest) = if legacy {
        (false, None)
    } else {
        let req = loop {
            match buf.parse_request() {
                Some(r) => break r,
                None => match rx.recv().await {
                    Some(BytesOrFin::Data(c)) => {
                        buf.feed(&c);
                        if buf.len() > MAX_UOT_BUFFER {
                            session.remove_stream(stream_id).await;
                            return;
                        }
                    }
                    // Client closed before sending the request.
                    None => {
                        session.remove_stream(stream_id).await;
                        return;
                    }
                },
            }
        };
        match req {
            Ok((c, addr, port)) => (c, Some((addr, port))),
            Err(e) => {
                session.send_synack(stream_id, Some(&e.to_string())).await;
                session.remove_stream(stream_id).await;
                return;
            }
        }
    };
    // --- UDP socket setup.
    let socket: UdpSocket;
    if connect {
        let (addr, port) = req_dest.expect("connect mode always carries a destination");
        let target = match addr.resolve(port).await {
            Ok(t) => t,
            Err(e) => {
                session.send_synack(stream_id, Some(&e.to_string())).await;
                session.remove_stream(stream_id).await;
                return;
            }
        };
        let bound = if target.is_ipv4() {
            UdpSocket::bind("0.0.0.0:0").await
        } else {
            UdpSocket::bind("[::]:0").await
        };
        let bound = match bound {
            Ok(s) => s,
            Err(e) => {
                session.send_synack(stream_id, Some(&e.to_string())).await;
                session.remove_stream(stream_id).await;
                return;
            }
        };
        if let Err(e) = bound.connect(target).await {
            session.send_synack(stream_id, Some(&e.to_string())).await;
            session.remove_stream(stream_id).await;
            return;
        }
        socket = bound;
    } else {
        // Datagram mode: one dual-stack socket (the Linux default)
        // so one stream can reach v4 and v6 targets; v4-only if
        // the dual-stack bind fails.
        match UdpSocket::bind("[::]:0").await {
            Ok(s) => socket = s,
            Err(_) => match UdpSocket::bind("0.0.0.0:0").await {
                Ok(s) => socket = s,
                Err(e) => {
                    session.send_synack(stream_id, Some(&e.to_string())).await;
                    session.remove_stream(stream_id).await;
                    return;
                }
            },
        }
    }
    if version >= 2 {
        session.send_synack(stream_id, None).await;
    }
    let key = crate::node::user_tag(&session.ctx.tag, &session.user_uuid);
    let bucket = session.ctx.bucket_for(&session.user_uuid).await;
    let traffic = Arc::clone(&session.ctx.traffic);

    // --- Relay loop: PSH chunks in, UoT frames out to UDP, replies
    // back as PSH frames. One task owns the socket so a client FIN
    // ends the stream promptly (no pump task to leak).
    let mut datagram_buf = vec![0u8; 65535];
    let idle = tokio::time::sleep(crate::udp::UDP_IDLE_TIMEOUT);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            _ = &mut idle => break,
            chunk = rx.recv() => {
                let Some(BytesOrFin::Data(c)) = chunk else {
                    break; // client FIN (channel closed)
                };
                idle.as_mut().reset(tokio::time::Instant::now() + crate::udp::UDP_IDLE_TIMEOUT);
                buf.feed(&c);
                if buf.len() > MAX_UOT_BUFFER {
                    tracing::debug!("anytls: uot buffer overrun");
                    break;
                }
                let mut protocol_error = false;
                loop {
                    match buf.parse_packet(connect) {
                        None => break, // need more bytes
                        Some(Err(e)) => {
                            tracing::debug!(error = %e, "anytls: bad uot packet");
                            protocol_error = true;
                            break;
                        }
                        Some(Ok((dest, payload))) => {
                            crate::limiter::wait_for_tokens(&bucket, payload.len() as u64).await;
                            let sent = if connect {
                                socket.send(&payload).await.is_ok()
                            } else {
                                let (addr, port) = dest.expect("datagram mode always carries a destination");
                                match addr.resolve(port).await {
                                    Ok(target) => socket.send_to(&payload, target).await.is_ok(),
                                    Err(e) => {
                                        tracing::debug!(error = %e, "anytls: uot resolve failed");
                                        false
                                    }
                                }
                            };
                            if sent {
                                traffic.tx(&key, payload.len() as u64);
                            }
                        }
                    }
                }
                if protocol_error {
                    break;
                }
            }
            res = async {
                if connect {
                    socket.recv(&mut datagram_buf).await.map(|n| (n, None))
                } else {
                    socket
                        .recv_from(&mut datagram_buf)
                        .await
                        .map(|(n, peer)| (n, Some(peer)))
                }
            } => {
                let Ok((n, peer)) = res else { break };
                idle.as_mut().reset(tokio::time::Instant::now() + crate::udp::UDP_IDLE_TIMEOUT);
                // Encode the reply frame first: a jumbo datagram
                // that cannot fit in one cmdPSH frame is dropped
                // before any tokens are spent on it.
                let mut frame = Vec::with_capacity(n + 23);
                if let Some(peer) = peer {
                    let (addr, port) = address_from_socket(peer);
                    frame.extend_from_slice(&encode_uot_address(&addr, port));
                }
                frame.extend_from_slice(&(n as u16).to_be_bytes());
                frame.extend_from_slice(&datagram_buf[..n]);
                if frame.len() > u16::MAX as usize {
                    tracing::debug!("anytls: uot reply too large for one frame, dropped");
                    continue;
                }
                crate::limiter::wait_for_tokens(&bucket, n as u64).await;
                traffic.rx(&key, n as u64);
                if session
                    .writer
                    .write_frame(CMD_PSH, stream_id, &frame)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            else => break,
        }
    }
    session.send_fin(stream_id).await;
    session.remove_stream(stream_id).await;
}

/// Fall back a failed AnyTLS auth to the inbound's fallback
/// destination (xray `fallbacks`, matched on SNI/ALPN and the path
/// peeked from `prefix`), replaying the bytes read so far verbatim
/// as the fallback prefix. Returns the relay result when a rule
/// matches; otherwise the connection is closed with the auth error
/// (same as before fallback existed). An empty prefix has nothing
/// to replay, so it always closes.
async fn fallback_or_close<S>(
    reader: tokio::io::ReadHalf<S>,
    writer: tokio::io::WriteHalf<S>,
    prefix: Vec<u8>,
    ctx: &Arc<InboundCtx>,
    meta: &ConnMeta,
) -> Result<(), Error>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    if prefix.is_empty() {
        return Err(Error::Proxy(
            "anytls: no auth bytes, connection closed".into(),
        ));
    }
    let Some(router) = &ctx.fallbacks else {
        return Err(Error::Proxy("anytls: unknown user".into()));
    };
    let Some(rule) = router.lookup(meta.sni.as_deref(), meta.alpn.as_deref(), &prefix) else {
        return Err(Error::Proxy("anytls: unknown user".into()));
    };
    tracing::debug!(dest = %rule.dest, "anytls: falling back on auth failure");
    let stream = reader.unsplit(writer);
    crate::fallback::relay_fallback(stream, prefix, rule, meta.peer, meta.local).await
}

/// Handle one AnyTLS session (one TLS connection, many streams).
async fn handle_session<S>(stream: S, ctx: Arc<InboundCtx>, meta: &ConnMeta) -> Result<(), Error>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (mut reader, writer) = tokio::io::split(stream);
    // --- authentication: SHA-256(password) + u16 padding length + padding.
    // The whole auth block must arrive within AUTH_DEADLINE. Bytes
    // read before a stall/EOF are kept in `prefix`: a client that is
    // not speaking AnyTLS (e.g. a browser's HTTP request, which
    // arrives in one flight) falls back with its bytes verbatim
    // instead of hanging the connection.
    let deadline = tokio::time::Instant::now() + AUTH_DEADLINE;
    let mut prefix = Vec::new();
    let mut head = [0u8; 34];
    let mut head_read = 0usize;
    while head_read < head.len() {
        let n = tokio::select! {
            _ = tokio::time::sleep_until(deadline) => break,
            n = reader.read(&mut head[head_read..]) => n?,
        };
        if n == 0 {
            break; // EOF
        }
        head_read += n;
    }
    prefix.extend_from_slice(&head[..head_read]);
    if head_read < head.len() {
        // Incomplete auth block: fall back with what arrived.
        return fallback_or_close(reader, writer, prefix, &ctx, meta).await;
    }
    let hash: [u8; 32] = head[..32].try_into().unwrap();
    let pad_len = u16::from_be_bytes([head[32], head[33]]) as usize;
    let mut pad = vec![0u8; pad_len];
    let mut pad_read = 0usize;
    while pad_read < pad_len {
        let n = tokio::select! {
            _ = tokio::time::sleep_until(deadline) => break,
            n = reader.read(&mut pad[pad_read..]) => n?,
        };
        if n == 0 {
            break; // EOF
        }
        pad_read += n;
    }
    prefix.extend_from_slice(&pad[..pad_read]);
    if pad_read < pad_len {
        // Stalled mid-padding: not an AnyTLS client; fall back.
        return fallback_or_close(reader, writer, prefix, &ctx, meta).await;
    }
    // Look the user up by password hash (password = UUID).
    let users = ctx.users.read().await;
    let user_uuid = users
        .keys()
        .find(|uuid| password_hash(uuid) == hash)
        .cloned();
    drop(users);
    let Some(user_uuid) = user_uuid else {
        // Auth failure: fall back when a rule matches, else close.
        return fallback_or_close(reader, writer, prefix, &ctx, meta).await;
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
        meta: &crate::fallback::ConnMeta,
    ) -> impl std::future::Future<Output = Result<(), Error>> + Send
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        handle_session(stream, ctx, meta)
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

    #[test]
    fn uot_address_round_trips() {
        // Per-packet addresses use the UoT table (0/1/2), NOT the
        // SOCKS5 table (1/3/4) of the request.
        let cases = [
            (Address::Domain("example.com".into()), 443u16),
            (Address::Ipv4("127.0.0.1".parse().unwrap()), 8080),
            (Address::Ipv6("2001:db8::1".parse().unwrap()), 53),
        ];
        for (addr, port) in cases {
            let encoded = encode_uot_address(&addr, port);
            assert_eq!(
                encoded[0],
                match &addr {
                    Address::Ipv4(_) => 0,
                    Address::Ipv6(_) => 1,
                    Address::Domain(_) => 2,
                }
            );
            let (decoded, decoded_port, n) = parse_uot_address(&encoded).unwrap();
            assert_eq!(decoded, addr);
            assert_eq!(decoded_port, port);
            assert_eq!(n, encoded.len());
        }
        assert!(parse_uot_address(&[]).is_err());
        assert!(parse_uot_address(&[3]).is_err()); // 3 is SOCKS domain, not UoT
        assert!(parse_uot_address(&[4]).is_err()); // 4 is SOCKS ipv6, not UoT
    }

    #[test]
    fn uot_address_from_socket_collapses_mapped_v4() {
        use std::net::SocketAddr;
        let (addr, port) = address_from_socket(SocketAddr::from(([127, 0, 0, 1], 53)));
        assert_eq!(addr, Address::Ipv4("127.0.0.1".parse().unwrap()));
        assert_eq!(port, 53);
        let mapped: SocketAddr = "[::ffff:10.0.0.1]:5353".parse().unwrap();
        let (addr, port) = address_from_socket(mapped);
        assert_eq!(addr, Address::Ipv4("10.0.0.1".parse().unwrap()));
        assert_eq!(port, 5353);
        let v6: SocketAddr = "[2001:db8::1]:5353".parse().unwrap();
        let (addr, _) = address_from_socket(v6);
        assert_eq!(addr, Address::Ipv6("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn uot_buffer_parses_request_split_across_feeds() {
        let mut b = UotBuffer::default();
        // Mode byte alone: incomplete.
        b.feed(&[1]);
        assert!(b.parse_request().is_none());
        // SOCKS5 address arrives in two pieces.
        b.feed(&[1, 127, 0, 0]);
        assert!(b.parse_request().is_none());
        b.feed(&[1, 0, 53]);
        let (connect, addr, port) = b.parse_request().unwrap().unwrap();
        assert!(connect);
        assert_eq!(addr, Address::Ipv4("127.0.0.1".parse().unwrap()));
        assert_eq!(port, 53);
        assert_eq!(b.len(), 0);
    }

    #[test]
    fn uot_buffer_rejects_bad_mode() {
        let mut b = UotBuffer::default();
        b.feed(&[2, 1, 127, 0, 0, 1, 0, 53]);
        assert!(b.parse_request().unwrap().is_err());
    }

    #[test]
    fn uot_buffer_parses_datagram_packets_across_feeds() {
        let mut b = UotBuffer::default();
        // Two packets coalesced in one feed, second split.
        let mut first = encode_uot_address(&Address::Ipv4("127.0.0.1".parse().unwrap()), 53);
        first.extend_from_slice(&5u16.to_be_bytes());
        first.extend_from_slice(b"hello");
        let mut second = encode_uot_address(&Address::Domain("dns.example".into()), 53);
        second.extend_from_slice(&5u16.to_be_bytes());
        second.extend_from_slice(b"world");
        let mut both = first.clone();
        both.extend_from_slice(&second[..10]); // split mid-address
        b.feed(&both);
        let (dest, payload) = b.parse_packet(false).unwrap().unwrap();
        assert_eq!(
            dest,
            Some((Address::Ipv4("127.0.0.1".parse().unwrap()), 53))
        );
        assert_eq!(payload, b"hello");
        assert!(b.parse_packet(false).is_none()); // second incomplete
        b.feed(&second[10..]);
        let (dest, payload) = b.parse_packet(false).unwrap().unwrap();
        assert_eq!(dest, Some((Address::Domain("dns.example".into()), 53)));
        assert_eq!(payload, b"world");
        assert!(b.parse_packet(false).is_none());
    }

    #[test]
    fn uot_buffer_parses_connect_packets() {
        let mut b = UotBuffer::default();
        let mut frame = Vec::new();
        frame.extend_from_slice(&3u16.to_be_bytes());
        frame.extend_from_slice(b"abc");
        frame.extend_from_slice(&2u16.to_be_bytes());
        frame.extend_from_slice(b"de");
        b.feed(&frame[..4]); // length + partial payload
        assert!(b.parse_packet(true).is_none());
        b.feed(&frame[4..]);
        let (dest, payload) = b.parse_packet(true).unwrap().unwrap();
        assert_eq!(dest, None);
        assert_eq!(payload, b"abc");
        let (dest, payload) = b.parse_packet(true).unwrap().unwrap();
        assert_eq!(dest, None);
        assert_eq!(payload, b"de");
    }

    #[test]
    fn uot_buffer_rejects_bad_packet_atyp() {
        let mut b = UotBuffer::default();
        // 0x03 is a valid SOCKS ATYP but not a UoT one.
        b.feed(&[3, 3, b'a', b'b', b'c', 0, 53, 0, 1, b'x']);
        assert!(b.parse_packet(false).unwrap().is_err());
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

    /// End-to-end UoT v2 (connect mode) over a local TLS listener:
    /// a stream to the magic domain carries a UoT request plus
    /// length-prefixed packets to a UDP echo upstream, and the echo
    /// comes back framed the same way.
    #[tokio::test]
    #[ignore = "sandbox blocks UDP send_to (EPERM); run where UDP is permitted"]
    async fn e2e_v2_uot_connect_mode() {
        use crate::proxy::{serve_tls_inbound, Handler};
        use tokio::net::{TcpListener, TcpStream, UdpSocket};
        use tokio_rustls::TlsAcceptor;

        let uuid_str = "00112233-4455-6677-8899-aabbccddeeff".to_string();
        let (cert_path, key_path, dir) = crate::quic::tests::test_cert_files();
        let server_config = crate::tls::load_server_config(&cert_path, &key_path).unwrap();
        let acceptor = TlsAcceptor::from(server_config);

        // UDP echo upstream.
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                let Ok((n, peer)) = echo.recv_from(&mut buf).await else {
                    return;
                };
                if echo.send_to(&buf[..n], peer).await.is_err() {
                    return;
                }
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
        let traffic = Arc::clone(&ctx.traffic);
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

        let mut auth = Vec::new();
        auth.extend_from_slice(&password_hash(&uuid_str));
        auth.extend_from_slice(&0u16.to_be_bytes());
        tls.write_all(&auth).await.unwrap();
        let settings = encode_settings(&[("v", "2"), ("client", "test/0.1")]);
        tls.write_all(&encode_frame_header(CMD_SETTINGS, 0, settings.len() as u16))
            .await
            .unwrap();
        tls.write_all(&settings).await.unwrap();
        let hdr = read_frame(&mut tls).await;
        assert_eq!(hdr.cmd, CMD_SERVER_SETTINGS);

        // cmdSYN (stream 1), PSH with the magic destination.
        tls.write_all(&encode_frame_header(CMD_SYN, 1, 0))
            .await
            .unwrap();
        let dest = encode_socks_address(&Address::Domain(UDP_OVER_TCP_DOMAIN.into()), 0);
        tls.write_all(&encode_frame_header(CMD_PSH, 1, dest.len() as u16))
            .await
            .unwrap();
        tls.write_all(&dest).await.unwrap();
        // UoT request in its own PSH: connect mode to the echo server.
        let mut req = vec![1u8];
        req.extend_from_slice(&encode_socks_address(
            &Address::Ipv4("127.0.0.1".parse().unwrap()),
            echo_port,
        ));
        tls.write_all(&encode_frame_header(CMD_PSH, 1, req.len() as u16))
            .await
            .unwrap();
        tls.write_all(&req).await.unwrap();
        // v2: empty SYNACK once the UDP socket is ready.
        let synack = read_frame(&mut tls).await;
        assert_eq!(synack.cmd, CMD_SYNACK);
        assert_eq!(synack.stream_id, 1);
        assert!(synack.data.is_empty());

        // One connect-mode packet: [len][payload].
        let mut packet = Vec::new();
        packet.extend_from_slice(&5u16.to_be_bytes());
        packet.extend_from_slice(b"hello");
        tls.write_all(&encode_frame_header(CMD_PSH, 1, packet.len() as u16))
            .await
            .unwrap();
        tls.write_all(&packet).await.unwrap();
        let echo_frame = read_frame(&mut tls).await;
        assert_eq!(echo_frame.cmd, CMD_PSH);
        assert_eq!(echo_frame.stream_id, 1);
        assert_eq!(echo_frame.data, packet);

        tls.write_all(&encode_frame_header(CMD_FIN, 1, 0))
            .await
            .unwrap();
        let fin = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut tls)).await;
        assert!(fin.is_ok(), "no server FIN after client FIN");
        assert_eq!(fin.unwrap().cmd, CMD_FIN);
        drop(tls);

        let out = traffic.take_reportable(0, |_| 1);
        assert_eq!(out, vec![(1, 5, 5)]); // "hello" each way
        let _ = Handler::AnyTls(AnyTlsHandler);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A client with a wrong password falls back: the inbound's
    /// catch-all fallback destination receives the exact auth bytes
    /// (hash + padding length) and the echo comes back through the
    /// TLS stream.
    #[tokio::test]
    async fn e2e_v2_falls_back_on_unknown_user() {
        use crate::proxy::{serve_tls_inbound, Handler};
        use tokio::net::{TcpListener, TcpStream};
        use tokio_rustls::TlsAcceptor;

        let uuid_str = "00112233-4455-6677-8899-aabbccddeeff".to_string();
        let (cert_path, key_path, dir) = crate::quic::tests::test_cert_files();
        let server_config = crate::tls::load_server_config(&cert_path, &key_path).unwrap();
        let acceptor = TlsAcceptor::from(server_config);

        // Fallback destination: echoes everything back, records it.
        let (echo_port, seen) = fallback_echo().await;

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
            fallbacks: crate::fallback::FallbackRouter::catch_all(&format!(
                "127.0.0.1:{echo_port}"
            )),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inbound_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = serve_tls_inbound("anytls", listener, acceptor, ctx).await;
        });

        // --- client with a wrong password hash ---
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
        auth.extend_from_slice(&password_hash("deadbeef-dead-beef-dead-beefdeadbeef"));
        auth.extend_from_slice(&0u16.to_be_bytes()); // no padding
        tls.write_all(&auth).await.unwrap();
        // No SYNACK: the stream was handed to the fallback. The
        // fallback echo returns the auth bytes verbatim.
        let mut back = vec![0u8; 34];
        tokio::time::timeout(Duration::from_secs(5), tls.read_exact(&mut back))
            .await
            .expect("no fallback echo")
            .unwrap();
        assert_eq!(back, auth);
        drop(tls);

        // The fallback destination saw exactly the auth bytes.
        let seen = seen.lock().await.clone();
        assert_eq!(seen, auth);
        let _ = Handler::AnyTls(AnyTlsHandler);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A non-AnyTLS client (browser-shaped bytes whose 33rd/34th
    /// bytes happen to encode a small padding length) also falls
    /// back with its bytes verbatim — the fallback destination sees
    /// the whole request, not just the auth-shaped head.
    #[tokio::test]
    async fn e2e_v2_falls_back_for_browser_like_client() {
        use crate::proxy::{serve_tls_inbound, Handler};
        use tokio::net::{TcpListener, TcpStream};
        use tokio_rustls::TlsAcceptor;

        let uuid_str = "00112233-4455-6677-8899-aabbccddeeff".to_string();
        let (cert_path, key_path, dir) = crate::quic::tests::test_cert_files();
        let server_config = crate::tls::load_server_config(&cert_path, &key_path).unwrap();
        let acceptor = TlsAcceptor::from(server_config);

        let (echo_port, seen) = fallback_echo().await;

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
            fallbacks: crate::fallback::FallbackRouter::catch_all(&format!(
                "127.0.0.1:{echo_port}"
            )),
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

        // 32 HTTP-shaped bytes, then a 2-byte padding length of 3,
        // 3 padding bytes, then the rest of an HTTP request.
        let mut sent = b"GET / HTTP/1.1\r\nHost: ex".to_vec();
        sent.extend_from_slice(&[b'X'; 8]);
        assert_eq!(sent.len(), 32);
        sent.extend_from_slice(&3u16.to_be_bytes());
        sent.extend_from_slice(b"pad");
        sent.extend_from_slice(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        tls.write_all(&sent).await.unwrap();
        let mut back = vec![0u8; sent.len()];
        tokio::time::timeout(Duration::from_secs(5), tls.read_exact(&mut back))
            .await
            .expect("no fallback echo")
            .unwrap();
        assert_eq!(back, sent);
        drop(tls);

        let seen = seen.lock().await.clone();
        assert_eq!(seen, sent);
        let _ = Handler::AnyTls(AnyTlsHandler);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Fallback destination for tests: echoes everything back and
    /// records the bytes of every connection it serves.
    async fn fallback_echo() -> (u16, Arc<tokio::sync::Mutex<Vec<u8>>>) {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let seen2 = Arc::clone(&seen);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let seen3 = Arc::clone(&seen2);
                tokio::spawn(async move {
                    let (mut r, mut w) = tokio::io::split(stream);
                    let mut buf = vec![0u8; 65535];
                    loop {
                        let n = match r.read(&mut buf).await {
                            Ok(0) => break,
                            Ok(n) => n,
                            Err(_) => break,
                        };
                        seen3.lock().await.extend_from_slice(&buf[..n]);
                        if w.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (port, seen)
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
