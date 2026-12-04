//! Hysteria2 inbound (QUIC).
//!
//! Wire format — Hysteria 2 Protocol Specification
//! (`PROTOCOL.md` in the hysteria repo, https://www.hy2.io/docs/developers/Protocol/):
//!
//! * Transport: QUIC (RFC 9000) + unreliable datagrams (RFC 9221),
//!   ALPN `h3`. The server masquerades as an HTTP/3 server.
//! * Auth: the client sends an HTTP/3 `POST /auth` (host `hysteria`)
//!   with headers `Hysteria-Auth: <password>`,
//!   `Hysteria-CC-RX: <bytes/s>` and optional `Hysteria-Padding`.
//!   On success the server answers status **233** with
//!   `Hysteria-UDP: true/false` and `Hysteria-CC-RX: <bytes/s|"auto">`.
//!   Anything else (non-auth request, bad password) gets a plain 404,
//!   like a normal web server.
//! * TCP: one QUIC bidirectional stream per connection. The client sends
//!   a `TCPRequest`: `[varint 0x401][varint addr len][addr "host:port"]
//!   [varint padding len][padding]`; the server answers a `TCPResponse`:
//!   `[u8 status 0=OK/1=Error][varint msg len][msg][varint pad len][pad]`,
//!   then relays bytes both ways.
//! * UDP: `UDPMessage` over QUIC datagrams: `[u32 session id][u16 packet
//!   id][u8 fragment id][u8 fragment count][varint addr len][addr]
//!   [payload]`; fragmented packets share a packet id and are
//!   reassembled once all fragments arrive.
//! * Congestion control: the client advertises its Rx rate; the server
//!   may answer with its own Rx rate or `"auto"`. Hysteria's "Brutal"
//!   controller does not exist in quinn, and quinn's
//!   `ControllerFactory::build` receives no per-connection identity,
//!   so a Brutal rate taken from the client's `Hysteria-CC-RX` (known
//!   only after the auth exchange) cannot be fed to a per-connection
//!   controller — this server always runs BBR. Interop consequence:
//!   the client→server direction still uses Brutal (the client paces
//!   itself to the rate we advertise), but the server→client
//!   direction stays BBR even when the client advertises a download
//!   rate and the panel sets `up_mbps`; Go would run Brutal there
//!   and hold the rate under packet loss, while BBR backs off. A
//!   custom quinn controller would need a rate slot plumbed from
//!   auth plus validation against quic-go's Brutal (incl. its loss
//!   compensation); not attempted — see `RUST_REWRITE_PLAN.md` §5.
//! * "Salamander" obfuscation wraps QUIC packets below the QUIC layer
//!   and cannot be implemented on quinn's public API — a node with
//!   `obfs` configured is refused at startup (see `node.rs`).
//!
//! Auth model (Go audit): the Hysteria2 account password is the user's
//! UUID, so `Hysteria-Auth` must equal a UUID in the node's user list.
//!
//! Architecture note — HTTP/3 vs raw streams on one QUIC connection:
//! the hysteria reference server uses quic-go's `http3.Server` with a
//! `StreamDispatcher` that peeks the first frame of each incoming
//! bidirectional stream and hijacks `TCPRequest` streams for proxying.
//! The Rust `h3` crate has no such hook, so this module implements
//! `h3::quic::Connection` itself (`HyQuicConn`): a background router
//! task owns the connection's `accept_bi`/`accept_uni`, peeks the first
//! byte of each bidi stream (`0x01` = HTTP/3 HEADERS frame → forward to
//! h3; `0x44` = first byte of the `0x401` TCPRequest varint → spawn the
//! TCP handler) and forwards the rest to h3 through channels. Only one
//! task ever calls `accept_bi`, so no stream can be misrouted.

use crate::error::Error;
use crate::proxy::{relay, Address, InboundCtx};
use crate::quic::{self, QuicStream};
use bytes::{Buf, Bytes};
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, Mutex, Notify};

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

/// Per-node Hysteria2 settings, from the panel `CommonNode`.
#[derive(Debug, Clone, Default)]
pub struct Hysteria2Config {
    /// Panel `up_mbps` (megabits/s, 0 = unset).
    pub up_mbps: i64,
    /// Panel `down_mbps` (megabits/s, 0 = unset).
    pub down_mbps: i64,
    /// Panel `ignore_client_bandwidth`: use our own congestion control
    /// and answer `Hysteria-CC-RX: auto`.
    pub ignore_client_bandwidth: bool,
}

impl Hysteria2Config {
    /// The `Hysteria-CC-RX` value advertised in the auth response:
    /// our max receive rate in bytes/s, or `"auto"` when we do not
    /// enforce one (BBR adapts on its own).
    pub fn advertised_rx(&self) -> String {
        if self.ignore_client_bandwidth || self.down_mbps <= 0 {
            "auto".to_string()
        } else {
            // mbps -> bytes/s: megabits * 1_000_000 / 8.
            (self.down_mbps * 125_000).to_string()
        }
    }
}

// ---------------------------------------------------------------------------
// Wire frames
// ---------------------------------------------------------------------------

/// Hysteria2 TCPRequest frame type (QUIC varint).
pub const TCP_REQUEST_ID: u64 = 0x401;

/// A parsed TCPRequest: target `host:port` as a string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpRequest {
    pub address: String,
}

/// Encode a TCPRequest: `[varint 0x401][varint addr len][addr]
/// [varint pad len][pad]`.
pub fn encode_tcp_request(address: &str, padding: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + address.len() + padding.len());
    quic::encode_varint(TCP_REQUEST_ID, &mut out);
    quic::encode_varint(address.len() as u64, &mut out);
    out.extend_from_slice(address.as_bytes());
    quic::encode_varint(padding.len() as u64, &mut out);
    out.extend_from_slice(padding);
    out
}

/// Read a TCPRequest from a stream (after the 0x401 frame type has
/// been verified by the caller — this reads the address + padding).
/// Returns the address string; the padding is read and discarded.
/// Caps: address 512 bytes, padding 1 MiB (abuse guard).
pub async fn read_tcp_request<R>(reader: &mut R) -> Result<TcpRequest, Error>
where
    R: AsyncReadExt + Unpin,
{
    let id = quic::read_varint(reader).await?;
    if id != TCP_REQUEST_ID {
        return Err(Error::Proxy(format!(
            "hysteria2: bad TCPRequest id {id:#x}"
        )));
    }
    let addr_len = quic::read_varint(reader).await? as usize;
    if addr_len == 0 || addr_len > 512 {
        return Err(Error::Proxy(format!(
            "hysteria2: bad address length {addr_len}"
        )));
    }
    let mut addr = vec![0u8; addr_len];
    reader.read_exact(&mut addr).await?;
    let address = String::from_utf8(addr)
        .map_err(|_| Error::Proxy("hysteria2: address is not UTF-8".into()))?;
    let pad_len = quic::read_varint(reader).await? as usize;
    if pad_len > (1 << 20) {
        return Err(Error::Proxy(format!(
            "hysteria2: bad padding length {pad_len}"
        )));
    }
    // Discard the padding in bounded chunks.
    let mut scratch = [0u8; 8192];
    let mut remaining = pad_len;
    while remaining > 0 {
        let n = remaining.min(scratch.len());
        reader.read_exact(&mut scratch[..n]).await?;
        remaining -= n;
    }
    Ok(TcpRequest { address })
}

/// Encode a TCPResponse: `[status][varint msg len][msg][varint pad len][pad]`.
pub fn encode_tcp_response(ok: bool, message: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + message.len());
    out.push(u8::from(!ok));
    quic::encode_varint(message.len() as u64, &mut out);
    out.extend_from_slice(message.as_bytes());
    quic::encode_varint(0, &mut out); // no padding
    out
}

/// A parsed UDPMessage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpMessage {
    pub session_id: u32,
    pub packet_id: u16,
    pub frag_id: u8,
    pub frag_count: u8,
    pub address: String,
    pub payload: Bytes,
}

/// Parse a UDPMessage from one QUIC datagram.
pub fn parse_udp_message(buf: &[u8]) -> Result<UdpMessage, Error> {
    if buf.len() < 8 {
        return Err(Error::Proxy("hysteria2: UDP message too short".into()));
    }
    let session_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let packet_id = u16::from_be_bytes([buf[4], buf[5]]);
    let frag_id = buf[6];
    let frag_count = buf[7];
    if frag_count == 0 || frag_id >= frag_count {
        return Err(Error::Proxy("hysteria2: bad UDP fragment fields".into()));
    }
    let (addr_len, n) = quic::decode_varint(&buf[8..])?;
    let start = 8 + n;
    let addr_len = addr_len as usize;
    if buf.len() < start + addr_len {
        return Err(Error::Proxy("hysteria2: truncated UDP address".into()));
    }
    let address = String::from_utf8_lossy(&buf[start..start + addr_len]).into_owned();
    let payload = Bytes::copy_from_slice(&buf[start + addr_len..]);
    Ok(UdpMessage {
        session_id,
        packet_id,
        frag_id,
        frag_count,
        address,
        payload,
    })
}

/// Encode a UDPMessage (one fragment).
pub fn encode_udp_message(msg: &UdpMessage) -> Bytes {
    let mut out = Vec::with_capacity(16 + msg.address.len() + msg.payload.len());
    out.extend_from_slice(&msg.session_id.to_be_bytes());
    out.extend_from_slice(&msg.packet_id.to_be_bytes());
    out.push(msg.frag_id);
    out.push(msg.frag_count);
    quic::encode_varint(msg.address.len() as u64, &mut out);
    out.extend_from_slice(msg.address.as_bytes());
    out.extend_from_slice(&msg.payload);
    Bytes::from(out)
}

/// Split `host:port` (IPv6 may be bracketed) into host + port.
pub fn parse_host_port(s: &str) -> Result<(String, u16), Error> {
    let (host, port) = s
        .rsplit_once(':')
        .ok_or_else(|| Error::Proxy(format!("hysteria2: bad address {s}")))?;
    let port: u16 = port
        .parse()
        .map_err(|_| Error::Proxy(format!("hysteria2: bad port in {s}")))?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
        .to_string();
    if host.is_empty() {
        return Err(Error::Proxy(format!("hysteria2: empty host in {s}")));
    }
    Ok((host, port))
}

/// Parse a `host:port` string into the shared `Address` type.
pub fn address_from_host_port(s: &str) -> Result<(Address, u16), Error> {
    let (host, port) = parse_host_port(s)?;
    let addr = if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(v4) => Address::Ipv4(v4),
            std::net::IpAddr::V6(v6) => Address::Ipv6(v6),
        }
    } else {
        Address::Domain(host)
    };
    Ok((addr, port))
}

// ---------------------------------------------------------------------------
// Per-connection state
// ---------------------------------------------------------------------------

struct HyConnState {
    authenticated: Mutex<bool>,
    auth_id: Mutex<Option<String>>,
    notify: Notify,
    udp_started: AtomicBool,
}

impl Default for HyConnState {
    fn default() -> Self {
        Self {
            authenticated: Mutex::new(false),
            auth_id: Mutex::new(None),
            notify: Notify::new(),
            udp_started: AtomicBool::new(false),
        }
    }
}

struct HyConnShared {
    ctx: Arc<InboundCtx>,
    cfg: Arc<Hysteria2Config>,
    conn: quinn::Connection,
    state: Arc<HyConnState>,
}

impl HyConnShared {
    /// Wait (polling, max `timeout`) for the connection to authenticate.
    async fn wait_for_auth(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if *self.state.authenticated.lock().await {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Start the UDP datagram loop once, after the first successful auth.
    fn start_udp_once(&self, shared: &Arc<HyConnShared>) {
        if !self.state.udp_started.swap(true, Ordering::SeqCst) {
            let conn = self.conn.clone();
            let shared = Arc::clone(shared);
            tokio::spawn(async move {
                udp_manager(conn, shared).await;
            });
        }
    }
}

// ---------------------------------------------------------------------------
// h3 transport adapter (the StreamDispatcher equivalent)
// ---------------------------------------------------------------------------

// Error conversions, mirroring h3-quinn.
fn convert_connection_error(e: quinn::ConnectionError) -> h3::quic::ConnectionErrorIncoming {
    use h3::quic::ConnectionErrorIncoming as E;
    match e {
        quinn::ConnectionError::ApplicationClosed(c) => E::ApplicationClose {
            error_code: c.error_code.into_inner(),
        },
        quinn::ConnectionError::TimedOut => E::Timeout,
        other => E::Undefined(Arc::new(other)),
    }
}

fn convert_read_error(e: quinn::ReadError) -> h3::quic::StreamErrorIncoming {
    use h3::quic::StreamErrorIncoming as E;
    match e {
        quinn::ReadError::Reset(v) => E::StreamTerminated {
            error_code: v.into_inner(),
        },
        quinn::ReadError::ConnectionLost(c) => E::ConnectionErrorIncoming {
            connection_error: convert_connection_error(c),
        },
        other => E::Unknown(Box::new(other)),
    }
}

fn convert_write_error(e: quinn::WriteError) -> h3::quic::StreamErrorIncoming {
    use h3::quic::StreamErrorIncoming as E;
    match e {
        quinn::WriteError::Stopped(v) => E::StreamTerminated {
            error_code: v.into_inner(),
        },
        quinn::WriteError::ConnectionLost(c) => E::ConnectionErrorIncoming {
            connection_error: convert_connection_error(c),
        },
        other => E::Unknown(Box::new(other)),
    }
}

/// Pending `read_chunk` future for `HyRecvStream`: returns the
/// stream alongside the chunk so the stream can be re-polled.
type RecvChunkFut = Pin<
    Box<
        dyn std::future::Future<
                Output = (
                    quinn::RecvStream,
                    Result<Option<quinn::Chunk>, quinn::ReadError>,
                ),
            > + Send,
    >,
>;

/// A quinn receive stream adapted to `h3::quic::RecvStream`, with an
/// optional already-read prefix (the peeked first byte) replayed first.
struct HyRecvStream {
    stream: Option<quinn::RecvStream>,
    id: quinn::StreamId,
    prefix: Option<Bytes>,
    fut: Option<RecvChunkFut>,
    stop_pending: Option<u64>,
}

impl HyRecvStream {
    fn new(stream: quinn::RecvStream) -> Self {
        Self {
            id: stream.id(),
            stream: Some(stream),
            prefix: None,
            fut: None,
            stop_pending: None,
        }
    }

    fn with_prefix(stream: quinn::RecvStream, prefix: Bytes) -> Self {
        Self {
            id: stream.id(),
            stream: Some(stream),
            prefix: Some(prefix),
            fut: None,
            stop_pending: None,
        }
    }
}

impl h3::quic::RecvStream for HyRecvStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, h3::quic::StreamErrorIncoming>> {
        if let Some(prefix) = self.prefix.take() {
            return Poll::Ready(Ok(Some(prefix)));
        }
        if self.fut.is_none() {
            let Some(mut stream) = self.stream.take() else {
                return Poll::Ready(Ok(None));
            };
            self.fut = Some(Box::pin(async move {
                let chunk = stream.read_chunk(usize::MAX, true).await;
                (stream, chunk)
            }));
        }
        let fut = self.fut.as_mut().expect("future set above");
        let (stream, chunk) = match fut.as_mut().poll(cx) {
            Poll::Ready(v) => v,
            Poll::Pending => return Poll::Pending,
        };
        self.fut = None;
        self.stream = Some(stream);
        if let Some(code) = self.stop_pending.take() {
            if let Some(s) = self.stream.as_mut() {
                let _ = s.stop(quinn::VarInt::from_u64(code).unwrap_or(quinn::VarInt::MAX));
            }
        }
        match chunk {
            Ok(Some(c)) => Poll::Ready(Ok(Some(c.bytes))),
            Ok(None) => Poll::Ready(Ok(None)),
            Err(e) => Poll::Ready(Err(convert_read_error(e))),
        }
    }

    fn stop_sending(&mut self, error_code: u64) {
        match self.stream.as_mut() {
            Some(s) => {
                let _ = s.stop(quinn::VarInt::from_u64(error_code).unwrap_or(quinn::VarInt::MAX));
            }
            // A read is in flight; apply the stop when the stream returns.
            None => self.stop_pending = Some(error_code),
        }
    }

    fn recv_id(&self) -> h3::quic::StreamId {
        let num: u64 = self.id.into();
        num.try_into().expect("invalid stream id")
    }
}

/// A quinn send stream adapted to `h3::quic::SendStream`.
struct HySendStream {
    stream: quinn::SendStream,
    id: quinn::StreamId,
    writing: Option<h3::quic::WriteBuf<Bytes>>,
}

impl HySendStream {
    fn new(stream: quinn::SendStream) -> Self {
        Self {
            id: stream.id(),
            stream,
            writing: None,
        }
    }
}

impl h3::quic::SendStream<Bytes> for HySendStream {
    fn poll_ready(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), h3::quic::StreamErrorIncoming>> {
        if let Some(ref mut data) = self.writing {
            while data.has_remaining() {
                let stream = Pin::new(&mut self.stream);
                let written = match stream.poll_write(cx, data.chunk()) {
                    Poll::Ready(Ok(n)) => n,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(convert_write_error(e))),
                    Poll::Pending => return Poll::Pending,
                };
                data.advance(written);
            }
        }
        self.writing = None;
        Poll::Ready(Ok(()))
    }

    fn poll_finish(
        &mut self,
        _cx: &mut Context<'_>,
    ) -> Poll<Result<(), h3::quic::StreamErrorIncoming>> {
        Poll::Ready(
            self.stream
                .finish()
                .map_err(|e| h3::quic::StreamErrorIncoming::Unknown(Box::new(e))),
        )
    }

    fn reset(&mut self, reset_code: u64) {
        let _ = self
            .stream
            .reset(quinn::VarInt::from_u64(reset_code).unwrap_or(quinn::VarInt::MAX));
    }

    fn send_data<T: Into<h3::quic::WriteBuf<Bytes>>>(
        &mut self,
        data: T,
    ) -> Result<(), h3::quic::StreamErrorIncoming> {
        if self.writing.is_some() {
            return Err(h3::quic::StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: h3::quic::ConnectionErrorIncoming::InternalError(
                    "send_data called while send stream is not ready".to_string(),
                ),
            });
        }
        self.writing = Some(data.into());
        Ok(())
    }

    fn send_id(&self) -> h3::quic::StreamId {
        let num: u64 = self.id.into();
        num.try_into().expect("invalid stream id")
    }
}

impl h3::quic::SendStreamUnframed<Bytes> for HySendStream {
    fn poll_send<D: Buf>(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut D,
    ) -> Poll<Result<usize, h3::quic::StreamErrorIncoming>> {
        if self.writing.is_some() {
            panic!("poll_send called while send stream is not ready");
        }
        let s = Pin::new(&mut self.stream);
        match s.poll_write(cx, buf.chunk()) {
            Poll::Ready(Ok(written)) => {
                buf.advance(written);
                Poll::Ready(Ok(written))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(convert_write_error(e))),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// A quinn bidirectional stream adapted to `h3::quic::BidiStream`.
struct HyBidiStream {
    send: HySendStream,
    recv: HyRecvStream,
}

impl HyBidiStream {
    fn new(send: quinn::SendStream, recv: HyRecvStream) -> Self {
        Self {
            send: HySendStream::new(send),
            recv,
        }
    }
}

impl h3::quic::BidiStream<Bytes> for HyBidiStream {
    type SendStream = HySendStream;
    type RecvStream = HyRecvStream;

    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        (self.send, self.recv)
    }
}

impl h3::quic::RecvStream for HyBidiStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, h3::quic::StreamErrorIncoming>> {
        self.recv.poll_data(cx)
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.recv.stop_sending(error_code);
    }

    fn recv_id(&self) -> h3::quic::StreamId {
        self.recv.recv_id()
    }
}

impl h3::quic::SendStream<Bytes> for HyBidiStream {
    fn poll_ready(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), h3::quic::StreamErrorIncoming>> {
        self.send.poll_ready(cx)
    }

    fn poll_finish(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), h3::quic::StreamErrorIncoming>> {
        self.send.poll_finish(cx)
    }

    fn reset(&mut self, reset_code: u64) {
        self.send.reset(reset_code);
    }

    fn send_data<T: Into<h3::quic::WriteBuf<Bytes>>>(
        &mut self,
        data: T,
    ) -> Result<(), h3::quic::StreamErrorIncoming> {
        self.send.send_data(data)
    }

    fn send_id(&self) -> h3::quic::StreamId {
        self.send.send_id()
    }
}

impl h3::quic::SendStreamUnframed<Bytes> for HyBidiStream {
    fn poll_send<D: Buf>(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut D,
    ) -> Poll<Result<usize, h3::quic::StreamErrorIncoming>> {
        self.send.poll_send(cx, buf)
    }
}

/// Pending `open_bi` / `open_uni` futures for `HyOpenStreams`.
type OpenBiFut = Pin<
    Box<
        dyn std::future::Future<
                Output = Result<(quinn::SendStream, quinn::RecvStream), quinn::ConnectionError>,
            > + Send,
    >,
>;
type OpenUniFut = Pin<
    Box<dyn std::future::Future<Output = Result<quinn::SendStream, quinn::ConnectionError>> + Send>,
>;

/// Stream opener backed by a quinn connection (h3 needs it for its
/// QPACK encoder/decoder unidirectional streams).
struct HyOpenStreams {
    conn: quinn::Connection,
    opening_bi: Option<OpenBiFut>,
    opening_uni: Option<OpenUniFut>,
}

impl HyOpenStreams {
    fn new(conn: quinn::Connection) -> Self {
        Self {
            conn,
            opening_bi: None,
            opening_uni: None,
        }
    }
}

// Manual Clone: an in-flight open future cannot be cloned, so a
// clone restarts with no pending opens. h3 clones the opener for
// its QPACK streams; dropping a pending open is safe because the
// stream simply gets re-opened on demand.
impl Clone for HyOpenStreams {
    fn clone(&self) -> Self {
        Self {
            conn: self.conn.clone(),
            opening_bi: None,
            opening_uni: None,
        }
    }
}

impl h3::quic::OpenStreams<Bytes> for HyOpenStreams {
    type SendStream = HySendStream;
    type BidiStream = HyBidiStream;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, h3::quic::StreamErrorIncoming>> {
        if self.opening_bi.is_none() {
            let conn = self.conn.clone();
            self.opening_bi = Some(Box::pin(async move { conn.open_bi().await }));
        }
        let fut = self.opening_bi.as_mut().expect("future set above");
        let (send, recv) = match fut.as_mut().poll(cx) {
            Poll::Ready(Ok(v)) => v,
            Poll::Ready(Err(e)) => {
                self.opening_bi = None;
                return Poll::Ready(Err(
                    h3::quic::StreamErrorIncoming::ConnectionErrorIncoming {
                        connection_error: convert_connection_error(e),
                    },
                ));
            }
            Poll::Pending => return Poll::Pending,
        };
        self.opening_bi = None;
        Poll::Ready(Ok(HyBidiStream::new(send, HyRecvStream::new(recv))))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, h3::quic::StreamErrorIncoming>> {
        if self.opening_uni.is_none() {
            let conn = self.conn.clone();
            self.opening_uni = Some(Box::pin(async move { conn.open_uni().await }));
        }
        let fut = self.opening_uni.as_mut().expect("future set above");
        let send = match fut.as_mut().poll(cx) {
            Poll::Ready(Ok(v)) => v,
            Poll::Ready(Err(e)) => {
                self.opening_uni = None;
                return Poll::Ready(Err(
                    h3::quic::StreamErrorIncoming::ConnectionErrorIncoming {
                        connection_error: convert_connection_error(e),
                    },
                ));
            }
            Poll::Pending => return Poll::Pending,
        };
        self.opening_uni = None;
        Poll::Ready(Ok(HySendStream::new(send)))
    }

    fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
        self.conn.close(
            quinn::VarInt::from_u64(code.value()).unwrap_or(quinn::VarInt::MAX),
            reason,
        );
    }
}

/// The `h3::quic::Connection` implementation: incoming streams are
/// fed by the router task through channels (see `route_streams`).
struct HyQuicConn {
    bidi_rx: mpsc::Receiver<HyBidiStream>,
    uni_rx: mpsc::Receiver<HyRecvStream>,
    opener: HyOpenStreams,
}

impl h3::quic::Connection<Bytes> for HyQuicConn {
    type RecvStream = HyRecvStream;
    type OpenStreams = HyOpenStreams;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::RecvStream, h3::quic::ConnectionErrorIncoming>> {
        match self.uni_rx.poll_recv(cx) {
            Poll::Ready(Some(stream)) => Poll::Ready(Ok(stream)),
            Poll::Ready(None) => Poll::Ready(Err(h3::quic::ConnectionErrorIncoming::Undefined(
                Arc::new(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "hysteria2: QUIC connection closed",
                )),
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, h3::quic::ConnectionErrorIncoming>> {
        match self.bidi_rx.poll_recv(cx) {
            Poll::Ready(Some(stream)) => Poll::Ready(Ok(stream)),
            Poll::Ready(None) => Poll::Ready(Err(h3::quic::ConnectionErrorIncoming::Undefined(
                Arc::new(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "hysteria2: QUIC connection closed",
                )),
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn opener(&self) -> Self::OpenStreams {
        self.opener.clone()
    }
}

impl h3::quic::OpenStreams<Bytes> for HyQuicConn {
    type SendStream = HySendStream;
    type BidiStream = HyBidiStream;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, h3::quic::StreamErrorIncoming>> {
        self.opener.poll_open_bidi(cx)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, h3::quic::StreamErrorIncoming>> {
        self.opener.poll_open_send(cx)
    }

    fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
        self.opener.close(code, reason);
    }
}

// ---------------------------------------------------------------------------
// Stream router
// ---------------------------------------------------------------------------

/// Own the connection's `accept_bi`/`accept_uni` and sort each new
/// stream: bidi streams starting with `0x01` are HTTP/3 request
/// streams (forwarded to h3 with the peeked byte replayed);
/// streams starting with `0x44` are `TCPRequest` streams (the 2-byte
/// varint `0x401` starts with `0x44 0x01`); anything else is reset.
/// Unidirectional streams always belong to h3 (control + QPACK).
async fn route_streams(
    conn: quinn::Connection,
    bidi_tx: mpsc::Sender<HyBidiStream>,
    uni_tx: mpsc::Sender<HyRecvStream>,
    shared: Arc<HyConnShared>,
) {
    loop {
        tokio::select! {
            res = conn.accept_bi() => {
                let Ok((send, recv)) = res else { break };
                // Peek in a spawned task so a stream that never sends
                // its first byte cannot stall acceptance of later ones.
                let bidi_tx = bidi_tx.clone();
                let shared = Arc::clone(&shared);
                tokio::spawn(async move {
                    peek_and_route(send, recv, bidi_tx, shared).await;
                });
            }
            res = conn.accept_uni() => {
                let Ok(recv) = res else { break };
                if uni_tx.send(HyRecvStream::new(recv)).await.is_err() {
                    break;
                }
            }
        }
    }
}

async fn peek_and_route(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    bidi_tx: mpsc::Sender<HyBidiStream>,
    shared: Arc<HyConnShared>,
) {
    let mut first = [0u8; 1];
    if recv.read_exact(&mut first).await.is_err() {
        return; // stream died before sending anything
    }
    let prefix = Bytes::from(first.to_vec());
    match first[0] {
        0x01 => {
            // HTTP/3 HEADERS frame.
            let stream = HyBidiStream::new(send, HyRecvStream::with_prefix(recv, prefix));
            let _ = bidi_tx.send(stream).await;
        }
        0x44 => {
            // TCPRequest varint 0x401.
            tokio::spawn(async move {
                handle_tcp(send, recv, prefix, shared).await;
            });
        }
        _ => {
            // Unknown stream type: reset it.
            let _ = send.reset(quinn::VarInt::from_u64(0x10c).unwrap_or(quinn::VarInt::MAX));
            let _ = recv.stop(quinn::VarInt::from_u64(0x10c).unwrap_or(quinn::VarInt::MAX));
        }
    }
}

// ---------------------------------------------------------------------------
// HTTP/3 auth serving
// ---------------------------------------------------------------------------

async fn serve_h3(conn: HyQuicConn, shared: Arc<HyConnShared>) {
    let mut h3_conn = match h3::server::Connection::new(conn).await {
        Ok(c) => c,
        Err(e) => {
            tracing::debug!(error = %e, "hysteria2: h3 connection failed");
            return;
        }
    };
    loop {
        match h3_conn.accept().await {
            Ok(Some(resolver)) => {
                let shared = Arc::clone(&shared);
                tokio::spawn(async move {
                    if let Err(e) = handle_h3_request(resolver, shared).await {
                        tracing::debug!(error = %e, "hysteria2: h3 request failed");
                    }
                });
            }
            Ok(None) => break, // GOAWAY / connection done
            Err(e) => {
                tracing::debug!(error = %e, "hysteria2: h3 accept failed");
                break;
            }
        }
    }
}

async fn handle_h3_request(
    resolver: h3::server::RequestResolver<HyQuicConn, Bytes>,
    shared: Arc<HyConnShared>,
) -> Result<(), Error> {
    let (req, mut stream) = resolver
        .resolve_request()
        .await
        .map_err(|e| Error::Proxy(format!("hysteria2: bad h3 request: {e}")))?;
    let host = req
        .uri()
        .host()
        .map(str::to_string)
        .or_else(|| {
            req.headers()
                .get("host")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        })
        .unwrap_or_default();
    let is_auth =
        req.method() == http::Method::POST && req.uri().path() == "/auth" && host == "hysteria";
    if !is_auth {
        // Masquerade as a plain web server: 404 for everything else.
        let resp = http::Response::builder()
            .status(404)
            .body(())
            .map_err(|e| Error::Proxy(format!("hysteria2: response build: {e}")))?;
        let _ = stream.send_response(resp).await;
        let _ = stream.finish().await;
        return Ok(());
    }
    let auth = req
        .headers()
        .get("hysteria-auth")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let known = shared.ctx.users.read().await.contains_key(&auth);
    if !known {
        // Failed auth: also a plain 404, never a hint.
        let resp = http::Response::builder()
            .status(404)
            .body(())
            .map_err(|e| Error::Proxy(format!("hysteria2: response build: {e}")))?;
        let _ = stream.send_response(resp).await;
        let _ = stream.finish().await;
        return Ok(());
    }
    {
        let mut authenticated = shared.state.authenticated.lock().await;
        if !*authenticated {
            *authenticated = true;
            *shared.state.auth_id.lock().await = Some(auth.clone());
            shared.state.notify.notify_waiters();
        }
    }
    shared.start_udp_once(&shared);
    let resp = http::Response::builder()
        .status(233)
        .header("hysteria-udp", "true")
        .header("hysteria-cc-rx", shared.cfg.advertised_rx())
        .body(())
        .map_err(|e| Error::Proxy(format!("hysteria2: response build: {e}")))?;
    stream
        .send_response(resp)
        .await
        .map_err(|e| Error::Proxy(format!("hysteria2: send auth response: {e}")))?;
    stream
        .finish()
        .await
        .map_err(|e| Error::Proxy(format!("hysteria2: finish auth response: {e}")))?;
    tracing::debug!(user = %auth, "hysteria2: authenticated");
    Ok(())
}

// ---------------------------------------------------------------------------
// TCP relay
// ---------------------------------------------------------------------------

async fn handle_tcp(
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    prefix: Bytes,
    shared: Arc<HyConnShared>,
) {
    let mut stream = QuicStream::with_prefix(send, recv, prefix);
    // Real clients authenticate before opening TCP streams, but the
    // spec allows overlap: wait briefly for auth instead of dropping.
    if !shared.wait_for_auth(Duration::from_secs(5)).await {
        stream.reset(0x100); // H3_NO_ERROR-ish application code
        return;
    }
    let req = match read_tcp_request(&mut stream).await {
        Ok(r) => r,
        Err(e) => {
            tracing::debug!(error = %e, "hysteria2: bad TCPRequest");
            stream.reset(0x100);
            return;
        }
    };
    let auth_id = shared
        .state
        .auth_id
        .lock()
        .await
        .clone()
        .unwrap_or_default();
    let (address, port) = match address_from_host_port(&req.address) {
        Ok(v) => v,
        Err(e) => {
            let _ = stream
                .write_all(&encode_tcp_response(false, &e.to_string()))
                .await;
            stream.reset(0x100);
            return;
        }
    };
    let target = match address.resolve(port).await {
        Ok(a) => a,
        Err(e) => {
            let _ = stream
                .write_all(&encode_tcp_response(false, &e.to_string()))
                .await;
            stream.reset(0x100);
            return;
        }
    };
    let upstream = match TcpStream::connect(target).await {
        Ok(u) => u,
        Err(e) => {
            let _ = stream
                .write_all(&encode_tcp_response(false, &e.to_string()))
                .await;
            stream.reset(0x100);
            return;
        }
    };
    if stream
        .write_all(&encode_tcp_response(true, "Connected"))
        .await
        .is_err()
    {
        return;
    }
    let key = crate::node::user_tag(&shared.ctx.tag, &auth_id);
    let bucket = shared.ctx.bucket_for(&auth_id).await;
    relay(stream, upstream, &key, &shared.ctx.traffic, bucket).await;
}

// ---------------------------------------------------------------------------
// UDP relay
// ---------------------------------------------------------------------------

struct HyUdpSession {
    socket: Arc<UdpSocket>,
    next_packet_id: Mutex<u16>,
}

struct HyReassembly {
    total: u8,
    address: String,
    parts: Vec<Option<Bytes>>,
    received: usize,
}

/// QUIC datagram loop for one authenticated connection. Runs until
/// the connection closes.
async fn udp_manager(conn: quinn::Connection, shared: Arc<HyConnShared>) {
    let sessions: Arc<Mutex<HashMap<u32, Arc<HyUdpSession>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut reassembly: HashMap<(u32, u16), HyReassembly> = HashMap::new();
    loop {
        let data = match conn.read_datagram().await {
            Ok(d) => d,
            Err(_) => break, // connection closed
        };
        let msg = match parse_udp_message(&data) {
            Ok(m) => m,
            Err(_) => continue, // invalid datagram: silently discard
        };
        let Some(auth_id) = shared.state.auth_id.lock().await.clone() else {
            continue; // not authenticated (should not happen: manager starts after auth)
        };
        // Fragment reassembly (single-fragment packets skip this).
        let (address, payload) = if msg.frag_count == 1 {
            (msg.address.clone(), msg.payload.clone())
        } else {
            let key = (msg.session_id, msg.packet_id);
            let entry = reassembly.entry(key).or_insert_with(|| HyReassembly {
                total: msg.frag_count,
                address: msg.address.clone(),
                parts: vec![None; msg.frag_count as usize],
                received: 0,
            });
            if entry.total != msg.frag_count || entry.parts.len() != msg.frag_count as usize {
                continue; // inconsistent fragment set: drop
            }
            if entry.parts[msg.frag_id as usize].is_none() {
                entry.parts[msg.frag_id as usize] = Some(msg.payload.clone());
                entry.received += 1;
            }
            if entry.received < entry.total as usize {
                // Bound reassembly state; drop the oldest entry when full.
                if reassembly.len() > 128 {
                    if let Some(k) = reassembly.keys().next().copied() {
                        reassembly.remove(&k);
                    }
                }
                continue;
            }
            let entry = reassembly.remove(&key).expect("entry present");
            let mut full = Vec::new();
            for part in entry.parts.into_iter().flatten() {
                full.extend_from_slice(&part);
            }
            (entry.address, Bytes::from(full))
        };
        // Session lookup / creation.
        let session = {
            let mut guard = sessions.lock().await;
            match guard.get(&msg.session_id) {
                Some(s) => Arc::clone(s),
                None => {
                    let Ok(socket) = UdpSocket::bind("0.0.0.0:0").await else {
                        continue;
                    };
                    let session = Arc::new(HyUdpSession {
                        socket: Arc::new(socket),
                        next_packet_id: Mutex::new(0),
                    });
                    guard.insert(msg.session_id, Arc::clone(&session));
                    // Reply task for this session.
                    let conn2 = conn.clone();
                    let sessions2 = Arc::clone(&sessions);
                    let shared2 = Arc::clone(&shared);
                    let auth_id2 = auth_id.clone();
                    let sid = msg.session_id;
                    let session2 = Arc::clone(&session);
                    tokio::spawn(async move {
                        udp_reply_loop(conn2, sid, session2, sessions2, shared2, auth_id2).await;
                    });
                    session
                }
            }
        };
        // Forward the (reassembled) packet to its target.
        let Ok((target, port)) = address_from_host_port(&address) else {
            continue;
        };
        let Ok(target) = target.resolve(port).await else {
            continue;
        };
        let key = crate::node::user_tag(&shared.ctx.tag, &auth_id);
        shared.ctx.traffic.tx(&key, payload.len() as u64);
        if session.socket.send_to(&payload, target).await.is_err() {
            continue;
        }
    }
}

/// Read from one UDP session socket and return each packet to the
/// client as (possibly fragmented) UDPMessage datagrams. Exits after
/// 60 s idle, removing the session.
async fn udp_reply_loop(
    conn: quinn::Connection,
    session_id: u32,
    session: Arc<HyUdpSession>,
    sessions: Arc<Mutex<HashMap<u32, Arc<HyUdpSession>>>>,
    shared: Arc<HyConnShared>,
    auth_id: String,
) {
    // Leave room for the QUIC datagram + UDPMessage header; the
    // protocol requires fragmenting above the datagram size.
    let cap = conn.max_datagram_size().unwrap_or(1200).min(1200);
    let mut buf = vec![0u8; 65535];
    loop {
        let recv =
            tokio::time::timeout(Duration::from_secs(60), session.socket.recv_from(&mut buf));
        let (n, src) = match recv.await {
            Ok(Ok(v)) => v,
            _ => break, // idle timeout or socket error: end session
        };
        let src_str = match src {
            std::net::SocketAddr::V4(a) => format!("{a}"),
            std::net::SocketAddr::V6(a) => format!("[{a}]"),
        };
        let key = crate::node::user_tag(&shared.ctx.tag, &auth_id);
        shared.ctx.traffic.rx(&key, n as u64);
        // Fragment the reply if it does not fit one datagram.
        let mut packet_id = session.next_packet_id.lock().await;
        let pid = *packet_id;
        *packet_id = packet_id.wrapping_add(1);
        drop(packet_id);
        let header_len =
            8 + {
                let mut v = Vec::new();
                quic::encode_varint(src_str.len() as u64, &mut v);
                v.len()
            } + src_str.len();
        let chunk = cap.saturating_sub(header_len).max(1);
        let payload = &buf[..n];
        let frag_count = payload.len().div_ceil(chunk).max(1) as u8;
        for (i, piece) in payload.chunks(chunk).enumerate() {
            let msg = UdpMessage {
                session_id,
                packet_id: pid,
                frag_id: i as u8,
                frag_count,
                address: src_str.clone(),
                payload: Bytes::copy_from_slice(piece),
            };
            if conn.send_datagram(encode_udp_message(&msg)).is_err() {
                break;
            }
        }
    }
    sessions.lock().await.remove(&session_id);
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/// Handle one accepted QUIC connection: run the stream router and
/// the HTTP/3 server concurrently. Returns when the HTTP/3 side ends;
/// the router and UDP tasks are tied to the connection lifetime and
/// finish when it closes.
pub async fn handle_connection(
    conn: quinn::Connection,
    ctx: Arc<InboundCtx>,
    cfg: Arc<Hysteria2Config>,
) -> Result<(), Error> {
    let shared = Arc::new(HyConnShared {
        ctx,
        cfg,
        conn: conn.clone(),
        state: Arc::new(HyConnState::default()),
    });
    let (bidi_tx, bidi_rx) = mpsc::channel::<HyBidiStream>(64);
    let (uni_tx, uni_rx) = mpsc::channel::<HyRecvStream>(16);
    let router_conn = conn.clone();
    let shared_r = Arc::clone(&shared);
    let router = tokio::spawn(async move {
        route_streams(router_conn, bidi_tx, uni_tx, shared_r).await;
    });
    let hy_conn = HyQuicConn {
        bidi_rx,
        uni_rx,
        opener: HyOpenStreams::new(conn),
    };
    serve_h3(hy_conn, Arc::clone(&shared)).await;
    // The h3 side ended; the router keeps running only while the
    // QUIC connection is alive, so wait for it to drain.
    let _ = router.await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::InboundCtx;
    use crate::traffic::TrafficCounter;
    use std::collections::HashMap as StdHashMap;

    #[test]
    fn tcp_request_round_trips() {
        let encoded = encode_tcp_request("example.com:443", b"pad");
        // Parse it back through the async reader.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let req = rt.block_on(async {
            let mut slice: &[u8] = &encoded;
            read_tcp_request(&mut slice).await.unwrap()
        });
        assert_eq!(req.address, "example.com:443");
        // Empty padding, IPv6 target.
        let encoded = encode_tcp_request("[2001:db8::1]:8080", &[]);
        let req = rt.block_on(async {
            let mut slice: &[u8] = &encoded;
            read_tcp_request(&mut slice).await.unwrap()
        });
        assert_eq!(req.address, "[2001:db8::1]:8080");
        // Wrong frame id is rejected.
        let mut bad = Vec::new();
        quic::encode_varint(0x402, &mut bad);
        let err = rt.block_on(async {
            let mut slice: &[u8] = &bad;
            read_tcp_request(&mut slice).await.unwrap_err()
        });
        assert!(err.to_string().contains("bad TCPRequest id"));
    }

    #[test]
    fn tcp_response_encodes() {
        assert_eq!(encode_tcp_response(true, ""), vec![0, 0, 0]);
        let ok = encode_tcp_response(true, "Connected");
        assert_eq!(&ok[..2], &[0, 9]); // status 0, message length 9
        assert_eq!(&ok[2..11], b"Connected");
        assert_eq!(ok[11], 0); // no padding
        let err = encode_tcp_response(false, "nope");
        assert_eq!(err[0], 1);
        assert_eq!(err[1], 4); // varint message length
        assert_eq!(&err[2..6], b"nope");
    }

    #[test]
    fn udp_message_round_trips() {
        let msg = UdpMessage {
            session_id: 0xdead_beef,
            packet_id: 42,
            frag_id: 1,
            frag_count: 3,
            address: "8.8.8.8:53".to_string(),
            payload: Bytes::from_static(b"dns?"),
        };
        let encoded = encode_udp_message(&msg);
        assert_eq!(parse_udp_message(&encoded).unwrap(), msg);
        assert!(parse_udp_message(&encoded[..10]).is_err());
        assert!(parse_udp_message(&[]).is_err());
        // Fragment fields are validated.
        let mut bad = encoded.to_vec();
        bad[7] = 0; // frag_count 0
        assert!(parse_udp_message(&bad).is_err());
    }

    #[test]
    fn host_port_parses() {
        assert_eq!(
            parse_host_port("example.com:443").unwrap(),
            ("example.com".into(), 443)
        );
        assert_eq!(
            parse_host_port("127.0.0.1:8080").unwrap(),
            ("127.0.0.1".into(), 8080)
        );
        assert_eq!(
            parse_host_port("[2001:db8::1]:53").unwrap(),
            ("2001:db8::1".into(), 53)
        );
        assert!(parse_host_port("no-port").is_err());
        assert!(parse_host_port("host:notaport").is_err());
        let (addr, port) = address_from_host_port("127.0.0.1:9").unwrap();
        assert_eq!(addr, Address::Ipv4("127.0.0.1".parse().unwrap()));
        assert_eq!(port, 9);
    }

    #[test]
    fn advertised_rx_matches_panel() {
        let cfg = Hysteria2Config {
            down_mbps: 100,
            ..Default::default()
        };
        assert_eq!(cfg.advertised_rx(), "12500000");
        let cfg = Hysteria2Config {
            down_mbps: 100,
            ignore_client_bandwidth: true,
            ..Default::default()
        };
        assert_eq!(cfg.advertised_rx(), "auto");
        assert_eq!(Hysteria2Config::default().advertised_rx(), "auto");
    }

    /// End-to-end: h3 client auth (POST /auth -> 233), then a raw
    /// QUIC bidi stream carrying TCPRequest reaches a local echo
    /// upstream; then a UDPMessage datagram round-trips through a
    /// local UDP echo socket.
    #[tokio::test]
    async fn e2e_auth_tcp_and_udp() {
        use tokio::net::TcpListener;

        if !crate::quic::tests::udp_loopback_available() {
            eprintln!("SKIPPED: UDP loopback is blocked in this sandbox (sendto EPERM); QUIC E2E cannot run here");
            return;
        }
        let uuid_str = "00112233-4455-6677-8899-aabbccddeeff".to_string();
        let (cert_path, key_path, dir) = crate::quic::tests::test_cert_files();
        let rustls_config = crate::tls::load_server_config(&cert_path, &key_path).unwrap();
        let server_config =
            quic::server_config(rustls_config, &[b"h3"], quic::Congestion::Bbr).unwrap();
        let endpoint =
            quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let server_addr = endpoint.local_addr().unwrap();

        // TCP echo upstream.
        let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_echo_port = tcp_echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = tcp_echo.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let (mut r, mut w) = tokio::io::split(stream);
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        // UDP echo upstream.
        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_echo_port = udp_echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                let Ok((n, src)) = udp_echo.recv_from(&mut buf).await else {
                    return;
                };
                let _ = udp_echo.send_to(&buf[..n], src).await;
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
        let hy_cfg = Hysteria2Config::default();
        tokio::spawn(async move {
            let _ = quic::serve_quic_inbound(
                "hysteria2",
                endpoint,
                ctx,
                quic::QuicProtocolConfig::Hysteria2(hy_cfg),
            )
            .await;
        });

        // --- client ---
        let client_conn = crate::quic::tests::test_quinn_client(server_addr, &[b"h3"]).await;

        // 1. HTTP/3 auth: a wrong password gets 404, the right one 233.
        let (mut driver, mut send_request) =
            h3::client::new(h3_quinn::Connection::new(client_conn.clone()))
                .await
                .unwrap();
        tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        let bad_req = http::Request::builder()
            .method("POST")
            .uri("https://hysteria/auth")
            .header("hysteria-auth", "not-a-user")
            .header("hysteria-cc-rx", "0")
            .body(())
            .unwrap();
        let mut stream = send_request.send_request(bad_req).await.unwrap();
        stream.finish().await.unwrap();
        let resp = stream.recv_response().await.unwrap();
        assert_eq!(resp.status(), 404);

        let req = http::Request::builder()
            .method("POST")
            .uri("https://hysteria/auth")
            .header("hysteria-auth", &uuid_str)
            .header("hysteria-cc-rx", "0")
            .body(())
            .unwrap();
        let mut stream = send_request.send_request(req).await.unwrap();
        stream.finish().await.unwrap();
        let resp = stream.recv_response().await.unwrap();
        assert_eq!(resp.status().as_u16(), 233);
        assert_eq!(
            resp.headers()
                .get("hysteria-udp")
                .unwrap()
                .to_str()
                .unwrap(),
            "true"
        );
        assert_eq!(
            resp.headers()
                .get("hysteria-cc-rx")
                .unwrap()
                .to_str()
                .unwrap(),
            "auto"
        );

        // 2. TCP relay over a raw bidi stream.
        let (mut send, mut recv) = client_conn.open_bi().await.unwrap();
        let target = format!("127.0.0.1:{tcp_echo_port}");
        send.write_all(&encode_tcp_request(&target, &[]))
            .await
            .unwrap();
        // TCPResponse: [status][varint msg len][msg][varint pad len][pad].
        // The server answers "Connected" with no padding.
        let mut status = [0u8; 1];
        recv.read_exact(&mut status).await.unwrap();
        assert_eq!(status[0], 0);
        let msg_len = crate::quic::read_varint(&mut recv).await.unwrap() as usize;
        let mut msg = vec![0u8; msg_len];
        recv.read_exact(&mut msg).await.unwrap();
        assert_eq!(&msg, b"Connected");
        let pad_len = crate::quic::read_varint(&mut recv).await.unwrap();
        assert_eq!(pad_len, 0);
        send.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        recv.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        drop(send);
        drop(recv);

        // 3. UDP relay over a datagram.
        let msg = UdpMessage {
            session_id: 7,
            packet_id: 1,
            frag_id: 0,
            frag_count: 1,
            address: format!("127.0.0.1:{udp_echo_port}"),
            payload: Bytes::from_static(b"ping"),
        };
        client_conn.send_datagram(encode_udp_message(&msg)).unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(5), client_conn.read_datagram())
            .await
            .expect("timed out waiting for UDP reply")
            .unwrap();
        let reply = parse_udp_message(&reply).unwrap();
        assert_eq!(reply.session_id, 7);
        assert_eq!(reply.payload.as_ref(), b"ping");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
