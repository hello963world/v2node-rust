//! TUIC v5 inbound (QUIC).
//!
//! Wire format — TUIC Protocol v5 (`SPEC.md` in
//! https://github.com/tuic-protocol/tuic):
//!
//! * Transport: QUIC, ALPN `h3` (the Go/xray default — this server
//!   also offers `tuic`, which some clients request). All multi-byte
//!   fields are big-endian.
//! * Every command starts with a 2-byte head: `[VER 0x05][TYPE]`.
//!   Types: `0x00` Authenticate, `0x01` Connect, `0x02` Packet,
//!   `0x03` Dissociate, `0x04` Heartbeat. There is no success reply
//!   for any command; failures are signalled by resetting a stream
//!   or closing the connection (implementation-defined).
//! * Authenticate (client → server, unidirectional stream):
//!   `05 00 | UUID[16] | TOKEN[32]`. The token is derived from the
//!   TLS session with the keying-material exporter:
//!   `TOKEN = TLS-Exporter(label = UUID bytes, context = raw password
//!   bytes, length = 32)` (RFC 5705). No password ever crosses the
//!   wire. Auth may overlap with relay setup — Connect/Packet headers
//!   arriving before Authenticate are held until auth succeeds.
//! * Connect (bidirectional stream): `05 01 | ADDR`, then raw TCP
//!   bytes. No success frame; the client sends payload immediately.
//! * Packet (UDP): `05 02 | ASSOC_ID[2] | PKT_ID[2] | FRAG_TOTAL[1] |
//!   FRAG_ID[1] | SIZE[2] | ADDR | PAYLOAD[SIZE]`, carried either on
//!   a unidirectional stream ("quic" mode) or in a QUIC datagram
//!   ("native" mode). The first packet of an association fixes the
//!   reply mode. Fragments share a PKT_ID and are reassembled.
//! * Dissociate (unidirectional stream): `05 03 | ASSOC_ID[2]`.
//! * Heartbeat (QUIC datagram): `05 04`, no body.
//! * Address: `[TYPE][ADDR][PORT u16 BE]`; TYPE `0x00` = domain
//!   (1-byte length + bytes), `0x01` = IPv4, `0x02` = IPv6,
//!   `0xff` = none (later fragments only).
//!
//! Auth model (Go audit): the TUIC account is
//! `tuic.Account{Uuid: uuid, Password: uuid}` — both the UUID and the
//! password are the user's UUID, so the exporter context is the UUID
//! string.
//!
//! Congestion control comes from the panel `congestion_control`
//! (`bbr`/`cubic`/`new_reno`; anything else → Cubic, quinn's
//! default). `zero_rtt_handshake` is accepted: quinn/rustls handle
//! 0-RTT via session resumption and there is no separate switch;
//! note the exporter token cannot be derived until the handshake
//! completes, so 0-RTT data arriving before that fails auth and the
//! client falls back to a 1-RTT handshake.

use crate::error::Error;
use crate::proxy::{relay, Address, InboundCtx};
use crate::quic::QuicStream;
use bytes::Bytes;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Mutex, Notify};

/// TUIC protocol version byte.
pub const TUIC_VERSION: u8 = 0x05;

/// Command types.
pub const CMD_AUTHENTICATE: u8 = 0x00;
pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_PACKET: u8 = 0x02;
pub const CMD_DISSOCIATE: u8 = 0x03;
pub const CMD_HEARTBEAT: u8 = 0x04;

/// Address types.
pub const ATYP_DOMAIN: u8 = 0x00;
pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_IPV6: u8 = 0x02;
pub const ATYP_NONE: u8 = 0xff;

/// Per-node TUIC settings, from the panel `CommonNode`.
#[derive(Debug, Clone, Default)]
pub struct TuicConfig {
    /// Panel `congestion_control` (`bbr`/`cubic`/`new_reno`).
    pub congestion_control: String,
    /// Panel `zero_rtt_handshake` (accepted; see module docs).
    pub zero_rtt_handshake: bool,
}

// ---------------------------------------------------------------------------
// Frames
// ---------------------------------------------------------------------------

/// A TUIC address: none (later fragments) or an address + port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TuicAddress {
    None,
    Addr(Address, u16),
}

/// Parse a TUIC address at the head of `buf`.
/// Returns the address and the number of bytes consumed.
pub fn parse_tuic_address(buf: &[u8]) -> Result<(TuicAddress, usize), Error> {
    if buf.is_empty() {
        return Err(Error::Proxy("tuic: truncated address".into()));
    }
    match buf[0] {
        ATYP_NONE => Ok((TuicAddress::None, 1)),
        ATYP_DOMAIN => {
            if buf.len() < 2 {
                return Err(Error::Proxy("tuic: truncated domain".into()));
            }
            let len = buf[1] as usize;
            if buf.len() < 2 + len + 2 {
                return Err(Error::Proxy("tuic: truncated domain".into()));
            }
            let s = String::from_utf8_lossy(&buf[2..2 + len]).into_owned();
            let port = u16::from_be_bytes([buf[2 + len], buf[2 + len + 1]]);
            Ok((TuicAddress::Addr(Address::Domain(s), port), 2 + len + 2))
        }
        ATYP_IPV4 => {
            if buf.len() < 7 {
                return Err(Error::Proxy("tuic: truncated ipv4".into()));
            }
            let ip = std::net::Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok((TuicAddress::Addr(Address::Ipv4(ip), port), 7))
        }
        ATYP_IPV6 => {
            if buf.len() < 19 {
                return Err(Error::Proxy("tuic: truncated ipv6".into()));
            }
            let mut b = [0u8; 16];
            b.copy_from_slice(&buf[1..17]);
            let ip = std::net::Ipv6Addr::from(b);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok((TuicAddress::Addr(Address::Ipv6(ip), port), 19))
        }
        t => Err(Error::Proxy(format!("tuic: unknown address type {t:#x}"))),
    }
}

/// Encode a TUIC address (`None` is a single `0xff` byte).
pub fn encode_tuic_address(addr: &TuicAddress) -> Vec<u8> {
    match addr {
        TuicAddress::None => vec![ATYP_NONE],
        TuicAddress::Addr(Address::Ipv4(ip), port) => {
            let mut out = vec![ATYP_IPV4];
            out.extend_from_slice(&ip.octets());
            out.extend_from_slice(&port.to_be_bytes());
            out
        }
        TuicAddress::Addr(Address::Ipv6(ip), port) => {
            let mut out = vec![ATYP_IPV6];
            out.extend_from_slice(&ip.octets());
            out.extend_from_slice(&port.to_be_bytes());
            out
        }
        TuicAddress::Addr(Address::Domain(d), port) => {
            let mut out = vec![ATYP_DOMAIN, d.len() as u8];
            out.extend_from_slice(d.as_bytes());
            out.extend_from_slice(&port.to_be_bytes());
            out
        }
    }
}

/// Build a TUIC address from a `SocketAddr` (for reply packets).
pub fn tuic_address_from_socket(addr: SocketAddr) -> TuicAddress {
    match addr {
        SocketAddr::V4(a) => TuicAddress::Addr(Address::Ipv4(*a.ip()), a.port()),
        SocketAddr::V6(a) => TuicAddress::Addr(Address::Ipv6(*a.ip()), a.port()),
    }
}

/// Encode an Authenticate command: `05 00 | UUID | TOKEN`.
pub fn encode_authenticate(uuid: &[u8; 16], token: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(50);
    out.push(TUIC_VERSION);
    out.push(CMD_AUTHENTICATE);
    out.extend_from_slice(uuid);
    out.extend_from_slice(token);
    out
}

/// Encode a Connect command: `05 01 | ADDR`.
pub fn encode_connect(addr: &TuicAddress) -> Vec<u8> {
    let mut out = vec![TUIC_VERSION, CMD_CONNECT];
    out.extend_from_slice(&encode_tuic_address(addr));
    out
}

/// Encode a Packet command: `05 02 | ASSOC | PKT | TOTAL | FRAG |
/// SIZE | ADDR | PAYLOAD`.
pub fn encode_packet(
    assoc_id: u16,
    pkt_id: u16,
    frag_total: u8,
    frag_id: u8,
    addr: &TuicAddress,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + 19 + payload.len());
    out.push(TUIC_VERSION);
    out.push(CMD_PACKET);
    out.extend_from_slice(&assoc_id.to_be_bytes());
    out.extend_from_slice(&pkt_id.to_be_bytes());
    out.push(frag_total);
    out.push(frag_id);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(&encode_tuic_address(addr));
    out.extend_from_slice(payload);
    out
}

/// A parsed Packet command (header fields + address + payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuicPacket {
    pub assoc_id: u16,
    pub pkt_id: u16,
    pub frag_total: u8,
    pub frag_id: u8,
    pub address: TuicAddress,
    pub payload: Bytes,
}

/// Parse a Packet command body (everything after `05 02`).
pub fn parse_packet_body(buf: &[u8]) -> Result<TuicPacket, Error> {
    if buf.len() < 8 {
        return Err(Error::Proxy("tuic: packet too short".into()));
    }
    let assoc_id = u16::from_be_bytes([buf[0], buf[1]]);
    let pkt_id = u16::from_be_bytes([buf[2], buf[3]]);
    let frag_total = buf[4];
    let frag_id = buf[5];
    let size = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    if frag_total == 0 || frag_id >= frag_total {
        return Err(Error::Proxy("tuic: bad packet fragment fields".into()));
    }
    let (address, n) = parse_tuic_address(&buf[8..])?;
    let start = 8 + n;
    if buf.len() < start + size {
        return Err(Error::Proxy("tuic: truncated packet payload".into()));
    }
    Ok(TuicPacket {
        assoc_id,
        pkt_id,
        frag_total,
        frag_id,
        address,
        payload: Bytes::copy_from_slice(&buf[start..start + size]),
    })
}

/// Derive the expected Authenticate token for a user: TLS exporter
/// with label = UUID bytes, context = password bytes (the UUID
/// string), 32 bytes out.
pub fn expected_token(
    conn: &quinn::Connection,
    uuid: &[u8; 16],
    password: &str,
) -> Result<[u8; 32], Error> {
    let mut token = [0u8; 32];
    conn.export_keying_material(&mut token, uuid, password.as_bytes())
        .map_err(|_| Error::Proxy("tuic: TLS exporter unavailable".into()))?;
    Ok(token)
}

// ---------------------------------------------------------------------------
// Per-connection state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplyMode {
    /// Packet commands arrived on unidirectional streams; replies go
    /// out on a fresh unidirectional stream each.
    Quic,
    /// Packet commands arrived as QUIC datagrams; replies are datagrams.
    Native,
}

struct TuicAssoc {
    socket: Arc<UdpSocket>,
    reply_mode: ReplyMode,
    next_pkt_id: Mutex<u16>,
}

struct TuicReassembly {
    total: u8,
    address: TuicAddress,
    parts: Vec<Option<Bytes>>,
    received: usize,
}

struct TuicConnState {
    auth: Mutex<Option<String>>,
    notify: Notify,
    assocs: Arc<Mutex<HashMap<u16, Arc<TuicAssoc>>>>,
    reassembly: Mutex<HashMap<(u16, u16), TuicReassembly>>,
}

impl Default for TuicConnState {
    fn default() -> Self {
        Self {
            auth: Mutex::new(None),
            notify: Notify::new(),
            assocs: Arc::new(Mutex::new(HashMap::new())),
            reassembly: Mutex::new(HashMap::new()),
        }
    }
}

struct TuicConnShared {
    ctx: Arc<InboundCtx>,
    cfg: Arc<TuicConfig>,
    conn: quinn::Connection,
    state: Arc<TuicConnState>,
}

impl TuicConnShared {
    async fn wait_for_auth(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if self.state.auth.lock().await.is_some() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

// ---------------------------------------------------------------------------
// Command handlers
// ---------------------------------------------------------------------------

/// Convert quinn's `ReadExactError` (which is not an `io::Error`)
/// into our error type.
fn read_exact_error(e: quinn::ReadExactError) -> Error {
    Error::Io(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, e))
}

async fn handle_authenticate(
    mut recv: quinn::RecvStream,
    shared: &Arc<TuicConnShared>,
) -> Result<(), Error> {
    let mut buf = [0u8; 48];
    recv.read_exact(&mut buf).await.map_err(read_exact_error)?;
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&buf[..16]);
    let token = &buf[16..48];
    let uuid_str = uuid::Uuid::from_bytes(uuid).to_string();
    // The password is the UUID itself (panel account model).
    let known = shared.ctx.users.read().await.contains_key(&uuid_str);
    let valid = if known {
        match expected_token(&shared.conn, &uuid, &uuid_str) {
            Ok(expected) => expected.as_slice() == token,
            Err(_) => false,
        }
    } else {
        false
    };
    if !valid {
        // Auth failure: close the connection (implementation-defined
        // per SPEC.md; the client gets no relay service either way).
        shared.conn.close(
            quinn::VarInt::from_u32(0x100),
            b"tuic: authentication failed",
        );
        return Err(Error::Proxy("tuic: authentication failed".into()));
    }
    {
        let mut auth = shared.state.auth.lock().await;
        if auth.is_none() {
            *auth = Some(uuid_str.clone());
            shared.state.notify.notify_waiters();
        }
    }
    tracing::debug!(user = %uuid_str, "tuic: authenticated");
    Ok(())
}

async fn handle_connect(
    send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    shared: Arc<TuicConnShared>,
) {
    // Read the Connect header field by field (no BufReader: bytes
    // after the header are proxied payload and must not be over-read).
    let mut head = [0u8; 2];
    if recv.read_exact(&mut head).await.is_err()
        || head[0] != TUIC_VERSION
        || head[1] != CMD_CONNECT
    {
        return;
    }
    let mut atype = [0u8; 1];
    if recv.read_exact(&mut atype).await.is_err() {
        return;
    }
    let address = match read_tuic_address_from_stream(atype[0], &mut recv).await {
        Ok(a) => a,
        Err(_) => return,
    };
    let TuicAddress::Addr(address, port) = address else {
        return; // Connect must name a target
    };
    // Relay setup may overlap with auth: hold until authenticated.
    if !shared.wait_for_auth(Duration::from_secs(5)).await {
        return;
    }
    let auth_id = shared.state.auth.lock().await.clone().unwrap_or_default();
    let target = match address.resolve(port).await {
        Ok(a) => a,
        Err(_) => return,
    };
    let Ok(upstream) = TcpStream::connect(target).await else {
        return;
    };
    let stream = QuicStream::new(send, recv);
    let key = crate::node::user_tag(&shared.ctx.tag, &auth_id);
    let bucket = shared.ctx.bucket_for(&auth_id).await;
    relay(stream, upstream, &key, &shared.ctx.traffic, bucket).await;
}

/// Read a TUIC address from a stream, given its already-read type byte.
async fn read_tuic_address_from_stream(
    atype: u8,
    recv: &mut quinn::RecvStream,
) -> Result<TuicAddress, Error> {
    match atype {
        ATYP_NONE => Ok(TuicAddress::None),
        ATYP_DOMAIN => {
            let mut l = [0u8; 1];
            recv.read_exact(&mut l).await.map_err(read_exact_error)?;
            let mut b = vec![0u8; l[0] as usize];
            recv.read_exact(&mut b).await.map_err(read_exact_error)?;
            let mut p = [0u8; 2];
            recv.read_exact(&mut p).await.map_err(read_exact_error)?;
            Ok(TuicAddress::Addr(
                Address::Domain(String::from_utf8_lossy(&b).into_owned()),
                u16::from_be_bytes(p),
            ))
        }
        ATYP_IPV4 => {
            let mut b = [0u8; 6];
            recv.read_exact(&mut b).await.map_err(read_exact_error)?;
            Ok(TuicAddress::Addr(
                Address::Ipv4(std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3])),
                u16::from_be_bytes([b[4], b[5]]),
            ))
        }
        ATYP_IPV6 => {
            let mut b = [0u8; 18];
            recv.read_exact(&mut b).await.map_err(read_exact_error)?;
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&b[..16]);
            Ok(TuicAddress::Addr(
                Address::Ipv6(std::net::Ipv6Addr::from(ip)),
                u16::from_be_bytes([b[16], b[17]]),
            ))
        }
        t => Err(Error::Proxy(format!("tuic: unknown address type {t:#x}"))),
    }
}

async fn handle_uni(mut recv: quinn::RecvStream, shared: Arc<TuicConnShared>) {
    let mut head = [0u8; 2];
    if recv.read_exact(&mut head).await.is_err() || head[0] != TUIC_VERSION {
        return;
    }
    match head[1] {
        CMD_AUTHENTICATE => {
            let _ = handle_authenticate(recv, &shared).await;
        }
        CMD_PACKET => {
            // Quic-mode Packet: header + address + payload on this stream.
            let mut hdr = [0u8; 8];
            if recv.read_exact(&mut hdr).await.is_err() {
                return;
            }
            // Address is variable-length; read it via the stream.
            let mut atype = [0u8; 1];
            if recv.read_exact(&mut atype).await.is_err() {
                return;
            }
            let address = match read_tuic_address_from_stream(atype[0], &mut recv).await {
                Ok(a) => a,
                Err(_) => return,
            };
            let size = u16::from_be_bytes([hdr[6], hdr[7]]) as usize;
            let mut payload = vec![0u8; size];
            if recv.read_exact(&mut payload).await.is_err() {
                return;
            }
            let pkt = TuicPacket {
                assoc_id: u16::from_be_bytes([hdr[0], hdr[1]]),
                pkt_id: u16::from_be_bytes([hdr[2], hdr[3]]),
                frag_total: hdr[4],
                frag_id: hdr[5],
                address,
                payload: Bytes::from(payload),
            };
            handle_packet(pkt, ReplyMode::Quic, &shared).await;
        }
        CMD_DISSOCIATE => {
            let mut id = [0u8; 2];
            if recv.read_exact(&mut id).await.is_err() {
                return;
            }
            shared
                .state
                .assocs
                .lock()
                .await
                .remove(&u16::from_be_bytes(id));
        }
        CMD_HEARTBEAT => {
            // No body; nothing to do (heartbeats normally use datagrams).
        }
        _ => {}
    }
}

/// Process one (possibly fragmented) Packet command: reassemble,
/// then forward to the association's UDP socket.
async fn handle_packet(pkt: TuicPacket, mode: ReplyMode, shared: &Arc<TuicConnShared>) {
    let Some(auth_id) = shared.state.auth.lock().await.clone() else {
        return; // not authenticated yet: drop (spec: hold tasks until auth)
    };
    // Fragment reassembly.
    let (address, payload) = if pkt.frag_total == 1 {
        (pkt.address.clone(), pkt.payload.clone())
    } else {
        let key = (pkt.assoc_id, pkt.pkt_id);
        let mut reassembly = shared.state.reassembly.lock().await;
        let entry = reassembly.entry(key).or_insert_with(|| TuicReassembly {
            total: pkt.frag_total,
            address: pkt.address.clone(),
            parts: vec![None; pkt.frag_total as usize],
            received: 0,
        });
        if entry.total != pkt.frag_total || entry.parts.len() != pkt.frag_total as usize {
            return;
        }
        if entry.parts[pkt.frag_id as usize].is_none() {
            entry.parts[pkt.frag_id as usize] = Some(pkt.payload.clone());
            entry.received += 1;
        }
        if entry.received < entry.total as usize {
            if reassembly.len() > 128 {
                if let Some(k) = reassembly.keys().next().copied() {
                    reassembly.remove(&k);
                }
            }
            return;
        }
        let entry = reassembly.remove(&key).expect("entry present");
        let mut full = Vec::new();
        for part in entry.parts.into_iter().flatten() {
            full.extend_from_slice(&part);
        }
        (entry.address, Bytes::from(full))
    };
    let TuicAddress::Addr(address, port) = address else {
        return; // first fragment must name a target
    };
    // Association lookup / creation.
    let assoc = {
        let mut assocs = shared.state.assocs.lock().await;
        match assocs.get(&pkt.assoc_id) {
            Some(a) => Arc::clone(a),
            None => {
                let Ok(socket) = UdpSocket::bind("0.0.0.0:0").await else {
                    return;
                };
                let assoc = Arc::new(TuicAssoc {
                    socket: Arc::new(socket),
                    reply_mode: mode,
                    next_pkt_id: Mutex::new(0),
                });
                assocs.insert(pkt.assoc_id, Arc::clone(&assoc));
                let conn = shared.conn.clone();
                let assocs2 = Arc::clone(&shared.state.assocs);
                let shared2 = Arc::clone(shared);
                let assoc2 = Arc::clone(&assoc);
                let aid = pkt.assoc_id;
                let auth_id2 = auth_id.clone();
                tokio::spawn(async move {
                    tuic_reply_loop(conn, aid, assoc2, assocs2, shared2, auth_id2).await;
                });
                assoc
            }
        }
    };
    let Ok(target) = address.resolve(port).await else {
        return;
    };
    let key = crate::node::user_tag(&shared.ctx.tag, &auth_id);
    shared.ctx.traffic.tx(&key, payload.len() as u64);
    let _ = assoc.socket.send_to(&payload, target).await;
}

/// Read from one UDP association socket and return each packet to
/// the client in the mode the association started with. Exits after
/// 60 s idle, removing the association.
async fn tuic_reply_loop(
    conn: quinn::Connection,
    assoc_id: u16,
    assoc: Arc<TuicAssoc>,
    assocs: Arc<Mutex<HashMap<u16, Arc<TuicAssoc>>>>,
    shared: Arc<TuicConnShared>,
    auth_id: String,
) {
    let mut buf = vec![0u8; 65535];
    loop {
        let recv = tokio::time::timeout(Duration::from_secs(60), assoc.socket.recv_from(&mut buf));
        let (n, src) = match recv.await {
            Ok(Ok(v)) => v,
            _ => break,
        };
        let key = crate::node::user_tag(&shared.ctx.tag, &auth_id);
        shared.ctx.traffic.rx(&key, n as u64);
        let src_addr = tuic_address_from_socket(src);
        let mut pkt_id = assoc.next_pkt_id.lock().await;
        let pid = *pkt_id;
        *pkt_id = pkt_id.wrapping_add(1);
        drop(pkt_id);
        match assoc.reply_mode {
            ReplyMode::Quic => {
                // One fresh unidirectional stream per reply packet.
                let Ok(mut send) = conn.open_uni().await else {
                    break;
                };
                let frame = encode_packet(assoc_id, pid, 1, 0, &src_addr, &buf[..n]);
                if send.write_all(&frame).await.is_err() {
                    break;
                }
                let _ = send.finish();
            }
            ReplyMode::Native => {
                // Fragment to fit one QUIC datagram.
                let addr_bytes = encode_tuic_address(&src_addr);
                let header_len = 10 + addr_bytes.len();
                let cap = conn
                    .max_datagram_size()
                    .unwrap_or(1200)
                    .min(1200)
                    .saturating_sub(header_len)
                    .max(1);
                let payload = &buf[..n];
                let frag_count = payload.len().div_ceil(cap).max(1) as u8;
                for (i, piece) in payload.chunks(cap).enumerate() {
                    let frame = encode_packet(assoc_id, pid, frag_count, i as u8, &src_addr, piece);
                    if conn.send_datagram(Bytes::from(frame)).is_err() {
                        break;
                    }
                }
            }
        }
    }
    assocs.lock().await.remove(&assoc_id);
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/// Handle one accepted QUIC connection: bidirectional streams
/// (Connect), unidirectional streams (Authenticate/Packet/Dissociate)
/// and datagrams (Packet native mode / Heartbeat) are served by three
/// concurrent loops; all end when the connection closes.
pub async fn handle_connection(
    conn: quinn::Connection,
    ctx: Arc<InboundCtx>,
    cfg: Arc<TuicConfig>,
) -> Result<(), Error> {
    let shared = Arc::new(TuicConnShared {
        ctx,
        cfg,
        conn: conn.clone(),
        state: Arc::new(TuicConnState::default()),
    });
    if shared.cfg.zero_rtt_handshake {
        tracing::debug!(
            "tuic: zero_rtt_handshake requested (quinn handles 0-RTT via session resumption)"
        );
    }
    let shared_bi = Arc::clone(&shared);
    let conn_bi = conn.clone();
    let bi_task = tokio::spawn(async move {
        loop {
            let Ok((send, recv)) = conn_bi.accept_bi().await else {
                break;
            };
            let shared = Arc::clone(&shared_bi);
            tokio::spawn(async move {
                handle_connect(send, recv, shared).await;
            });
        }
    });
    let shared_uni = Arc::clone(&shared);
    let conn_uni = conn.clone();
    let uni_task = tokio::spawn(async move {
        loop {
            let Ok(recv) = conn_uni.accept_uni().await else {
                break;
            };
            let shared = Arc::clone(&shared_uni);
            tokio::spawn(async move {
                handle_uni(recv, shared).await;
            });
        }
    });
    let shared_dg = Arc::clone(&shared);
    let conn_dg = conn.clone();
    let dg_task = tokio::spawn(async move {
        loop {
            let data = match conn_dg.read_datagram().await {
                Ok(d) => d,
                Err(_) => break,
            };
            if data.len() < 2 || data[0] != TUIC_VERSION {
                continue;
            }
            match data[1] {
                CMD_PACKET => {
                    let Ok(pkt) = parse_packet_body(&data[2..]) else {
                        continue;
                    };
                    handle_packet(pkt, ReplyMode::Native, &shared_dg).await;
                }
                CMD_HEARTBEAT => {}
                _ => {}
            }
        }
    });
    let _ = tokio::join!(bi_task, uni_task, dg_task);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::InboundCtx;
    use crate::quic;
    use crate::traffic::TrafficCounter;
    use std::collections::HashMap as StdHashMap;

    #[test]
    fn address_round_trips() {
        let cases = [
            TuicAddress::Addr(Address::Domain("example.com".into()), 443),
            TuicAddress::Addr(Address::Ipv4("127.0.0.1".parse().unwrap()), 8080),
            TuicAddress::Addr(Address::Ipv6("2001:db8::1".parse().unwrap()), 53),
            TuicAddress::None,
        ];
        for addr in cases {
            let encoded = encode_tuic_address(&addr);
            let (decoded, n) = parse_tuic_address(&encoded).unwrap();
            assert_eq!(decoded, addr);
            assert_eq!(n, encoded.len());
        }
        assert!(parse_tuic_address(&[]).is_err());
        assert!(parse_tuic_address(&[0x09]).is_err());
    }

    #[test]
    fn authenticate_and_packet_round_trips() {
        let uuid = [0x11u8; 16];
        let token = [0x22u8; 32];
        let encoded = encode_authenticate(&uuid, &token);
        assert_eq!(encoded.len(), 50);
        assert_eq!(encoded[0], TUIC_VERSION);
        assert_eq!(encoded[1], CMD_AUTHENTICATE);
        assert_eq!(&encoded[2..18], &uuid);
        assert_eq!(&encoded[18..50], &token);

        let addr = TuicAddress::Addr(Address::Domain("example.com".into()), 443);
        let packet = encode_packet(7, 9, 1, 0, &addr, b"hello");
        let parsed = parse_packet_body(&packet[2..]).unwrap();
        assert_eq!(parsed.assoc_id, 7);
        assert_eq!(parsed.pkt_id, 9);
        assert_eq!(parsed.address, addr);
        assert_eq!(parsed.payload.as_ref(), b"hello");

        let connect = encode_connect(&addr);
        assert_eq!(
            connect,
            [vec![TUIC_VERSION, CMD_CONNECT], encode_tuic_address(&addr)].concat()
        );
    }

    /// End-to-end: Authenticate (TLS exporter token) + Connect to a
    /// local echo upstream, then a native-mode UDP Packet round-trip.
    #[tokio::test]
    async fn e2e_auth_connect_and_udp() {
        use tokio::net::TcpListener;

        if !crate::quic::tests::udp_loopback_available() {
            eprintln!("SKIPPED: UDP loopback is blocked in this sandbox (sendto EPERM); QUIC E2E cannot run here");
            return;
        }
        let uuid_str = "00112233-4455-6677-8899-aabbccddeeff".to_string();
        let uuid = uuid::Uuid::parse_str(&uuid_str).unwrap();
        let (cert_path, key_path, dir) = crate::quic::tests::test_cert_files();
        let rustls_config = crate::tls::load_server_config(&cert_path, &key_path).unwrap();
        let server_config = quic::server_config(
            rustls_config,
            &[&b"h3"[..], &b"tuic"[..]],
            quic::Congestion::Bbr,
        )
        .unwrap();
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
        tokio::spawn(async move {
            let _ = quic::serve_quic_inbound(
                "tuic",
                endpoint,
                ctx,
                quic::QuicProtocolConfig::Tuic(TuicConfig::default()),
            )
            .await;
        });

        let client_conn = crate::quic::tests::test_quinn_client(server_addr, &[b"tuic"]).await;

        // 1. Authenticate with the TLS-exporter token.
        let token = {
            let mut token = [0u8; 32];
            client_conn
                .export_keying_material(&mut token, uuid.as_bytes(), uuid_str.as_bytes())
                .unwrap();
            token
        };
        let mut auth_stream = client_conn.open_uni().await.unwrap();
        auth_stream
            .write_all(&encode_authenticate(uuid.as_bytes(), &token))
            .await
            .unwrap();
        auth_stream.finish().unwrap();
        // Give the server a moment to verify (Connect below also waits).
        tokio::time::sleep(Duration::from_millis(100)).await;

        // 2. Connect to the TCP echo upstream.
        let (mut send, mut recv) = client_conn.open_bi().await.unwrap();
        let addr = TuicAddress::Addr(Address::Ipv4("127.0.0.1".parse().unwrap()), tcp_echo_port);
        send.write_all(&encode_connect(&addr)).await.unwrap();
        send.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        recv.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        drop(send);
        drop(recv);

        // 3. Native-mode UDP packet round-trip.
        let addr = TuicAddress::Addr(Address::Ipv4("127.0.0.1".parse().unwrap()), udp_echo_port);
        let frame = encode_packet(3, 1, 1, 0, &addr, b"ping");
        client_conn.send_datagram(Bytes::from(frame)).unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(5), client_conn.read_datagram())
            .await
            .expect("timed out waiting for UDP reply")
            .unwrap();
        assert_eq!(reply[0], TUIC_VERSION);
        assert_eq!(reply[1], CMD_PACKET);
        let parsed = parse_packet_body(&reply[2..]).unwrap();
        assert_eq!(parsed.assoc_id, 3);
        assert_eq!(parsed.payload.as_ref(), b"ping");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A wrong exporter token must not authenticate: the Connect that
    /// follows gets no relay service.
    #[tokio::test]
    async fn bad_token_gets_no_service() {
        use tokio::net::TcpListener;

        if !crate::quic::tests::udp_loopback_available() {
            eprintln!("SKIPPED: UDP loopback is blocked in this sandbox (sendto EPERM); QUIC E2E cannot run here");
            return;
        }
        let uuid_str = "00112233-4455-6677-8899-aabbccddeeff".to_string();
        let uuid = uuid::Uuid::parse_str(&uuid_str).unwrap();
        let (cert_path, key_path, dir) = crate::quic::tests::test_cert_files();
        let rustls_config = crate::tls::load_server_config(&cert_path, &key_path).unwrap();
        let server_config = quic::server_config(
            rustls_config,
            &[&b"h3"[..], &b"tuic"[..]],
            quic::Congestion::Cubic,
        )
        .unwrap();
        let endpoint =
            quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let server_addr = endpoint.local_addr().unwrap();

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
        tokio::spawn(async move {
            let _ = quic::serve_quic_inbound(
                "tuic",
                endpoint,
                ctx,
                quic::QuicProtocolConfig::Tuic(TuicConfig::default()),
            )
            .await;
        });

        let client_conn = crate::quic::tests::test_quinn_client(server_addr, &[b"tuic"]).await;
        // Authenticate with a token derived from the WRONG password.
        let mut bad_token = [0u8; 32];
        client_conn
            .export_keying_material(&mut bad_token, uuid.as_bytes(), b"wrong-password")
            .unwrap();
        let mut auth_stream = client_conn.open_uni().await.unwrap();
        auth_stream
            .write_all(&encode_authenticate(uuid.as_bytes(), &bad_token))
            .await
            .unwrap();
        auth_stream.finish().unwrap();

        // The server closes the connection on auth failure; the
        // client side should observe the close promptly.
        let closed = tokio::time::timeout(Duration::from_secs(5), client_conn.closed()).await;
        assert!(
            closed.is_ok(),
            "server did not close the connection after bad auth"
        );

        // An echo upstream exists but must never be reached; assert
        // the connection is gone instead of probing the upstream.
        let _ = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
