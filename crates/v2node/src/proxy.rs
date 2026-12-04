//! Proxy core — Phase 3.
//!
//! Implemented (pure Rust, no xray):
//!   * **VLESS** — wire format per Xray-core: version (1B) + UUID
//!     (16B) + addons + command (1=TCP, 2=UDP, 3=Mux) + port + address.
//!     No own encryption; must run under TLS/REALITY on a public port.
//!   * **Trojan** — 56-byte hex SHA-224 password + CRLF + command +
//!     SOCKS5-style address + CRLF, over TLS (or plain TCP when the
//!     node has no TLS configured, matching Go's `Security == None`).
//!   * Relay via chunked bidirectional copy with per-user traffic
//!     counting and optional token-bucket throttling (both directions
//!     share one bucket, like Go's dispatcher; throttling disables
//!     the splice fast path, also like Go's `CanSpliceCopy = 3`).
//!
//!   * **TLS** — `serve_tls_inbound` terminates TLS 1.2/1.3 with
//!     rustls (`tls.rs`: PEM chain + key, no client auth, no ALPN)
//!     and hands the decrypted stream to the same handlers, so
//!     VLESS/Trojan over TLS work with no handler changes. A
//!     failed handshake drops the connection; there is never a
//!     fallback to plain TCP.
//!
//!   * **VMess** — AEAD authentication (see `vmess.rs`): AuthID
//!     (AES-128-ECB over timestamp+rand+CRC32, KDF from the user's
//!     UUID, 120 s timestamp window, AuthID + session replay
//!     protection), AES-128-GCM sealed header, body chunks in
//!     AES-128-GCM or ChaCha20-Poly1305 (client's choice, `"auto"`
//!     on the Go account), chunk masking / global padding /
//!     authenticated length, AES-128-GCM sealed response header.
//!     TCP only; UDP, Mux, legacy MD5 auth and non-chunked bodies
//!     return explicit errors.
//!
//!   * **Shadowsocks** — classic AEAD (2017) and AEAD-2022 (SIP022)
//!     TCP inbounds (see `shadowsocks.rs`): per-user password =
//!     UUID (classic) or `uuid[:key_len]` PSK (2022), EIH
//!     multi-user auth for 2022 AES, salt replay cache, chunked
//!     AEAD relay through the same `relay()`.
//!
//!   * **UDP relay** — see `udp.rs`: VLESS UDP (project framing:
//!     first datagram carries the VLESS header), Shadowsocks UDP
//!     (classic per-packet AEAD and 2022 sessions), 60 s idle
//!     sessions, per-user traffic counting.
//!
//!   * **AnyTLS** — see `anytls.rs`: v1+v2 session protocol over
//!     TLS (SHA-256(uuid) auth, 7-byte frames, multi-stream relay).
//!
//!   * **Transports** — see `transport.rs`: WebSocket, gRPC,
//!     XHTTP/SplitHTTP and HTTPUpgrade wrap the protocol stream.
//!   * **REALITY** — see `reality.rs`: ClientHello inspection,
//!     short_id verification, X25519 auth, dest fallback.
//!   * **XTLS Vision** — see `vision.rs`: flow agreement checks
//!     and the padding unpadder for VLESS over TLS/REALITY.
//!
//! NOT yet implemented (honest stubs — see RUST_REWRITE_PLAN.md):
//! Hysteria2, TUIC.

use crate::error::Error;
use crate::limiter::TokenBucket;
use crate::traffic::TrafficCounter;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

// ---------------------------------------------------------------------------
// Addresses
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    Ipv4(Ipv4Addr),
    Domain(String),
    Ipv6(Ipv6Addr),
}

impl Address {
    /// Parse an address from a VLESS/Trojan header at `buf[pos..]`.
    /// Returns the address and the number of bytes consumed.
    pub fn parse(buf: &[u8], pos: usize) -> Result<(Self, usize), Error> {
        if buf.len() < pos + 1 {
            return Err(Error::Proxy("address: truncated header".into()));
        }
        match buf[pos] {
            1 => {
                if buf.len() < pos + 5 {
                    return Err(Error::Proxy("address: truncated ipv4".into()));
                }
                Ok((
                    Address::Ipv4(Ipv4Addr::new(buf[pos + 1], buf[pos + 2], buf[pos + 3], buf[pos + 4])),
                    5,
                ))
            }
            2 => {
                if buf.len() < pos + 2 {
                    return Err(Error::Proxy("address: truncated domain".into()));
                }
                let len = buf[pos + 1] as usize;
                if buf.len() < pos + 2 + len {
                    return Err(Error::Proxy("address: truncated domain".into()));
                }
                let s = String::from_utf8_lossy(&buf[pos + 2..pos + 2 + len]).into_owned();
                Ok((Address::Domain(s), 2 + len))
            }
            3 => {
                if buf.len() < pos + 17 {
                    return Err(Error::Proxy("address: truncated ipv6".into()));
                }
                let mut b = [0u8; 16];
                b.copy_from_slice(&buf[pos + 1..pos + 17]);
                Ok((Address::Ipv6(Ipv6Addr::from(b)), 17))
            }
            t => Err(Error::Proxy(format!("address: unknown type {t}"))),
        }
    }

    pub async fn resolve(&self, port: u16) -> Result<SocketAddr, Error> {
        match self {
            Address::Ipv4(ip) => Ok(SocketAddr::new(IpAddr::V4(*ip), port)),
            Address::Ipv6(ip) => Ok(SocketAddr::new(IpAddr::V6(*ip), port)),
            Address::Domain(d) => {
                let mut addrs = tokio::net::lookup_host((d.as_str(), port)).await?;
                addrs
                    .next()
                    .ok_or_else(|| Error::Proxy(format!("dns: no address for {d}")))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// VLESS
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VlessCommand {
    Tcp,
    Udp,
    Mux,
}

#[derive(Debug)]
pub struct VlessRequest {
    pub uuid: [u8; 16],
    pub command: VlessCommand,
    pub port: u16,
    pub address: Address,
    /// Bytes consumed from the header (first-packet data follows).
    pub header_len: usize,
}

/// Parse a VLESS request header. `buf` must contain the full header;
/// the caller reads with a buffered reader so any bytes after the
/// header (first data packet) are preserved.
pub fn parse_vless_request(buf: &[u8]) -> Result<VlessRequest, Error> {
    if buf.len() < 18 {
        return Err(Error::Proxy("vless: header too short".into()));
    }
    if buf[0] != 0 {
        return Err(Error::Proxy(format!("vless: unsupported version {}", buf[0])));
    }
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&buf[1..17]);
    let addons_len = buf[17] as usize;
    let mut pos = 18 + addons_len;
    if buf.len() < pos + 1 {
        return Err(Error::Proxy("vless: truncated command".into()));
    }
    let command = match buf[pos] {
        1 => VlessCommand::Tcp,
        2 => VlessCommand::Udp,
        3 => VlessCommand::Mux,
        c => return Err(Error::Proxy(format!("vless: unknown command {c}"))),
    };
    pos += 1;
    if buf.len() < pos + 2 {
        return Err(Error::Proxy("vless: truncated port".into()));
    }
    let port = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
    pos += 2;
    let (address, consumed) = Address::parse(buf, pos)?;
    pos += consumed;
    Ok(VlessRequest {
        uuid,
        command,
        port,
        address,
        header_len: pos,
    })
}

/// VLESS response header: version (0) + addons length (0).
pub fn vless_response_header() -> [u8; 2] {
    [0, 0]
}

// ---------------------------------------------------------------------------
// Trojan
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct TrojanRequest {
    pub password_hex: String,
    pub command: u8, // 1 = CONNECT, 3 = UDP ASSOCIATE
    pub port: u16,
    pub address: Address,
    pub header_len: usize,
}

/// Parse a Trojan request: 56-byte hex password + CRLF + command +
/// address + port + CRLF.
pub fn parse_trojan_request(buf: &[u8]) -> Result<TrojanRequest, Error> {
    if buf.len() < 58 {
        return Err(Error::Proxy("trojan: header too short".into()));
    }
    if buf[56] != b'\r' || buf[57] != b'\n' {
        return Err(Error::Proxy("trojan: missing CRLF after password".into()));
    }
    let password_hex = String::from_utf8_lossy(&buf[..56]).into_owned();
    let mut pos = 58;
    let command = buf[pos];
    if command != 1 && command != 3 {
        return Err(Error::Proxy(format!("trojan: unknown command {command}")));
    }
    pos += 1;
    let (address, consumed) = Address::parse(buf, pos)?;
    pos += consumed;
    if buf.len() < pos + 4 {
        return Err(Error::Proxy("trojan: truncated port/CRLF".into()));
    }
    let port = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
    pos += 2;
    if buf[pos] != b'\r' || buf[pos + 1] != b'\n' {
        return Err(Error::Proxy("trojan: missing CRLF after address".into()));
    }
    pos += 2;
    Ok(TrojanRequest {
        password_hex,
        command,
        port,
        address,
        header_len: pos,
    })
}

/// Trojan password check: the client sends hex(SHA-224(password)).
/// Go's trojan inbound uses the user's UUID as the password.
/// Allocation-free: the digest bytes are compared nibble by nibble
/// against the hex string instead of building an expected `String`.
pub fn trojan_password_matches(password_hex: &str, password: &str) -> bool {
    use sha2::Digest;
    if password_hex.len() != 56 {
        return false;
    }
    let digest = sha2::Sha224::digest(password.as_bytes());
    const HEX: &[u8; 16] = b"0123456789abcdef";
    password_hex
        .as_bytes()
        .iter()
        .zip(digest.iter().flat_map(|b| [HEX[(b >> 4) as usize], HEX[(b & 0xf) as usize]]))
        .all(|(a, b)| a.eq_ignore_ascii_case(&b))
}

// ---------------------------------------------------------------------------
// Relay
// ---------------------------------------------------------------------------

/// Bidirectional relay between `client` and `upstream`, counting
/// bytes per direction into `traffic` under `user_key`, and
/// throttling both directions through one shared `bucket` when set.
/// Returns `(upload_bytes, download_bytes)`.
pub async fn relay<C, U>(
    client: C,
    upstream: U,
    user_key: &str,
    traffic: &Arc<TrafficCounter>,
    bucket: Option<Arc<TokenBucket>>,
) -> (u64, u64)
where
    C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    U: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut ur, mut uw) = tokio::io::split(upstream);
    let up_key = user_key.to_string();
    let down_key = user_key.to_string();
    let b1 = bucket.clone();
    let b2 = bucket;
    let up = tokio::spawn(async move {
        let n = copy_counted(&mut cr, &mut uw, b1).await.unwrap_or(0);
        let _ = uw.shutdown().await;
        n
    });
    let down = tokio::spawn(async move {
        let n = copy_counted(&mut ur, &mut cw, b2).await.unwrap_or(0);
        let _ = cw.shutdown().await;
        n
    });
    let (up_n, down_n) = tokio::join!(up, down);
    let up_n = up_n.unwrap_or(0);
    let down_n = down_n.unwrap_or(0);
    traffic.tx(&up_key, up_n);
    traffic.rx(&down_key, down_n);
    (up_n, down_n)
}

async fn copy_counted<R, W>(
    reader: &mut R,
    writer: &mut W,
    bucket: Option<Arc<TokenBucket>>,
) -> std::io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    // One heap allocation per direction for the whole connection
    // (a boxed array, not a per-chunk Vec).
    let mut buf = Box::new([0u8; 16384]);
    let mut total: u64 = 0;
    loop {
        let n = reader.read(&mut *buf).await?;
        if n == 0 {
            break;
        }
        if let Some(b) = &bucket {
            // Blocking throttle (Go's ratelimit Bucket.Wait): sleep
            // exactly until the bucket holds this chunk.
            while !b.try_consume(n as u64) {
                let wait = b.wait_ms(n as u64).max(1);
                tokio::time::sleep(std::time::Duration::from_millis(wait)).await;
            }
        }
        writer.write_all(&buf[..n]).await?;
        total += n as u64;
    }
    writer.flush().await?;
    Ok(total)
}

// ---------------------------------------------------------------------------
// Inbound servers
// ---------------------------------------------------------------------------

/// Users allowed on an inbound: uuid string -> panel UID.
/// Shared (RwLock) so the sync task can update it while the
/// inbound serves connections.
pub type Users = Arc<tokio::sync::RwLock<HashMap<String, i64>>>;

/// Shared per-connection context for an inbound.
pub struct InboundCtx {
    pub users: Users,
    pub traffic: Arc<TrafficCounter>,
    /// `<tag>|<uuid>` -> per-user limiter (shared with the node
    /// controller, updated on every user sync).
    pub limiters: Arc<tokio::sync::RwLock<HashMap<String, Arc<crate::limiter::UserLimiter>>>>,
    pub tag: String,
    /// VMess AuthID / session replay state (see `vmess.rs`).
    pub vmess_replay: Arc<std::sync::Mutex<crate::vmess::VmessReplay>>,
    /// Shadowsocks node crypto config (cipher + `server_key`),
    /// `Some` for `shadowsocks` nodes, `None` otherwise.
    pub shadowsocks: Option<Arc<crate::shadowsocks::ShadowsocksConfig>>,
    /// VLESS flow from the panel node (e.g. `"xtls-rprx-vision"`),
    /// empty when the node has no flow configured.
    pub flow: String,
    /// True when the inbound is TLS- or REALITY-secured (Vision
    /// requires this; see `VlessHandler`).
    pub is_tls: bool,
    /// Transport network from the panel node (`"tcp"`, `"ws"`,
    /// `"grpc"`, `"httpupgrade"`, `"splithttp"` / `"xhttp"`).
    /// Vision only works over raw `"tcp"`.
    pub network: String,
}

impl InboundCtx {
    /// The shared token bucket for this user, if the user has a
    /// speed limit (both relay directions share one bucket, like Go).
    pub async fn bucket_for(&self, uuid: &str) -> Option<Arc<TokenBucket>> {
        let key = crate::node::user_tag(&self.tag, uuid);
        let limiter = self.limiters.read().await.get(&key)?.clone();
        let bucket = limiter.bucket.lock().unwrap().clone();
        bucket
    }
}

/// A protocol handler: one implementation per inbound protocol.
/// Enum dispatch (not `dyn`): the compiler monomorphises each
/// protocol's `handle`, so there is no vtable cost at all — and no
/// per-packet dispatch either, since the handler is chosen once
/// per connection.
pub trait InboundHandler: Send + Sync {
    fn handle<S>(&self, stream: S, ctx: Arc<InboundCtx>) -> impl std::future::Future<Output = Result<(), Error>> + Send
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static;
}

/// Static dispatch over all protocol handlers.
#[derive(Debug, Clone)]
pub enum Handler {
    Vless(VlessHandler),
    Trojan(TrojanHandler),
    Vmess(crate::vmess::VmessHandler),
    Shadowsocks(crate::shadowsocks::ShadowsocksHandler),
    AnyTls(crate::anytls::AnyTlsHandler),
}

impl Handler {
    pub async fn handle<S>(&self, stream: S, ctx: Arc<InboundCtx>) -> Result<(), Error>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        match self {
            Handler::Vless(h) => h.handle(stream, ctx).await,
            Handler::Trojan(h) => h.handle(stream, ctx).await,
            Handler::Vmess(h) => h.handle(stream, ctx).await,
            Handler::Shadowsocks(h) => h.handle(stream, ctx).await,
            Handler::AnyTls(h) => h.handle(stream, ctx).await,
        }
    }
}

/// VLESS handler.
#[derive(Debug, Clone, Copy)]
pub struct VlessHandler;

impl InboundHandler for VlessHandler {
    fn handle<S>(&self, stream: S, ctx: Arc<InboundCtx>) -> impl std::future::Future<Output = Result<(), Error>> + Send
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        self.handle_vless(stream, ctx)
    }
}

impl VlessHandler {
    async fn handle_vless<S>(&self, stream: S, ctx: Arc<InboundCtx>) -> Result<(), Error>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
    // Split up front: the read half is parsed with a BufReader and
    // the write half takes the response header. The halves are
    // re-joined (via `SplitStream`) for the relay — and, for
    // Vision, the read half is wrapped in the unpadder first.
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);
    // Read the header field by field (exact reads: TCP may split it).
    let mut head = [0u8; 18];
    reader.read_exact(&mut head).await?;
    if head[0] != 0 {
        return Err(Error::Proxy(format!("vless: unsupported version {}", head[0])));
    }
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&head[1..17]);
    let addons_len = head[17] as usize;
    let mut addons = vec![0u8; addons_len];
    reader.read_exact(&mut addons).await?;
    // The addons carry the client's flow (protobuf `Addons{Flow}`);
    // empty for non-Vision clients.
    let client_flow = crate::vision::parse_addons_flow(&addons)?;
    let mut cmd = [0u8; 1];
    reader.read_exact(&mut cmd).await?;
    let command = match cmd[0] {
        1 => VlessCommand::Tcp,
        2 => VlessCommand::Udp,
        3 => VlessCommand::Mux,
        c => return Err(Error::Proxy(format!("vless: unknown command {c}"))),
    };
    let mut port_b = [0u8; 2];
    reader.read_exact(&mut port_b).await?;
    let port = u16::from_be_bytes(port_b);
    let mut atype = [0u8; 1];
    reader.read_exact(&mut atype).await?;
    let address = match atype[0] {
        1 => {
            let mut b = [0u8; 4];
            reader.read_exact(&mut b).await?;
            Address::Ipv4(Ipv4Addr::new(b[0], b[1], b[2], b[3]))
        }
        2 => {
            let mut l = [0u8; 1];
            reader.read_exact(&mut l).await?;
            let mut b = vec![0u8; l[0] as usize];
            reader.read_exact(&mut b).await?;
            Address::Domain(String::from_utf8_lossy(&b).into_owned())
        }
        3 => {
            let mut b = [0u8; 16];
            reader.read_exact(&mut b).await?;
            Address::Ipv6(Ipv6Addr::from(b))
        }
        t => return Err(Error::Proxy(format!("address: unknown type {t}"))),
    };
    let uuid_str = uuid::Uuid::from_bytes(uuid).to_string();
    if !ctx.users.read().await.contains_key(&uuid_str) {
        return Err(Error::Proxy(format!("vless: unknown user {uuid_str}")));
    }
    if command != VlessCommand::Tcp {
        return Err(Error::Proxy("vless: only TCP is implemented (no UDP/Mux yet)".into()));
    }
    // XTLS Vision: the node flow and the client flow must agree,
    // and Vision only works over raw TCP under TLS/REALITY (xray:
    // "XTLS only supports TLS and REALITY directly for now").
    let node_vision = crate::vision::is_vision_flow(&ctx.flow);
    let client_vision = crate::vision::is_vision_flow(&client_flow);
    if node_vision && !client_vision {
        return Err(Error::Proxy(
            "vless: node requires xtls-rprx-vision but the client did not request it".into(),
        ));
    }
    if client_vision && !node_vision {
        return Err(Error::Proxy(
            "vless: client requested xtls-rprx-vision but the node has no flow configured".into(),
        ));
    }
    let vision = node_vision && client_vision;
    if vision {
        if !ctx.is_tls {
            return Err(Error::Proxy(
                "vless: xtls-rprx-vision requires TLS or REALITY".into(),
            ));
        }
        if ctx.network != "tcp" {
            return Err(Error::Proxy(format!(
                "vless: xtls-rprx-vision requires raw TCP, not {}",
                ctx.network
            )));
        }
    }
    let addr = address.resolve(port).await?;
    let mut upstream = TcpStream::connect(addr).await?;
    write_half.write_all(&vless_response_header()).await?;
    let key = crate::node::user_tag(&ctx.tag, &uuid_str);
    let bucket = ctx.bucket_for(&uuid_str).await;
    // Bytes already buffered past the header belong to the first
    // data packet. Vision clients pad that packet (UUID prefix +
    // length-prefixed blocks); the unpadder strips the padding
    // before the bytes reach the upstream, so the relay itself is
    // the same direct copy as for plain VLESS. Non-Vision clients
    // send raw bytes, replayed as-is.
    let extra = reader.buffer().to_vec();
    if vision {
        let prefixed = crate::transport::PrefixedStream::new(extra, reader.into_inner());
        let unpadded = crate::vision::VisionUnpadReader::new(prefixed, uuid);
        let client = crate::transport::SplitStream::new(unpadded, write_half);
        relay(client, upstream, &key, &ctx.traffic, bucket).await;
    } else {
        if !extra.is_empty() {
            upstream.write_all(&extra).await?;
        }
        let client = crate::transport::SplitStream::new(reader.into_inner(), write_half);
        relay(client, upstream, &key, &ctx.traffic, bucket).await;
    }
    Ok(())
    }
}

/// Trojan handler.
#[derive(Debug, Clone, Copy)]
pub struct TrojanHandler;

impl InboundHandler for TrojanHandler {
    fn handle<S>(&self, stream: S, ctx: Arc<InboundCtx>) -> impl std::future::Future<Output = Result<(), Error>> + Send
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        self.handle_trojan(stream, ctx)
    }
}

impl TrojanHandler {
    async fn handle_trojan<S>(&self, stream: S, ctx: Arc<InboundCtx>) -> Result<(), Error>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
    let mut reader = BufReader::new(stream);
    let mut pw = [0u8; 56];
    reader.read_exact(&mut pw).await?;
    let mut crlf = [0u8; 2];
    reader.read_exact(&mut crlf).await?;
    if crlf != *b"\r\n" {
        return Err(Error::Proxy("trojan: missing CRLF after password".into()));
    }
    let password_hex = String::from_utf8_lossy(&pw).into_owned();
    let mut cmd = [0u8; 1];
    reader.read_exact(&mut cmd).await?;
    if cmd[0] != 1 && cmd[0] != 3 {
        return Err(Error::Proxy(format!("trojan: unknown command {}", cmd[0])));
    }
    let mut atype = [0u8; 1];
    reader.read_exact(&mut atype).await?;
    let address = match atype[0] {
        1 => {
            let mut b = [0u8; 4];
            reader.read_exact(&mut b).await?;
            Address::Ipv4(Ipv4Addr::new(b[0], b[1], b[2], b[3]))
        }
        2 => {
            let mut l = [0u8; 1];
            reader.read_exact(&mut l).await?;
            let mut b = vec![0u8; l[0] as usize];
            reader.read_exact(&mut b).await?;
            Address::Domain(String::from_utf8_lossy(&b).into_owned())
        }
        3 => {
            let mut b = [0u8; 16];
            reader.read_exact(&mut b).await?;
            Address::Ipv6(Ipv6Addr::from(b))
        }
        t => return Err(Error::Proxy(format!("address: unknown type {t}"))),
    };
    let mut port_b = [0u8; 2];
    reader.read_exact(&mut port_b).await?;
    let port = u16::from_be_bytes(port_b);
    reader.read_exact(&mut crlf).await?;
    if crlf != *b"\r\n" {
        return Err(Error::Proxy("trojan: missing CRLF after address".into()));
    }
    // Password is the user's UUID (Go trojan account: Password = uuid).
    let uuid = ctx
        .users
        .read()
        .await
        .keys()
        .find(|u| trojan_password_matches(&password_hex, u))
        .cloned();
    let Some(uuid_str) = uuid else {
        return Err(Error::Proxy("trojan: unknown user".into()));
    };
    if cmd[0] != 1 {
        return Err(Error::Proxy("trojan: only CONNECT is implemented (no UDP)".into()));
    }
    let addr = address.resolve(port).await?;
    let mut upstream = TcpStream::connect(addr).await?;
    let extra = reader.buffer().to_vec();
    if !extra.is_empty() {
        upstream.write_all(&extra).await?;
    }
    let stream = reader.into_inner();
    let key = crate::node::user_tag(&ctx.tag, &uuid_str);
    let bucket = ctx.bucket_for(&uuid_str).await;
    relay(stream, upstream, &key, &ctx.traffic, bucket).await;
    Ok(())
    }
}

/// A listening inbound (protocol + port + users).
#[derive(Debug, Clone)]
pub struct Inbound {
    pub protocol: String,
    pub port: u16,
}

/// How an inbound secures its connections before the transport
/// layer sees them.
#[derive(Clone)]
pub enum Security {
    /// Plain TCP.
    Plain,
    /// rustls-terminated TLS (the acceptor already carries the
    /// right ALPN for the transport, e.g. `h2` for gRPC).
    Tls(TlsAcceptor),
    /// REALITY (see `reality.rs`): the ClientHello is inspected,
    /// verified clients get a TLS handshake, everyone else is
    /// relayed to the decoy dest inside `reality::accept`.
    Reality(Arc<crate::reality::RealityConfig>),
}

/// Pick the protocol handler for an inbound, once at bind time.
fn handler_for(protocol: &str, ctx: &Arc<InboundCtx>) -> Result<Handler, Error> {
    match protocol {
        "vless" => Ok(Handler::Vless(VlessHandler)),
        "trojan" => Ok(Handler::Trojan(TrojanHandler)),
        "vmess" => Ok(Handler::Vmess(crate::vmess::VmessHandler)),
        // Shadowsocks over TLS is not a thing (SS has its own
        // encryption and Go forces Security=0 for it), but the
        // handler is transport-agnostic, so it works if asked.
        "shadowsocks" => Ok(Handler::Shadowsocks(
            crate::shadowsocks::ShadowsocksHandler::from_ctx(ctx)?,
        )),
        "anytls" => Ok(Handler::AnyTls(crate::anytls::AnyTlsHandler)),
        other => Err(Error::Proxy(format!(
            "protocol {other} is not implemented yet (Phase 3 — see RUST_REWRITE_PLAN.md)"
        ))),
    }
}

/// Serve one inbound: accept TCP, apply the security layer
/// (plain / TLS / REALITY), then run the transport
/// (WS/gRPC/XHTTP/raw TCP) and hand the resulting stream to the
/// protocol handler. Spawns one task per connection; runs until
/// the listener errors.
///
/// A failed TLS handshake drops the connection — never a panic,
/// and never a fallback to plain TCP: a client that cannot
/// complete TLS must not get the protocol in the clear. (REALITY
/// is the exception: its *own* fallback to `dest` is the point.)
pub async fn serve(
    protocol: &str,
    listener: TcpListener,
    ctx: Arc<InboundCtx>,
    transport: Arc<crate::transport::Transport>,
    security: Security,
) -> Result<(), Error> {
    let handler = handler_for(protocol, &ctx)?;
    let proto = protocol.to_string();
    loop {
        let (stream, peer) = listener.accept().await?;
        let ctx = Arc::clone(&ctx);
        let transport = Arc::clone(&transport);
        let proto = proto.clone();
        let security = security.clone();
        // `Handler` is `Clone` (not `Copy` — the Shadowsocks
        // variant holds an `Arc`); one clone per connection.
        let handler = handler.clone();
        tokio::spawn(async move {
            let result = match security {
                Security::Plain => transport.serve_stream(stream, ctx, handler).await,
                Security::Tls(acceptor) => {
                    let tls_stream = match acceptor.accept(stream).await {
                        Ok(s) => s,
                        Err(e) => {
                            tracing::debug!(error = %e, peer = %peer, protocol = %proto, "TLS handshake failed");
                            return;
                        }
                    };
                    transport.serve_stream(tls_stream, ctx, handler).await
                }
                Security::Reality(cfg) => {
                    match crate::reality::accept(stream, &cfg).await {
                        Ok(crate::reality::RealityAccept::Proxied(tls_stream)) => {
                            transport.serve_stream(*tls_stream, ctx, handler).await
                        }
                        Ok(crate::reality::RealityAccept::Fallback) => Ok(()),
                        Err(e) => {
                            tracing::debug!(error = %e, peer = %peer, protocol = %proto, "REALITY accept failed");
                            return;
                        }
                    }
                }
            };
            if let Err(e) = result {
                tracing::debug!(error = %e, protocol = %proto, "connection failed");
            }
        });
    }
}

/// Serve a single plain-TCP inbound on `listen` for the given
/// protocol. Thin wrapper over `serve()` (transport = raw TCP,
/// security = plain). Spawns one task per connection; runs until
/// the listener errors.
pub async fn serve_inbound(
    protocol: &str,
    listener: TcpListener,
    ctx: Arc<InboundCtx>,
) -> Result<(), Error> {
    let transport = Arc::new(crate::transport::Transport::from_node("tcp", None));
    serve(protocol, listener, ctx, transport, Security::Plain).await
}

/// Serve a single TLS inbound: accept TCP, run the TLS handshake,
/// then dispatch the decrypted stream to the same protocol handler
/// as the plain inbound. Thin wrapper over `serve()` (transport =
/// raw TCP, security = TLS).
pub async fn serve_tls_inbound(
    protocol: &str,
    listener: TcpListener,
    acceptor: TlsAcceptor,
    ctx: Arc<InboundCtx>,
) -> Result<(), Error> {
    let transport = Arc::new(crate::transport::Transport::from_node("tcp", None));
    serve(protocol, listener, ctx, transport, Security::Tls(acceptor)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vless_header_parses() {
        // version 0, uuid 00112233-4455-6677-8899-aabbccddeeff, no addons,
        // command TCP, port 443, domain "example.com".
        let mut buf = vec![0u8];
        buf.extend_from_slice(&[
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ]);
        buf.push(0); // addons len
        buf.push(1); // TCP
        buf.extend_from_slice(&443u16.to_be_bytes());
        buf.push(2); // domain
        buf.push(11);
        buf.extend_from_slice(b"example.com");
        let req = parse_vless_request(&buf).unwrap();
        assert_eq!(req.command, VlessCommand::Tcp);
        assert_eq!(req.port, 443);
        assert_eq!(req.address, Address::Domain("example.com".into()));
        assert_eq!(req.header_len, buf.len());
        assert_eq!(vless_response_header(), [0, 0]);
    }

    #[test]
    fn vless_rejects_bad_version_and_unknown_user_command() {
        assert!(parse_vless_request(&[1u8; 20]).is_err());
        let mut buf = vec![0u8; 18];
        buf[17] = 0;
        buf.push(9); // unknown command
        assert!(parse_vless_request(&buf).is_err());
    }

    #[test]
    fn trojan_header_parses() {
        use sha2::Digest;
        let digest = sha2::Sha224::digest(b"password");
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex.len(), 56);
        let mut buf = hex.into_bytes();
        buf.extend_from_slice(b"\r\n");
        buf.push(1); // CONNECT
        buf.push(1); // ipv4
        buf.extend_from_slice(&[127, 0, 0, 1]);
        buf.extend_from_slice(&8080u16.to_be_bytes());
        buf.extend_from_slice(b"\r\n");
        let req = parse_trojan_request(&buf).unwrap();
        assert_eq!(req.command, 1);
        assert_eq!(req.port, 8080);
        assert_eq!(req.address, Address::Ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(trojan_password_matches(&req.password_hex, "password"));
        assert!(!trojan_password_matches(&req.password_hex, "wrong"));
    }

    #[tokio::test]
    async fn relay_counts_both_directions() {
        let traffic = Arc::new(TrafficCounter::new());
        let (mut client_side, client_stream) = tokio::io::duplex(1024);
        let (mut upstream_side, upstream_stream) = tokio::io::duplex(1024);
        let t = Arc::clone(&traffic);
        let relay_task = tokio::spawn(async move {
            relay(client_stream, upstream_stream, "tag|uuid", &t, None).await
        });
        client_side.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        upstream_side.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        upstream_side.write_all(b"world").await.unwrap();
        client_side.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"world");
        drop(client_side);
        drop(upstream_side);
        let (up, down) = relay_task.await.unwrap();
        assert_eq!((up, down), (5, 5));
        let out = traffic.take_reportable(0, |_| 1);
        assert_eq!(out, vec![(1, 5, 5)]);
    }

    /// Test-only verifier that accepts any server certificate.
    /// The server under test presents an rcgen self-signed cert, so
    /// there is no trust anchor to verify against. Never use this
    /// outside tests.
    #[derive(Debug)]
    struct AcceptAnyCert;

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

    /// End-to-end: `serve_tls_inbound` terminates TLS, then serves
    /// VLESS to a local echo upstream — and a garbage (non-TLS)
    /// connection beforehand only drops that connection, not the
    /// inbound.
    #[tokio::test]
    async fn tls_inbound_serves_vless() {
        // Self-signed cert via rcgen, loaded through tls.rs.
        let dir = std::env::temp_dir()
            .join(format!("v2node-tls-proxy-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("rcgen self-signed cert");
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, certified.cert.pem()).unwrap();
        std::fs::write(&key_path, certified.signing_key.serialize_pem()).unwrap();
        let server_config = crate::tls::load_server_config(
            cert_path.to_str().unwrap(),
            key_path.to_str().unwrap(),
        )
        .unwrap();
        let acceptor = TlsAcceptor::from(server_config);

        // Echo upstream (the VLESS target).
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

        // Inbound context with one known user.
        let uuid_str = "00112233-4455-6677-8899-aabbccddeeff".to_string();
        let mut users = HashMap::new();
        users.insert(uuid_str.clone(), 1i64);
        let ctx = Arc::new(InboundCtx {
            users: Arc::new(tokio::sync::RwLock::new(users)),
            traffic: Arc::new(TrafficCounter::new()),
            limiters: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
            tag: "test".to_string(),
            vmess_replay: Arc::new(std::sync::Mutex::new(crate::vmess::VmessReplay::default())),
            shadowsocks: None,
            flow: String::new(),
            is_tls: false,
            network: "tcp".to_string(),
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inbound_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = serve_tls_inbound("vless", listener, acceptor, ctx).await;
        });

        // 1. A non-TLS connection must be dropped, not crash the inbound.
        {
            let mut raw = TcpStream::connect(("127.0.0.1", inbound_port))
                .await
                .unwrap();
            raw.write_all(b"this is not a TLS ClientHello").await.unwrap();
            drop(raw);
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // 2. A real TLS client speaking VLESS reaches the echo upstream.
        let client_config = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
        let tcp = TcpStream::connect(("127.0.0.1", inbound_port))
            .await
            .unwrap();
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls = connector.connect(server_name, tcp).await.unwrap();
        let mut header = vec![0u8];
        header.extend_from_slice(&[
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ]);
        header.push(0); // no addons
        header.push(1); // TCP
        header.extend_from_slice(&upstream_port.to_be_bytes());
        header.push(1); // ipv4
        header.extend_from_slice(&[127, 0, 0, 1]);
        header.extend_from_slice(b"hello");
        tls.write_all(&header).await.unwrap();
        let mut resp = [0u8; 2];
        tls.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0, 0]);
        let mut buf = [0u8; 5];
        tls.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
