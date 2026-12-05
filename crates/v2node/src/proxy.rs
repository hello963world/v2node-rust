//! Proxy core — Phase 3.
//!
//! Implemented (pure Rust, no xray):
//!   * **VLESS** — wire format per Xray-core: version (1B) + UUID
//!     (16B) + addons + command (1=TCP, 2=UDP, 3=Mux) + port +
//!     address (Mux has NO port/address — the mux.cool frames
//!     follow the command byte directly; see `mux.rs`). TCP relays
//!     raw, UDP relays length-prefixed packets to the header
//!     target (see `udp.rs`), Mux carries mux.cool sessions.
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
use crate::fallback::{ConnMeta, FallbackRouter};
use crate::limiter::TokenBucket;
use crate::traffic::TrafficCounter;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tracing::Instrument as _;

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
                    Address::Ipv4(Ipv4Addr::new(
                        buf[pos + 1],
                        buf[pos + 2],
                        buf[pos + 3],
                        buf[pos + 4],
                    )),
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

    /// Resolve to ALL candidate addresses, in resolver order.
    pub async fn resolve_all(&self, port: u16) -> Result<Vec<SocketAddr>, Error> {
        match self {
            Address::Ipv4(ip) => Ok(vec![SocketAddr::new(IpAddr::V4(*ip), port)]),
            Address::Ipv6(ip) => Ok(vec![SocketAddr::new(IpAddr::V6(*ip), port)]),
            Address::Domain(d) => {
                let addrs: Vec<SocketAddr> =
                    tokio::net::lookup_host((d.as_str(), port)).await?.collect();
                if addrs.is_empty() {
                    return Err(Error::Proxy(format!("dns: no address for {d}")));
                }
                Ok(addrs)
            }
        }
    }

    /// Dial TCP, trying every resolved address in order until
    /// one connects. A domain whose first address is unusable
    /// (the classic case: an AAAA record on an IPv4-only host, or
    /// a dual-stack name whose v6 path is broken) must not fail
    /// the connection — xray's freedom outbound falls through to
    /// the next address the same way. [`Address::resolve`] keeps
    /// the first answer only and is for UDP, where there is no
    /// connection to fall back on.
    pub async fn connect_tcp(&self, port: u16) -> Result<TcpStream, Error> {
        let addrs = self.resolve_all(port).await?;
        let mut last_err: Option<std::io::Error> = None;
        for addr in addrs {
            match TcpStream::connect(addr).await {
                Ok(s) => return Ok(s),
                Err(e) => last_err = Some(e),
            }
        }
        Err(Error::Io(last_err.expect("at least one address")))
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
        return Err(Error::Proxy(format!(
            "vless: unsupported version {}",
            buf[0]
        )));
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
    if command == VlessCommand::Mux {
        // xray mux.cool: NO port/address follow the command byte —
        // the mux frames start immediately (see `mux.rs`). Reading
        // port+address here misparses the first frame: its length
        // becomes the "port" and the session id's high byte (0x00)
        // becomes the address type, producing the infamous
        // "address: unknown type 0" for every mux client. The
        // placeholder address is xray's own name for the mux
        // endpoint.
        return Ok(VlessRequest {
            uuid,
            command,
            port: 0,
            address: Address::Domain("v1.mux.cool".into()),
            header_len: pos,
        });
    }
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
        .zip(
            digest
                .iter()
                .flat_map(|b| [HEX[(b >> 4) as usize], HEX[(b & 0xf) as usize]]),
        )
        .all(|(a, b)| a.eq_ignore_ascii_case(&b))
}

// ---------------------------------------------------------------------------
// Access log emission
// ---------------------------------------------------------------------------

/// `address:port` rendering for access records / logs.
pub(crate) fn target_string(address: &Address, port: u16) -> String {
    match address {
        Address::Ipv4(ip) => format!("{ip}:{port}"),
        Address::Ipv6(ip) => format!("[{ip}]:{port}"),
        Address::Domain(d) => format!("{d}:{port}"),
    }
}

/// Emit the access-log record for a finished session (see
/// `logging::AccessRecord` for coverage). A no-op unless the
/// access log is enabled — the enabled check comes first, so a
/// disabled access log costs one atomic load per connection.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn emit_access(
    ctx: &InboundCtx,
    meta: &ConnMeta,
    protocol: &str,
    uuid_str: &str,
    target: String,
    started: std::time::Instant,
    bytes_up: u64,
    bytes_down: u64,
    reason: &str,
) {
    if !crate::logging::access_enabled() {
        return;
    }
    let user_id = ctx.users.read().await.get(uuid_str).copied().unwrap_or(0);
    crate::logging::emit_access(crate::logging::AccessRecord {
        ts: crate::logging::rfc3339_now(),
        conn_id: meta.conn_id.clone(),
        user_id,
        user: uuid_str.to_string(),
        protocol: protocol.to_string(),
        transport: ctx.network.clone(),
        peer: meta.peer.map(|p| p.to_string()).unwrap_or_default(),
        target,
        bytes_up,
        bytes_down,
        duration_ms: started.elapsed().as_millis() as u64,
        reason: reason.to_string(),
    });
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
        // Blocking throttle (Go's ratelimit Bucket.Wait); see
        // `limiter::wait_for_tokens`.
        crate::limiter::wait_for_tokens(&bucket, n as u64).await;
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
    /// SNI fallback table for this inbound (xray `fallbacks`),
    /// `None` when the node configures none. Only consulted by
    /// the VLESS/Trojan handlers, and only for TLS/REALITY
    /// inbounds over raw TCP (see `fallback.rs`).
    pub fallbacks: Option<Arc<FallbackRouter>>,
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
///
/// `meta` is the per-connection TLS metadata (SNI / negotiated
/// ALPN / addresses) the VLESS/Trojan handlers need for SNI
/// fallback routing; other handlers ignore it.
pub trait InboundHandler: Send + Sync {
    fn handle<S>(
        &self,
        stream: S,
        ctx: Arc<InboundCtx>,
        meta: &ConnMeta,
    ) -> impl std::future::Future<Output = Result<(), Error>> + Send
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
    pub async fn handle<S>(
        &self,
        stream: S,
        ctx: Arc<InboundCtx>,
        meta: &ConnMeta,
    ) -> Result<(), Error>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        match self {
            Handler::Vless(h) => h.handle(stream, ctx, meta).await,
            Handler::Trojan(h) => h.handle(stream, ctx, meta).await,
            Handler::Vmess(h) => h.handle(stream, ctx, meta).await,
            Handler::Shadowsocks(h) => h.handle(stream, ctx, meta).await,
            Handler::AnyTls(h) => h.handle(stream, ctx, meta).await,
        }
    }
}

/// VLESS handler.
#[derive(Debug, Clone, Copy)]
pub struct VlessHandler;

/// On an authentication/parse failure, forward the connection
/// to the fallback destination when the inbound configures one —
/// and only then. Fallback requires a TLS/REALITY inbound over
/// raw TCP (xray: fallbacks are TCP+TLS only); plain-TCP nodes
/// and WS/gRPC/XHTTP nodes drop the connection as before. When
/// no rule matches, or the fallback relay itself fails, the
/// original error is returned (the connection is dropped).
async fn maybe_fallback<S>(
    stream: S,
    prefix: Vec<u8>,
    ctx: &Arc<InboundCtx>,
    meta: &ConnMeta,
    err: Error,
) -> Result<(), Error>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let Some(router) = &ctx.fallbacks else {
        return Err(err);
    };
    if !ctx.is_tls || ctx.network != "tcp" {
        return Err(err);
    }
    let Some(rule) = router.lookup(meta.sni.as_deref(), meta.alpn.as_deref(), &prefix) else {
        return Err(err);
    };
    tracing::debug!(dest = %rule.dest, error = %err, "auth failed; falling back");
    match crate::fallback::relay_fallback(stream, prefix, rule, meta.peer, meta.local).await {
        Ok(()) => Ok(()),
        Err(e) => {
            tracing::debug!(error = %e, "fallback relay failed");
            Err(err)
        }
    }
}

impl InboundHandler for VlessHandler {
    fn handle<S>(
        &self,
        stream: S,
        ctx: Arc<InboundCtx>,
        meta: &ConnMeta,
    ) -> impl std::future::Future<Output = Result<(), Error>> + Send
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        self.handle_vless(stream, ctx, meta)
    }
}

impl VlessHandler {
    async fn handle_vless<S>(
        &self,
        mut stream: S,
        ctx: Arc<InboundCtx>,
        meta: &ConnMeta,
    ) -> Result<(), Error>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let started = std::time::Instant::now();
        // Read the decrypted first packet into a prefix and parse the
        // header from it, instead of reading field-by-field: on an
        // auth failure the whole first packet is still available to
        // forward to the fallback destination (see `maybe_fallback`).
        // `read_first_packet` keeps reading while the header is
        // incomplete (TCP may split it) and stops as soon as the
        // header parses or is definitively invalid.
        let (prefix, parsed) = crate::fallback::read_first_packet(&mut stream, |buf| {
            parse_vless_request(buf).map(|req| req.header_len)
        })
        .await;
        let header_len = match parsed {
            Ok(n) => n,
            Err(e) => return maybe_fallback(stream, prefix, &ctx, meta, e).await,
        };
        let req = parse_vless_request(&prefix)?;
        debug_assert_eq!(req.header_len, header_len);
        let uuid_str = uuid::Uuid::from_bytes(req.uuid).to_string();
        if !ctx.users.read().await.contains_key(&uuid_str) {
            return maybe_fallback(
                stream,
                prefix,
                &ctx,
                meta,
                Error::Proxy(format!("vless: unknown user {uuid_str}")),
            )
            .await;
        }
        let key = crate::node::user_tag(&ctx.tag, &uuid_str);
        let bucket = ctx.bucket_for(&uuid_str).await;
        let extra = prefix[header_len..].to_vec();
        // UDP and Mux are stream protocols of their own (length-
        // prefixed packets / mux.cool sessions — see `udp.rs` and
        // `mux.rs`); they never carry Vision flow (xray forbids the
        // combination), so they dispatch before the Vision checks.
        match req.command {
            VlessCommand::Udp => {
                let stream = crate::transport::PrefixedStream::new(extra, stream);
                let target = target_string(&req.address, req.port);
                let result =
                    crate::udp::relay_vless_udp_stream(stream, &req, &key, &ctx.traffic, bucket)
                        .await;
                let (up, down) = result.as_ref().copied().unwrap_or((0, 0));
                let reason = match &result {
                    Ok(_) => "ok".to_string(),
                    Err(e) => format!("{e}"),
                };
                emit_access(
                    &ctx,
                    meta,
                    "vless-udp",
                    &uuid_str,
                    target,
                    started,
                    up,
                    down,
                    &reason,
                )
                .await;
                return result.map(|_| ());
            }
            VlessCommand::Mux => {
                let stream = crate::transport::PrefixedStream::new(extra, stream);
                let result = crate::mux::serve_mux(stream, &key, &ctx.traffic, bucket).await;
                let (up, down) = result.as_ref().copied().unwrap_or((0, 0));
                let reason = match &result {
                    Ok(_) => "ok".to_string(),
                    Err(e) => format!("{e}"),
                };
                emit_access(
                    &ctx,
                    meta,
                    "vless-mux",
                    &uuid_str,
                    "mux".to_string(),
                    started,
                    up,
                    down,
                    &reason,
                )
                .await;
                return result.map(|_| ());
            }
            VlessCommand::Tcp => {}
        }
        // UDP-over-TCP (UoT): sing-box / Hiddify clients with
        // `udp_over_tcp` enabled send UDP as a plain TCP-command
        // connection to the magic `sp[.v2].udp-over-tcp.arpa`
        // target. xray intercepts that target at the outbound
        // dial layer and bridges the stream to a UDP socket
        // (see `uot.rs`); mirror it here, before the Vision
        // checks — UoT clients never negotiate a flow, and the
        // magic domain must never reach DNS.
        if let Some(version) = crate::uot::version_for_target(&req.address) {
            let target = target_string(&req.address, req.port);
            let mut stream = crate::transport::PrefixedStream::new(extra, stream);
            let result = async {
                stream.write_all(&vless_response_header()).await?;
                stream.flush().await?;
                crate::uot::relay_uot_stream(stream, version, &key, &ctx.traffic, bucket).await
            }
            .await;
            let (up, down) = result.as_ref().copied().unwrap_or((0, 0));
            let reason = match &result {
                Ok(_) => "ok".to_string(),
                Err(e) => format!("{e}"),
            };
            emit_access(
                &ctx,
                meta,
                "vless-uot",
                &uuid_str,
                target,
                started,
                up,
                down,
                &reason,
            )
            .await;
            return result.map(|_| ());
        }
        // XTLS Vision: the node flow and the client flow must agree,
        // and Vision only works over raw TCP under TLS/REALITY (xray:
        // "XTLS only supports TLS and REALITY directly for now").
        // (The addons carry the client's flow, protobuf `Addons{Flow}`.)
        let addons_len = prefix[17] as usize;
        let addons = &prefix[18..18 + addons_len];
        let client_flow = crate::vision::parse_addons_flow(addons)?;
        let node_vision = crate::vision::is_vision_flow(&ctx.flow);
        let client_vision = crate::vision::is_vision_flow(&client_flow);
        if node_vision && !client_vision {
            return Err(Error::Proxy(
                "vless: node requires xtls-rprx-vision but the client did not request it".into(),
            ));
        }
        if client_vision && !node_vision {
            return Err(Error::Proxy(
                "vless: client requested xtls-rprx-vision but the node has no flow configured"
                    .into(),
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
        let target = target_string(&req.address, req.port);
        let mut upstream = match req.address.connect_tcp(req.port).await {
            Ok(u) => u,
            Err(e) => {
                emit_access(
                    &ctx,
                    meta,
                    "vless",
                    &uuid_str,
                    target,
                    started,
                    0,
                    0,
                    &format!("{e}"),
                )
                .await;
                return Err(e);
            }
        };
        // Bytes already read past the header belong to the first
        // data packet. Vision clients pad that packet (UUID prefix +
        // length-prefixed blocks); the unpadder strips the padding
        // before the bytes reach the upstream, so the relay itself is
        // the same direct copy as for plain VLESS. Non-Vision clients
        // send raw bytes, replayed as-is.
        let (read_half, mut write_half) = tokio::io::split(stream);
        write_half.write_all(&vless_response_header()).await?;
        let (up, down) = if vision {
            let prefixed = crate::transport::PrefixedStream::new(extra, read_half);
            let unpadded = crate::vision::VisionUnpadReader::new(prefixed, req.uuid);
            let client = crate::transport::SplitStream::new(unpadded, write_half);
            relay(client, upstream, &key, &ctx.traffic, bucket).await
        } else {
            if !extra.is_empty() {
                upstream.write_all(&extra).await?;
            }
            let client = crate::transport::SplitStream::new(read_half, write_half);
            relay(client, upstream, &key, &ctx.traffic, bucket).await
        };
        emit_access(
            &ctx, meta, "vless", &uuid_str, target, started, up, down, "ok",
        )
        .await;
        Ok(())
    }
}

/// Trojan handler.
#[derive(Debug, Clone, Copy)]
pub struct TrojanHandler;

impl InboundHandler for TrojanHandler {
    fn handle<S>(
        &self,
        stream: S,
        ctx: Arc<InboundCtx>,
        meta: &ConnMeta,
    ) -> impl std::future::Future<Output = Result<(), Error>> + Send
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        self.handle_trojan(stream, ctx, meta)
    }
}

impl TrojanHandler {
    async fn handle_trojan<S>(
        &self,
        mut stream: S,
        ctx: Arc<InboundCtx>,
        meta: &ConnMeta,
    ) -> Result<(), Error>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let started = std::time::Instant::now();
        // Like VLESS: read the first packet into a prefix and parse
        // from it, so a bad password / malformed header can fall back
        // with the whole first packet intact.
        let (prefix, parsed) = crate::fallback::read_first_packet(&mut stream, |buf| {
            parse_trojan_request(buf).map(|req| req.header_len)
        })
        .await;
        let header_len = match parsed {
            Ok(n) => n,
            Err(e) => return maybe_fallback(stream, prefix, &ctx, meta, e).await,
        };
        let req = parse_trojan_request(&prefix)?;
        debug_assert_eq!(req.header_len, header_len);
        // Password is the user's UUID (Go trojan account: Password = uuid).
        let uuid = ctx
            .users
            .read()
            .await
            .keys()
            .find(|u| trojan_password_matches(&req.password_hex, u))
            .cloned();
        let Some(uuid_str) = uuid else {
            return maybe_fallback(
                stream,
                prefix,
                &ctx,
                meta,
                Error::Proxy("trojan: unknown user".into()),
            )
            .await;
        };
        if req.command != 1 {
            return Err(Error::Proxy(
                "trojan: only CONNECT is implemented (no UDP)".into(),
            ));
        }
        let target = target_string(&req.address, req.port);
        // UDP-over-TCP: a CONNECT to the magic UoT target is a
        // UDP session in disguise (xray intercepts it at the
        // outbound dial layer — see `uot.rs`). Trojan has no
        // response header, so the UoT stream starts immediately.
        if let Some(version) = crate::uot::version_for_target(&req.address) {
            let extra = prefix[header_len..].to_vec();
            let key = crate::node::user_tag(&ctx.tag, &uuid_str);
            let bucket = ctx.bucket_for(&uuid_str).await;
            let stream = crate::transport::PrefixedStream::new(extra, stream);
            let result =
                crate::uot::relay_uot_stream(stream, version, &key, &ctx.traffic, bucket).await;
            let (up, down) = result.as_ref().copied().unwrap_or((0, 0));
            let reason = match &result {
                Ok(_) => "ok".to_string(),
                Err(e) => format!("{e}"),
            };
            emit_access(
                &ctx,
                meta,
                "trojan-uot",
                &uuid_str,
                target,
                started,
                up,
                down,
                &reason,
            )
            .await;
            return result.map(|_| ());
        }
        let mut upstream = match req.address.connect_tcp(req.port).await {
            Ok(u) => u,
            Err(e) => {
                emit_access(
                    &ctx,
                    meta,
                    "trojan",
                    &uuid_str,
                    target,
                    started,
                    0,
                    0,
                    &format!("{e}"),
                )
                .await;
                return Err(e);
            }
        };
        let extra = prefix[header_len..].to_vec();
        if !extra.is_empty() {
            upstream.write_all(&extra).await?;
        }
        let key = crate::node::user_tag(&ctx.tag, &uuid_str);
        let bucket = ctx.bucket_for(&uuid_str).await;
        let (up, down) = relay(stream, upstream, &key, &ctx.traffic, bucket).await;
        emit_access(
            &ctx, meta, "trojan", &uuid_str, target, started, up, down, "ok",
        )
        .await;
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
/// After a successful TLS/REALITY handshake the connection's SNI
/// (and, for gRPC, the negotiated ALPN) is captured into a
/// `ConnMeta` and threaded through the transport to the handler,
/// so the VLESS/Trojan handlers can route failed connections to
/// the SNI fallback destination (see `fallback.rs`). rustls 0.23
/// exposes no server-side negotiated-ALPN accessor, so the ALPN
/// is derived from the transport instead: only gRPC negotiates
/// one (`h2`), and gRPC never falls back (fallbacks are TCP+TLS
/// only), so the approximation is exact wherever fallback can
/// fire.
pub async fn serve(
    protocol: &str,
    listener: TcpListener,
    ctx: Arc<InboundCtx>,
    transport: Arc<crate::transport::Transport>,
    security: Security,
) -> Result<(), Error> {
    let handler = handler_for(protocol, &ctx)?;
    let proto = protocol.to_string();
    // Negotiated ALPN, derived from the transport (see the doc
    // comment above): gRPC negotiates `h2`, everything else
    // negotiates nothing on this server.
    let alpn = if matches!(transport.kind, crate::transport::NetworkKind::Grpc(_)) {
        Some("h2".to_string())
    } else {
        None
    };
    loop {
        let (stream, peer) = listener.accept().await?;
        let local = stream.local_addr().ok();
        let ctx = Arc::clone(&ctx);
        let transport = Arc::clone(&transport);
        let proto = proto.clone();
        let security = security.clone();
        let alpn = alpn.clone();
        // `Handler` is `Clone` (not `Copy` — the Shadowsocks
        // variant holds an `Arc`); one clone per connection.
        let handler = handler.clone();
        // Correlation id + span: every log line this connection
        // produces (proxy / mux / udp modules) carries the same
        // `conn_id`, and the access record reuses it.
        let conn_id = crate::logging::next_conn_id();
        let span = tracing::info_span!("conn", conn_id = %conn_id, protocol = %proto, peer = %peer);
        let conn_fut = async move {
            let meta_plain = ConnMeta {
                sni: None,
                alpn: alpn.clone(),
                peer: Some(peer),
                local,
                conn_id: conn_id.clone(),
            };
            let result = match security {
                Security::Plain => {
                    transport
                        .serve_stream(stream, ctx, handler, &meta_plain)
                        .await
                }
                Security::Tls(acceptor) => {
                    let tls_stream = match acceptor.accept(stream).await {
                        Ok(s) => s,
                        Err(e) => {
                            tracing::debug!(error = %e, peer = %peer, protocol = %proto, "TLS handshake failed");
                            return;
                        }
                    };
                    let meta = ConnMeta {
                        sni: tls_stream.get_ref().1.server_name().map(str::to_string),
                        alpn,
                        peer: Some(peer),
                        local,
                        conn_id: conn_id.clone(),
                    };
                    transport
                        .serve_stream(tls_stream, ctx, handler, &meta)
                        .await
                }
                Security::Reality(cfg) => match crate::reality::accept(stream, &cfg).await {
                    Ok(crate::reality::RealityAccept::Proxied(tls_stream)) => {
                        let meta = ConnMeta {
                            sni: tls_stream.get_ref().1.server_name().map(str::to_string),
                            alpn,
                            peer: Some(peer),
                            local,
                            conn_id: conn_id.clone(),
                        };
                        transport
                            .serve_stream(*tls_stream, ctx, handler, &meta)
                            .await
                    }
                    Ok(crate::reality::RealityAccept::Fallback) => Ok(()),
                    Err(e) => {
                        tracing::debug!(error = %e, peer = %peer, protocol = %proto, "REALITY accept failed");
                        return;
                    }
                },
            };
            if let Err(e) = result {
                tracing::debug!(error = %e, protocol = %proto, "connection failed");
            }
        };
        tokio::spawn(conn_fut.instrument(span));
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

    /// Regression (production, node 22): a mux client's stream must
    /// parse as command Mux with the header ending at the command
    /// byte. Bytes below are a real xray-core 25.x mux stream start
    /// captured on the wire: after command 3 comes the first mux
    /// frame (`[len=20][session 1][New][opt 1][net 1][port 80]
    /// [domain example.com]`). The old parser read the frame length
    /// as the port and the session id's high byte (0) as the address
    /// type -> "address: unknown type 0" for every mux connection.
    #[test]
    fn vless_mux_header_ends_at_command_byte() {
        let mut buf = vec![0u8];
        buf.extend_from_slice(&[
            0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x33, 0x33, 0x44, 0x44, 0x55, 0x55, 0x55, 0x55,
            0x55, 0x55,
        ]);
        buf.push(0); // addons len
        buf.push(3); // Mux
        buf.extend_from_slice(&[
            0x00, 0x14, // mux frame length 20
            0x00, 0x01, // session 1
            0x01, 0x01, // New, has-target
            0x01, // network TCP
            0x00, 0x50, // port 80
            0x02, 0x0b, // domain, len 11
        ]);
        buf.extend_from_slice(b"example.com");
        let req = parse_vless_request(&buf).unwrap();
        assert_eq!(req.command, VlessCommand::Mux);
        assert_eq!(req.header_len, 19);
        // Every strict prefix must fail as "truncated"/"too short"
        // (so the first-packet reader keeps reading) — never as a
        // fatal parse error.
        for n in 0..19 {
            let err = parse_vless_request(&buf[..n]).unwrap_err();
            assert!(
                crate::fallback::is_truncated(&err),
                "prefix {n} gave non-truncation error: {err}"
            );
        }
    }

    /// VLESS UDP header (command 2) parses with port + address, and
    /// every strict prefix reports truncation, not a fatal error.
    #[test]
    fn vless_udp_header_parses_and_prefixes_are_truncation() {
        let mut buf = vec![0u8];
        buf.extend_from_slice(&[0x11; 16]);
        buf.push(0); // addons len
        buf.push(2); // UDP
        buf.extend_from_slice(&53u16.to_be_bytes());
        buf.push(1); // ipv4
        buf.extend_from_slice(&[8, 8, 8, 8]);
        let req = parse_vless_request(&buf).unwrap();
        assert_eq!(req.command, VlessCommand::Udp);
        assert_eq!(req.port, 53);
        assert_eq!(req.address, Address::Ipv4(Ipv4Addr::new(8, 8, 8, 8)));
        assert_eq!(req.header_len, buf.len());
        for n in 0..buf.len() {
            let err = parse_vless_request(&buf[..n]).unwrap_err();
            assert!(
                crate::fallback::is_truncated(&err),
                "prefix {n} gave non-truncation error: {err}"
            );
        }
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
        let dir =
            std::env::temp_dir().join(format!("v2node-tls-proxy-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("rcgen self-signed cert");
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, certified.cert.pem()).unwrap();
        std::fs::write(&key_path, certified.signing_key.serialize_pem()).unwrap();
        let server_config =
            crate::tls::load_server_config(cert_path.to_str().unwrap(), key_path.to_str().unwrap())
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
            fallbacks: None,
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
            raw.write_all(b"this is not a TLS ClientHello")
                .await
                .unwrap();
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

    /// End-to-end: a TLS VLESS connection with an unknown UUID is
    /// forwarded to the fallback dest with its decrypted bytes
    /// verbatim — and a valid UUID still reaches the proxy path
    /// (covered by `tls_inbound_serves_vless`).
    #[tokio::test]
    async fn tls_inbound_falls_back_on_unknown_uuid() {
        // Web server first, so the router can point at it.
        let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let web_port = web.local_addr().unwrap().port();
        let (web_tx, web_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut stream, _) = web.accept().await.unwrap();
            let mut got = Vec::new();
            stream.read_to_end(&mut got).await.unwrap();
            let _ = web_tx.send(got);
        });

        let dir =
            std::env::temp_dir().join(format!("v2node-tls-fallback-uuid-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("rcgen self-signed cert");
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, certified.cert.pem()).unwrap();
        std::fs::write(&key_path, certified.signing_key.serialize_pem()).unwrap();
        let server_config =
            crate::tls::load_server_config(cert_path.to_str().unwrap(), key_path.to_str().unwrap())
                .unwrap();
        let acceptor = TlsAcceptor::from(server_config);

        let uuid_str = "00112233-4455-6677-8899-aabbccddeeff".to_string();
        let mut users = HashMap::new();
        users.insert(uuid_str.clone(), 1i64);
        let router =
            crate::fallback::FallbackRouter::catch_all(&format!("127.0.0.1:{web_port}")).unwrap();
        let ctx = Arc::new(InboundCtx {
            users: Arc::new(tokio::sync::RwLock::new(users)),
            traffic: Arc::new(TrafficCounter::new()),
            limiters: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
            tag: "test".to_string(),
            vmess_replay: Arc::new(std::sync::Mutex::new(crate::vmess::VmessReplay::default())),
            shadowsocks: None,
            flow: String::new(),
            is_tls: true,
            network: "tcp".to_string(),
            fallbacks: Some(router),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inbound_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = serve_tls_inbound("vless", listener, acceptor, ctx).await;
        });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // TLS client with an UNKNOWN uuid + payload.
        let client_config = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tcp = TcpStream::connect(("127.0.0.1", inbound_port))
            .await
            .unwrap();
        let mut tls = connector.connect(server_name, tcp).await.unwrap();
        let mut header = vec![0u8];
        // Unknown UUID: all zeros.
        header.extend_from_slice(&[0u8; 16]);
        header.push(0); // no addons
        header.push(1); // TCP
        header.extend_from_slice(&443u16.to_be_bytes());
        header.push(1); // ipv4
        header.extend_from_slice(&[127, 0, 0, 1]);
        header.extend_from_slice(b"hello");
        tls.write_all(&header).await.unwrap();
        tls.flush().await.unwrap();
        // No VLESS response header: the connection is forwarded,
        // not proxied. Close so the fallback relay finishes.
        drop(tls);
        let got = tokio::time::timeout(std::time::Duration::from_secs(5), web_rx)
            .await
            .expect("fallback dest never received bytes")
            .unwrap();
        assert_eq!(
            got, header,
            "fallback must forward the decrypted first packet verbatim"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// SNI routing: the rule for `example.com` and the default
    /// rule forward to different dests.
    #[tokio::test]
    async fn tls_inbound_fallback_routing_by_sni() {
        async fn start_web() -> (u16, tokio::sync::oneshot::Receiver<Vec<u8>>) {
            let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = web.local_addr().unwrap().port();
            let (tx, rx) = tokio::sync::oneshot::channel();
            tokio::spawn(async move {
                let (mut stream, _) = web.accept().await.unwrap();
                let mut got = Vec::new();
                stream.read_to_end(&mut got).await.unwrap();
                let _ = tx.send(got);
            });
            (port, rx)
        }
        let (web_a_port, web_a_rx) = start_web().await;
        let (web_b_port, web_b_rx) = start_web().await;

        let dir =
            std::env::temp_dir().join(format!("v2node-tls-fallback-sni-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let certified = rcgen::generate_simple_self_signed(vec![
            "localhost".to_string(),
            "example.com".to_string(),
        ])
        .expect("rcgen self-signed cert");
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, certified.cert.pem()).unwrap();
        std::fs::write(&key_path, certified.signing_key.serialize_pem()).unwrap();
        let server_config =
            crate::tls::load_server_config(cert_path.to_str().unwrap(), key_path.to_str().unwrap())
                .unwrap();
        let acceptor = TlsAcceptor::from(server_config);

        let uuid_str = "00112233-4455-6677-8899-aabbccddeeff".to_string();
        let mut users = HashMap::new();
        users.insert(uuid_str.clone(), 1i64);
        let configs = vec![
            crate::fallback::FallbackConfig {
                name: "example.com".to_string(),
                dest: serde_json::Value::String(format!("127.0.0.1:{web_a_port}")),
                ..Default::default()
            },
            crate::fallback::FallbackConfig {
                name: String::new(),
                dest: serde_json::Value::String(format!("127.0.0.1:{web_b_port}")),
                ..Default::default()
            },
        ];
        let router = crate::fallback::FallbackRouter::from_config(&configs).unwrap();
        let ctx = Arc::new(InboundCtx {
            users: Arc::new(tokio::sync::RwLock::new(users)),
            traffic: Arc::new(TrafficCounter::new()),
            limiters: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
            tag: "test".to_string(),
            vmess_replay: Arc::new(std::sync::Mutex::new(crate::vmess::VmessReplay::default())),
            shadowsocks: None,
            flow: String::new(),
            is_tls: true,
            network: "tcp".to_string(),
            fallbacks: Some(router),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inbound_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = serve_tls_inbound("vless", listener, acceptor, ctx).await;
        });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let client_config = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
        // Two bad-UUID connections, one per SNI.
        for (sni, payload) in [
            ("example.com", b"for-a".as_slice()),
            ("other.com", b"for-b".as_slice()),
        ] {
            let server_name = rustls::pki_types::ServerName::try_from(sni).unwrap();
            let tcp = TcpStream::connect(("127.0.0.1", inbound_port))
                .await
                .unwrap();
            let mut tls = connector.connect(server_name, tcp).await.unwrap();
            let mut header = vec![0u8];
            header.extend_from_slice(&[0u8; 16]); // unknown UUID
            header.push(0);
            header.push(1);
            header.extend_from_slice(&443u16.to_be_bytes());
            header.push(1);
            header.extend_from_slice(&[127, 0, 0, 1]);
            header.extend_from_slice(payload);
            tls.write_all(&header).await.unwrap();
            tls.flush().await.unwrap();
            drop(tls);
        }
        let got_a = tokio::time::timeout(std::time::Duration::from_secs(5), web_a_rx)
            .await
            .expect("example.com dest never received bytes")
            .unwrap();
        let got_b = tokio::time::timeout(std::time::Duration::from_secs(5), web_b_rx)
            .await
            .expect("default dest never received bytes")
            .unwrap();
        assert!(
            got_a.ends_with(b"for-a"),
            "SNI example.com must go to dest A: {got_a:?}"
        );
        assert!(
            got_b.ends_with(b"for-b"),
            "SNI other.com must go to the default dest: {got_b:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
