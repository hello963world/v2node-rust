//! VLESS Mux — xray mux.cool v1, server side.
//!
//! A mux client (xray with `mux.enabled`) opens ONE VLESS
//! connection with command 3 and carries many logical sessions
//! over it. Wire format (verified against xray-core 25.x source —
//! `common/mux/frame.go`, `writer.go`, `reader.go` — and against
//! live byte captures of a real xray client):
//!
//! * The VLESS header ends right after the command byte — no
//!   port/address follow (see `proxy::parse_vless_request`).
//! * The stream is then a sequence of frames:
//!   `[metaLen: u16be][meta]` followed, **iff the OptionData bit
//!   (0x01) is set**, by exactly ONE data chunk
//!   `[dataLen: u16be][data]`. The length prefix covers the
//!   metadata ONLY — not the data. (An earlier version of this
//!   module wrongly treated the length as meta+data combined and
//!   consumed every data chunk as a bogus frame header, dropping
//!   100% of mux session payload while staying superficially
//!   "in sync"; real clients stalled after the first request.)
//! * `meta` = `[session: u16be][status: u8][option: u8][target?]`:
//!   - status 1 = New, 2 = Keep, 3 = End, 4 = KeepAlive;
//!     option bit 0 = OptionData, bit 1 = OptionError.
//!   - A New frame always carries its target:
//!     `[network: u8 (1=TCP, 2=UDP)][port: u16be][address]`, the
//!     address in the usual VLESS type+bytes form. For a UDP New
//!     frame WITH data, 8 XUDP global-id bytes follow the target
//!     inside the metadata (parsed, not used for migration).
//!   - A Keep frame carrying a UDP packet also carries that
//!     packet's target in the metadata (detected by the network
//!     byte `2` at meta offset 4), because one packet session may
//!     address many destinations. TCP Keep metadata is exactly
//!     4 bytes.
//!   - Stream (TCP) data is chunked at 8 KiB by xray, one chunk
//!     per frame; packet (UDP) frames carry exactly one datagram.
//! * Server-to-client frames use the same grammar: data goes out
//!   as Keep + OptionData + one chunk (with the packet's source as
//!   the metadata target for UDP), session close as End with no
//!   data chunk. The VLESS response header (`[0, 0]`) precedes
//!   the first frame.
//!
//! Robustness rules (deliberately stricter than xray where noted):
//! * The reader consumes every frame byte-exactly, including the
//!   data chunk of frames it does not care about (End / KeepAlive /
//!   unknown status / unknown session), so one unexpected frame
//!   can never desync the stream or stall the other sessions.
//! * A session that stops consuming (dead or wedged upstream) is
//!   evicted after a bounded send timeout instead of blocking the
//!   shared reader loop forever (xray blocks; we do not).
//! * When the connection ends, the shared writer is marked dead
//!   first and every session task is aborted, so nothing keeps
//!   writing frames into a closed transport afterwards.

use crate::error::Error;
use crate::limiter::TokenBucket;
use crate::proxy::{vless_response_header, Address};
use crate::traffic::TrafficCounter;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex};
use tokio::task::AbortHandle;

pub const STATUS_NEW: u8 = 1;
pub const STATUS_KEEP: u8 = 2;
pub const STATUS_END: u8 = 3;
pub const STATUS_KEEPALIVE: u8 = 4;

pub const OPTION_DATA: u8 = 0x01;
pub const OPTION_ERROR: u8 = 0x02;

const NETWORK_TCP: u8 = 1;
const NETWORK_UDP: u8 = 2;
/// xray rejects frame metadata longer than 512 bytes
/// (`FrameMetadata.Unmarshal`); a longer prefix means the stream
/// is garbage and cannot be resynchronised.
const MAX_META_LEN: usize = 512;
/// Max data per frame we emit, matching xray's 8 KiB stream
/// chunking (the data length field itself is a u16).
const MAX_FRAME_DATA: usize = 8192;
/// Per-session queue of pending client-to-upstream items.
const SESSION_QUEUE: usize = 128;
/// How long the reader loop waits for one session to accept a
/// chunk before evicting just that session. Bounds the damage a
/// single stalled session can do to every other session sharing
/// the connection.
const SESSION_SEND_TIMEOUT: Duration = Duration::from_secs(10);

/// Encode one full wire unit: `[metaLen][meta]` plus, when `data`
/// is present, `[dataLen][data]`. The OptionData bit is set or
/// cleared to match `data` so the invariant cannot be violated by
/// a caller. `target` is `(is_udp, address, port)` and is written
/// for New frames and for UDP packet frames, exactly like xray.
pub fn encode_frame(
    session: u16,
    status: u8,
    mut option: u8,
    target: Option<(bool, &Address, u16)>,
    data: Option<&[u8]>,
) -> Vec<u8> {
    if data.is_some() {
        option |= OPTION_DATA;
    } else {
        option &= !OPTION_DATA;
    }
    let mut meta = Vec::with_capacity(16);
    meta.extend_from_slice(&session.to_be_bytes());
    meta.push(status);
    meta.push(option);
    if let Some((is_udp, address, port)) = target {
        meta.push(if is_udp { NETWORK_UDP } else { NETWORK_TCP });
        meta.extend_from_slice(&port.to_be_bytes());
        encode_address(&mut meta, address);
    }
    let mut out = Vec::with_capacity(2 + meta.len() + data.map_or(0, |d| 2 + d.len()));
    out.extend_from_slice(&(meta.len() as u16).to_be_bytes());
    out.extend_from_slice(&meta);
    if let Some(data) = data {
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
    }
    out
}

fn encode_address(out: &mut Vec<u8>, address: &Address) {
    match address {
        Address::Ipv4(ip) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        Address::Domain(d) => {
            out.push(2);
            out.push(d.len() as u8);
            out.extend_from_slice(d.as_bytes());
        }
        Address::Ipv6(ip) => {
            out.push(3);
            out.extend_from_slice(&ip.octets());
        }
    }
}

/// Parse a target starting at `meta[offset]`:
/// `[network][port][address]`. Returns
/// `(is_udp, address, port, offset_after_target)`.
pub fn parse_target(meta: &[u8], offset: usize) -> Result<(bool, Address, u16, usize), Error> {
    if meta.len() < offset + 4 {
        return Err(Error::Proxy("mux: truncated session target".into()));
    }
    let is_udp = match meta[offset] {
        NETWORK_TCP => false,
        NETWORK_UDP => true,
        n => return Err(Error::Proxy(format!("mux: unknown network {n}"))),
    };
    let port = u16::from_be_bytes([meta[offset + 1], meta[offset + 2]]);
    let (address, consumed) = Address::parse(meta, offset + 3)?;
    Ok((is_udp, address, port, offset + 3 + consumed))
}

/// One parsed frame header (the data chunk, when OptionData is
/// set, is read and handled separately by the reader loop).
struct FrameMeta {
    session: u16,
    status: u8,
    option: u8,
    /// Target for New frames, and for Keep frames carrying a UDP
    /// packet. `None` for plain TCP Keep / End / KeepAlive.
    target: Option<(bool, Address, u16)>,
    /// XUDP global id: present on UDP New frames that carry data.
    #[allow(dead_code)]
    global_id: Option<[u8; 8]>,
}

fn parse_meta(meta: &[u8]) -> FrameMeta {
    let session = u16::from_be_bytes([meta[0], meta[1]]);
    let status = meta[2];
    let option = meta[3];
    let mut target = None;
    let mut global_id = None;
    if status == STATUS_NEW {
        if let Ok((is_udp, address, port, end)) = parse_target(meta, 4) {
            // UDP New frames with data append the 8-byte XUDP
            // global id after the target inside the metadata.
            if is_udp && option & OPTION_DATA != 0 && meta.len() - end >= 8 {
                let mut gid = [0u8; 8];
                gid.copy_from_slice(&meta[end..end + 8]);
                global_id = Some(gid);
            }
            target = Some((is_udp, address, port));
        }
    } else if status == STATUS_KEEP && meta.len() > 4 && meta[4] == NETWORK_UDP {
        // A Keep frame carrying a UDP packet embeds the packet's
        // target; TCP Keep metadata is exactly 4 bytes.
        if let Ok(t) = parse_target(meta, 4) {
            target = Some((t.0, t.1, t.2));
        }
    }
    FrameMeta {
        session,
        status,
        option,
        target,
        global_id,
    }
}

/// The connection's write half, shared by every session task.
/// Once any write fails — or the reader loop ends the connection
/// — the writer is marked dead and later writes fail immediately
/// instead of being attempted against a closed transport (which
/// is what produced "Sending after closing is not allowed" spam
/// from session tasks that outlived their connection).
struct MuxWriter<W> {
    inner: Mutex<W>,
    dead: AtomicBool,
}

impl<W: AsyncWrite + Unpin> MuxWriter<W> {
    fn new(w: W) -> Self {
        Self {
            inner: Mutex::new(w),
            dead: AtomicBool::new(false),
        }
    }

    fn mark_dead(&self) {
        self.dead.store(true, Ordering::SeqCst);
    }

    fn is_dead(&self) -> bool {
        self.dead.load(Ordering::SeqCst)
    }

    async fn write_frame(
        &self,
        session: u16,
        status: u8,
        option: u8,
        target: Option<(bool, &Address, u16)>,
        data: Option<&[u8]>,
    ) -> std::io::Result<()> {
        if self.is_dead() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "mux connection closed",
            ));
        }
        let frame = encode_frame(session, status, option, target, data);
        let mut w = self.inner.lock().await;
        if self.is_dead() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "mux connection closed",
            ));
        }
        let result = async {
            w.write_all(&frame).await?;
            w.flush().await
        }
        .await;
        if result.is_err() {
            self.mark_dead();
        }
        result
    }

    async fn write_raw(&self, bytes: &[u8]) -> std::io::Result<()> {
        if self.is_dead() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "mux connection closed",
            ));
        }
        let mut w = self.inner.lock().await;
        let result = async {
            w.write_all(bytes).await?;
            w.flush().await
        }
        .await;
        if result.is_err() {
            self.mark_dead();
        }
        result
    }
}

/// One client-to-upstream item for a session task.
enum SessionMsg {
    /// Stream (TCP) bytes.
    Stream(Vec<u8>),
    /// One UDP datagram and the target it is addressed to (mux
    /// packet sessions may change target per frame).
    Packet(Address, u16, Vec<u8>),
}

struct SessionHandle {
    tx: mpsc::Sender<SessionMsg>,
    abort: AbortHandle,
    is_udp: bool,
}

/// Aggregate byte totals for one mux connection, shared between
/// the reader loop's session tasks and `serve_mux` (which reports
/// them to the access log). Sessions count each chunk as it is
/// relayed, so the totals are exact except for a chunk in flight
/// in a session task at the moment the connection is torn down.
#[derive(Default)]
pub struct MuxTotals {
    pub up: std::sync::atomic::AtomicU64,
    pub down: std::sync::atomic::AtomicU64,
}

impl MuxTotals {
    fn add_up(&self, n: u64) {
        self.up.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
    }
    fn add_down(&self, n: u64) {
        self.down.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
    }
    fn snapshot(&self) -> (u64, u64) {
        (
            self.up.load(std::sync::atomic::Ordering::Relaxed),
            self.down.load(std::sync::atomic::Ordering::Relaxed),
        )
    }
}

/// Serve one VLESS mux connection (command 3) until the client
/// stream ends. `stream` must be positioned right after the VLESS
/// header (any already-read frame bytes belong in its prefix).
/// Returns the connection's aggregate `(up, down)` byte totals.
pub async fn serve_mux<S>(
    stream: S,
    user_key: &str,
    traffic: &Arc<TrafficCounter>,
    bucket: Option<Arc<TokenBucket>>,
) -> Result<(u64, u64), Error>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (mut read_half, write_half) = tokio::io::split(stream);
    let writer = Arc::new(MuxWriter::new(write_half));
    if writer.write_raw(&vless_response_header()).await.is_err() {
        return Ok((0, 0));
    }
    let totals = Arc::new(MuxTotals::default());
    let mut sessions: HashMap<u16, SessionHandle> = HashMap::new();
    let result = mux_read_loop(
        &mut read_half,
        &writer,
        &mut sessions,
        user_key,
        traffic,
        bucket,
        Arc::clone(&totals),
    )
    .await;
    // The connection is over: stop every session task from
    // writing into the dead transport, then kill them.
    writer.mark_dead();
    for (_, handle) in sessions.drain() {
        handle.abort.abort();
    }
    result.map(|()| totals.snapshot())
}

#[allow(clippy::too_many_arguments)]
async fn mux_read_loop<R, W>(
    read_half: &mut R,
    writer: &Arc<MuxWriter<W>>,
    sessions: &mut HashMap<u16, SessionHandle>,
    user_key: &str,
    traffic: &Arc<TrafficCounter>,
    bucket: Option<Arc<TokenBucket>>,
    totals: Arc<MuxTotals>,
) -> Result<(), Error>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mut len_buf = [0u8; 2];
    loop {
        // Frame metadata length. EOF (clean or mid-frame) ends
        // the connection and drops every session.
        if read_half.read_exact(&mut len_buf).await.is_err() {
            return Ok(());
        }
        let meta_len = u16::from_be_bytes(len_buf) as usize;
        if !(4..=MAX_META_LEN).contains(&meta_len) {
            // A garbage length means the stream is not mux
            // framing at all (or is hopelessly desynced); there
            // is no way to resynchronise, so end the connection —
            // xray does the same on an Unmarshal error.
            return Err(Error::Proxy(format!(
                "mux: invalid metadata length {meta_len}"
            )));
        }
        let mut meta_buf = vec![0u8; meta_len];
        if read_half.read_exact(&mut meta_buf).await.is_err() {
            return Ok(());
        }
        let meta = parse_meta(&meta_buf);
        // The data chunk, when OptionData is set, belongs to this
        // frame whatever its status — always consume it so the
        // stream stays in sync even for frames we discard.
        let data = if meta.option & OPTION_DATA != 0 {
            if read_half.read_exact(&mut len_buf).await.is_err() {
                return Ok(());
            }
            let data_len = u16::from_be_bytes(len_buf) as usize;
            let mut chunk = vec![0u8; data_len];
            if read_half.read_exact(&mut chunk).await.is_err() {
                return Ok(());
            }
            Some(chunk)
        } else {
            None
        };
        match meta.status {
            STATUS_KEEPALIVE => {
                // Nothing to do; any data chunk was discarded above.
            }
            STATUS_END => {
                if let Some(handle) = sessions.remove(&meta.session) {
                    handle.abort.abort();
                }
            }
            STATUS_NEW => {
                let Some((is_udp, address, port)) = meta.target else {
                    // New without a parseable target: refuse just
                    // this session (its data chunk is already
                    // consumed); the connection stays usable.
                    tracing::debug!(
                        session = meta.session,
                        "mux: new session without a valid target"
                    );
                    let _ = writer
                        .write_frame(meta.session, STATUS_END, OPTION_ERROR, None, None)
                        .await;
                    continue;
                };
                // A re-used session id replaces the old session.
                if let Some(old) = sessions.remove(&meta.session) {
                    old.abort.abort();
                }
                let (tx, rx) = mpsc::channel::<SessionMsg>(SESSION_QUEUE);
                let task = tokio::spawn(run_session(
                    meta.session,
                    is_udp,
                    address.clone(),
                    port,
                    rx,
                    Arc::clone(writer),
                    user_key.to_string(),
                    Arc::clone(traffic),
                    bucket.clone(),
                    Arc::clone(&totals),
                ));
                sessions.insert(
                    meta.session,
                    SessionHandle {
                        tx,
                        abort: task.abort_handle(),
                        is_udp,
                    },
                );
                if let Some(chunk) = data {
                    let msg = if is_udp {
                        SessionMsg::Packet(address, port, chunk)
                    } else {
                        SessionMsg::Stream(chunk)
                    };
                    deliver(sessions, meta.session, msg, writer, SESSION_SEND_TIMEOUT).await;
                }
            }
            STATUS_KEEP => {
                let Some(chunk) = data else {
                    continue;
                };
                let Some(handle) = sessions.get(&meta.session) else {
                    // Data for a session we do not have: tell the
                    // peer to close it (xray does the same) — the
                    // chunk itself is already consumed.
                    let _ = writer
                        .write_frame(meta.session, STATUS_END, 0, None, None)
                        .await;
                    continue;
                };
                let msg = if handle.is_udp {
                    // Per-frame target wins; fall back to nothing
                    // (drop) when the frame carried none and the
                    // session is packet-mode — xray always sends
                    // the target on UDP Keep frames.
                    match &meta.target {
                        Some((_, addr, port)) => SessionMsg::Packet(addr.clone(), *port, chunk),
                        None => continue,
                    }
                } else {
                    SessionMsg::Stream(chunk)
                };
                deliver(sessions, meta.session, msg, writer, SESSION_SEND_TIMEOUT).await;
            }
            other => {
                // Unknown status: the frame (and its data chunk)
                // has been consumed byte-exactly, so the stream is
                // still in sync; log and carry on. With correct
                // framing this never fires for real clients — in
                // the old combined-length framing it fired on
                // nearly every data chunk, which is how the desync
                // was diagnosed.
                tracing::debug!(
                    session = meta.session,
                    status = other,
                    "mux: unknown frame status"
                );
            }
        }
    }
}

/// Hand one item to a session, with a bounded wait. A session
/// whose task has exited is pruned; a session that will not
/// accept data within `send_timeout` is evicted (End frame + task
/// abort) so it cannot stall the sessions behind it.
async fn deliver<W>(
    sessions: &mut HashMap<u16, SessionHandle>,
    session: u16,
    msg: SessionMsg,
    writer: &Arc<MuxWriter<W>>,
    send_timeout: Duration,
) where
    W: AsyncWrite + Unpin + Send + 'static,
{
    let Some(handle) = sessions.get(&session) else {
        return;
    };
    match tokio::time::timeout(send_timeout, handle.tx.send(msg)).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) => {
            // The session task is gone (upstream closed, dial
            // failed, ...). Prune it; its End frame was already
            // sent by the task itself on the way out.
            sessions.remove(&session);
        }
        Err(_) => {
            tracing::debug!(session, "mux: session stalled, evicting");
            if let Some(handle) = sessions.remove(&session) {
                handle.abort.abort();
            }
            let _ = writer
                .write_frame(session, STATUS_END, OPTION_ERROR, None, None)
                .await;
        }
    }
}

/// One mux session's upstream relay. Runs until the client ends
/// the session (channel closed and task aborted by the reader
/// loop), the upstream closes, or the UDP idle timeout hits;
/// sends a final End frame on the way out (suppressed when the
/// whole connection is already dead).
#[allow(clippy::too_many_arguments)]
async fn run_session<W>(
    session: u16,
    is_udp: bool,
    address: Address,
    port: u16,
    rx: mpsc::Receiver<SessionMsg>,
    writer: Arc<MuxWriter<W>>,
    user_key: String,
    traffic: Arc<TrafficCounter>,
    bucket: Option<Arc<TokenBucket>>,
    totals: Arc<MuxTotals>,
) where
    W: AsyncWrite + Unpin + Send + 'static,
{
    if is_udp {
        run_udp_session(session, rx, writer, user_key, traffic, bucket, totals).await;
    } else {
        run_tcp_session(
            session, address, port, rx, writer, user_key, traffic, bucket, totals,
        )
        .await;
    }
    // Note: when the reader loop aborts this task (client End,
    // eviction, connection teardown) this line never runs, which
    // is correct — the peer either ended the session itself or
    // the whole connection is gone.
}

#[allow(clippy::too_many_arguments)]
async fn run_tcp_session<W>(
    session: u16,
    address: Address,
    port: u16,
    mut rx: mpsc::Receiver<SessionMsg>,
    writer: Arc<MuxWriter<W>>,
    user_key: String,
    traffic: Arc<TrafficCounter>,
    bucket: Option<Arc<TokenBucket>>,
    totals: Arc<MuxTotals>,
) where
    W: AsyncWrite + Unpin + Send + 'static,
{
    let upstream = match address.connect_tcp(port).await {
        Ok(s) => s,
        Err(e) => {
            tracing::debug!(session, error = %e, "mux: tcp connect failed");
            let _ = writer
                .write_frame(session, STATUS_END, OPTION_ERROR, None, None)
                .await;
            return;
        }
    };
    let (mut up_read, mut up_write) = upstream.into_split();
    // Both directions in one task (like xray's session handle):
    // whichever side finishes first ends the session, so an
    // upstream EOF promptly produces the End frame the client is
    // waiting for instead of leaving it hanging on our reader.
    let mut buf = vec![0u8; MAX_FRAME_DATA];
    loop {
        tokio::select! {
            msg = rx.recv() => {
                match msg {
                    None => break,
                    Some(SessionMsg::Packet(..)) => {
                        // Packet item on a stream session: cannot
                        // happen (the reader dispatches by session
                        // type); skip it rather than dying.
                    }
                    Some(SessionMsg::Stream(chunk)) => {
                        crate::limiter::wait_for_tokens(&bucket, chunk.len() as u64).await;
                        if up_write.write_all(&chunk).await.is_err() {
                            break;
                        }
                        traffic.tx(&user_key, chunk.len() as u64);
                        totals.add_up(chunk.len() as u64);
                    }
                }
            }
            n = up_read.read(&mut buf) => {
                match n {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        crate::limiter::wait_for_tokens(&bucket, n as u64).await;
                        traffic.rx(&user_key, n as u64);
                        totals.add_down(n as u64);
                        if writer
                            .write_frame(session, STATUS_KEEP, 0, None, Some(&buf[..n]))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        }
    }
    let _ = up_write.shutdown().await;
    let _ = writer.write_frame(session, STATUS_END, 0, None, None).await;
}

#[allow(clippy::too_many_arguments)]
async fn run_udp_session<W>(
    session: u16,
    mut rx: mpsc::Receiver<SessionMsg>,
    writer: Arc<MuxWriter<W>>,
    user_key: String,
    traffic: Arc<TrafficCounter>,
    bucket: Option<Arc<TokenBucket>>,
    totals: Arc<MuxTotals>,
) where
    W: AsyncWrite + Unpin + Send + 'static,
{
    // One unconnected socket per address family, created lazily:
    // a packet session may address v4 and v6 targets over its
    // life, and every reply frame must name its actual source.
    let mut sock4: Option<Arc<UdpSocket>> = None;
    let mut sock6: Option<Arc<UdpSocket>> = None;
    let mut buf4 = vec![0u8; 65535];
    let mut buf6 = vec![0u8; 65535];
    let idle = tokio::time::sleep(crate::udp::UDP_IDLE_TIMEOUT);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            msg = rx.recv() => {
                let (addr, port, datagram) = match msg {
                    None => break,
                    Some(SessionMsg::Packet(a, p, d)) => (a, p, d),
                    Some(SessionMsg::Stream(_)) => continue,
                };
                idle.as_mut().reset(tokio::time::Instant::now() + crate::udp::UDP_IDLE_TIMEOUT);
                let Ok(target) = addr.resolve(port).await else {
                    continue;
                };
                let sock = match target {
                    SocketAddr::V4(_) => sock4.as_ref(),
                    SocketAddr::V6(_) => sock6.as_ref(),
                };
                let sock = match sock {
                    Some(s) => Arc::clone(s),
                    None => {
                        let bind: &str = if target.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
                        match UdpSocket::bind(bind).await {
                            Ok(s) => {
                                let s = Arc::new(s);
                                if target.is_ipv4() { sock4 = Some(Arc::clone(&s)); } else { sock6 = Some(Arc::clone(&s)); }
                                s
                            }
                            Err(_) => continue,
                        }
                    }
                };
                crate::limiter::wait_for_tokens(&bucket, datagram.len() as u64).await;
                if sock.send_to(&datagram, target).await.is_ok() {
                    traffic.tx(&user_key, datagram.len() as u64);
                    totals.add_up(datagram.len() as u64);
                }
            }
            recv = recv_any(&sock4, &mut buf4, &sock6, &mut buf6) => {
                let Some((n, source, is6)) = recv else {
                    // No sockets yet: this branch never resolves
                    // until the first datagram creates one.
                    continue;
                };
                idle.as_mut().reset(tokio::time::Instant::now() + crate::udp::UDP_IDLE_TIMEOUT);
                crate::limiter::wait_for_tokens(&bucket, n as u64).await;
                traffic.rx(&user_key, n as u64);
                totals.add_down(n as u64);
                let (addr, port) = socket_addr_parts(source);
                let packet = if is6 { &buf6[..n] } else { &buf4[..n] };
                if writer
                    .write_frame(session, STATUS_KEEP, 0, Some((true, &addr, port)), Some(packet))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            _ = &mut idle => break,
        }
    }
    let _ = writer.write_frame(session, STATUS_END, 0, None, None).await;
}

/// Receive from whichever UDP sockets exist, reporting which
/// family produced the datagram. When neither socket exists the
/// future never resolves, which disables the receive branch
/// until the first outbound datagram creates a socket.
async fn recv_any(
    sock4: &Option<Arc<UdpSocket>>,
    buf4: &mut [u8],
    sock6: &Option<Arc<UdpSocket>>,
    buf6: &mut [u8],
) -> Option<(usize, SocketAddr, bool)> {
    match (sock4, sock6) {
        (None, None) => std::future::pending().await,
        (Some(s), None) => s.recv_from(buf4).await.ok().map(|(n, a)| (n, a, false)),
        (None, Some(s)) => s.recv_from(buf6).await.ok().map(|(n, a)| (n, a, true)),
        (Some(s4), Some(s6)) => tokio::select! {
            r = s4.recv_from(buf4) => r.ok().map(|(n, a)| (n, a, false)),
            r = s6.recv_from(buf6) => r.ok().map(|(n, a)| (n, a, true)),
        },
    }
}

fn socket_addr_parts(addr: SocketAddr) -> (Address, u16) {
    match addr.ip() {
        IpAddr::V4(ip) => (Address::Ipv4(ip), addr.port()),
        IpAddr::V6(ip) => (Address::Ipv6(ip), addr.port()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// The exact frame a real xray-core 25.x client put on the
    /// wire for a mux New session to `localhost:21443` whose first
    /// data chunk is an HTTP request (captured through a TCP tap;
    /// see the differential-test notes in RUST_REWRITE_PLAN.md).
    /// Layout: `[metaLen=18][sid=1][New][opt=Data][net=TCP]
    /// [port][domain] [dataLen=65][GET ...]`.
    const CAPTURED_NEW_TCP: &[u8] = &[
        0x00, 0x12, // metaLen = 18
        0x00, 0x01, // session 1
        0x01, // status New
        0x01, // option: OptionData
        0x01, // network TCP
        0x53, 0xC3, // port 21443
        0x02, 0x09, b'l', b'o', b'c', b'a', b'l', b'h', b'o', b's', b't', //
        0x00, 0x41, // dataLen = 65
        b'G', b'E', b'T', b' ', b'/', b's', b'm', b'a', b'l', b'l', b' ', b'H', b'T', b'T', b'P',
        b'/', b'1', b'.', b'1', b'\r', b'\n', b'H', b'o', b's', b't', b':', b' ', b'l', b'o', b'c',
        b'a', b'l', b'h', b'o', b's', b't', b':', b'2', b'1', b'4', b'4', b'3', b'\r', b'\n', b'C',
        b'o', b'n', b'n', b'e', b'c', b't', b'i', b'o', b'n', b':', b' ', b'c', b'l', b'o', b's',
        b'e', b'\r', b'\n', b'\r', b'\n',
    ];

    #[test]
    fn captured_xray_new_frame_parses() {
        // Metadata length covers the metadata only.
        let meta_len = u16::from_be_bytes([CAPTURED_NEW_TCP[0], CAPTURED_NEW_TCP[1]]) as usize;
        assert_eq!(meta_len, 18);
        let meta = parse_meta(&CAPTURED_NEW_TCP[2..2 + meta_len]);
        assert_eq!(meta.session, 1);
        assert_eq!(meta.status, STATUS_NEW);
        assert_eq!(meta.option & OPTION_DATA, OPTION_DATA);
        let (is_udp, addr, port) = meta.target.expect("new frame target");
        assert!(!is_udp);
        assert_eq!(addr, Address::Domain("localhost".into()));
        assert_eq!(port, 21443);
        // The data chunk follows the metadata as its own
        // length-prefixed unit.
        let chunk_at = 2 + meta_len;
        let data_len =
            u16::from_be_bytes([CAPTURED_NEW_TCP[chunk_at], CAPTURED_NEW_TCP[chunk_at + 1]])
                as usize;
        assert_eq!(data_len, 65);
        assert_eq!(
            &CAPTURED_NEW_TCP[chunk_at + 2..],
            b"GET /small HTTP/1.1\r\nHost: localhost:21443\r\nConnection: close\r\n\r\n"
        );
    }

    #[test]
    fn frame_codec_roundtrip() {
        // Data frame: meta (4 bytes, OptionData set) + chunk.
        let f = encode_frame(7, STATUS_KEEP, 0, None, Some(b"abc"));
        assert_eq!(&f[..2], &[0, 4]); // metaLen = 4, NOT 4 + 3
        assert_eq!(&f[2..4], &[0, 7]);
        assert_eq!(f[4], STATUS_KEEP);
        assert_eq!(f[5], OPTION_DATA);
        assert_eq!(&f[6..8], &[0, 3]); // dataLen
        assert_eq!(&f[8..], b"abc");
        // Meta-only frame (End): no data chunk follows.
        let f = encode_frame(7, STATUS_END, 0, None, None);
        assert_eq!(f.len(), 2 + 4);
        assert_eq!(f[5], 0);
    }

    #[test]
    fn new_target_parses_like_xray_sends() {
        // xray meta layout for a New frame: [sid][status][option]
        // [network][port][address]. Port comes BEFORE the address.
        let meta: &[u8] = &[
            0, 1, STATUS_NEW, 1, // header
            1, 0, 80, // network TCP, port 80
            2, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm',
        ];
        let (is_udp, addr, port, end) = parse_target(meta, 4).unwrap();
        assert!(!is_udp);
        assert_eq!(port, 80);
        assert_eq!(addr, Address::Domain("example.com".into()));
        assert_eq!(end, meta.len());
    }

    #[test]
    fn new_target_udp_ipv4() {
        let meta: &[u8] = &[0, 1, STATUS_NEW, 1, 2, 0, 53, 1, 8, 8, 8, 8];
        let (is_udp, addr, port, end) = parse_target(meta, 4).unwrap();
        assert!(is_udp);
        assert_eq!(port, 53);
        assert_eq!(addr, Address::Ipv4(Ipv4Addr::new(8, 8, 8, 8)));
        assert_eq!(end, meta.len());
    }

    #[test]
    fn udp_new_frame_global_id_is_parsed() {
        // UDP New with data: [target][8-byte global id] in meta.
        let mut meta = vec![0, 9, STATUS_NEW, OPTION_DATA, 2, 0, 53, 1, 8, 8, 8, 8];
        meta.extend_from_slice(&[0xAA; 8]);
        let m = parse_meta(&meta);
        let (is_udp, _, port) = m.target.expect("udp target");
        assert!(is_udp);
        assert_eq!(port, 53);
        assert_eq!(m.global_id, Some([0xAA; 8]));
    }

    #[test]
    fn udp_keep_frame_target_is_parsed() {
        // Keep frame carrying a UDP packet embeds its target.
        let meta: &[u8] = &[0, 3, STATUS_KEEP, OPTION_DATA, 2, 0, 53, 1, 1, 1, 1, 1];
        let m = parse_meta(meta);
        let (is_udp, addr, port) = m.target.expect("keep udp target");
        assert!(is_udp);
        assert_eq!(addr, Address::Ipv4(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(port, 53);
        // A plain TCP Keep has 4-byte meta and no target.
        let m = parse_meta(&[0, 3, STATUS_KEEP, OPTION_DATA]);
        assert!(m.target.is_none());
    }

    /// Full mux session over an in-memory duplex stream against a
    /// tokio TCP echo server, using the REAL xray frame grammar:
    /// New frame (meta-only length) + separate data chunks in,
    /// Keep frames with echoed chunks out. The whole client byte
    /// stream is written in 1-byte pieces.
    #[tokio::test]
    async fn mux_tcp_session_echoes_over_duplex() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let (mut r, mut w) = s.split();
            let _ = tokio::io::copy(&mut r, &mut w).await;
        });

        let (client, server) = tokio::io::duplex(256 * 1024);
        let traffic = Arc::new(TrafficCounter::new());
        let server_traffic = Arc::clone(&traffic);
        let server_task =
            tokio::spawn(async move { serve_mux(server, "tag|u", &server_traffic, None).await });

        let (mut cr, mut cw) = tokio::io::split(client);
        let mut resp = [0u8; 2];
        cr.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0, 0]);

        let target = Address::Ipv4(Ipv4Addr::new(127, 0, 0, 1));
        // New session 1 with first chunk "pi", then a Keep "ng".
        let new_frame = encode_frame(
            1,
            STATUS_NEW,
            0,
            Some((false, &target, echo_port)),
            Some(b"pi"),
        );
        let keep = encode_frame(1, STATUS_KEEP, 0, None, Some(b"ng"));
        let mut stream_bytes = new_frame;
        stream_bytes.extend_from_slice(&keep);
        for b in stream_bytes.chunks(1) {
            cw.write_all(b).await.unwrap();
            cw.flush().await.unwrap();
        }

        // Read frames until the echo of "ping" is reassembled.
        let mut got = Vec::new();
        let mut lb = [0u8; 2];
        while got.len() < 4 {
            cr.read_exact(&mut lb).await.unwrap();
            let meta_len = u16::from_be_bytes(lb) as usize;
            let mut meta = vec![0u8; meta_len];
            cr.read_exact(&mut meta).await.unwrap();
            assert_eq!(&meta[..2], &[0, 1]);
            assert_eq!(meta[2], STATUS_KEEP);
            assert!(meta[3] & OPTION_DATA != 0);
            cr.read_exact(&mut lb).await.unwrap();
            let data_len = u16::from_be_bytes(lb) as usize;
            let mut data = vec![0u8; data_len];
            cr.read_exact(&mut data).await.unwrap();
            got.extend_from_slice(&data);
        }
        assert_eq!(got, b"ping");

        // End the session and close the stream: the server task
        // finishes when the client stream does.
        let end = encode_frame(1, STATUS_END, 0, None, None);
        cw.write_all(&end).await.unwrap();
        cw.flush().await.unwrap();
        drop(cw);
        drop(cr);
        tokio::time::timeout(std::time::Duration::from_secs(5), server_task)
            .await
            .expect("mux server did not exit")
            .unwrap()
            .unwrap();
    }

    /// Read one data-bearing frame from the client side of a
    /// duplex mux stream; returns (session, data). Non-data
    /// frames are skipped.
    async fn next_data<R>(cr: &mut R) -> (u16, Vec<u8>)
    where
        R: AsyncRead + Unpin,
    {
        let mut lb = [0u8; 2];
        loop {
            cr.read_exact(&mut lb).await.unwrap();
            let meta_len = u16::from_be_bytes(lb) as usize;
            let mut meta = vec![0u8; meta_len];
            cr.read_exact(&mut meta).await.unwrap();
            let session = u16::from_be_bytes([meta[0], meta[1]]);
            if meta[2] == STATUS_KEEP && meta[3] & OPTION_DATA != 0 {
                cr.read_exact(&mut lb).await.unwrap();
                let data_len = u16::from_be_bytes(lb) as usize;
                let mut data = vec![0u8; data_len];
                cr.read_exact(&mut data).await.unwrap();
                return (session, data);
            }
            if meta[3] & OPTION_DATA != 0 {
                cr.read_exact(&mut lb).await.unwrap();
                let data_len = u16::from_be_bytes(lb) as usize;
                let mut data = vec![0u8; data_len];
                cr.read_exact(&mut data).await.unwrap();
            }
        }
    }

    /// A malformed frame mid-stream (unknown status, with a data
    /// chunk) must be consumed byte-exactly: sessions already in
    /// flight keep flowing AND new sessions still work afterwards
    /// — the reader never desyncs and never stalls the others.
    #[tokio::test]
    async fn unknown_status_frame_does_not_desync() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });

        let (client, server) = tokio::io::duplex(256 * 1024);
        let traffic = Arc::new(TrafficCounter::new());
        let st = Arc::clone(&traffic);
        let server_task = tokio::spawn(async move { serve_mux(server, "tag|u", &st, None).await });
        let (mut cr, mut cw) = tokio::io::split(client);
        let mut resp = [0u8; 2];
        cr.read_exact(&mut resp).await.unwrap();

        let target = Address::Ipv4(Ipv4Addr::new(127, 0, 0, 1));
        // Session 1 opens and flows BEFORE the bad frame.
        let new1 = encode_frame(
            1,
            STATUS_NEW,
            0,
            Some((false, &target, echo_port)),
            Some(b"alive"),
        );
        cw.write_all(&new1).await.unwrap();
        cw.flush().await.unwrap();
        let (sid, data) =
            tokio::time::timeout(std::time::Duration::from_secs(5), next_data(&mut cr))
                .await
                .expect("first echo timed out");
        assert_eq!(sid, 1);
        assert_eq!(data, b"alive");

        // The bad frame: unknown status with a data chunk.
        let bogus = encode_frame(42, 0x77, 0, None, Some(b"junk!"));
        cw.write_all(&bogus).await.unwrap();
        // Session 1 is still in flight: more data must echo.
        let keep = encode_frame(1, STATUS_KEEP, 0, None, Some(b"!"));
        cw.write_all(&keep).await.unwrap();
        // And a brand-new session afterwards must work too.
        let new2 = encode_frame(
            2,
            STATUS_NEW,
            0,
            Some((false, &target, echo_port)),
            Some(b"second"),
        );
        cw.write_all(&new2).await.unwrap();
        cw.flush().await.unwrap();

        let mut got1 = Vec::new();
        let mut got2 = Vec::new();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while (got1.is_empty() || got2.is_empty()) && tokio::time::Instant::now() < deadline {
            let (sid, data) =
                tokio::time::timeout(std::time::Duration::from_secs(5), next_data(&mut cr))
                    .await
                    .expect("echo timed out");
            match sid {
                1 => got1.extend_from_slice(&data),
                2 => got2.extend_from_slice(&data),
                _ => {}
            }
        }
        assert_eq!(got1, b"!");
        assert_eq!(got2, b"second");
        drop(cw);
        drop(cr);
        tokio::time::timeout(std::time::Duration::from_secs(5), server_task)
            .await
            .expect("mux server did not exit")
            .unwrap()
            .unwrap();
    }

    /// The reader's anti-stall discipline: a session that stops
    /// consuming is evicted after the send timeout (instead of
    /// wedging every other session), and a session whose task has
    /// exited is pruned on the next delivery.
    #[tokio::test]
    async fn deliver_evicts_stalled_and_prunes_dead_sessions() {
        let (client, _server) = tokio::io::duplex(64 * 1024);
        let (_cr, cw) = tokio::io::split(client);
        let writer = Arc::new(MuxWriter::new(cw));
        let mut sessions: HashMap<u16, SessionHandle> = HashMap::new();
        let timeout = Duration::from_millis(50);

        // Stalled: receiver alive but never drained.
        let (tx, _rx_held) = mpsc::channel::<SessionMsg>(SESSION_QUEUE);
        let task = tokio::spawn(std::future::pending::<()>());
        sessions.insert(
            5,
            SessionHandle {
                tx,
                abort: task.abort_handle(),
                is_udp: false,
            },
        );
        let mut evicted_after = None;
        for i in 0..SESSION_QUEUE + 8 {
            deliver(
                &mut sessions,
                5,
                SessionMsg::Stream(vec![1]),
                &writer,
                timeout,
            )
            .await;
            if !sessions.contains_key(&5) {
                evicted_after = Some(i);
                break;
            }
        }
        let evicted_after = evicted_after.expect("stalled session was never evicted");
        assert!(
            evicted_after >= SESSION_QUEUE,
            "session evicted too early (after {evicted_after})"
        );
        task.abort();

        // Dead: receiver dropped, task gone.
        let (tx2, rx2) = mpsc::channel::<SessionMsg>(SESSION_QUEUE);
        drop(rx2);
        let task2 = tokio::spawn(std::future::pending::<()>());
        sessions.insert(
            6,
            SessionHandle {
                tx: tx2,
                abort: task2.abort_handle(),
                is_udp: false,
            },
        );
        deliver(
            &mut sessions,
            6,
            SessionMsg::Stream(vec![1]),
            &writer,
            timeout,
        )
        .await;
        assert!(
            !sessions.contains_key(&6),
            "dead session must be pruned on delivery"
        );
        task2.abort();
    }
}
