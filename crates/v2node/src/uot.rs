//! UDP-over-TCP (UoT) — server side.
//!
//! sing-box (and therefore Hiddify) sends UDP through a proxy
//! protocol that has no native UDP command by opening a plain
//! **TCP-command** connection whose target is a magic domain and
//! speaking the UoT protocol inside the stream. xray-core
//! intercepts that target at the outbound dial layer
//! (`app/proxyman/outbound/uot.go:getUoTConnection`) and bridges
//! the stream to a fresh UDP socket with sing's
//! `uot.NewServerConn`; because the hook is at the dial layer it
//! applies to every inbound (VLESS, Trojan, VMess, ...). This
//! module mirrors that behaviour: the protocol handlers check the
//! target with [`version_for_target`] and hand the stream to
//! [`relay_uot_stream`] instead of dialling TCP.
//!
//! Wire grammar (SagerNet/sing `common/uot`, vendored unchanged
//! by xray-core; sing-box docs "UDP over TCP", EN + ZH):
//!
//! * Magic targets (port is ignored — sing-box sends 0):
//!   v2 `sp.v2.udp-over-tcp.arpa`, v1 (legacy)
//!   `sp.udp-over-tcp.arpa`.
//! * **v2** starts with one request header:
//!   `[isConnect: u8][destination]` where `destination` uses the
//!   standard SOCKS address serializer (ATYP 1=IPv4, 3=FQDN with
//!   a u8 length, 4=IPv6, then port u16be).
//!   - `isConnect = 1`: every later datagram, both directions,
//!     is just `[length: u16be][payload]`, to/from the request
//!     destination.
//!   - `isConnect = 0`: every datagram is
//!     `[address][length: u16be][payload]` with the per-packet
//!     address in sing's `AddrParser` format (below);
//!     client->server carries the packet's destination,
//!     server->client its source.
//! * **v1** has no request header; datagrams use the per-packet
//!   format both ways, exactly like `isConnect = 0`.
//! * Per-packet (`AddrParser`) address: family byte
//!   **0x00=IPv4, 0x01=IPv6, 0x02=FQDN** (u8 length + bytes) —
//!   *not* the SOCKS values — then port u16be.
//!
//! Domain destinations in per-packet frames are resolved per
//! packet (sing: `net.ResolveUDPAddr`), like the rest of our UDP
//! relay. Traffic is counted per user on payload bytes and the
//! shared per-user token bucket throttles both directions, the
//! same contract as [`crate::udp::relay_vless_udp_stream`]; the
//! session ends on stream EOF/error or after
//! [`crate::udp::UDP_IDLE_TIMEOUT`] without any activity (plus a
//! short grace period for in-flight replies once the client side
//! closes).

use crate::error::Error;
use crate::limiter::TokenBucket;
use crate::proxy::Address;
use crate::traffic::TrafficCounter;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

/// UoT v2 magic target domain (sing `uot.MagicAddress`).
pub const MAGIC_ADDRESS_V2: &str = "sp.v2.udp-over-tcp.arpa";
/// UoT v1 (legacy) magic target domain (sing
/// `uot.LegacyMagicAddress`).
pub const MAGIC_ADDRESS_V1: &str = "sp.udp-over-tcp.arpa";

/// How long the egress side keeps relaying replies after the
/// client stopped sending (stream EOF) before the session ends.
const REPLY_GRACE: Duration = Duration::from_secs(5);
/// Datagrams queued per direction before backpressure stalls the
/// producer (same depth as the datagram session channels).
const CHANNEL_DEPTH: usize = 128;

/// The UoT version a connection target selects, if it is a UoT
/// magic target at all. Exact domain match only (DNS names are
/// case-insensitive; clients send lowercase) — a domain that
/// merely contains or extends a magic name is a real target.
pub fn version_for_target(address: &Address) -> Option<u8> {
    let Address::Domain(domain) = address else {
        return None;
    };
    if domain.eq_ignore_ascii_case(MAGIC_ADDRESS_V2) {
        Some(2)
    } else if domain.eq_ignore_ascii_case(MAGIC_ADDRESS_V1) {
        Some(1)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Address codecs
// ---------------------------------------------------------------------------

/// Append `address:port` in the SOCKS5 serializer format used by
/// the v2 request header (ATYP 1=IPv4, 3=FQDN, 4=IPv6).
fn encode_socks_address(address: &Address, port: u16, out: &mut Vec<u8>) {
    match address {
        Address::Ipv4(ip) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        Address::Domain(d) => {
            out.push(3);
            out.push(d.len() as u8);
            out.extend_from_slice(d.as_bytes());
        }
        Address::Ipv6(ip) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
}

/// Parse a SOCKS5-serialized `address:port` from `buf[pos..]`
/// (the v2 request destination). Returns the address, the port
/// and the bytes consumed. Buffer-based twin of
/// [`read_socks_address`], kept for tests.
#[cfg(test)]
fn parse_socks_address(buf: &[u8], pos: usize) -> Result<(Address, u16, usize), Error> {
    if buf.len() < pos + 1 {
        return Err(Error::Proxy("uot: truncated request address".into()));
    }
    let (address, used) = match buf[pos] {
        1 => {
            if buf.len() < pos + 5 {
                return Err(Error::Proxy("uot: truncated request ipv4".into()));
            }
            (
                Address::Ipv4(Ipv4Addr::new(
                    buf[pos + 1],
                    buf[pos + 2],
                    buf[pos + 3],
                    buf[pos + 4],
                )),
                5,
            )
        }
        3 => {
            if buf.len() < pos + 2 {
                return Err(Error::Proxy("uot: truncated request domain".into()));
            }
            let len = buf[pos + 1] as usize;
            if buf.len() < pos + 2 + len {
                return Err(Error::Proxy("uot: truncated request domain".into()));
            }
            (
                Address::Domain(String::from_utf8_lossy(&buf[pos + 2..pos + 2 + len]).into_owned()),
                2 + len,
            )
        }
        4 => {
            if buf.len() < pos + 17 {
                return Err(Error::Proxy("uot: truncated request ipv6".into()));
            }
            let mut b = [0u8; 16];
            b.copy_from_slice(&buf[pos + 1..pos + 17]);
            (Address::Ipv6(Ipv6Addr::from(b)), 17)
        }
        t => {
            return Err(Error::Proxy(format!(
                "uot: unknown request address type {t}"
            )))
        }
    };
    let ppos = pos + used;
    if buf.len() < ppos + 2 {
        return Err(Error::Proxy("uot: truncated request port".into()));
    }
    let port = u16::from_be_bytes([buf[ppos], buf[ppos + 1]]);
    Ok((address, port, used + 2))
}

/// Read a SOCKS5-serialized `address:port` from a stream
/// (`read_exact` per field, so any fragmentation is fine).
async fn read_socks_address<R: AsyncRead + Unpin>(reader: &mut R) -> Result<(Address, u16), Error> {
    let mut atyp = [0u8; 1];
    reader.read_exact(&mut atyp).await?;
    let address = match atyp[0] {
        1 => {
            let mut b = [0u8; 4];
            reader.read_exact(&mut b).await?;
            Address::Ipv4(Ipv4Addr::from(b))
        }
        3 => {
            let mut len = [0u8; 1];
            reader.read_exact(&mut len).await?;
            let mut b = vec![0u8; len[0] as usize];
            reader.read_exact(&mut b).await?;
            Address::Domain(String::from_utf8_lossy(&b).into_owned())
        }
        4 => {
            let mut b = [0u8; 16];
            reader.read_exact(&mut b).await?;
            Address::Ipv6(Ipv6Addr::from(b))
        }
        t => {
            return Err(Error::Proxy(format!(
                "uot: unknown request address type {t}"
            )))
        }
    };
    let mut port = [0u8; 2];
    reader.read_exact(&mut port).await?;
    Ok((address, u16::from_be_bytes(port)))
}

/// Append `address:port` in sing's per-packet `AddrParser`
/// format (family 0x00=IPv4, 0x01=IPv6, 0x02=FQDN). Client-side
/// encoding (the server only decodes these), kept for tests.
#[cfg(test)]
fn encode_packet_address(address: &Address, port: u16, out: &mut Vec<u8>) {
    match address {
        Address::Ipv4(ip) => {
            out.push(0);
            out.extend_from_slice(&ip.octets());
        }
        Address::Ipv6(ip) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        Address::Domain(d) => {
            out.push(2);
            out.push(d.len() as u8);
            out.extend_from_slice(d.as_bytes());
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
}

/// Append a reply's source socket address in `AddrParser`
/// format. The egress sockets are per-family, so sources are
/// never v4-mapped v6 addresses.
fn encode_packet_source(source: SocketAddr, out: &mut Vec<u8>) {
    match source {
        SocketAddr::V4(a) => {
            out.push(0);
            out.extend_from_slice(&a.ip().octets());
        }
        SocketAddr::V6(a) => {
            out.push(1);
            out.extend_from_slice(&a.ip().octets());
        }
    }
    out.extend_from_slice(&source.port().to_be_bytes());
}

/// Read a per-packet `AddrParser` address from a stream.
async fn read_packet_address<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(Address, u16), Error> {
    let mut family = [0u8; 1];
    reader.read_exact(&mut family).await?;
    let address = match family[0] {
        0 => {
            let mut b = [0u8; 4];
            reader.read_exact(&mut b).await?;
            Address::Ipv4(Ipv4Addr::from(b))
        }
        1 => {
            let mut b = [0u8; 16];
            reader.read_exact(&mut b).await?;
            Address::Ipv6(Ipv6Addr::from(b))
        }
        2 => {
            let mut len = [0u8; 1];
            reader.read_exact(&mut len).await?;
            let mut b = vec![0u8; len[0] as usize];
            reader.read_exact(&mut b).await?;
            Address::Domain(String::from_utf8_lossy(&b).into_owned())
        }
        t => {
            return Err(Error::Proxy(format!(
                "uot: unknown packet address family {t}"
            )))
        }
    };
    let mut port = [0u8; 2];
    reader.read_exact(&mut port).await?;
    Ok((address, u16::from_be_bytes(port)))
}

// ---------------------------------------------------------------------------
// Request header (v2)
// ---------------------------------------------------------------------------

/// The v2 request header: whether the stream is bound to one
/// destination, and that destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UotRequest {
    pub is_connect: bool,
    pub destination: Address,
    pub port: u16,
}

/// Read the v2 request header from the stream. The connect flag
/// is a Go `bool` on the wire: exactly 0 or 1; anything else is
/// a malformed stream and ends the connection (sing's
/// `binary.Read` of a bool errors the same way).
pub async fn read_request<R: AsyncRead + Unpin>(reader: &mut R) -> Result<UotRequest, Error> {
    let mut flag = [0u8; 1];
    reader.read_exact(&mut flag).await?;
    let is_connect = match flag[0] {
        0 => false,
        1 => true,
        b => return Err(Error::Proxy(format!("uot: invalid connect flag {b}"))),
    };
    let (destination, port) = read_socks_address(reader).await?;
    Ok(UotRequest {
        is_connect,
        destination,
        port,
    })
}

/// Encode a v2 request header (client side; used by tests).
pub fn encode_request(is_connect: bool, destination: &Address, port: u16) -> Vec<u8> {
    let mut out = vec![u8::from(is_connect)];
    encode_socks_address(destination, port, &mut out);
    out
}

// ---------------------------------------------------------------------------
// Datagram framing
// ---------------------------------------------------------------------------

/// Read one client->server datagram. In connect mode the frame
/// is `[len][payload]` and the destination is the request's; in
/// packet mode it is `[AddrParser address][len][payload]`.
/// Returns the destination and the payload; any read error or
/// malformed frame ends the relay (sing's input loop behaves
/// the same).
async fn read_client_datagram<R: AsyncRead + Unpin>(
    reader: &mut R,
    connect: Option<&(Address, u16)>,
) -> Result<(Address, u16, Vec<u8>), Error> {
    let (address, port) = match connect {
        Some((a, p)) => (a.clone(), *p),
        None => read_packet_address(reader).await?,
    };
    let mut len_buf = [0u8; 2];
    reader.read_exact(&mut len_buf).await?;
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok((address, port, payload))
}

/// Frame one server->client datagram into `out`: just
/// `[len][payload]` in connect mode, `[AddrParser source]
/// [len][payload]` in packet mode.
fn encode_reply(connect: bool, source: SocketAddr, payload: &[u8], out: &mut Vec<u8>) {
    if !connect {
        encode_packet_source(source, out);
    }
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
}

// ---------------------------------------------------------------------------
// Relay
// ---------------------------------------------------------------------------

/// Relay one UoT session: the protocol stream on one side, real
/// UDP datagrams on the other, via one lazily-bound socket per
/// address family (xray binds a single system packet socket;
/// the split avoids v4/v6 send mismatches and matches our
/// datagram server). `version` is 1 or 2 as selected by
/// [`version_for_target`]. Returns `(upload, download)` payload
/// totals for the access log; per-user traffic counting and
/// throttling happen inline, per datagram.
pub async fn relay_uot_stream<S>(
    stream: S,
    version: u8,
    user_key: &str,
    traffic: &Arc<TrafficCounter>,
    bucket: Option<Arc<TokenBucket>>,
) -> Result<(u64, u64), Error>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (mut read_half, write_half) = tokio::io::split(stream);

    // Mode selection. v2 reads its request header first; a
    // connect-mode destination is resolved once, up front (a
    // resolution failure kills the connection, like a failed
    // dial in the normal TCP path).
    let mut connect_frame: Option<(Address, u16)> = None;
    let mut connect_target: Option<SocketAddr> = None;
    match version {
        2 => {
            let request = read_request(&mut read_half).await?;
            if request.is_connect {
                connect_target = Some(request.destination.resolve(request.port).await?);
                connect_frame = Some((request.destination, request.port));
            }
        }
        1 => {}
        v => return Err(Error::Proxy(format!("uot: unsupported version {v}"))),
    }
    let connect_mode = connect_target.is_some();

    let total_up = Arc::new(AtomicU64::new(0));
    let total_down = Arc::new(AtomicU64::new(0));

    // client -> egress task: (payload, resolved target).
    let (egress_tx, mut egress_rx) = mpsc::channel::<(Vec<u8>, SocketAddr)>(CHANNEL_DEPTH);
    // egress task -> client writer: (payload, source).
    let (reply_tx, mut reply_rx) = mpsc::channel::<(Vec<u8>, SocketAddr)>(CHANNEL_DEPTH);

    // -- client -> UDP -------------------------------------------------
    let up_task = {
        let traffic = Arc::clone(traffic);
        let total_up = Arc::clone(&total_up);
        let user_key = user_key.to_string();
        let bucket = bucket.clone();
        tokio::spawn(async move {
            loop {
                let (address, port, payload) =
                    match read_client_datagram(&mut read_half, connect_frame.as_ref()).await {
                        Ok(frame) => frame,
                        Err(_) => break,
                    };
                let target = match connect_target {
                    Some(t) => t,
                    // Packet mode: resolve the per-packet
                    // destination (sing resolves per packet too);
                    // a resolution failure ends the session, as
                    // in sing's server input loop.
                    None => match address.resolve(port).await {
                        Ok(t) => t,
                        Err(_) => break,
                    },
                };
                let len = payload.len() as u64;
                crate::limiter::wait_for_tokens(&bucket, len).await;
                traffic.tx(&user_key, len);
                total_up.fetch_add(len, Ordering::Relaxed);
                if egress_tx.send((payload, target)).await.is_err() {
                    break;
                }
            }
        })
    };

    // -- UDP sockets (egress) ------------------------------------------
    // Owns one socket per address family, created on first use.
    // Sends what the up task queues and forwards every received
    // datagram to the writer task. Ends on the idle timeout, or
    // `REPLY_GRACE` after the client side closed.
    let mut egress_task = tokio::spawn(async move {
        let mut v4: Option<Arc<UdpSocket>> = None;
        let mut v6: Option<Arc<UdpSocket>> = None;
        let mut buf4 = vec![0u8; 65535];
        let mut buf6 = vec![0u8; 65535];
        let mut grace_deadline: Option<tokio::time::Instant> = None;
        loop {
            let wait = match grace_deadline {
                Some(d) => d.saturating_duration_since(tokio::time::Instant::now()),
                None => crate::udp::UDP_IDLE_TIMEOUT,
            };
            if wait.is_zero() {
                break;
            }
            tokio::select! {
                req = egress_rx.recv(), if grace_deadline.is_none() => {
                    match req {
                        Some((payload, target)) => {
                            let socket = match target {
                                SocketAddr::V4(_) => match &v4 {
                                    Some(s) => Some(Arc::clone(s)),
                                    None => match UdpSocket::bind("0.0.0.0:0").await {
                                        Ok(s) => {
                                            let s = Arc::new(s);
                                            v4 = Some(Arc::clone(&s));
                                            Some(s)
                                        }
                                        Err(_) => None,
                                    },
                                },
                                SocketAddr::V6(_) => match &v6 {
                                    Some(s) => Some(Arc::clone(s)),
                                    None => match UdpSocket::bind("[::]:0").await {
                                        Ok(s) => {
                                            let s = Arc::new(s);
                                            v6 = Some(Arc::clone(&s));
                                            Some(s)
                                        }
                                        Err(_) => None,
                                    },
                                },
                            };
                            if let Some(socket) = socket {
                                let _ = socket.send_to(&payload, target).await;
                            }
                        }
                        None => {
                            grace_deadline =
                                Some(tokio::time::Instant::now() + REPLY_GRACE);
                        }
                    }
                }
                recv = recv_from_opt(&v4, &mut buf4) => {
                    if let Ok((n, src)) = recv {
                        if reply_tx.send((buf4[..n].to_vec(), src)).await.is_err() {
                            break;
                        }
                    }
                }
                recv = recv_from_opt(&v6, &mut buf6) => {
                    if let Ok((n, src)) = recv {
                        if reply_tx.send((buf6[..n].to_vec(), src)).await.is_err() {
                            break;
                        }
                    }
                }
                _ = tokio::time::sleep(wait) => break,
            }
        }
    });

    // -- UDP -> client ---------------------------------------------------
    let mut down_task = {
        let traffic = Arc::clone(traffic);
        let total_down = Arc::clone(&total_down);
        let user_key = user_key.to_string();
        let mut write_half = write_half;
        tokio::spawn(async move {
            let mut frame = Vec::with_capacity(65535 + 32);
            while let Some((payload, source)) = reply_rx.recv().await {
                let len = payload.len() as u64;
                crate::limiter::wait_for_tokens(&bucket, len).await;
                traffic.rx(&user_key, len);
                total_down.fetch_add(len, Ordering::Relaxed);
                frame.clear();
                encode_reply(connect_mode, source, &payload, &mut frame);
                if write_half.write_all(&frame).await.is_err() {
                    break;
                }
                if write_half.flush().await.is_err() {
                    break;
                }
            }
        })
    };

    // The session is over when the writer finishes (client gone
    // or egress ended) or the egress side idles out; whichever
    // happens first tears the rest down.
    tokio::select! {
        _ = &mut down_task => {}
        _ = &mut egress_task => {}
    }
    up_task.abort();
    egress_task.abort();
    down_task.abort();
    Ok((
        total_up.load(Ordering::Relaxed),
        total_down.load(Ordering::Relaxed),
    ))
}

/// `recv_from` that pends forever when the family socket has not
/// been created yet (a `select!` arm that simply never fires).
async fn recv_from_opt(
    socket: &Option<Arc<UdpSocket>>,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    match socket {
        Some(s) => s.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// An `AsyncRead` that yields at most `step` bytes per poll,
    /// to prove the framing readers reassemble arbitrarily
    /// fragmented streams.
    struct Fragmented {
        inner: Cursor<Vec<u8>>,
        step: usize,
    }

    impl AsyncRead for Fragmented {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let take = self.step.min(buf.remaining());
            if take == 0 {
                return std::task::Poll::Ready(Ok(()));
            }
            let mut tmp = vec![0u8; take];
            let n = std::io::Read::read(&mut self.inner, &mut tmp).unwrap();
            buf.put_slice(&tmp[..n]);
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn magic_targets_match_exactly() {
        assert_eq!(
            version_for_target(&Address::Domain("sp.v2.udp-over-tcp.arpa".into())),
            Some(2)
        );
        assert_eq!(
            version_for_target(&Address::Domain("sp.udp-over-tcp.arpa".into())),
            Some(1)
        );
        // Case-insensitive (DNS), but no prefixes/suffixes/subdomains.
        assert_eq!(
            version_for_target(&Address::Domain("SP.V2.UDP-OVER-TCP.ARPA".into())),
            Some(2)
        );
        assert_eq!(
            version_for_target(&Address::Domain("sp.v2.udp-over-tcp.arpa.evil.com".into())),
            None
        );
        assert_eq!(
            version_for_target(&Address::Domain("xsp.v2.udp-over-tcp.arpa".into())),
            None
        );
        assert_eq!(
            version_for_target(&Address::Domain("sp.v3.udp-over-tcp.arpa".into())),
            None
        );
        assert_eq!(
            version_for_target(&Address::Ipv4(Ipv4Addr::LOCALHOST)),
            None
        );
    }

    #[test]
    fn socks_address_round_trip() {
        for (addr, port) in [
            (Address::Ipv4(Ipv4Addr::new(8, 8, 8, 8)), 53),
            (Address::Domain("dns.example.com".into()), 853),
            (
                Address::Ipv6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
                443,
            ),
        ] {
            let mut buf = Vec::new();
            encode_socks_address(&addr, port, &mut buf);
            let (got_addr, got_port, used) = parse_socks_address(&buf, 0).unwrap();
            assert_eq!(got_addr, addr);
            assert_eq!(got_port, port);
            assert_eq!(used, buf.len());
        }
    }

    #[tokio::test]
    async fn request_header_parses_fragmented() {
        // isConnect=1, destination 1.1.1.1:53 — fed one byte at a
        // time through the fragmenting reader.
        let bytes = encode_request(true, &Address::Ipv4(Ipv4Addr::new(1, 1, 1, 1)), 53);
        let mut reader = Fragmented {
            inner: Cursor::new(bytes),
            step: 1,
        };
        let req = read_request(&mut reader).await.unwrap();
        assert!(req.is_connect);
        assert_eq!(req.destination, Address::Ipv4(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(req.port, 53);

        // isConnect=0 with a domain destination.
        let bytes = encode_request(false, &Address::Domain("example.com".into()), 443);
        let mut reader = Fragmented {
            inner: Cursor::new(bytes),
            step: 3,
        };
        let req = read_request(&mut reader).await.unwrap();
        assert!(!req.is_connect);
        assert_eq!(req.destination, Address::Domain("example.com".into()));
        assert_eq!(req.port, 443);
    }

    #[tokio::test]
    async fn request_header_rejects_malformed() {
        // Connect flag must be exactly 0 or 1 (Go bool).
        let mut reader = Fragmented {
            inner: Cursor::new(vec![7, 1, 127, 0, 0, 1, 0, 53]),
            step: 2,
        };
        let err = read_request(&mut reader).await.unwrap_err();
        assert!(format!("{err}").contains("connect flag"), "{err}");
        // Unknown SOCKS address type.
        let mut reader = Fragmented {
            inner: Cursor::new(vec![1, 9, 0, 53]),
            step: 2,
        };
        assert!(read_request(&mut reader).await.is_err());
        // Truncated stream.
        let mut reader = Fragmented {
            inner: Cursor::new(vec![1, 1, 127]),
            step: 2,
        };
        assert!(read_request(&mut reader).await.is_err());
    }

    #[tokio::test]
    async fn packet_framing_round_trip_fragmented() {
        // Two packet-mode datagrams back to back, then read them
        // back through a 1-byte-fragmented reader.
        let mut wire = Vec::new();
        encode_packet_address(&Address::Ipv4(Ipv4Addr::new(127, 0, 0, 1)), 5353, &mut wire);
        wire.extend_from_slice(&5u16.to_be_bytes());
        wire.extend_from_slice(b"hello");
        encode_packet_address(&Address::Domain("dns.example".into()), 53, &mut wire);
        wire.extend_from_slice(&3u16.to_be_bytes());
        wire.extend_from_slice(b"bye");
        let mut reader = Fragmented {
            inner: Cursor::new(wire),
            step: 1,
        };
        let (addr, port, payload) = read_client_datagram(&mut reader, None).await.unwrap();
        assert_eq!(addr, Address::Ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(port, 5353);
        assert_eq!(payload, b"hello");
        let (addr, port, payload) = read_client_datagram(&mut reader, None).await.unwrap();
        assert_eq!(addr, Address::Domain("dns.example".into()));
        assert_eq!(port, 53);
        assert_eq!(payload, b"bye");
        // Stream exhausted: the next read is an error, not a hang.
        assert!(read_client_datagram(&mut reader, None).await.is_err());
    }

    #[tokio::test]
    async fn connect_framing_round_trip() {
        // Connect-mode frames carry no address; the destination
        // comes from the request.
        let dest = (Address::Ipv4(Ipv4Addr::new(10, 0, 0, 2)), 53);
        let mut wire = Vec::new();
        wire.extend_from_slice(&4u16.to_be_bytes());
        wire.extend_from_slice(b"data");
        wire.extend_from_slice(&0u16.to_be_bytes()); // empty datagram is legal
        let mut reader = Fragmented {
            inner: Cursor::new(wire),
            step: 2,
        };
        let (addr, port, payload) = read_client_datagram(&mut reader, Some(&dest))
            .await
            .unwrap();
        assert_eq!((addr, port), dest);
        assert_eq!(payload, b"data");
        let (_, _, payload) = read_client_datagram(&mut reader, Some(&dest))
            .await
            .unwrap();
        assert!(payload.is_empty());
    }

    #[test]
    fn reply_framing_matches_mode() {
        let src: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        // Packet mode: AddrParser source (family 0) + len + data.
        let mut out = Vec::new();
        encode_reply(false, src, b"abc", &mut out);
        assert_eq!(
            out,
            vec![0, 127, 0, 0, 1, 0x14, 0xe9, 0, 3, b'a', b'b', b'c']
        );
        // Connect mode: len + data only.
        let mut out = Vec::new();
        encode_reply(true, src, b"abc", &mut out);
        assert_eq!(out, vec![0, 3, b'a', b'b', b'c']);
        // IPv6 source: family 1 + 16 bytes.
        let src6: SocketAddr = "[2001:db8::1]:53".parse().unwrap();
        let mut out = Vec::new();
        encode_reply(false, src6, b"x", &mut out);
        assert_eq!(out[0], 1);
        assert_eq!(out.len(), 1 + 16 + 2 + 2 + 1);
    }

    #[tokio::test]
    async fn packet_address_rejects_bad_family() {
        let mut reader = Fragmented {
            inner: Cursor::new(vec![9, 0, 53]),
            step: 1,
        };
        let err = read_packet_address(&mut reader).await.unwrap_err();
        assert!(format!("{err}").contains("family"), "{err}");
    }
}
