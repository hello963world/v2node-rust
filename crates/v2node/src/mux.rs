//! VLESS Mux — xray mux.cool v1, server side.
//!
//! A mux client (xray/sing-box with multiplexing enabled) opens ONE
//! VLESS connection with command 3 and carries many logical sessions
//! over it. Wire format (verified byte-for-byte against xray-core
//! 25.x on the wire):
//!
//! * The VLESS header ends right after the command byte — no
//!   port/address follow (see `proxy::parse_vless_request`).
//! * Then a stream of frames: `[len: u16be][payload]`, where the
//!   payload is `[session: u16be][status: u8][option: u8][rest]`:
//!   - status 1 = New, 2 = Keep (data), 3 = End, 4 = KeepAlive.
//!   - A New frame with `option & 1` carries its target first:
//!     `[network: u8 (1=TCP, 2=UDP)][port: u16be][address]` with the
//!     address in the usual VLESS type+bytes form; the rest of the
//!     payload is the session's first data.
//!   - For UDP sessions each frame's data segment is exactly one
//!     datagram (xray writes one packet per frame and expects one
//!     packet per frame back).
//! * Server-to-client frames use the same layout: data goes out
//!   with status Keep, session close with status End. The VLESS
//!   response header (`[0, 0]`) precedes the first frame.
//!
//! Sessions share the client stream's write half behind a mutex;
//! each session is a task pumping its upstream (TCP stream or
//! connected UDP socket) both ways, counting traffic and applying
//! the user's token bucket exactly like the plain relays.

use crate::error::Error;
use crate::limiter::TokenBucket;
use crate::proxy::{vless_response_header, Address};
use crate::traffic::TrafficCounter;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, Mutex};

pub const STATUS_NEW: u8 = 1;
pub const STATUS_KEEP: u8 = 2;
pub const STATUS_END: u8 = 3;
pub const STATUS_KEEPALIVE: u8 = 4;

const NETWORK_TCP: u8 = 1;
const NETWORK_UDP: u8 = 2;
/// Max data per frame we emit (the frame payload must fit in a u16
/// together with the 4-byte frame header).
const MAX_FRAME_DATA: usize = 8192;
/// Per-session queue of client-to-upstream chunks.
const SESSION_QUEUE: usize = 64;

/// Encode one frame (`[len][session][status][option][data]`).
pub fn encode_frame(session: u16, status: u8, option: u8, data: &[u8]) -> Vec<u8> {
    let payload_len = 4 + data.len();
    let mut out = Vec::with_capacity(2 + payload_len);
    out.extend_from_slice(&(payload_len as u16).to_be_bytes());
    out.extend_from_slice(&session.to_be_bytes());
    out.push(status);
    out.push(option);
    out.extend_from_slice(data);
    out
}

/// Parse a New frame's target: `[network][port][address][data...]`.
/// Returns (is_udp, address, port, offset of the session data).
pub fn parse_new_target(rest: &[u8]) -> Result<(bool, Address, u16, usize), Error> {
    if rest.len() < 4 {
        return Err(Error::Proxy("mux: truncated session target".into()));
    }
    let is_udp = match rest[0] {
        NETWORK_TCP => false,
        NETWORK_UDP => true,
        n => return Err(Error::Proxy(format!("mux: unknown network {n}"))),
    };
    let port = u16::from_be_bytes([rest[1], rest[2]]);
    let (address, consumed) = Address::parse(rest, 3)?;
    Ok((is_udp, address, port, 3 + consumed))
}

type SharedWriter<W> = Arc<Mutex<W>>;

async fn write_frame<W>(
    writer: &SharedWriter<W>,
    session: u16,
    status: u8,
    data: &[u8],
) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let frame = encode_frame(session, status, 0, data);
    let mut w = writer.lock().await;
    w.write_all(&frame).await?;
    w.flush().await
}

/// One mux session's upstream pump. Runs until the client ends the
/// session (channel closed), the upstream closes, or the UDP idle
/// timeout hits; sends a final End frame on the way out.
#[allow(clippy::too_many_arguments)]
async fn run_session<W>(
    session: u16,
    is_udp: bool,
    address: Address,
    port: u16,
    mut rx: mpsc::Receiver<Vec<u8>>,
    writer: SharedWriter<W>,
    user_key: String,
    traffic: Arc<TrafficCounter>,
    bucket: Option<Arc<TokenBucket>>,
) where
    W: AsyncWrite + Unpin + Send + 'static,
{
    let resolved = match address.resolve(port).await {
        Ok(a) => a,
        Err(e) => {
            tracing::debug!(session, error = %e, "mux: target resolve failed");
            let _ = write_frame(&writer, session, STATUS_END, &[]).await;
            return;
        }
    };
    if is_udp {
        let bind: &str = if resolved.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = match UdpSocket::bind(bind).await {
            Ok(s) => s,
            Err(e) => {
                tracing::debug!(session, error = %e, "mux: udp bind failed");
                let _ = write_frame(&writer, session, STATUS_END, &[]).await;
                return;
            }
        };
        if socket.connect(resolved).await.is_err() {
            let _ = write_frame(&writer, session, STATUS_END, &[]).await;
            return;
        }
        let socket = Arc::new(socket);
        let up_socket = Arc::clone(&socket);
        let up_key = user_key.clone();
        let up_traffic = Arc::clone(&traffic);
        let up_bucket = bucket.clone();
        // client -> target (each channel item is one datagram)
        let client_to_target = tokio::spawn(async move {
            while let Some(datagram) = rx.recv().await {
                crate::limiter::wait_for_tokens(&up_bucket, datagram.len() as u64).await;
                if up_socket.send(&datagram).await.is_err() {
                    break;
                }
                up_traffic.tx(&up_key, datagram.len() as u64);
            }
        });
        // target -> client (one datagram per frame), 60 s idle like
        // the other UDP paths.
        let mut buf = vec![0u8; 65535];
        loop {
            match tokio::time::timeout(crate::udp::UDP_IDLE_TIMEOUT, socket.recv(&mut buf)).await {
                Ok(Ok(n)) if n > 0 => {
                    crate::limiter::wait_for_tokens(&bucket, n as u64).await;
                    traffic.rx(&user_key, n as u64);
                    if write_frame(&writer, session, STATUS_KEEP, &buf[..n])
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                _ => break,
            }
        }
        client_to_target.abort();
    } else {
        let upstream = match TcpStream::connect(resolved).await {
            Ok(s) => s,
            Err(e) => {
                tracing::debug!(session, error = %e, "mux: tcp connect failed");
                let _ = write_frame(&writer, session, STATUS_END, &[]).await;
                return;
            }
        };
        let (mut up_read, mut up_write) = upstream.into_split();
        let up_writer = Arc::clone(&writer);
        let up_key = user_key.clone();
        let up_traffic = Arc::clone(&traffic);
        let up_bucket = bucket.clone();
        // target -> client
        let target_to_client = tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_FRAME_DATA];
            loop {
                match up_read.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        crate::limiter::wait_for_tokens(&up_bucket, n as u64).await;
                        up_traffic.rx(&up_key, n as u64);
                        if write_frame(&up_writer, session, STATUS_KEEP, &buf[..n])
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        });
        // client -> target
        while let Some(chunk) = rx.recv().await {
            crate::limiter::wait_for_tokens(&bucket, chunk.len() as u64).await;
            if up_write.write_all(&chunk).await.is_err() {
                break;
            }
            traffic.tx(&user_key, chunk.len() as u64);
        }
        let _ = up_write.shutdown().await;
        target_to_client.abort();
    }
    let _ = write_frame(&writer, session, STATUS_END, &[]).await;
}

/// Serve one VLESS mux connection (command 3) until the client
/// stream ends. `stream` must be positioned right after the VLESS
/// header (any already-read frame bytes belong in its prefix).
pub async fn serve_mux<S>(
    stream: S,
    user_key: &str,
    traffic: &Arc<TrafficCounter>,
    bucket: Option<Arc<TokenBucket>>,
) -> Result<(), Error>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (mut read_half, write_half) = tokio::io::split(stream);
    let writer: SharedWriter<_> = Arc::new(Mutex::new(write_half));
    {
        let mut w = writer.lock().await;
        w.write_all(&vless_response_header()).await?;
        w.flush().await?;
    }
    let mut sessions: HashMap<u16, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut len_buf = [0u8; 2];
    loop {
        // Frame header. EOF (clean or mid-frame) ends the connection
        // and drops every session.
        if read_half.read_exact(&mut len_buf).await.is_err() {
            break;
        }
        let payload_len = u16::from_be_bytes(len_buf) as usize;
        if payload_len < 4 {
            return Err(Error::Proxy(format!(
                "mux: frame too short ({payload_len})"
            )));
        }
        let mut payload = vec![0u8; payload_len];
        if read_half.read_exact(&mut payload).await.is_err() {
            break;
        }
        let session = u16::from_be_bytes([payload[0], payload[1]]);
        let status = payload[2];
        let option = payload[3];
        let rest = &payload[4..];
        match status {
            STATUS_KEEPALIVE => {}
            STATUS_END => {
                sessions.remove(&session);
            }
            STATUS_NEW => {
                if option & 1 == 0 {
                    // A New without a target has nothing to dial;
                    // xray only sends this for keepalive-style
                    // sessions. Ignore it.
                    continue;
                }
                let (is_udp, address, port, data_off) = match parse_new_target(rest) {
                    Ok(t) => t,
                    Err(e) => {
                        tracing::debug!(session, error = %e, "mux: bad target");
                        continue;
                    }
                };
                let (tx, rx) = mpsc::channel::<Vec<u8>>(SESSION_QUEUE);
                let first = rest[data_off..].to_vec();
                if !first.is_empty() {
                    let _ = tx.try_send(first);
                }
                sessions.insert(session, tx);
                tokio::spawn(run_session(
                    session,
                    is_udp,
                    address,
                    port,
                    rx,
                    Arc::clone(&writer),
                    user_key.to_string(),
                    Arc::clone(traffic),
                    bucket.clone(),
                ));
            }
            STATUS_KEEP => {
                if let Some(tx) = sessions.get(&session) {
                    // A full queue means a stalled session; drop the
                    // chunk rather than blocking every other session
                    // sharing this connection.
                    let _ = tx.try_send(rest.to_vec());
                }
            }
            other => {
                tracing::debug!(session, status = other, "mux: unknown frame status");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn frame_codec_roundtrip() {
        let f = encode_frame(7, STATUS_KEEP, 0, b"abc");
        assert_eq!(&f[..2], &[0, 7]); // payload len = 4 + 3
        assert_eq!(&f[2..4], &[0, 7]);
        assert_eq!(f[4], STATUS_KEEP);
        assert_eq!(f[5], 0);
        assert_eq!(&f[6..], b"abc");
    }

    #[test]
    fn new_target_parses_like_xray_sends() {
        // Captured from xray-core 25.x: network=1, port=80,
        // domain "example.com", followed by payload bytes.
        let rest: &[u8] = &[
            1, 0, 80, 2, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm', 0xEE,
        ];
        let (is_udp, addr, port, off) = parse_new_target(rest).unwrap();
        assert!(!is_udp);
        assert_eq!(port, 80);
        assert_eq!(addr, Address::Domain("example.com".into()));
        assert_eq!(rest[off], 0xEE);
    }

    #[test]
    fn new_target_udp_ipv4() {
        let rest: &[u8] = &[2, 0, 53, 1, 8, 8, 8, 8];
        let (is_udp, addr, port, off) = parse_new_target(rest).unwrap();
        assert!(is_udp);
        assert_eq!(port, 53);
        assert_eq!(addr, Address::Ipv4(Ipv4Addr::new(8, 8, 8, 8)));
        assert_eq!(off, rest.len());
    }

    /// Full mux session over an in-memory duplex stream against a
    /// tokio TCP echo server: New + data frames in, Keep frames with
    /// the echo out, the New frame written in 1-byte pieces (the
    /// frame reader must reassemble across reads).
    #[tokio::test]
    async fn mux_tcp_session_echoes_over_duplex() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let (mut r, mut w) = s.split();
            let _ = tokio::io::copy(&mut r, &mut w).await;
        });

        let (client, server) = tokio::io::duplex(64 * 1024);
        let traffic = Arc::new(TrafficCounter::new());
        let server_traffic = Arc::clone(&traffic);
        let server_task =
            tokio::spawn(async move { serve_mux(server, "tag|u", &server_traffic, None).await });

        let (mut cr, mut cw) = tokio::io::split(client);
        // VLESS response header comes first.
        let mut resp = [0u8; 2];
        cr.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0, 0]);

        // New session 1 -> 127.0.0.1:echo_port, first data "pi".
        let mut new_payload = vec![0, 1, STATUS_NEW, 1, 1];
        new_payload.extend_from_slice(&echo_port.to_be_bytes());
        new_payload.push(1);
        new_payload.extend_from_slice(&[127, 0, 0, 1]);
        new_payload.extend_from_slice(b"pi");
        let mut frame = Vec::new();
        frame.extend_from_slice(&(new_payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(&new_payload);
        for b in frame.chunks(1) {
            cw.write_all(b).await.unwrap();
            cw.flush().await.unwrap();
        }
        // Keep frame with the rest of the word.
        let keep = encode_frame(1, STATUS_KEEP, 0, b"ng");
        cw.write_all(&keep).await.unwrap();
        cw.flush().await.unwrap();

        // Read frames until the echo of "ping" is reassembled.
        let mut got = Vec::new();
        let mut lb = [0u8; 2];
        while got.len() < 4 {
            cr.read_exact(&mut lb).await.unwrap();
            let n = u16::from_be_bytes(lb) as usize;
            let mut p = vec![0u8; n];
            cr.read_exact(&mut p).await.unwrap();
            assert_eq!(&p[..2], &[0, 1]);
            assert_eq!(p[2], STATUS_KEEP);
            got.extend_from_slice(&p[4..]);
        }
        assert_eq!(got, b"ping");

        // End the session and close the stream: the server task
        // finishes when the client stream does.
        let end = encode_frame(1, STATUS_END, 0, &[]);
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
}
