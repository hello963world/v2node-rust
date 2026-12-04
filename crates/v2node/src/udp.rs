//! UDP relay — Phase 3a.
//!
//! `serve_udp_inbound` serves one UDP socket (bound by the node
//! controller on the same port as the TCP inbound) for:
//!
//! * **VLESS UDP** — two framings: (a) the project datagram
//!   framing on this UDP socket (first datagram carries the VLESS
//!   header; see below), and (b) the standard VLESS UDP-over-stream
//!   framing (`relay_vless_udp_stream`): after a command-2 header
//!   on a TCP/WS connection, `[len:u16be][packet]` records in both
//!   directions to the header's single target.
//! * **Shadowsocks UDP, classic AEAD** — each datagram is
//!   self-contained: `salt + AEAD(address + payload)` (SIP004).
//!   The user is identified once per client address (trial-decrypt,
//!   then cached) and the reply is re-encrypted with a fresh salt.
//! * **Shadowsocks UDP, AEAD-2022 (SIP022 §3.2)** — session-based:
//!   AES ciphers send `[ECB(master_PSK, session_id || packet_id)]
//!   [EIH] [AEAD(type, timestamp, padding, address, payload)]`
//!   with the AEAD nonce taken from the (decrypted) header
//!   bytes `[4..16]`; ChaCha20 sends `[24B random nonce]
//!   [AEAD(session_id, packet_id, type, timestamp, padding,
//!   address, payload)]` with the PSK used directly (no EIH —
//!   ChaCha has no EIH support). Replies carry the server's own
//!   session id and echo the client's session id; no EIH.
//!
//! Sessions are keyed by (client, target) for VLESS/classic and by
//! (client, session id) for 2022. Each session owns a connected
//! upstream `UdpSocket` and a task that pumps replies back;
//! sessions die after 60 s idle. Traffic is counted per user on
//! plaintext payload bytes (both directions), like the TCP relay,
//! and the user's speed limit is enforced the same way (the shared
//! per-user token bucket throttles both directions, blocking —
//! Go's dispatcher wraps both writers of every session, UDP
//! included; only the *device* limit is exempt for plain UDP, see
//! `AUDIT.md` §6).
//!
//! Note the bucket is snapshotted when the session is created —
//! the same as the TCP relay, which clones the bucket `Arc` per
//! connection — so a limit change on user sync applies to sessions
//! started after it (the sync rebuilds the limiter map).

use crate::error::Error;
use crate::limiter::TokenBucket;
use crate::proxy::{parse_vless_request, Address, InboundCtx, VlessCommand, VlessRequest};
use crate::shadowsocks::{
    aes_block_decrypt, aes_block_encrypt, encode_ss_address, now_unix, parse_ss_address,
    ShadowsocksConfig, TAG_LEN, TIMESTAMP_MAX_DIFF_SECS,
};
use crate::traffic::TrafficCounter;
use dashmap::DashMap;
use rand::RngCore;
use shadowsocks_crypto::v1;
use shadowsocks_crypto::v2;
use shadowsocks_crypto::CipherKind;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

/// Idle time after which a UDP session is closed.
pub const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Largest UDP datagram we accept (max UDP payload is 65,507).
const MAX_DATAGRAM: usize = 65_535;
/// Per-session channel depth (datagrams waiting for the upstream).
const SESSION_CHANNEL: usize = 128;
/// Cap on remembered 2022 packet ids per session (replay filter);
/// the set is cleared rather than grown past this.
const MAX_SEEN_PACKET_IDS: usize = 4096;

/// Session table key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum SessionKey {
    /// VLESS: one target per client address.
    Client(SocketAddr),
    /// Classic SS: one session per (client, target).
    ClientTarget(SocketAddr, SocketAddr),
    /// 2022 SS: one session per (client, client session id).
    ClientSession(SocketAddr, u64),
}

/// One datagram handed to a session task.
struct UdpPacket {
    /// 2022 packet id, for the session task's replay filter.
    packet_id: Option<u64>,
    payload: Vec<u8>,
}

struct SessionHandle {
    id: u64,
    tx: mpsc::Sender<UdpPacket>,
}

struct UdpServerState {
    sessions: Arc<DashMap<SessionKey, SessionHandle>>,
    /// Classic SS: (uuid, master key) per client address, cached
    /// after the first trial-decrypt so later datagrams cost a
    /// single AEAD open. Falls back to trial-decrypt if the cached
    /// key stops working (client switched users behind one NAT).
    classic_users: DashMap<SocketAddr, (String, Vec<u8>)>,
    next_session_id: AtomicU64,
}

/// How a session task encrypts replies.
enum ReplyCrypto {
    /// VLESS UDP: replies are raw payload.
    Raw,
    /// Classic AEAD: fresh random salt per reply datagram.
    Classic { kind: CipherKind, master: Vec<u8> },
    /// 2022 AES: header ECB-encrypted with the user PSK, AEAD
    /// nonce from the plaintext header, subkey from
    /// (user PSK, server session id).
    V2Aes {
        kind: CipherKind,
        psk: Vec<u8>,
        server_session_id: u64,
        client_session_id: u64,
    },
    /// 2022 ChaCha20: 24-byte random nonce prefix, PSK directly.
    V2Chacha {
        kind: CipherKind,
        psk: Vec<u8>,
        server_session_id: u64,
        client_session_id: u64,
    },
}

impl ReplyCrypto {
    /// Encode one upstream payload as a reply datagram for
    /// `addr:port`. `packet_id` is the session's next reply id
    /// (2022 only; ignored otherwise).
    fn encode(&self, packet_id: u64, addr: &Address, port: u16, payload: &[u8]) -> Vec<u8> {
        match self {
            ReplyCrypto::Raw => payload.to_vec(),
            ReplyCrypto::Classic { kind, master } => {
                let salt_len = kind.salt_len();
                let mut salt = vec![0u8; salt_len];
                rand::rng().fill_bytes(&mut salt);
                let mut plain = Vec::with_capacity(32 + payload.len());
                encode_ss_address(addr, port, &mut plain);
                plain.extend_from_slice(payload);
                plain.resize(plain.len() + TAG_LEN, 0);
                let mut cipher = v1::Cipher::new(*kind, master, &salt);
                cipher.encrypt_packet(&mut plain);
                let mut out = salt;
                out.extend_from_slice(&plain);
                out
            }
            ReplyCrypto::V2Aes {
                kind,
                psk,
                server_session_id,
                client_session_id,
            } => {
                // Plaintext header (session id || packet id); the
                // nonce is header[4..16] *before* ECB encryption.
                let mut header = [0u8; 16];
                header[..8].copy_from_slice(&server_session_id.to_be_bytes());
                header[8..].copy_from_slice(&packet_id.to_be_bytes());
                let nonce: [u8; 12] = header[4..16].try_into().unwrap();
                let mut plain = Vec::with_capacity(64 + payload.len());
                plain.extend_from_slice(&server_session_id.to_be_bytes());
                plain.extend_from_slice(&packet_id.to_be_bytes());
                plain.push(1u8); // server socket
                plain.extend_from_slice(&now_unix().to_be_bytes());
                plain.extend_from_slice(&client_session_id.to_be_bytes());
                plain.extend_from_slice(&0u16.to_be_bytes()); // no padding
                encode_ss_address(addr, port, &mut plain);
                plain.extend_from_slice(payload);
                plain.resize(plain.len() + TAG_LEN, 0);
                let cipher = v2::udp::UdpCipher::new(*kind, psk, *server_session_id);
                cipher.encrypt_packet(&nonce, &mut plain);
                // ECB-encrypt the header with the user PSK last.
                // (The PSK is 16/32 bytes for the AES-2022 kinds, so
                // this cannot fail.)
                aes_block_encrypt(psk, &mut header).expect("2022 AES user PSK is 16 or 32 bytes");
                let mut out = header.to_vec();
                out.extend_from_slice(&plain);
                out
            }
            ReplyCrypto::V2Chacha {
                kind,
                psk,
                server_session_id,
                client_session_id,
            } => {
                let nonce_len = kind.nonce_len();
                let mut nonce = vec![0u8; nonce_len];
                rand::rng().fill_bytes(&mut nonce);
                let mut plain = Vec::with_capacity(64 + payload.len());
                plain.extend_from_slice(&server_session_id.to_be_bytes());
                plain.extend_from_slice(&packet_id.to_be_bytes());
                plain.push(1u8); // server socket
                plain.extend_from_slice(&now_unix().to_be_bytes());
                plain.extend_from_slice(&client_session_id.to_be_bytes());
                plain.extend_from_slice(&0u16.to_be_bytes()); // no padding
                encode_ss_address(addr, port, &mut plain);
                plain.extend_from_slice(payload);
                plain.resize(plain.len() + TAG_LEN, 0);
                let cipher = v2::udp::UdpCipher::new(*kind, psk, *server_session_id);
                cipher.encrypt_packet(&nonce, &mut plain);
                let mut out = nonce;
                out.extend_from_slice(&plain);
                out
            }
        }
    }
}

/// Relay one VLESS UDP session carried inside a stream (command
/// 2 — the standard VLESS UDP-over-stream framing, distinct from
/// the datagram-socket framing in `serve_udp_inbound`).
///
/// After the VLESS header, the stream carries records of
/// `[len: u16be][packet]` in both directions, every packet destined
/// to the header's single target address (xray-core semantics;
/// real clients route DNS this way). Replies are framed the same.
/// The VLESS response header is written first. Traffic is counted
/// per user and the shared token bucket throttles both directions,
/// like every other relay. The session ends on stream EOF/error
/// or after [`UDP_IDLE_TIMEOUT`] without a reply.
pub async fn relay_vless_udp_stream<S>(
    stream: S,
    req: &VlessRequest,
    user_key: &str,
    traffic: &Arc<TrafficCounter>,
    bucket: Option<Arc<TokenBucket>>,
) -> Result<(u64, u64), Error>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let target = req.address.resolve(req.port).await?;
    let bind: &str = if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(target).await?;
    let socket = Arc::new(socket);
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    write_half
        .write_all(&crate::proxy::vless_response_header())
        .await?;
    write_half.flush().await?;

    let up_socket = Arc::clone(&socket);
    let up_key = user_key.to_string();
    let up_traffic = Arc::clone(traffic);
    let up_bucket = bucket.clone();
    // Session byte totals for the access log (the per-user
    // TrafficCounter is cumulative across connections, so the
    // relay keeps its own pair).
    let total_up = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let total_down = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let block_up = Arc::clone(&total_up);
    let block_down = Arc::clone(&total_down);
    // client -> target: length-prefixed records off the stream.
    // `read_exact` reassembles records split across any number of
    // stream reads / WS messages.
    let client_to_target = async move {
        let mut len_buf = [0u8; 2];
        loop {
            if read_half.read_exact(&mut len_buf).await.is_err() {
                break;
            }
            let len = u16::from_be_bytes(len_buf) as usize;
            if len == 0 {
                continue; // keepalive padding record
            }
            let mut packet = vec![0u8; len];
            if read_half.read_exact(&mut packet).await.is_err() {
                break;
            }
            crate::limiter::wait_for_tokens(&up_bucket, len as u64).await;
            if up_socket.send(&packet).await.is_err() {
                break;
            }
            up_traffic.tx(&up_key, len as u64);
            block_up.fetch_add(len as u64, std::sync::atomic::Ordering::Relaxed);
        }
    };
    // target -> client: one framed record per datagram.
    let target_to_client = async move {
        let mut buf = vec![0u8; 65535];
        loop {
            match tokio::time::timeout(UDP_IDLE_TIMEOUT, socket.recv(&mut buf)).await {
                Ok(Ok(n)) if n > 0 => {
                    crate::limiter::wait_for_tokens(&bucket, n as u64).await;
                    traffic.rx(user_key, n as u64);
                    block_down.fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
                    let mut record = Vec::with_capacity(2 + n);
                    record.extend_from_slice(&(n as u16).to_be_bytes());
                    record.extend_from_slice(&buf[..n]);
                    if write_half.write_all(&record).await.is_err() {
                        break;
                    }
                    if write_half.flush().await.is_err() {
                        break;
                    }
                }
                _ => break,
            }
        }
    };
    tokio::select! {
        _ = client_to_target => {}
        _ = target_to_client => {}
    }
    Ok((
        total_up.load(std::sync::atomic::Ordering::Relaxed),
        total_down.load(std::sync::atomic::Ordering::Relaxed),
    ))
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

/// Serve UDP for one protocol on `socket` until it errors.
/// `protocol` is `"vless"` or `"shadowsocks"`; anything else is an
/// error. Runs forever (the node controller spawns it).
pub async fn serve_udp_inbound(
    protocol: &str,
    socket: UdpSocket,
    ctx: Arc<InboundCtx>,
) -> Result<(), Error> {
    match protocol {
        "vless" | "shadowsocks" => {}
        other => {
            return Err(Error::Proxy(format!(
                "protocol {other} has no UDP relay (Phase 3a)"
            )));
        }
    }
    let server = UdpServer {
        socket: Arc::new(socket),
        ctx,
        state: Arc::new(UdpServerState {
            sessions: Arc::new(DashMap::new()),
            classic_users: DashMap::new(),
            next_session_id: AtomicU64::new(1),
        }),
    };
    // One heap allocation for the whole server; each datagram is
    // copied once into an owned Vec when handed to a session task.
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        let (n, client) = server.socket.recv_from(&mut buf).await?;
        if let Err(e) = server.on_datagram(protocol, client, &buf[..n]).await {
            tracing::debug!(error = %e, %client, protocol, "udp datagram dropped");
        }
    }
}

struct UdpServer {
    socket: Arc<UdpSocket>,
    ctx: Arc<InboundCtx>,
    state: Arc<UdpServerState>,
}

impl UdpServer {
    async fn on_datagram(
        &self,
        protocol: &str,
        client: SocketAddr,
        data: &[u8],
    ) -> Result<(), Error> {
        match protocol {
            "vless" => self.on_vless(client, data).await,
            "shadowsocks" => self.on_shadowsocks(client, data).await,
            _ => unreachable!("serve_udp_inbound validates the protocol"),
        }
    }

    // --- VLESS --------------------------------------------------------

    async fn on_vless(&self, client: SocketAddr, data: &[u8]) -> Result<(), Error> {
        if let Some(handle) = self.state.sessions.get(&SessionKey::Client(client)) {
            let tx = handle.tx.clone();
            drop(handle);
            // Session dead → datagram dropped; the client retries.
            let _ = tx
                .send(UdpPacket {
                    packet_id: None,
                    payload: data.to_vec(),
                })
                .await;
            return Ok(());
        }
        let req = parse_vless_request(data)?;
        if req.command != VlessCommand::Udp {
            return Err(Error::Proxy(
                "vless udp: first datagram must carry command 2 (UDP)".into(),
            ));
        }
        let uuid_str = uuid::Uuid::from_bytes(req.uuid).to_string();
        if !self.ctx.users.read().await.contains_key(&uuid_str) {
            return Err(Error::Proxy(format!("vless udp: unknown user {uuid_str}")));
        }
        let target = req.address.resolve(req.port).await?;
        let payload = data[req.header_len..].to_vec();
        self.spawn_session(NewSession {
            key: SessionKey::Client(client),
            client,
            target,
            reply_addr: None,
            reply: ReplyCrypto::Raw,
            uuid: uuid_str,
            first_payload: payload,
        })
        .await
    }

    // --- Shadowsocks --------------------------------------------------

    async fn on_shadowsocks(&self, client: SocketAddr, data: &[u8]) -> Result<(), Error> {
        let cfg = self.ctx.shadowsocks.clone().ok_or_else(|| {
            Error::Proxy("shadowsocks: no ShadowsocksConfig in InboundCtx".into())
        })?;
        if cfg.is_2022() {
            self.on_ss2022(client, data, &cfg).await
        } else {
            self.on_ss_classic(client, data, &cfg).await
        }
    }

    async fn on_ss_classic(
        &self,
        client: SocketAddr,
        data: &[u8],
        cfg: &Arc<ShadowsocksConfig>,
    ) -> Result<(), Error> {
        let salt_len = cfg.salt_len();
        if data.len() < salt_len + 2 + TAG_LEN {
            return Err(Error::Proxy("shadowsocks udp: datagram too short".into()));
        }
        let (salt, ct) = data.split_at(salt_len);
        let (uuid, master, plain) = self.decrypt_classic(client, salt, ct, cfg).await?;
        cfg.salt_cache.check_and_insert(salt)?;
        let (address, port, consumed) = parse_ss_address(&plain)?;
        let payload = plain[consumed..].to_vec();
        let target = address.resolve(port).await?;
        let key = SessionKey::ClientTarget(client, target);
        if let Some(handle) = self.state.sessions.get(&key) {
            let tx = handle.tx.clone();
            drop(handle);
            let _ = tx
                .send(UdpPacket {
                    packet_id: None,
                    payload,
                })
                .await;
            return Ok(());
        }
        self.spawn_session(NewSession {
            key,
            client,
            target,
            reply_addr: Some((address, port)),
            reply: ReplyCrypto::Classic {
                kind: cfg.kind,
                master,
            },
            uuid,
            first_payload: payload,
        })
        .await
    }

    /// Decrypt one classic datagram, returning (uuid, master key,
    /// plaintext). Uses the cached key for the client address when
    /// it works; otherwise trial-decrypts with every user's key and
    /// caches the winner.
    async fn decrypt_classic(
        &self,
        client: SocketAddr,
        salt: &[u8],
        ct: &[u8],
        cfg: &Arc<ShadowsocksConfig>,
    ) -> Result<(String, Vec<u8>, Vec<u8>), Error> {
        if let Some(cached) = self.state.classic_users.get(&client) {
            let (uuid, master) = (*cached).clone();
            drop(cached);
            let mut cipher = v1::Cipher::new(cfg.kind, &master, salt);
            let mut plain = ct.to_vec();
            if cipher.decrypt_packet(&mut plain) {
                plain.truncate(ct.len() - TAG_LEN);
                if parse_ss_address(&plain).is_ok() {
                    return Ok((uuid, master, plain));
                }
            }
            // Cached key stopped working (user changed behind the
            // NAT, or a stray datagram): fall through to trial.
            self.state.classic_users.remove(&client);
        }
        let users: Vec<String> = self.ctx.users.read().await.keys().cloned().collect();
        for uuid in &users {
            let master = cfg.classic_key(uuid)?;
            let mut cipher = v1::Cipher::new(cfg.kind, &master, salt);
            let mut trial = ct.to_vec();
            if cipher.decrypt_packet(&mut trial) {
                trial.truncate(ct.len() - TAG_LEN);
                if parse_ss_address(&trial).is_ok() {
                    self.state
                        .classic_users
                        .insert(client, (uuid.clone(), master.clone()));
                    return Ok((uuid.clone(), master, trial));
                }
            }
        }
        Err(Error::Proxy(
            "shadowsocks udp: authentication failed (no user key decrypted the datagram)".into(),
        ))
    }

    async fn on_ss2022(
        &self,
        client: SocketAddr,
        data: &[u8],
        cfg: &Arc<ShadowsocksConfig>,
    ) -> Result<(), Error> {
        if cfg.supports_eih() {
            self.on_ss2022_aes(client, data, cfg).await
        } else {
            self.on_ss2022_chacha(client, data, cfg).await
        }
    }

    /// 2022 AES UDP: `[ECB(master, session||packet)] [EIH]
    /// [AEAD(type, timestamp, padding, address, payload)]`.
    async fn on_ss2022_aes(
        &self,
        client: SocketAddr,
        data: &[u8],
        cfg: &Arc<ShadowsocksConfig>,
    ) -> Result<(), Error> {
        let kind = cfg.kind;
        if data.len() < 16 + 16 + 1 + 8 + 2 + TAG_LEN {
            return Err(Error::Proxy(
                "shadowsocks udp: 2022 datagram too short".into(),
            ));
        }
        let (header_ct, rest) = data.split_at(16);
        let mut header = [0u8; 16];
        header.copy_from_slice(header_ct);
        aes_block_decrypt(&cfg.master_key, &mut header)?;
        let (eih_ct, ct) = rest.split_at(16);
        let mut eih = [0u8; 16];
        eih.copy_from_slice(eih_ct);
        aes_block_decrypt(&cfg.master_key, &mut eih)?;
        for i in 0..16 {
            eih[i] ^= header[i];
        }
        let user_hash = eih;
        let users = self.ctx.users.read().await;
        let mut found: Option<(String, Vec<u8>)> = None;
        for uuid in users.keys() {
            if cfg.identity_hash(uuid)? == user_hash {
                found = Some((uuid.clone(), cfg.user_key_2022(uuid)?));
                break;
            }
        }
        drop(users);
        let Some((uuid, psk)) = found else {
            return Err(Error::Proxy(
                "shadowsocks udp: unknown user identity (EIH)".into(),
            ));
        };
        let session_id = u64::from_be_bytes(header[0..8].try_into().unwrap());
        let packet_id = u64::from_be_bytes(header[8..16].try_into().unwrap());
        let nonce: [u8; 12] = header[4..16].try_into().unwrap();
        let cipher = v2::udp::UdpCipher::new(kind, &psk, session_id);
        let mut plain = ct.to_vec();
        if !cipher.decrypt_packet(&nonce, &mut plain) {
            return Err(Error::Proxy(
                "shadowsocks udp: 2022 payload failed authentication".into(),
            ));
        }
        plain.truncate(ct.len() - TAG_LEN);
        let (_, plain_packet_id, payload_start, address, port) =
            parse_2022_udp_payload(&plain, session_id, 0)?;
        if plain_packet_id != packet_id {
            return Err(Error::Proxy(
                "shadowsocks udp: 2022 packet id mismatch between header and payload".into(),
            ));
        }
        let payload = plain[payload_start..].to_vec();
        let target = address.resolve(port).await?;
        let key = SessionKey::ClientSession(client, session_id);
        if let Some(handle) = self.state.sessions.get(&key) {
            let tx = handle.tx.clone();
            drop(handle);
            let _ = tx
                .send(UdpPacket {
                    packet_id: Some(packet_id),
                    payload,
                })
                .await;
            return Ok(());
        }
        // Hoisted: `rand::rng()` (ThreadRng) is `!Send` and must not
        // live across the `.await` below.
        let server_session_id = rand::rng().next_u64();
        self.spawn_session(NewSession {
            key,
            client,
            target,
            reply_addr: Some((address, port)),
            reply: ReplyCrypto::V2Aes {
                kind,
                psk,
                server_session_id,
                client_session_id: session_id,
            },
            uuid,
            first_payload: payload,
        })
        .await
    }

    /// 2022 ChaCha20 UDP: `[24B nonce] [AEAD(session, packet, type,
    /// timestamp, padding, address, payload)]`. No EIH exists for
    /// ChaCha, so the first packet of a session is trial-decrypted;
    /// later packets reuse the session.
    async fn on_ss2022_chacha(
        &self,
        client: SocketAddr,
        data: &[u8],
        cfg: &Arc<ShadowsocksConfig>,
    ) -> Result<(), Error> {
        let kind = cfg.kind;
        let nonce_len = kind.nonce_len();
        if data.len() < nonce_len + 8 + 8 + 1 + 8 + 2 + TAG_LEN {
            return Err(Error::Proxy(
                "shadowsocks udp: 2022 datagram too short".into(),
            ));
        }
        let (nonce, ct) = data.split_at(nonce_len);
        let users: Vec<String> = self.ctx.users.read().await.keys().cloned().collect();
        let mut found: Option<(String, Vec<u8>, Vec<u8>)> = None;
        for uuid in &users {
            let psk = cfg.user_key_2022(uuid)?;
            let cipher = v2::udp::UdpCipher::new(kind, &psk, 0);
            let mut trial = ct.to_vec();
            if cipher.decrypt_packet(nonce, &mut trial) {
                trial.truncate(ct.len() - TAG_LEN);
                if parse_2022_udp_payload(&trial, 0, 0).is_ok() {
                    found = Some((uuid.clone(), psk, trial));
                    break;
                }
            }
        }
        let Some((uuid, psk, plain)) = found else {
            return Err(Error::Proxy(
                "shadowsocks udp: authentication failed (no user key decrypted the datagram)"
                    .into(),
            ));
        };
        // Session id is only known after decryption.
        let session_id = u64::from_be_bytes(plain[0..8].try_into().unwrap());
        let packet_id = u64::from_be_bytes(plain[8..16].try_into().unwrap());
        let (_s, _p, payload_start, address, port) = parse_2022_udp_payload(&plain, session_id, 0)?;
        let payload = plain[payload_start..].to_vec();
        let target = address.resolve(port).await?;
        let key = SessionKey::ClientSession(client, session_id);
        if let Some(handle) = self.state.sessions.get(&key) {
            let tx = handle.tx.clone();
            drop(handle);
            let _ = tx
                .send(UdpPacket {
                    packet_id: Some(packet_id),
                    payload,
                })
                .await;
            return Ok(());
        }
        // Hoisted: `rand::rng()` (ThreadRng) is `!Send` and must not
        // live across the `.await` below.
        let server_session_id = rand::rng().next_u64();
        self.spawn_session(NewSession {
            key,
            client,
            target,
            reply_addr: Some((address, port)),
            reply: ReplyCrypto::V2Chacha {
                kind,
                psk,
                server_session_id,
                client_session_id: session_id,
            },
            uuid,
            first_payload: payload,
        })
        .await
    }

    /// Create a session (upstream socket + task) and forward the
    /// first payload. The main loop is single-tasked, so the
    /// check-then-insert here cannot race with another datagram.
    async fn spawn_session(&self, params: NewSession) -> Result<(), Error> {
        let NewSession {
            key,
            client,
            target,
            reply_addr,
            reply,
            uuid,
            first_payload,
        } = params;
        let upstream = if target.is_ipv4() {
            UdpSocket::bind("0.0.0.0:0").await?
        } else {
            UdpSocket::bind("[::]:0").await?
        };
        upstream.connect(target).await?;
        // Snapshot the user's speed bucket (None = unlimited). The
        // same bucket throttles both directions, like Go.
        let bucket = self.ctx.bucket_for(&uuid).await;
        let (tx, rx) = mpsc::channel::<UdpPacket>(SESSION_CHANNEL);
        let id = self.state.next_session_id.fetch_add(1, Ordering::Relaxed);
        self.state
            .sessions
            .insert(key.clone(), SessionHandle { id, tx: tx.clone() });
        let task = UdpSession {
            key,
            id,
            sessions: Arc::clone(&self.state.sessions),
            upstream,
            client,
            socket: Arc::clone(&self.socket),
            user_key: crate::node::user_tag(&self.ctx.tag, &uuid),
            bucket,
            traffic: Arc::clone(&self.ctx.traffic),
            reply_addr,
            reply,
        };
        tokio::spawn(async move {
            task.run(rx).await;
        });
        tx.send(UdpPacket {
            packet_id: None,
            payload: first_payload,
        })
        .await
        .map_err(|_| Error::Proxy("udp: session closed before first datagram".into()))?;
        Ok(())
    }
}

/// Parameters for creating a UDP session (bundled so the
/// constructor stays under clippy's argument limit).
struct NewSession {
    key: SessionKey,
    client: SocketAddr,
    target: SocketAddr,
    reply_addr: Option<(Address, u16)>,
    reply: ReplyCrypto,
    uuid: String,
    first_payload: Vec<u8>,
}

/// Parse a decrypted 2022 UDP payload: `session_id 8B + packet_id
/// 8B + type 1B + timestamp 8B + padding_len 2B + padding +
/// address + payload`. When `expected_session != 0` the embedded
/// session id must match it (ChaCha trial-decrypt passes 0 to skip
/// the check — the id is only known after decryption there).
/// `expected_type` is 0 for client→server packets, 1 for
/// server→client replies.
/// Returns (session_id, packet_id, payload_start, address, port).
fn parse_2022_udp_payload(
    plain: &[u8],
    expected_session: u64,
    expected_type: u8,
) -> Result<(u64, u64, usize, Address, u16), Error> {
    if plain.len() < 8 + 8 + 1 + 8 + 2 {
        return Err(Error::Proxy(
            "shadowsocks udp: 2022 payload too short".into(),
        ));
    }
    let session_id = u64::from_be_bytes(plain[0..8].try_into().unwrap());
    if expected_session != 0 && session_id != expected_session {
        return Err(Error::Proxy(
            "shadowsocks udp: 2022 session id mismatch".into(),
        ));
    }
    let packet_id = u64::from_be_bytes(plain[8..16].try_into().unwrap());
    if plain[16] != expected_type {
        return Err(Error::Proxy(format!(
            "shadowsocks udp: invalid 2022 socket type {}, expected {expected_type}",
            plain[16]
        )));
    }
    let ts = u64::from_be_bytes(plain[17..25].try_into().unwrap());
    if now_unix().abs_diff(ts) > TIMESTAMP_MAX_DIFF_SECS {
        return Err(Error::Proxy(
            "shadowsocks udp: 2022 timestamp too far from now".into(),
        ));
    }
    let pad = u16::from_be_bytes(plain[25..27].try_into().unwrap()) as usize;
    let mut pos = 27 + pad;
    if plain.len() < pos {
        return Err(Error::Proxy(
            "shadowsocks udp: 2022 padding overruns payload".into(),
        ));
    }
    let (address, port, consumed) = parse_ss_address(&plain[pos..])?;
    pos += consumed;
    Ok((session_id, packet_id, pos, address, port))
}

// ---------------------------------------------------------------------------
// Session task
// ---------------------------------------------------------------------------

struct UdpSession {
    key: SessionKey,
    id: u64,
    sessions: Arc<DashMap<SessionKey, SessionHandle>>,
    upstream: UdpSocket,
    client: SocketAddr,
    socket: Arc<UdpSocket>,
    user_key: String,
    /// Shared per-user speed bucket (None = unlimited); both
    /// directions throttle on it, like Go's dispatcher.
    bucket: Option<Arc<TokenBucket>>,
    traffic: Arc<TrafficCounter>,
    reply_addr: Option<(Address, u16)>,
    reply: ReplyCrypto,
}

impl UdpSession {
    async fn run(self, mut rx: mpsc::Receiver<UdpPacket>) {
        let mut buf = vec![0u8; MAX_DATAGRAM];
        // `Sleep` is `!Unpin`; pin it so `reset` and `select!` work.
        let idle = tokio::time::sleep(UDP_IDLE_TIMEOUT);
        tokio::pin!(idle);
        let mut seen_packet_ids: HashSet<u64> = HashSet::new();
        let mut next_packet_id: u64 = 0;
        loop {
            tokio::select! {
                _ = &mut idle => break,
                Some(pkt) = rx.recv() => {
                    idle.as_mut().reset(tokio::time::Instant::now() + UDP_IDLE_TIMEOUT);
                    if let Some(pid) = pkt.packet_id {
                        if !seen_packet_ids.insert(pid) {
                            continue; // replayed 2022 packet id
                        }
                        if seen_packet_ids.len() > MAX_SEEN_PACKET_IDS {
                            seen_packet_ids.clear();
                        }
                    }
                    // Blocking speed throttle on the plaintext
                    // payload, like the TCP relay (both directions
                    // share the one per-user bucket).
                    crate::limiter::wait_for_tokens(&self.bucket, pkt.payload.len() as u64)
                        .await;
                    if self.upstream.send(&pkt.payload).await.is_err() {
                        break;
                    }
                    self.traffic.tx(&self.user_key, pkt.payload.len() as u64);
                }
                res = self.upstream.recv(&mut buf) => {
                    let n = match res {
                        Ok(n) => n,
                        Err(_) => break,
                    };
                    idle.as_mut().reset(tokio::time::Instant::now() + UDP_IDLE_TIMEOUT);
                    self.traffic.rx(&self.user_key, n as u64);
                    // Throttle on the plaintext payload length, like
                    // the TCP relay throttles on plaintext chunks.
                    crate::limiter::wait_for_tokens(&self.bucket, n as u64).await;
                    let (addr, port) = match &self.reply_addr {
                        Some((a, p)) => (a.clone(), *p),
                        // Raw (VLESS): no address in the reply; the
                        // payload goes back as-is.
                        None => {
                            if self.socket.send_to(&buf[..n], self.client).await.is_err() {
                                break;
                            }
                            continue;
                        }
                    };
                    let reply = self.reply.encode(next_packet_id, &addr, port, &buf[..n]);
                    next_packet_id = next_packet_id.wrapping_add(1);
                    if self.socket.send_to(&reply, self.client).await.is_err() {
                        break;
                    }
                }
                else => break,
            }
        }
        // Remove ourselves, but only if the table still points at
        // this session id (a replacement session may exist).
        self.sessions.remove_if(&self.key, |_, h| h.id == self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::InboundCtx;
    use crate::shadowsocks::{ShadowsocksConfig, TAG_LEN};
    use std::collections::HashMap;
    use std::time::Duration;

    fn test_ctx(users: Vec<(String, i64)>, ss: Option<Arc<ShadowsocksConfig>>) -> Arc<InboundCtx> {
        Arc::new(InboundCtx {
            users: Arc::new(tokio::sync::RwLock::new(
                users.into_iter().collect::<HashMap<_, _>>(),
            )),
            traffic: Arc::new(TrafficCounter::new()),
            limiters: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
            tag: "test".to_string(),
            vmess_replay: Arc::new(std::sync::Mutex::new(crate::vmess::VmessReplay::default())),
            shadowsocks: ss,
            flow: String::new(),
            is_tls: false,
            network: "tcp".to_string(),
            fallbacks: None,
        })
    }

    async fn echo_udp() -> u16 {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    return;
                };
                if sock.send_to(&buf[..n], peer).await.is_err() {
                    return;
                }
            }
        });
        port
    }

    async fn recv_timeout(sock: &UdpSocket, buf: &mut [u8]) -> (usize, SocketAddr) {
        tokio::time::timeout(Duration::from_secs(3), sock.recv_from(buf))
            .await
            .expect("udp reply timed out")
            .unwrap()
    }

    // Socket-based UDP tests: the sandbox blocks UDP `send_to`
    // (EPERM) for both IPv4 and IPv6, so these can only run where
    // UDP is permitted. Run with `cargo test -- --ignored`.
    // The crypto they exercise is also covered socket-free below
    // (`reply_crypto_*_round_trip`).
    #[tokio::test]
    #[ignore = "sandbox blocks UDP send_to (EPERM); run where UDP is permitted"]
    async fn vless_udp_round_trip() {
        let echo_port = echo_udp().await;
        let uuid_str = "00112233-4455-6677-8899-aabbccddeeff".to_string();
        let ctx = test_ctx(vec![(uuid_str.clone(), 1)], None);
        let traffic = Arc::clone(&ctx.traffic);
        let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_port = server_sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = serve_udp_inbound("vless", server_sock, ctx).await;
        });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = SocketAddr::from(([127, 0, 0, 1], server_port));
        // First datagram: VLESS header (command 2) + "hello".
        let mut header = vec![0u8];
        header.extend_from_slice(&[
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ]);
        header.push(0); // no addons
        header.push(2); // UDP
        header.extend_from_slice(&echo_port.to_be_bytes());
        header.push(1); // ipv4
        header.extend_from_slice(&[127, 0, 0, 1]);
        header.extend_from_slice(b"hello");
        client.send_to(&header, server).await.unwrap();
        let mut buf = vec![0u8; 1024];
        let (n, _) = recv_timeout(&client, &mut buf).await;
        assert_eq!(&buf[..n], b"hello");
        // Second datagram: raw payload, same session, no header.
        client.send_to(b"world", server).await.unwrap();
        let (n, _) = recv_timeout(&client, &mut buf).await;
        assert_eq!(&buf[..n], b"world");

        let out = traffic.take_reportable(0, |_| 1);
        assert_eq!(out, vec![(1, 10, 10)]); // "hello"+"world" each way
    }

    /// The per-user speed bucket throttles UDP both ways on the one
    /// shared bucket (Go dispatcher parity): with a 1000 B/s bucket
    /// a 1200-byte datagram needs ~200 ms up and ~1200 ms down, so
    /// the round trip takes well over a second instead of ~0 ms.
    #[tokio::test]
    #[ignore = "sandbox blocks UDP send_to (EPERM); run where UDP is permitted"]
    async fn vless_udp_is_throttled() {
        use crate::limiter::UserLimiter;
        let echo_port = echo_udp().await;
        let uuid_str = "00112233-4455-6677-8899-aabbccddeeff".to_string();
        let ctx = test_ctx(vec![(uuid_str.clone(), 1)], None);
        // Give the user a 1000 B/s bucket (the panel's Mbps field
        // cannot express a sub-Mbps rate, so swap the bucket in).
        let limiter = Arc::new(UserLimiter::new(1, 1, 0));
        *limiter.bucket.lock().unwrap() = Some(Arc::new(TokenBucket::new(1000, 1000)));
        ctx.limiters.write().await.insert(
            crate::node::user_tag("test", &uuid_str),
            Arc::clone(&limiter),
        );
        let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_port = server_sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = serve_udp_inbound("vless", server_sock, ctx).await;
        });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = SocketAddr::from(([127, 0, 0, 1], server_port));
        let payload = vec![b'x'; 1200];
        let mut header = vec![0u8];
        header.extend_from_slice(&[
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ]);
        header.push(0); // no addons
        header.push(2); // UDP
        header.extend_from_slice(&echo_port.to_be_bytes());
        header.push(1); // ipv4
        header.extend_from_slice(&[127, 0, 0, 1]);
        header.extend_from_slice(&payload);
        let start = std::time::Instant::now();
        client.send_to(&header, server).await.unwrap();
        let mut buf = vec![0u8; 2048];
        let (n, _) = recv_timeout(&client, &mut buf).await;
        assert_eq!(&buf[..n], &payload[..]);
        // Unthrottled this is a few ms; the shared 1000 B/s bucket
        // forces ~1.4 s of blocking waits (up + down).
        assert!(
            start.elapsed() >= Duration::from_millis(800),
            "round trip took {:?}, expected the speed bucket to delay it",
            start.elapsed()
        );
    }

    #[tokio::test]
    #[ignore = "sandbox blocks UDP send_to (EPERM); run where UDP is permitted"]
    async fn ss_classic_udp_round_trip() {
        let echo_port = echo_udp().await;
        let uuid_str = "00112233-4455-6677-8899-aabbccddeeff".to_string();
        let cfg = Arc::new(ShadowsocksConfig::from_panel("aes-128-gcm", "").unwrap());
        let ctx = test_ctx(vec![(uuid_str.clone(), 1)], Some(cfg));
        let traffic = Arc::clone(&ctx.traffic);
        let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_port = server_sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = serve_udp_inbound("shadowsocks", server_sock, ctx).await;
        });

        let kind = CipherKind::AES_128_GCM;
        let mut master = vec![0u8; kind.key_len()];
        v1::openssl_bytes_to_key(uuid_str.as_bytes(), &mut master);
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = SocketAddr::from(([127, 0, 0, 1], server_port));

        // Datagram 1: salt + AEAD(addr + "hello").
        let salt = [21u8; 16];
        let mut plain = Vec::new();
        encode_ss_address(
            &Address::Ipv4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            echo_port,
            &mut plain,
        );
        plain.extend_from_slice(b"hello");
        plain.resize(plain.len() + TAG_LEN, 0);
        let mut enc = v1::Cipher::new(kind, &master, &salt);
        enc.encrypt_packet(&mut plain);
        let mut dg = salt.to_vec();
        dg.extend_from_slice(&plain);
        client.send_to(&dg, server).await.unwrap();

        let mut buf = vec![0u8; 2048];
        let (n, _) = recv_timeout(&client, &mut buf).await;
        // Reply: new salt + AEAD(addr + "hello").
        let (rsalt, rct) = buf[..n].split_at(16);
        let mut dec = v1::Cipher::new(kind, &master, rsalt);
        let mut rplain = rct.to_vec();
        assert!(dec.decrypt_packet(&mut rplain));
        rplain.truncate(rct.len() - TAG_LEN);
        let (addr, port, consumed) = parse_ss_address(&rplain).unwrap();
        assert_eq!(addr, Address::Ipv4(std::net::Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(port, echo_port);
        assert_eq!(&rplain[consumed..], b"hello");

        // Datagram 2 to the same target (new salt): session reuse.
        let salt2 = [22u8; 16];
        let mut plain = Vec::new();
        encode_ss_address(
            &Address::Ipv4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            echo_port,
            &mut plain,
        );
        plain.extend_from_slice(b"world");
        plain.resize(plain.len() + TAG_LEN, 0);
        let mut enc = v1::Cipher::new(kind, &master, &salt2);
        enc.encrypt_packet(&mut plain);
        let mut dg = salt2.to_vec();
        dg.extend_from_slice(&plain);
        client.send_to(&dg, server).await.unwrap();
        let (n, _) = recv_timeout(&client, &mut buf).await;
        let (rsalt, rct) = buf[..n].split_at(16);
        let mut dec = v1::Cipher::new(kind, &master, rsalt);
        let mut rplain = rct.to_vec();
        assert!(dec.decrypt_packet(&mut rplain));
        rplain.truncate(rct.len() - TAG_LEN);
        let (_, _, consumed) = parse_ss_address(&rplain).unwrap();
        assert_eq!(&rplain[consumed..], b"world");

        let out = traffic.take_reportable(0, |_| 1);
        assert_eq!(out, vec![(1, 10, 10)]);
    }

    #[tokio::test]
    #[ignore = "sandbox blocks UDP send_to (EPERM); run where UDP is permitted"]
    async fn ss_2022_udp_round_trip_aes() {
        let echo_port = echo_udp().await;
        let uuid_str = "00112233-4455-6677-8899-aabbccddeeff".to_string();
        let master_psk = [9u8; 16];
        let key_b64 =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, master_psk);
        let cfg =
            Arc::new(ShadowsocksConfig::from_panel("2022-blake3-aes-128-gcm", &key_b64).unwrap());
        let ctx = test_ctx(vec![(uuid_str.clone(), 1)], Some(cfg.clone()));
        let traffic = Arc::clone(&ctx.traffic);
        let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_port = server_sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = serve_udp_inbound("shadowsocks", server_sock, ctx).await;
        });

        let kind = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
        let user_psk = cfg.user_key_2022(&uuid_str).unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = SocketAddr::from(([127, 0, 0, 1], server_port));

        // Client packet: [ECB(master, session||packet)] [EIH]
        // [AEAD(type, ts, padlen, addr, payload)].
        let client_session: u64 = 0x0102030405060708;
        let packet_id: u64 = 1;
        let mut header = [0u8; 16];
        header[..8].copy_from_slice(&client_session.to_be_bytes());
        header[8..].copy_from_slice(&packet_id.to_be_bytes());
        let nonce: [u8; 12] = header[4..16].try_into().unwrap();
        let mut plain = Vec::new();
        plain.extend_from_slice(&client_session.to_be_bytes());
        plain.extend_from_slice(&packet_id.to_be_bytes());
        plain.push(0u8); // client socket
        plain.extend_from_slice(&now_unix().to_be_bytes());
        plain.extend_from_slice(&0u16.to_be_bytes()); // no padding
        encode_ss_address(
            &Address::Ipv4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            echo_port,
            &mut plain,
        );
        plain.extend_from_slice(b"hello");
        plain.resize(plain.len() + TAG_LEN, 0);
        let cipher = v2::udp::UdpCipher::new(kind, &user_psk, client_session);
        cipher.encrypt_packet(&nonce, &mut plain);
        // EIH = AES-ECB(master, identity_hash XOR header).
        let hash = cfg.identity_hash(&uuid_str).unwrap();
        let mut eih = hash;
        for i in 0..16 {
            eih[i] ^= header[i];
        }
        aes_block_encrypt(&master_psk, &mut eih).unwrap();
        // ECB-encrypt the header with the master PSK.
        let mut header_ct = header;
        aes_block_encrypt(&master_psk, &mut header_ct).unwrap();
        let mut dg = header_ct.to_vec();
        dg.extend_from_slice(&eih);
        dg.extend_from_slice(&plain);
        client.send_to(&dg, server).await.unwrap();

        // Reply: [ECB(user_psk, server_session||packet)]
        // [AEAD(type=1, ts, client_session, padlen, addr, payload)].
        let mut buf = vec![0u8; 2048];
        let (n, _) = recv_timeout(&client, &mut buf).await;
        let (rheader_ct, rct) = buf[..n].split_at(16);
        let mut rheader = [0u8; 16];
        rheader.copy_from_slice(rheader_ct);
        aes_block_decrypt(&user_psk, &mut rheader).unwrap();
        let server_session = u64::from_be_bytes(rheader[0..8].try_into().unwrap());
        let rnonce: [u8; 12] = rheader[4..16].try_into().unwrap();
        let rcipher = v2::udp::UdpCipher::new(kind, &user_psk, server_session);
        let mut rplain = rct.to_vec();
        assert!(rcipher.decrypt_packet(&rnonce, &mut rplain));
        rplain.truncate(rct.len() - TAG_LEN);
        assert_eq!(rplain[16], 1); // server socket
        assert_eq!(
            u64::from_be_bytes(rplain[25..33].try_into().unwrap()),
            client_session
        ); // echoes the client session id
        let (addr, port, consumed) = parse_ss_address(&rplain[35..]).unwrap();
        assert_eq!(addr, Address::Ipv4(std::net::Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(port, echo_port);
        assert_eq!(&rplain[35 + consumed..], b"hello");

        let out = traffic.take_reportable(0, |_| 1);
        assert_eq!(out, vec![(1, 5, 5)]);
    }

    // --- socket-free crypto tests (run in the sandbox) ---

    #[test]
    fn reply_crypto_classic_round_trip() {
        let kind = CipherKind::AES_256_GCM;
        let master = [4u8; 32];
        let reply = ReplyCrypto::Classic {
            kind,
            master: master.to_vec(),
        };
        let addr = Address::Domain("example.com".into());
        let dg = reply.encode(0, &addr, 443, b"hello");
        let (salt, ct) = dg.split_at(32);
        let mut dec = v1::Cipher::new(kind, &master, salt);
        let mut plain = ct.to_vec();
        assert!(dec.decrypt_packet(&mut plain));
        plain.truncate(ct.len() - TAG_LEN);
        let (a, p, n) = parse_ss_address(&plain).unwrap();
        assert_eq!(a, addr);
        assert_eq!(p, 443);
        assert_eq!(&plain[n..], b"hello");
    }

    #[test]
    fn reply_crypto_v2_aes_round_trip() {
        let kind = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
        let psk = [8u8; 16];
        let server_session: u64 = 0x1111222233334444;
        let client_session: u64 = 0x5555666677778888;
        let reply = ReplyCrypto::V2Aes {
            kind,
            psk: psk.to_vec(),
            server_session_id: server_session,
            client_session_id: client_session,
        };
        let dg = reply.encode(
            7,
            &Address::Ipv4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            8080,
            b"hi",
        );
        // Decrypt like a client: ECB header with the user PSK, then
        // the AEAD payload with nonce = header[4..16].
        let (header_ct, ct) = dg.split_at(16);
        let mut header = [0u8; 16];
        header.copy_from_slice(header_ct);
        aes_block_decrypt(&psk, &mut header).unwrap();
        assert_eq!(
            u64::from_be_bytes(header[0..8].try_into().unwrap()),
            server_session
        );
        assert_eq!(u64::from_be_bytes(header[8..16].try_into().unwrap()), 7);
        let nonce: [u8; 12] = header[4..16].try_into().unwrap();
        let cipher = v2::udp::UdpCipher::new(kind, &psk, server_session);
        let mut plain = ct.to_vec();
        assert!(cipher.decrypt_packet(&nonce, &mut plain));
        plain.truncate(ct.len() - TAG_LEN);
        // Server→client layout: session + packet + type(1) +
        // timestamp + client_session + padlen + address + payload.
        assert_eq!(
            u64::from_be_bytes(plain[0..8].try_into().unwrap()),
            server_session
        );
        assert_eq!(u64::from_be_bytes(plain[8..16].try_into().unwrap()), 7);
        assert_eq!(plain[16], 1);
        assert_eq!(
            u64::from_be_bytes(plain[25..33].try_into().unwrap()),
            client_session
        );
        assert_eq!(u16::from_be_bytes(plain[33..35].try_into().unwrap()), 0);
        let (addr, port, n) = parse_ss_address(&plain[35..]).unwrap();
        assert_eq!(addr, Address::Ipv4(std::net::Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(port, 8080);
        assert_eq!(&plain[35 + n..], b"hi");
    }

    #[test]
    fn reply_crypto_v2_chacha_round_trip() {
        let kind = CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305;
        let psk = [8u8; 32];
        let server_session: u64 = 0x1111222233334444;
        let client_session: u64 = 0x5555666677778888;
        let reply = ReplyCrypto::V2Chacha {
            kind,
            psk: psk.to_vec(),
            server_session_id: server_session,
            client_session_id: client_session,
        };
        let dg = reply.encode(3, &Address::Domain("example.com".into()), 443, b"hey");
        let nonce_len = kind.nonce_len();
        let (nonce, ct) = dg.split_at(nonce_len);
        let cipher = v2::udp::UdpCipher::new(kind, &psk, server_session);
        let mut plain = ct.to_vec();
        assert!(cipher.decrypt_packet(nonce, &mut plain));
        plain.truncate(ct.len() - TAG_LEN);
        // Server→client layout: session + packet + type(1) +
        // timestamp + client_session + padlen + address + payload.
        assert_eq!(
            u64::from_be_bytes(plain[0..8].try_into().unwrap()),
            server_session
        );
        assert_eq!(u64::from_be_bytes(plain[8..16].try_into().unwrap()), 3);
        assert_eq!(plain[16], 1);
        assert_eq!(
            u64::from_be_bytes(plain[25..33].try_into().unwrap()),
            client_session
        );
        assert_eq!(u16::from_be_bytes(plain[33..35].try_into().unwrap()), 0);
        let (addr, port, n) = parse_ss_address(&plain[35..]).unwrap();
        assert_eq!(addr, Address::Domain("example.com".into()));
        assert_eq!(port, 443);
        assert_eq!(&plain[35 + n..], b"hey");
    }

    #[test]
    fn parse_2022_udp_payload_rejects_bad() {
        // Valid base payload.
        let mut plain = Vec::new();
        plain.extend_from_slice(&1u64.to_be_bytes());
        plain.extend_from_slice(&2u64.to_be_bytes());
        plain.push(0u8);
        plain.extend_from_slice(&now_unix().to_be_bytes());
        plain.extend_from_slice(&0u16.to_be_bytes());
        encode_ss_address(
            &Address::Ipv4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            80,
            &mut plain,
        );
        plain.extend_from_slice(b"x");
        assert!(parse_2022_udp_payload(&plain, 1, 0).is_ok());
        // Wrong session id.
        assert!(parse_2022_udp_payload(&plain, 99, 0).is_err());
        // Wrong socket type (server).
        let mut bad = plain.clone();
        bad[16] = 1;
        assert!(parse_2022_udp_payload(&bad, 1, 0).is_err());
        // Stale timestamp (2 hours ago).
        let mut bad = plain.clone();
        bad[17..25].copy_from_slice(&(now_unix() - 7200).to_be_bytes());
        assert!(parse_2022_udp_payload(&bad, 1, 0).is_err());
        // Truncated.
        assert!(parse_2022_udp_payload(&plain[..10], 1, 0).is_err());
    }
}
