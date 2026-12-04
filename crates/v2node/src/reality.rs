//! REALITY server — Phase 3c.
//!
//! REALITY (XTLS) is TLS 1.3 with the client authenticated *inside*
//! the ClientHello, so a server can tell a real client from a
//! censor's probe before the handshake completes — and fall back to
//! a decoy website (`dest`) for everyone else. The design follows
//! xray-core's `transport/internet/reality` and the `xtls/reality`
//! fork of Go's `crypto/tls`, re-implemented against stock rustls
//! 0.23 (no patched TLS stack needed — see the notes below).
//!
//! ## Protocol (verified against xray-core source)
//!
//! * The client puts its auth in the 32-byte ClientHello legacy
//!   Session ID. Plaintext (16 bytes): `[0..3]` Xray version,
//!   `[3]` reserved (0), `[4..8]` Unix timestamp (BE), `[8..16]`
//!   short ID (padded to 8 bytes). The wire value is those 16
//!   bytes sealed with AES-256-GCM (ciphertext 16 B + tag 16 B).
//! * Auth key: X25519 ECDH (server static private key × client's
//!   ephemeral public key from the KeyShare extension) →
//!   HKDF-SHA256(salt = `ClientHello.Random[0..20]`, info =
//!   `"REALITY"`) → 32 bytes.
//! * AES-256-GCM: key = auth key, nonce = `Random[20..32]`, AAD =
//!   the whole ClientHello handshake message (starting with the
//!   `0x01` type byte) **with the 32 session-id bytes zeroed** (the
//!   session id sits at handshake offset 39: 1 type + 3 length + 2
//!   version + 32 random + 1 length byte).
//! * KeyShare: prefer plain X25519 (group `0x001d`, 32 B). Current
//!   clients (Chrome fingerprint) also offer X25519MLKEM768
//!   (`0x11eb`, 1216 B = 32 B X25519 + 1184 B ML-KEM-768); the
//!   REALITY auth uses the plain X25519 part (the first 32 bytes
//!   of the hybrid share). A client that offers *only* the hybrid
//!   share still authenticates. A client that offers neither is
//!   not a REALITY client → fallback.
//! * Server certificate: a fresh ephemeral Ed25519 certificate per
//!   connection. Its **signature field is
//!   `HMAC-SHA512(auth_key, cert Ed25519 public key)`** (64 bytes),
//!   not a real signature — that is the whole point: the client
//!   verifies the server by recomputing that HMAC. The certificate
//!   is hand-rolled DER here (see `der_reality_cert`); rustls
//!   sends it as-is and signs `CertificateVerify` with the
//!   ephemeral Ed25519 private key. rustls does not verify the
//!   cert's self-signature on load, and `with_single_cert` only
//!   checks that the key matches the SPKI — so this works with
//!   stock rustls. (If a future rustls version ever tightens
//!   that, the fallback is rcgen + overwriting the last 64 DER
//!   bytes with the HMAC, as xray-lite does.)
//! * Client verification (xray-core `VerifyPeerCertificate`):
//!   **only** `HMAC-SHA512(authKey, cert[0] Ed25519 pubkey) ==
//!   cert[0].Signature` (+ optional ML-DSA-65 over
//!   `HMAC-SHA512(authKey, ClientHello.Raw || ServerHello.Raw)`
//!   from `cert Extension[0]`, if the client configured
//!   `mldsa65_verify`). **There is no ServerHello.Random check on
//!   the client** — so the ServerHello-random auth-tag injection
//!   (which needs a patched TLS stack; the `xtls/reality` library
//!   is a fork of Go's `crypto/tls`) is NOT required. REALITY is
//!   therefore fully implementable with stock rustls 0.23 —
//!   **including ML-DSA-65** (see `mldsa.rs`: the resolver predicts
//!   the ServerHello rustls will emit, signs the prediction, and a
//!   custom provider makes rustls emit exactly that prediction).
//!   That is documented, not silently faked.
//! * Fallback: on ANY verification failure, connect to `dest`
//!   (host:port, default port 443), replay ALL buffered bytes
//!   verbatim, and copy bidirectionally until close. `xver` 1/2
//!   prepends a PROXY protocol header (v1 text / v2 binary).
//!
//! ## What is NOT implemented (honest list)
//!
//! * ServerHello-random auth tag (not needed — see above).
//! * HelloRetryRequest with ML-DSA-65 (see `mldsa.rs`: the
//!   signature is bound to the first ClientHello, so a client that
//!   offered only X25519MLKEM768 fails the handshake instead of
//!   retrying — no real REALITY client does this).
//! * Timestamp window (`MaxTimeDiff`): xray's default is 0 (no
//!   check), and the panel does not expose the setting, so no
//!   timestamp check is done. A replayed ClientHello from the
//!   same second would still need the client's ephemeral key to
//!   complete the handshake, so this is not an auth bypass.
//! * `dest` dials happen *after* the ClientHello is parsed, not
//!   up-front as in the Go fork (which forwards ClientHello bytes
//!   while parsing). Behaviour is identical from the outside.

use crate::error::Error;
use crate::panel::TlsSettings;
use crate::transport::PrefixedStream;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::Engine;
use ed25519_dalek::SigningKey;
use pkcs8::EncodePrivateKey;
use ring::{hkdf, hmac};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::{server::TlsStream, TlsAcceptor};
use x25519_dalek::{PublicKey, StaticSecret};

/// How long to wait for the ClientHello / the TLS handshake.
const CLIENT_HELLO_TIMEOUT: Duration = Duration::from_secs(5);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// How long to wait for the fallback `dest` to connect.
const DEST_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// REALITY server configuration, built once from the panel node's
/// `tls_settings` (`RealityConfig::from_settings`).
pub struct RealityConfig {
    /// Server static X25519 private key (base64 in `tls_settings`).
    private_key: StaticSecret,
    /// Accepted short IDs (each 0–8 bytes, hex in the panel). Empty
    /// = accept any short ID (the AES-GCM authentication is the
    /// real check; the short ID only selects which client this is).
    short_ids: Vec<Vec<u8>>,
    /// SNI names the server answers to. Empty = accept any SNI.
    server_names: Vec<String>,
    /// Fallback destination, `"host:port"` (port defaults to 443).
    dest: String,
    /// PROXY protocol version for the fallback: 0 = none, 1 = v1,
    /// 2 = v2.
    xver: u64,
    /// Reject a ClientHello whose SNI is not in `server_names`.
    reject_unknown_sni: bool,
    /// Offer ALPN `h2` (only when the transport is gRPC).
    alpn_h2: bool,
    /// ML-DSA-65 signing key for the REALITY certificate extension.
    /// `None` = the panel did not configure `mldsa65_seed`; the
    /// cert then carries no ML-DSA extension (clients without
    /// `mldsa65_verify` ignore it anyway).
    mldsa_key: Option<Arc<crate::mldsa::Mldsa65Key>>,
}

impl RealityConfig {
    /// Build from the panel node's TLS settings. `alpn_h2` is true
    /// when the node's transport is gRPC (which needs HTTP/2).
    pub fn from_settings(s: &TlsSettings, alpn_h2: bool) -> Result<Self, Error> {
        // Private key: base64 (standard first, then URL-safe).
        let raw = decode_b64(&s.private_key)
            .ok_or_else(|| Error::Config("reality: private_key is not valid base64".into()))?;
        if raw.len() != 32 {
            return Err(Error::Config(format!(
                "reality: private_key must decode to 32 bytes, got {}",
                raw.len()
            )));
        }
        let mut key_bytes = [0u8; 32];
        key_bytes.copy_from_slice(&raw);
        // Short IDs: hex, 0–8 bytes each.
        let mut short_ids = Vec::new();
        for id in s.effective_short_ids() {
            if id.is_empty() {
                continue;
            }
            let bytes = hex_decode(&id)
                .ok_or_else(|| Error::Config(format!("reality: short_id {id:?} is not hex")))?;
            if bytes.len() > 8 {
                return Err(Error::Config(format!(
                    "reality: short_id {id:?} is longer than 8 bytes"
                )));
            }
            short_ids.push(bytes);
        }
        let dest = if !s.dest.is_empty() {
            s.dest.clone()
        } else if !s.server_name.is_empty() {
            format!("{}:443", s.server_name)
        } else {
            return Err(Error::Config("reality: no dest configured".into()));
        };
        let mut mldsa_key = None;
        if !s.mldsa65_seed.is_empty() {
            // A bad seed is a hard config error, like a bad X25519
            // key: silently ignoring it would make ML-DSA clients
            // fail the handshake with no explanation.
            mldsa_key = Some(Arc::new(crate::mldsa::Mldsa65Key::from_seed_base64(
                &s.mldsa65_seed,
            )?));
        }
        Ok(Self {
            private_key: StaticSecret::from(key_bytes),
            short_ids,
            server_names: s.effective_server_names(),
            dest,
            xver: s.xver,
            reject_unknown_sni: s.reject_unknown_sni(),
            alpn_h2,
            mldsa_key,
        })
    }
}

/// What happened to an accepted connection.
pub enum RealityAccept {
    /// REALITY-verified TLS stream; the buffered ClientHello bytes
    /// were replayed into rustls, so the handshake continues
    /// normally from here. Hand this to the transport + handler.
    Proxied(Box<TlsStream<PrefixedStream<TcpStream>>>),
    /// Not a REALITY client: the connection was relayed to `dest`
    /// (fallback) and is finished; there is nothing more to serve.
    Fallback,
}

/// Accept one TCP connection as a REALITY inbound: read + verify
/// the ClientHello, then either run the TLS handshake (REALITY
/// client) or relay to `dest` (anything else).
pub async fn accept(tcp: TcpStream, cfg: &Arc<RealityConfig>) -> Result<RealityAccept, Error> {
    let mut tcp = tcp;
    let (buf, handshake) = read_client_hello(&mut tcp).await;
    let Some(handshake) = handshake else {
        // Not a parseable ClientHello at all: fall back with
        // whatever was read (a browser, a probe, garbage).
        return fallback(tcp, buf, cfg).await;
    };
    let info = match parse_client_hello_fields(&handshake) {
        Ok(info) => info,
        Err(e) => {
            tracing::debug!(error = %e, "reality: ClientHello parse failed; falling back");
            return fallback(tcp, buf, cfg).await;
        }
    };
    let auth_key = match verify_client_hello(&info, cfg) {
        Ok(key) => key,
        Err(e) => {
            tracing::debug!(error = %e, "reality: authentication failed; falling back");
            return fallback(tcp, buf, cfg).await;
        }
    };
    // Verified: build the ephemeral Ed25519 cert for this
    // connection and run the TLS handshake, replaying the buffered
    // ClientHello into rustls. With an ML-DSA key configured, the
    // per-connection resolver in `mldsa.rs` signs the predicted
    // ServerHello; otherwise the stock single-cert path is used.
    let sni = info.sni.clone().unwrap_or_else(|| "localhost".to_string());
    let server_config = match &cfg.mldsa_key {
        Some(key) => {
            match crate::mldsa::build_mldsa_server_config(&auth_key, &info, &sni, key, cfg.alpn_h2)
            {
                Ok((config, _resolver)) => config,
                Err(e) => {
                    tracing::debug!(error = %e, "reality: ML-DSA server config failed; falling back");
                    return fallback(tcp, buf, cfg).await;
                }
            }
        }
        None => match server_config_for(&auth_key, &sni, cfg.alpn_h2) {
            Ok(c) => c,
            Err(e) => {
                tracing::debug!(error = %e, "reality: ephemeral cert failed; falling back");
                return fallback(tcp, buf, cfg).await;
            }
        },
    };
    let acceptor = TlsAcceptor::from(server_config);
    let prefixed = PrefixedStream::new(buf, tcp);
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(prefixed)).await {
        Ok(Ok(tls)) => Ok(RealityAccept::Proxied(Box::new(tls))),
        Ok(Err(e)) => Err(Error::Proxy(format!("reality: TLS handshake failed: {e}"))),
        Err(_) => Err(Error::Proxy("reality: TLS handshake timed out".into())),
    }
}

/// Read until a complete ClientHello handshake message is buffered
/// (or the connection gives up). Returns all bytes read so far and
/// the handshake message, if one was found. The bytes are returned
/// in both cases so the fallback path can replay them verbatim.
async fn read_client_hello(tcp: &mut TcpStream) -> (Vec<u8>, Option<Vec<u8>>) {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let deadline = tokio::time::Instant::now() + CLIENT_HELLO_TIMEOUT;
    loop {
        match tokio::time::timeout_at(deadline, tcp.read(&mut tmp)).await {
            Ok(Ok(0)) => return (buf, None), // EOF
            Ok(Ok(n)) => {
                buf.extend_from_slice(&tmp[..n]);
                match extract_handshake(&buf) {
                    Ok(Some((msg, _consumed))) => return (buf, Some(msg)),
                    Ok(None) => {
                        if buf.len() > 65536 {
                            return (buf, None);
                        }
                    }
                    Err(_) => return (buf, None), // malformed — fall back
                }
            }
            Ok(Err(_)) => return (buf, None),
            Err(_) => return (buf, None), // timeout
        }
    }
}

/// Extract the first handshake message from a sequence of TLS
/// records. Returns `Ok(None)` when more bytes are needed, `Err`
/// on malformed input. The second element is the number of record
/// bytes consumed (the handshake may span several records).
fn extract_handshake(buf: &[u8]) -> Result<Option<(Vec<u8>, usize)>, Error> {
    let mut pos = 0usize;
    let mut payload: Vec<u8> = Vec::new();
    let mut hs_len: Option<usize> = None;
    loop {
        if buf.len() < pos + 5 {
            return Ok(None); // need a record header
        }
        if buf[pos] != 0x16 {
            return Err(Error::Proxy(
                "reality: expected a TLS handshake record".into(),
            ));
        }
        let rec_len = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
        if buf.len() < pos + 5 + rec_len {
            return Ok(None); // need the rest of this record
        }
        let rec = &buf[pos + 5..pos + 5 + rec_len];
        pos += 5 + rec_len;
        if hs_len.is_none() {
            if rec.len() < 4 || rec[0] != 0x01 {
                return Err(Error::Proxy(
                    "reality: first handshake message is not a ClientHello".into(),
                ));
            }
            hs_len = Some(u24(&rec[1..4]));
        }
        payload.extend_from_slice(rec);
        let need = 4 + hs_len.unwrap();
        if payload.len() >= need {
            payload.truncate(need);
            return Ok(Some((payload, pos)));
        }
    }
}

/// A parsed ClientHello: everything REALITY authentication needs.
#[derive(Debug)]
pub struct ClientHelloInfo {
    /// `ClientHello.Random` (32 bytes).
    pub random: [u8; 32],
    /// The (sealed) 32-byte legacy session id.
    pub session_id: [u8; 32],
    /// SNI from extension 0x0000, if present.
    pub sni: Option<String>,
    /// Client's ephemeral X25519 public key (from KeyShare).
    pub ephemeral_pubkey: [u8; 32],
    /// Full handshake message (type + length + body), for the AAD.
    pub handshake_msg: Vec<u8>,
}

/// Parse the fields of a ClientHello handshake message.
///
/// Layout (handshake message offsets): `[0]` type `0x01`,
/// `[1..4]` length, `[4..6]` legacy version, `[6..38]` random,
/// `[38]` session-id length (must be 32), `[39..71]` session id,
/// then cipher suites, compression, extensions. Requires TLS 1.3
/// in `supported_versions` and an X25519 (or X25519MLKEM768)
/// key share.
pub fn parse_client_hello_fields(msg: &[u8]) -> Result<ClientHelloInfo, Error> {
    if msg.len() < 39 + 32 {
        return Err(Error::Proxy("reality: ClientHello too short".into()));
    }
    if msg[0] != 0x01 {
        return Err(Error::Proxy(
            "reality: handshake message is not a ClientHello".into(),
        ));
    }
    let body_len = u24(&msg[1..4]);
    if msg.len() < 4 + body_len {
        return Err(Error::Proxy("reality: truncated ClientHello".into()));
    }
    let mut random = [0u8; 32];
    random.copy_from_slice(&msg[6..38]);
    let sid_len = msg[38] as usize;
    if sid_len != 32 {
        return Err(Error::Proxy(format!(
            "reality: session id must be 32 bytes, got {sid_len}"
        )));
    }
    let mut session_id = [0u8; 32];
    session_id.copy_from_slice(&msg[39..71]);
    let mut pos = 71;
    // Cipher suites: u16 length + data.
    let cs_len = read_u16(msg, &mut pos)? as usize;
    pos = pos
        .checked_add(cs_len)
        .filter(|&p| p <= msg.len())
        .ok_or_else(|| Error::Proxy("reality: truncated cipher suites".into()))?;
    // Compression methods: u8 length + data.
    if pos >= msg.len() {
        return Err(Error::Proxy(
            "reality: truncated compression methods".into(),
        ));
    }
    let comp_len = msg[pos] as usize;
    pos = pos
        .checked_add(1 + comp_len)
        .filter(|&p| p <= msg.len())
        .ok_or_else(|| Error::Proxy("reality: truncated compression methods".into()))?;
    // Extensions: u16 length + data.
    let ext_total = read_u16(msg, &mut pos)? as usize;
    let ext_end = pos
        .checked_add(ext_total)
        .filter(|&e| e <= msg.len())
        .ok_or_else(|| Error::Proxy("reality: truncated extensions".into()))?;
    let mut sni = None;
    let mut ephemeral: Option<[u8; 32]> = None;
    let mut has_tls13 = false;
    while pos + 4 <= ext_end {
        let etype = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        let elen = u16::from_be_bytes([msg[pos + 2], msg[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > ext_end {
            return Err(Error::Proxy("reality: truncated extension".into()));
        }
        let data = &msg[pos..pos + elen];
        match etype {
            0x0000 => sni = parse_sni(data),
            0x002b => {
                // supported_versions: u8 list length, then u16 versions.
                if !data.is_empty() {
                    let list_len = data[0] as usize;
                    let mut p = 1;
                    while p + 2 <= data.len() && p < 1 + list_len {
                        if u16::from_be_bytes([data[p], data[p + 1]]) == 0x0304 {
                            has_tls13 = true;
                        }
                        p += 2;
                    }
                }
            }
            0x0033 => {
                // key_share: u16 list length, then entries
                // (u16 group, u16 length, key bytes).
                if data.len() < 2 {
                    return Err(Error::Proxy("reality: truncated key_share".into()));
                }
                let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
                let mut p = 2;
                let end = (2 + list_len).min(data.len());
                while p + 4 <= end {
                    let group = u16::from_be_bytes([data[p], data[p + 1]]);
                    let klen = u16::from_be_bytes([data[p + 2], data[p + 3]]) as usize;
                    p += 4;
                    if p + klen > end {
                        return Err(Error::Proxy("reality: truncated key share entry".into()));
                    }
                    let key = &data[p..p + klen];
                    if ephemeral.is_none() {
                        if group == 0x001d && klen == 32 {
                            let mut k = [0u8; 32];
                            k.copy_from_slice(key);
                            ephemeral = Some(k);
                        } else if group == 0x11eb && klen >= 32 {
                            // X25519MLKEM768: the first 32 bytes are
                            // the X25519 ephemeral key.
                            let mut k = [0u8; 32];
                            k.copy_from_slice(&key[..32]);
                            ephemeral = Some(k);
                        }
                    }
                    p += klen;
                }
            }
            _ => {}
        }
        pos += elen;
    }
    if !has_tls13 {
        return Err(Error::Proxy("reality: client did not offer TLS 1.3".into()));
    }
    let Some(ephemeral_pubkey) = ephemeral else {
        return Err(Error::Proxy(
            "reality: no X25519 key share in ClientHello".into(),
        ));
    };
    Ok(ClientHelloInfo {
        random,
        session_id,
        sni,
        ephemeral_pubkey,
        handshake_msg: msg.to_vec(),
    })
}

/// Parse the SNI extension (0x0000): server_name_list (u16 len)
/// of entries (u8 type, u16 len, name). Returns the first
/// host_name (type 0), if any.
fn parse_sni(data: &[u8]) -> Option<String> {
    if data.len() < 2 {
        return None;
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    let mut p = 2;
    let end = (2 + list_len).min(data.len());
    while p + 3 <= end {
        let ntype = data[p];
        let nlen = u16::from_be_bytes([data[p + 1], data[p + 2]]) as usize;
        p += 3;
        if p + nlen > end {
            return None;
        }
        if ntype == 0 {
            return Some(String::from_utf8_lossy(&data[p..p + nlen]).into_owned());
        }
        p += nlen;
    }
    None
}

/// Verify a parsed ClientHello against the server config and
/// derive the auth key. Fails (→ fallback) on: SNI not in
/// `server_names` (when configured), AES-GCM authentication
/// failure on the session id, or a short-id mismatch.
pub fn verify_client_hello(info: &ClientHelloInfo, cfg: &RealityConfig) -> Result<[u8; 32], Error> {
    if !cfg.server_names.is_empty() {
        match &info.sni {
            Some(sni) if cfg.server_names.iter().any(|n| n.eq_ignore_ascii_case(sni)) => {}
            Some(sni) => {
                return Err(Error::Proxy(format!("reality: unknown SNI {sni}")));
            }
            None => {
                return Err(Error::Proxy("reality: missing SNI".into()));
            }
        }
    } else if cfg.reject_unknown_sni && info.sni.is_none() {
        return Err(Error::Proxy("reality: missing SNI".into()));
    }
    // X25519 ECDH → HKDF-SHA256(salt = Random[0..20], info =
    // "REALITY") → 32-byte auth key. (ring, the same audited
    // library rustls uses; hkdf 0.13 cannot be used here — it
    // needs digest 0.11 while the rest of the crate uses sha2
    // 0.10 / digest 0.10, and the two do not mix.)
    let shared = cfg
        .private_key
        .diffie_hellman(&PublicKey::from(info.ephemeral_pubkey));
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &info.random[..20]);
    let prk = salt.extract(shared.as_bytes());
    let mut auth_key = [0u8; 32];
    let info_bytes: &[&[u8]] = &[b"REALITY"];
    prk.expand(info_bytes, hkdf::HKDF_SHA256)
        .map_err(|_| Error::Proxy("reality: hkdf expand failed".into()))?
        .fill(&mut auth_key)
        .map_err(|_| Error::Proxy("reality: hkdf expand failed".into()))?;
    // AES-256-GCM open the session id: nonce = Random[20..32],
    // AAD = handshake message with the session-id bytes zeroed.
    let cipher = Aes256Gcm::new_from_slice(&auth_key)
        .map_err(|_| Error::Proxy("reality: invalid auth key length".into()))?;
    let nonce = Nonce::from_slice(&info.random[20..32]);
    let mut aad = info.handshake_msg.clone();
    aad[39..71].fill(0);
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &info.session_id,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Proxy("reality: session id authentication failed".into()))?;
    if plaintext.len() != 16 {
        return Err(Error::Proxy(
            "reality: session id decrypted to wrong length".into(),
        ));
    }
    // Short ID: plaintext[8..16] is the primary location; [4..12]
    // is checked as a fallback (xray-lite compatibility — some
    // clients place it there). A configured short ID shorter than
    // 8 bytes matches as a prefix (the client pads with zeros).
    if !cfg.short_ids.is_empty() {
        let primary = &plaintext[8..16];
        let fallback = &plaintext[4..12];
        let ok = cfg.short_ids.iter().any(|id| {
            let n = id.len();
            (n <= 8 && primary[..n] == id[..]) || (n <= 8 && fallback[..n] == id[..])
        });
        if !ok {
            return Err(Error::Proxy("reality: short id mismatch".into()));
        }
    }
    Ok(auth_key)
}

/// Fallback: connect to `dest`, optionally prepend a PROXY
/// protocol header, replay the buffered bytes verbatim, then copy
/// bidirectionally until close.
async fn fallback(
    tcp: TcpStream,
    buf: Vec<u8>,
    cfg: &Arc<RealityConfig>,
) -> Result<RealityAccept, Error> {
    if buf.is_empty() {
        // Nothing was ever sent — a scanner or a dead connection,
        // not a client worth forwarding to the decoy.
        return Err(Error::Proxy("reality: no bytes to fall back with".into()));
    }
    let peer = tcp.peer_addr().ok();
    let local = tcp.local_addr().ok();
    let dest_addr = resolve_dest(&cfg.dest).await?;
    let mut dest = tokio::time::timeout(DEST_CONNECT_TIMEOUT, TcpStream::connect(dest_addr))
        .await
        .map_err(|_| Error::Proxy("reality: dest connect timed out".into()))?
        .map_err(|e| Error::Proxy(format!("reality: cannot connect to dest {}: {e}", cfg.dest)))?;
    if cfg.xver == 1 {
        if let Some(header) = crate::fallback::proxy_protocol_v1(peer, local) {
            dest.write_all(&header).await?;
        }
    } else if cfg.xver == 2 {
        if let Some(header) = crate::fallback::proxy_protocol_v2(peer, local) {
            dest.write_all(&header).await?;
        }
    }
    let mut client = PrefixedStream::new(buf, tcp);
    let _ = tokio::io::copy_bidirectional(&mut client, &mut dest).await;
    Ok(RealityAccept::Fallback)
}

/// Resolve `dest` ("host:port", port defaults to 443) to a socket
/// address (first DNS result).
async fn resolve_dest(dest: &str) -> Result<SocketAddr, Error> {
    let host_port = if dest.contains(':') {
        dest.to_string()
    } else {
        format!("{dest}:443")
    };
    let mut addrs = tokio::net::lookup_host(host_port.as_str())
        .await
        .map_err(|e| Error::Proxy(format!("reality: cannot resolve dest {dest}: {e}")))?;
    addrs
        .next()
        .ok_or_else(|| Error::Proxy(format!("reality: dest {dest} has no address")))
}

// ---------------------------------------------------------------------------
// Ephemeral Ed25519 certificate (hand-rolled DER)
// ---------------------------------------------------------------------------

/// Build the per-connection rustls server config: a fresh ephemeral
/// Ed25519 certificate whose signature field is
/// `HMAC-SHA512(auth_key, pubkey)`, as the REALITY client expects.
fn server_config_for(
    auth_key: &[u8; 32],
    sni: &str,
    alpn_h2: bool,
) -> Result<Arc<ServerConfig>, Error> {
    let (der, key) = build_reality_cert(auth_key, sni)?;
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(der)], key)
        .map_err(|e| Error::Config(format!("reality: invalid ephemeral certificate: {e}")))?;
    if alpn_h2 {
        config.alpn_protocols = vec![b"h2".to_vec()];
    }
    Ok(Arc::new(config))
}

/// Generate a fresh Ed25519 keypair, compute the REALITY signature
/// (`HMAC-SHA512(auth_key, pubkey)`), and return the DER certificate
/// + PKCS#8 private key for rustls.
fn build_reality_cert(
    auth_key: &[u8; 32],
    sni: &str,
) -> Result<(Vec<u8>, PrivateKeyDer<'static>), Error> {
    let signing_key = SigningKey::from_bytes(&rand::random::<[u8; 32]>());
    let pubkey = signing_key.verifying_key().to_bytes();
    let key = hmac::Key::new(hmac::HMAC_SHA512, auth_key);
    let signature = hmac::sign(&key, &pubkey);
    let der = der_reality_cert(&pubkey, signature.as_ref(), sni, None);
    let pkcs8 = signing_key
        .to_pkcs8_der()
        .map_err(|e| Error::Proxy(format!("reality: pkcs8 encode failed: {e}")))?;
    Ok((
        der,
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.as_bytes().to_vec())),
    ))
}

/// Minimal DER X.509 (v3, Ed25519): version, serial 1, signature
/// alg Ed25519, issuer/subject CN = SNI, fixed validity (the cert
/// is ephemeral — generated fresh per connection — so the dates
/// are decorative; rustls does not check them on load and the
/// REALITY client does not check them either), SPKI, and
/// basicConstraints (CA:false, critical) + subjectAltName
/// (DNS:SNI). The outer signature value is the REALITY HMAC.
/// When `mldsa_sig` is present, the 3309-byte ML-DSA-65 signature
/// is added as the **first** extension (OID `0.0`, the placeholder
/// xray uses — the client reads `Extensions[0].Value` regardless
/// of OID), as the value of an OCTET STRING.
pub(crate) fn der_reality_cert(
    pubkey: &[u8; 32],
    signature: &[u8],
    sni: &str,
    mldsa_sig: Option<&[u8]>,
) -> Vec<u8> {
    const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70]; // 1.3.101.112
    const OID_CN: &[u8] = &[0x55, 0x04, 0x03]; // 2.5.4.3
    const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13]; // 2.5.29.19
    const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11]; // 2.5.29.17
    const OID_MLDSA65: &[u8] = &[0x00]; // 0.0 (xray placeholder)

    let sig_alg = der_seq(&der_oid(OID_ED25519));
    // Name: RDNSequence { SET { SEQUENCE { OID CN, UTF8String } } }.
    // (The AttributeTypeAndValue MUST be a SEQUENCE — omitting it
    // makes the cert unparseable, which rustls reports as BadEncoding.)
    let mut atv = Vec::new();
    atv.extend_from_slice(&der_oid(OID_CN));
    atv.extend_from_slice(&der_tlv(0x0c, sni.as_bytes()));
    let name = der_seq(&der_tlv(0x31, &der_seq(&atv)));
    // Validity: SEQUENCE { UTCTime, UTCTime } (fixed; the cert
    // lives one connection). The SEQUENCE wrapper is required —
    // without it webpki rejects the cert as BadEncoding.
    let mut validity_inner = Vec::new();
    validity_inner.extend_from_slice(&der_tlv(0x17, b"240101000000Z"));
    validity_inner.extend_from_slice(&der_tlv(0x17, b"491231235959Z"));
    let validity = der_seq(&validity_inner);
    // SPKI: SEQUENCE { SEQUENCE { OID Ed25519 }, BIT STRING 00||key }
    let mut spki_inner = Vec::new();
    spki_inner.extend_from_slice(&der_seq(&der_oid(OID_ED25519)));
    let mut bit_string = vec![0u8];
    bit_string.extend_from_slice(pubkey);
    spki_inner.extend_from_slice(&der_tlv(0x03, &bit_string));
    let spki = der_seq(&spki_inner);
    // Extensions [3] EXPLICIT: basicConstraints + subjectAltName.
    let mut bc = Vec::new();
    bc.extend_from_slice(&der_oid(OID_BASIC_CONSTRAINTS));
    bc.extend_from_slice(&der_tlv(0x01, &[0xff])); // critical TRUE
    bc.extend_from_slice(&der_tlv(0x04, &der_seq(&[]))); // empty SEQUENCE
    let mut san = Vec::new();
    san.extend_from_slice(&der_oid(OID_SAN));
    san.extend_from_slice(&der_tlv(0x04, &der_seq(&der_tlv(0x82, sni.as_bytes()))));
    let mut exts = Vec::new();
    // The ML-DSA signature MUST be the first extension: the xray
    // client reads `Extensions[0].Value`.
    if let Some(sig) = mldsa_sig {
        let mut mldsa = Vec::new();
        mldsa.extend_from_slice(&der_oid(OID_MLDSA65));
        mldsa.extend_from_slice(&der_tlv(0x04, sig));
        exts.extend_from_slice(&der_seq(&mldsa));
    }
    exts.extend_from_slice(&der_seq(&bc));
    exts.extend_from_slice(&der_seq(&san));
    let extensions = der_tlv(0xa3, &der_seq(&exts));
    // TBSCertificate.
    let mut tbs = Vec::new();
    tbs.extend_from_slice(&der_tlv(0xa0, &der_tlv(0x02, &[2]))); // [0] v3
    tbs.extend_from_slice(&der_tlv(0x02, &[1])); // serial 1
    tbs.extend_from_slice(&sig_alg);
    tbs.extend_from_slice(&name); // issuer
    tbs.extend_from_slice(&validity);
    tbs.extend_from_slice(&name); // subject
    tbs.extend_from_slice(&spki);
    tbs.extend_from_slice(&extensions);
    // Certificate: SEQUENCE { tbs, sigAlg, BIT STRING 00||signature }
    let mut cert = Vec::new();
    cert.extend_from_slice(&der_seq(&tbs));
    cert.extend_from_slice(&sig_alg);
    let mut sig_bits = vec![0u8];
    sig_bits.extend_from_slice(signature);
    cert.extend_from_slice(&der_tlv(0x03, &sig_bits));
    der_seq(&cert)
}

fn der_len(len: usize) -> Vec<u8> {
    if len < 128 {
        vec![len as u8]
    } else if len < 256 {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn der_seq(content: &[u8]) -> Vec<u8> {
    der_tlv(0x30, content)
}

fn der_oid(oid: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid)
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn u24(b: &[u8]) -> usize {
    ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | (b[2] as usize)
}

fn read_u16(msg: &[u8], pos: &mut usize) -> Result<u16, Error> {
    if *pos + 2 > msg.len() {
        return Err(Error::Proxy("reality: truncated u16".into()));
    }
    let v = u16::from_be_bytes([msg[*pos], msg[*pos + 1]]);
    *pos += 2;
    Ok(v)
}

/// Base64 decode: standard encoding first, URL-safe (no pad) as a
/// fallback (the panel has shipped both over the years).
fn decode_b64(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s))
        .ok()
}

/// Hex decode (lower/upper case). Returns `None` on odd length or a
/// non-hex digit.
fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    for pair in bytes.as_chunks::<2>().0 {
        out.push((nib(pair[0])? << 4) | nib(pair[1])?);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panel::TlsSettings;

    fn test_config(short_id_hex: &str, sni: &str) -> Arc<RealityConfig> {
        // Fixed server static key (32 bytes of 0x11) for tests.
        let private_key = base64::engine::general_purpose::STANDARD.encode([0x11u8; 32]);
        let settings = TlsSettings {
            server_name: sni.to_string(),
            server_names: if sni.is_empty() {
                Vec::new()
            } else {
                vec![sni.to_string()]
            },
            dest: "127.0.0.1:1".to_string(), // unused by these tests
            server_port: String::new(),
            short_id: short_id_hex.to_string(),
            short_ids: Vec::new(),
            private_key,
            mldsa65_seed: String::new(),
            xver: 0,
            cert_mode: String::new(),
            cert_file: String::new(),
            key_file: String::new(),
            tls_cert: String::new(),
            tls_key: String::new(),
            provider: String::new(),
            dns_env: String::new(),
            reject_unknown_sni: String::new(),
        };
        Arc::new(RealityConfig::from_settings(&settings, false).unwrap())
    }

    /// Build a REALITY ClientHello the way a client would: ECDH
    /// with the server's static public key, HKDF, AES-256-GCM seal
    /// of the 16-byte session-id plaintext. Returns the record
    /// bytes and the expected auth key.
    fn build_test_client_hello(
        server_pub: &PublicKey,
        ephemeral: &StaticSecret,
        short_id: &[u8],
        sni: &str,
    ) -> (Vec<u8>, [u8; 32]) {
        let ephemeral_pub = PublicKey::from(ephemeral);
        let shared = ephemeral.diffie_hellman(server_pub);
        let mut random = [0u8; 32];
        random[..20].copy_from_slice(b"0123456789abcdefghij");
        random[20..32].copy_from_slice(b"0123456789ab");
        let hk = hkdf::Salt::new(hkdf::HKDF_SHA256, &random[..20]);
        let prk = hk.extract(shared.as_bytes());
        let mut auth_key = [0u8; 32];
        let info_bytes: &[&[u8]] = &[b"REALITY"];
        prk.expand(info_bytes, hkdf::HKDF_SHA256)
            .unwrap()
            .fill(&mut auth_key)
            .unwrap();

        // Session-id plaintext: version [1,8,4], timestamp, short id.
        let mut plain = [0u8; 16];
        plain[0..3].copy_from_slice(&[1, 8, 4]);
        plain[4..8].copy_from_slice(&1770000000u32.to_be_bytes());
        plain[8..8 + short_id.len()].copy_from_slice(short_id);

        // Handshake body with the session id zeroed (that is the AAD).
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // legacy version
        body.extend_from_slice(&random);
        body.push(32u8); // session-id length
        body.extend_from_slice(&[0u8; 32]); // zeroed session id
        let suites: [u8; 6] = [0x13, 0x01, 0x13, 0x02, 0x13, 0x03];
        body.extend_from_slice(&(suites.len() as u16).to_be_bytes());
        body.extend_from_slice(&suites);
        body.push(1u8);
        body.push(0u8); // compression: null
        let mut exts = Vec::new();
        if !sni.is_empty() {
            let mut list = Vec::new();
            list.push(0u8);
            list.extend_from_slice(&(sni.len() as u16).to_be_bytes());
            list.extend_from_slice(sni.as_bytes());
            let mut sni_ext = Vec::new();
            sni_ext.extend_from_slice(&(list.len() as u16).to_be_bytes());
            sni_ext.extend_from_slice(&list);
            exts.extend_from_slice(&0x0000u16.to_be_bytes());
            exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
            exts.extend_from_slice(&sni_ext);
        }
        let mut sv = Vec::new();
        sv.push(2u8);
        sv.extend_from_slice(&0x0304u16.to_be_bytes());
        exts.extend_from_slice(&0x002bu16.to_be_bytes());
        exts.extend_from_slice(&(sv.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sv);
        let mut ks_list = Vec::new();
        ks_list.extend_from_slice(&0x001du16.to_be_bytes());
        ks_list.extend_from_slice(&32u16.to_be_bytes());
        ks_list.extend_from_slice(ephemeral_pub.as_bytes());
        let mut ks = Vec::new();
        ks.extend_from_slice(&(ks_list.len() as u16).to_be_bytes());
        ks.extend_from_slice(&ks_list);
        exts.extend_from_slice(&0x0033u16.to_be_bytes());
        exts.extend_from_slice(&(ks.len() as u16).to_be_bytes());
        exts.extend_from_slice(&ks);
        // signature_algorithms (0x000d): rustls requires it for
        // TLS 1.3, and real (uTLS) clients always send it.
        let mut sa = Vec::new();
        let schemes: [u16; 3] = [0x0807, 0x0804, 0x0403]; // ed25519, rsa_pss_rsae_sha256, ecdsa_secp256r1_sha256
        sa.extend_from_slice(&6u16.to_be_bytes());
        for s in schemes {
            sa.extend_from_slice(&s.to_be_bytes());
        }
        exts.extend_from_slice(&0x000du16.to_be_bytes());
        exts.extend_from_slice(&(sa.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sa);
        // supported_groups (0x000a): X25519 + X25519MLKEM768, as
        // a Chrome-fingerprint client offers them. rustls picks
        // X25519 (its ring provider has no hybrid group).
        let mut sg = Vec::new();
        let groups: [u16; 2] = [0x001d, 0x11eb];
        sg.extend_from_slice(&4u16.to_be_bytes());
        for g in groups {
            sg.extend_from_slice(&g.to_be_bytes());
        }
        exts.extend_from_slice(&0x000au16.to_be_bytes());
        exts.extend_from_slice(&(sg.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sg);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01);
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);
        // Seal the session id with AAD = hs (session id still zeroed).
        let cipher = Aes256Gcm::new_from_slice(&auth_key).expect("auth key is 32 bytes");
        let nonce = Nonce::from_slice(&random[20..32]);
        let sealed = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: &plain,
                    aad: &hs,
                },
            )
            .unwrap();
        assert_eq!(sealed.len(), 32);
        hs[39..71].copy_from_slice(&sealed);

        let mut record = Vec::new();
        record.push(0x16);
        record.extend_from_slice(&[0x03, 0x01]);
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        (record, auth_key)
    }

    #[test]
    fn client_hello_parse_and_verify_round_trip() {
        let cfg = test_config("aabbccdd11223344", "example.com");
        let server_secret = StaticSecret::from([0x11u8; 32]);
        let server_pub = PublicKey::from(&server_secret);
        let ephemeral = StaticSecret::from([0x42u8; 32]);
        let short_id = [0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44];
        let (record, expected_key) =
            build_test_client_hello(&server_pub, &ephemeral, &short_id, "example.com");
        let (msg, _) = extract_handshake(&record).unwrap().unwrap();
        let info = parse_client_hello_fields(&msg).unwrap();
        assert_eq!(info.sni.as_deref(), Some("example.com"));
        assert_eq!(
            info.ephemeral_pubkey,
            *PublicKey::from(&ephemeral).as_bytes()
        );
        let auth_key = verify_client_hello(&info, &cfg).unwrap();
        assert_eq!(auth_key, expected_key);
    }

    #[test]
    fn client_hello_wrong_short_id_rejected() {
        let cfg = test_config("aabbccdd11223344", "example.com");
        let server_secret = StaticSecret::from([0x11u8; 32]);
        let server_pub = PublicKey::from(&server_secret);
        let ephemeral = StaticSecret::from([0x42u8; 32]);
        // Client uses a different short id than the server expects.
        let short_id = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x00, 0x00, 0x00];
        let (record, _) =
            build_test_client_hello(&server_pub, &ephemeral, &short_id, "example.com");
        let (msg, _) = extract_handshake(&record).unwrap().unwrap();
        let info = parse_client_hello_fields(&msg).unwrap();
        assert!(verify_client_hello(&info, &cfg).is_err());
    }

    #[test]
    fn client_hello_tampered_session_id_rejected() {
        let cfg = test_config("aabbccdd11223344", "example.com");
        let server_secret = StaticSecret::from([0x11u8; 32]);
        let server_pub = PublicKey::from(&server_secret);
        let ephemeral = StaticSecret::from([0x42u8; 32]);
        let short_id = [0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44];
        let (mut record, _) =
            build_test_client_hello(&server_pub, &ephemeral, &short_id, "example.com");
        // Flip a byte inside the sealed session id (record header 5
        // + handshake header 4 + 39 = offset 48).
        record[48] ^= 0xff;
        let (msg, _) = extract_handshake(&record).unwrap().unwrap();
        let info = parse_client_hello_fields(&msg).unwrap();
        assert!(verify_client_hello(&info, &cfg).is_err());
    }

    #[test]
    fn client_hello_wrong_sni_rejected() {
        let cfg = test_config("aabbccdd11223344", "example.com");
        let server_secret = StaticSecret::from([0x11u8; 32]);
        let server_pub = PublicKey::from(&server_secret);
        let ephemeral = StaticSecret::from([0x42u8; 32]);
        let short_id = [0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44];
        let (record, _) = build_test_client_hello(&server_pub, &ephemeral, &short_id, "other.com");
        let (msg, _) = extract_handshake(&record).unwrap().unwrap();
        let info = parse_client_hello_fields(&msg).unwrap();
        assert!(verify_client_hello(&info, &cfg).is_err());
    }

    #[test]
    fn client_hello_no_tls13_rejected() {
        let server_secret = StaticSecret::from([0x11u8; 32]);
        let server_pub = PublicKey::from(&server_secret);
        let ephemeral = StaticSecret::from([0x42u8; 32]);
        let (record, _) = build_test_client_hello(&server_pub, &ephemeral, &[], "example.com");
        // The builder always offers TLS 1.3; downgrade the
        // supported_versions extension (type 0x002b, length 3, list
        // length 2, version 0x0304) to 0x0303.
        let mut record = record;
        let pattern: [u8; 7] = [0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04];
        let pos = record
            .windows(7)
            .position(|w| w == pattern)
            .expect("supported_versions present");
        record[pos + 6] = 0x03;
        let (msg, _) = extract_handshake(&record).unwrap().unwrap();
        assert!(parse_client_hello_fields(&msg).is_err());
    }

    #[test]
    fn reality_cert_loads_in_rustls() {
        // The riskiest part of the hand-rolled DER: rustls must
        // accept the cert + key pair in `with_single_cert`.
        let auth_key = [0x5au8; 32];
        let config = server_config_for(&auth_key, "example.com", false).unwrap();
        assert!(config.alpn_protocols.is_empty());
        let config_h2 = server_config_for(&auth_key, "example.com", true).unwrap();
        assert_eq!(config_h2.alpn_protocols, vec![b"h2".to_vec()]);
    }

    #[test]
    fn config_rejects_bad_private_key_and_short_id() {
        let mut settings = TlsSettings {
            server_name: "example.com".to_string(),
            server_names: Vec::new(),
            dest: "example.com:443".to_string(),
            server_port: String::new(),
            short_id: String::new(),
            short_ids: Vec::new(),
            private_key: "!!!not-base64!!!".to_string(),
            mldsa65_seed: String::new(),
            xver: 0,
            cert_mode: String::new(),
            cert_file: String::new(),
            key_file: String::new(),
            tls_cert: String::new(),
            tls_key: String::new(),
            provider: String::new(),
            dns_env: String::new(),
            reject_unknown_sni: String::new(),
        };
        assert!(RealityConfig::from_settings(&settings, false).is_err());
        settings.private_key = base64::engine::general_purpose::STANDARD.encode([0u8; 16]);
        assert!(RealityConfig::from_settings(&settings, false).is_err()); // 16 bytes, not 32
        settings.private_key = base64::engine::general_purpose::STANDARD.encode([0u8; 32]);
        settings.short_id = "aabbccddeeff00112233".to_string(); // 9 bytes
        assert!(RealityConfig::from_settings(&settings, false).is_err());
        settings.short_id = "zz".to_string(); // not hex
        assert!(RealityConfig::from_settings(&settings, false).is_err());
        settings.short_id = String::new();
        assert!(RealityConfig::from_settings(&settings, false).is_ok());
    }

    /// A non-REALITY client (plain HTTP request) is relayed to the
    /// fallback dest verbatim, and `accept` returns `Fallback`.
    #[tokio::test]
    async fn fallback_relays_to_dest() {
        let dest_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_port = dest_listener.local_addr().unwrap().port();
        let cfg = {
            let settings = TlsSettings {
                server_name: String::new(),
                server_names: Vec::new(),
                dest: format!("127.0.0.1:{dest_port}"),
                server_port: String::new(),
                short_id: String::new(),
                short_ids: Vec::new(),
                private_key: base64::engine::general_purpose::STANDARD.encode([0x11u8; 32]),
                mldsa65_seed: String::new(),
                xver: 0,
                cert_mode: String::new(),
                cert_file: String::new(),
                key_file: String::new(),
                tls_cert: String::new(),
                tls_key: String::new(),
                provider: String::new(),
                dns_env: String::new(),
                reject_unknown_sni: String::new(),
            };
            Arc::new(RealityConfig::from_settings(&settings, false).unwrap())
        };
        let inbound = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inbound_port = inbound.local_addr().unwrap().port();
        let accept_task = tokio::spawn(async move {
            let (tcp, _) = inbound.accept().await.unwrap();
            accept(tcp, &cfg).await
        });
        // Fake dest: accept one connection, read until EOF.
        let dest_task = tokio::spawn(async move {
            let (mut stream, _) = dest_listener.accept().await.unwrap();
            let mut got = Vec::new();
            stream.read_to_end(&mut got).await.unwrap();
            got
        });
        let mut client = TcpStream::connect(("127.0.0.1", inbound_port))
            .await
            .unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        // Give the fallback a moment to connect, then close so the
        // relay finishes.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        drop(client);
        let result = accept_task.await.unwrap().unwrap();
        assert!(matches!(result, RealityAccept::Fallback));
        let got = dest_task.await.unwrap();
        assert_eq!(got, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
    }

    /// ML-DSA-65 end-to-end (the xray client check, mirrored
    /// exactly): drive a `rustls::ServerConnection` with a
    /// REALITY-authenticated ClientHello, capture the ServerHello
    /// rustls actually emits, and verify the ML-DSA-65 signature
    /// from the certificate's first extension over
    /// `HMAC(auth_key, ed_pub || ClientHello.Raw || ServerHello.Raw)`
    /// with the verifying key — the same computation xray-core's
    /// `VerifyPeerCertificate` performs. If the resolver's
    /// ServerHello prediction differed from the real bytes by even
    /// one byte, this verification fails.
    #[test]
    fn mldsa_server_emits_verifiable_signature() {
        let cfg = test_config("aabbccdd11223344", "example.com");
        let server_secret = StaticSecret::from([0x11u8; 32]);
        let server_pub = PublicKey::from(&server_secret);
        // Distinct client ephemeral from
        // `mldsa_handshake_completes_with_rustls_client` ([0x43; 32]):
        // both tests share the global ML-DSA slot registry keyed by
        // the client ephemeral public key (see the NOTE there).
        let ephemeral = StaticSecret::from([0x42u8; 32]);
        let short_id = [0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44];
        let (record, _) =
            build_test_client_hello(&server_pub, &ephemeral, &short_id, "example.com");
        let (msg, _) = extract_handshake(&record).unwrap().unwrap();
        let info = parse_client_hello_fields(&msg).unwrap();
        let auth_key = verify_client_hello(&info, &cfg).unwrap();

        let seed = [0x42u8; 32];
        let mldsa_key = Arc::new(crate::mldsa::Mldsa65Key::from_seed(&seed));
        let (server_config, resolver) = crate::mldsa::build_mldsa_server_config(
            &auth_key,
            &info,
            "example.com",
            &mldsa_key,
            false,
        )
        .unwrap();
        // Drive the server side with the raw ClientHello record.
        let mut server = rustls::ServerConnection::new(server_config).unwrap();
        let mut input = &record[..];
        server.read_tls(&mut input).unwrap();
        server.process_new_packets().unwrap();
        let mut flight = Vec::new();
        server.write_tls(&mut flight).unwrap();
        // First record: ServerHello (plaintext).
        assert_eq!(flight[0], 0x16, "first flight record must be a handshake");
        let sh_len = u16::from_be_bytes([flight[3], flight[4]]) as usize;
        let sh_raw = &flight[5..5 + sh_len];
        assert_eq!(
            sh_raw[0], 0x02,
            "first handshake message must be ServerHello"
        );
        assert_eq!(sh_raw.len(), 122, "predicted ServerHello is 122 bytes");
        // The ServerHello echoes the client's session id and picks
        // the first offered suite (0x1301).
        assert_eq!(&sh_raw[39..71], &info.session_id);
        assert_eq!(&sh_raw[71..73], &[0x13, 0x01]);
        // The prediction function reproduces these exact bytes
        // from the fields inside them (encoding check).
        let mut server_random = [0u8; 32];
        server_random.copy_from_slice(&sh_raw[6..38]);
        let mut key_share_pub = [0u8; 32];
        key_share_pub.copy_from_slice(&sh_raw[84..116]);
        let predicted = crate::mldsa::predict_server_hello(
            &server_random,
            &info.session_id,
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
            &key_share_pub,
        );
        assert_eq!(predicted, sh_raw);
        // There is more flight after the ServerHello (encrypted
        // extensions / certificate / finished): the handshake got
        // past the key exchange, so the slotted X25519 key worked.
        assert!(flight.len() > 5 + sh_len);

        // The issued certificate, parsed like the client parses it.
        let der = resolver.last_issued_cert().expect("resolver issued a cert");
        let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
        let ed_pub = &cert.subject_pki.subject_public_key.data;
        assert_eq!(ed_pub.len(), 32);
        let mut ed_pubkey = [0u8; 32];
        ed_pubkey.copy_from_slice(ed_pub.as_ref());
        // The cert's outer signature is HMAC(auth_key, ed_pub).
        let hmac_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA512, &auth_key);
        assert_eq!(
            cert.signature_value.data.as_ref(),
            ring::hmac::sign(&hmac_key, &ed_pubkey).as_ref()
        );
        // The first extension holds the ML-DSA-65 signature.
        let exts = cert.tbs_certificate.extensions();
        assert!(!exts.is_empty(), "ML-DSA cert must carry extensions");
        // The extension's wire encoding: OID 0.0 (`06 01 00`,
        // xray's placeholder) followed by an OCTET STRING holding
        // the 3309-byte signature (`04 82 0c ed` = long-form
        // length 3309). (x509-parser renders this OID as "0", so
        // the raw bytes are asserted instead of the display form.)
        let mldsa_ext_header: [u8; 7] = [0x06, 0x01, 0x00, 0x04, 0x82, 0x0c, 0xed];
        assert!(
            der.windows(mldsa_ext_header.len())
                .any(|w| w == mldsa_ext_header),
            "ML-DSA extension (OID 0.0, 3309-byte value) must be present in the cert DER"
        );
        let mldsa_sig = exts[0].value;
        assert_eq!(mldsa_sig.len(), crate::mldsa::MLDSA65_SIGNATURE_LEN);
        // The exact xray client check.
        let digest = crate::mldsa::mldsa_hmac(&auth_key, &ed_pubkey, &msg, sh_raw);
        assert!(
            crate::mldsa::Mldsa65Key::verify(&mldsa_key.verifying_key_bytes(), &digest, mldsa_sig),
            "ML-DSA-65 signature must verify over the real transcript"
        );
    }

    /// Accept-anything verifier (test only): the REALITY cert is
    /// self-signed with a fake HMAC outer signature, so a stock
    /// verifier would reject it — the test cares about the TLS
    /// handshake mechanics (custom provider, slotted kx, slot
    /// random), not the cert chain.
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
            vec![rustls::SignatureScheme::ED25519]
        }
    }

    /// Plain REALITY (no ML-DSA key) end-to-end: the stock rustls
    /// server config built by `server_config_for` completes a TLS
    /// 1.3 handshake with a stock rustls client and carries
    /// application data. This is the default REALITY path — the
    /// ML-DSA variant is covered by
    /// `mldsa_handshake_completes_with_rustls_client`.
    #[tokio::test]
    async fn reality_handshake_completes_with_rustls_client() {
        let server_config = server_config_for(&[0x42u8; 32], "example.com", false).unwrap();
        let (client_side, server_side) = tokio::io::duplex(1 << 16);
        let acceptor = TlsAcceptor::from(server_config);
        let server_task = tokio::spawn(async move {
            let mut tls = acceptor.accept(server_side).await.unwrap();
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            tls.write_all(b"pong").await.unwrap();
            tls.flush().await.unwrap();
        });
        let client_config = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
        let server_name = rustls::pki_types::ServerName::try_from("example.com").unwrap();
        let mut client = connector.connect(server_name, client_side).await.unwrap();
        client.write_all(b"ping").await.unwrap();
        client.flush().await.unwrap();
        let mut buf = [0u8; 4];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
        server_task.await.unwrap();
    }

    /// The ML-DSA server config completes a real TLS 1.3 handshake
    /// with a stock rustls client and exchanges application data —
    /// proving the custom provider (slotted X25519, slot random,
    /// no tickets/resumption) interoperates, not just that the
    /// signature math is right.
    ///
    /// NOTE: the synthetic ClientHello here uses a *different*
    /// client ephemeral (`[0x43; 32]`) from
    /// `mldsa_server_emits_verifiable_signature` (`[0x42; 32]`).
    /// Both tests register their ephemeral secret in the global
    /// `MLDSA_EPHEMERAL_KEYS` map keyed by the client's ephemeral
    /// public key; identical ephemerals would collide (one
    /// registration overwriting the other) and the tests would
    /// fail intermittently when run in parallel.
    #[tokio::test]
    async fn mldsa_handshake_completes_with_rustls_client() {
        let cfg = test_config("aabbccdd11223344", "example.com");
        let server_secret = StaticSecret::from([0x11u8; 32]);
        let server_pub = PublicKey::from(&server_secret);
        let ephemeral = StaticSecret::from([0x43u8; 32]);
        let short_id = [0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44];
        let (record, _) =
            build_test_client_hello(&server_pub, &ephemeral, &short_id, "example.com");
        let (msg, _) = extract_handshake(&record).unwrap().unwrap();
        let info = parse_client_hello_fields(&msg).unwrap();
        let auth_key = verify_client_hello(&info, &cfg).unwrap();
        // The resolver signs over this (synthetic) ClientHello; the
        // rustls client sends its own, so the ML-DSA signature is
        // not meaningful in this test — the point is the handshake
        // mechanics. The signature's validity over the real
        // transcript is covered by
        // `mldsa_server_emits_verifiable_signature`.
        let mldsa_key = Arc::new(crate::mldsa::Mldsa65Key::from_seed(&[0x42u8; 32]));
        let (server_config, _resolver) = crate::mldsa::build_mldsa_server_config(
            &auth_key,
            &info,
            "example.com",
            &mldsa_key,
            false,
        )
        .unwrap();

        let (client_side, server_side) = tokio::io::duplex(1 << 16);
        let acceptor = TlsAcceptor::from(server_config);
        let server_task = tokio::spawn(async move {
            let mut tls = acceptor.accept(server_side).await.unwrap();
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            tls.write_all(b"pong").await.unwrap();
            tls.flush().await.unwrap();
        });
        let client_config = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
        let server_name = rustls::pki_types::ServerName::try_from("example.com").unwrap();
        let mut client = connector.connect(server_name, client_side).await.unwrap();
        client.write_all(b"ping").await.unwrap();
        client.flush().await.unwrap();
        let mut buf = [0u8; 4];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
        server_task.await.unwrap();
    }

    #[test]
    fn config_rejects_bad_mldsa_seed() {
        let mut settings = TlsSettings {
            server_name: "example.com".to_string(),
            server_names: Vec::new(),
            dest: "example.com:443".to_string(),
            server_port: String::new(),
            short_id: String::new(),
            short_ids: Vec::new(),
            private_key: base64::engine::general_purpose::STANDARD.encode([0x11u8; 32]),
            mldsa65_seed: "!!!not-base64!!!".to_string(),
            xver: 0,
            cert_mode: String::new(),
            cert_file: String::new(),
            key_file: String::new(),
            tls_cert: String::new(),
            tls_key: String::new(),
            provider: String::new(),
            dns_env: String::new(),
            reject_unknown_sni: String::new(),
        };
        assert!(RealityConfig::from_settings(&settings, false).is_err());
        settings.mldsa65_seed = base64::engine::general_purpose::STANDARD.encode([0u8; 16]);
        assert!(RealityConfig::from_settings(&settings, false).is_err()); // 16 bytes, not 32
        settings.mldsa65_seed = base64::engine::general_purpose::STANDARD.encode([0x42u8; 32]);
        assert!(RealityConfig::from_settings(&settings, false).is_ok());
    }
}
