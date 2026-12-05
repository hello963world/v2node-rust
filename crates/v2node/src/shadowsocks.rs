//! Shadowsocks inbound — Phase 3a.
//!
//! Wire formats (researched EN + ZH, see `PHASE_SS.md`):
//!
//! * **Classic AEAD (2017, SIP004/SIP007)** — password → master key
//!   via `EVP_BytesToKey` (MD5), per-connection salt (key length) →
//!   subkey via HKDF-SHA1 (`info = "ss-subkey"`), AEAD nonce starts at
//!   0 and increments per chunk. TCP stream: `salt | [len:u16be +
//!   tag][payload + tag] | ...`; the first plaintext chunk is the
//!   SOCKS5-style address (`ATYP 1=IPv4, 3=domain, 4=IPv6`) followed
//!   by the payload. Max chunk 0x3FFF. UDP datagram: `salt +
//!   AEAD(address + payload)`.
//! * **AEAD-2022 (SIP022)** — PSK is raw key bytes, base64-encoded
//!   (`server_key` from the panel); session subkey via BLAKE3 key
//!   derivation (`context = "shadowsocks 2022 session subkey"`,
//!   `key_material = PSK + salt`). TCP request stream: `salt | [EIH?
//!   16B] | AEAD(type=0, timestamp u64be, length u16be) |
//!   AEAD(address, padding_len u16be, padding, initial payload) |
//!   [len+tag][payload+tag] | ...`; the response stream echoes the
//!   request salt: `salt | AEAD(type=1, timestamp, request_salt,
//!   length) | ...`. Timestamp must be within 30 s. Max chunk
//!   0xFFFF. UDP is session-based (SIP022 §3.2, see `udp.rs`).
//! * **Multi-user / EIH (SIP023)** — for 2022 AES ciphers the client
//!   sends an Encrypted Identity Header after the salt: a single AES
//!   block holding `BLAKE3(user_PSK)[..16]`, encrypted with the
//!   identity subkey `BLAKE3.derive_key("shadowsocks 2022 identity
//!   subkey", master_PSK + salt)`. The server decrypts it and looks
//!   the user up in O(1) instead of trial-decrypting every user.
//!   2022-ChaCha20 has no EIH support (AES-only by spec), so it
//!   falls back to trial-decrypt like classic mode.
//!
//! Panel model (AUDIT.md §5.2/§5.4):
//! * Classic: per-user account `Password = uuid`, cipher from panel
//!   `CommonNode.cipher` (mapped like Go's `getCipherFromString`).
//! * 2022 (`server_key != ""`): per-user PSK is the first `key_len`
//!   bytes of the UUID *string* (Go: `base64(uuid[:keyLength])`,
//!   decoded back — the base64 round-trip is the identity here).
//!   The master PSK is the base64-decoded `server_key` and is only
//!   used for EIH (TCP) / the UDP session-header ECB (UDP).
//!
//! Authentication cost: classic mode and 2022-ChaCha trial-decrypt
//! the first chunk with each user's key — O(users) tiny AEAD opens
//! per *connection* (one HKDF + one 18-byte open per candidate).
//! This is what xray's validator does too. 2022-AES avoids it via
//! EIH. A shared salt-replay cache (`SaltReplayCache`, 60 s window)
//! rejects replayed salts after the first successful decrypt, like
//! shadowsocks-rust (which checks after decrypt so an attacker
//! cannot flood the filter with garbage).
//!
//! Crypto comes from the `shadowsocks-crypto` crate (the cipher core
//! of shadowsocks-rust, pure-Rust backends — no `aws-lc`/`ring`
//! features enabled): `v1::Cipher` (classic AEAD, HKDF-SHA1
//! subkey, auto-incrementing nonce) and `v2::tcp::TcpCipher`
//! (2022, BLAKE3 subkey, same packet API).

use crate::error::Error;
use crate::proxy::{relay, Address, InboundCtx};
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes256, Block};
use rand::RngCore;
use shadowsocks_crypto::v1;
use shadowsocks_crypto::v2;
use shadowsocks_crypto::CipherKind;
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Classic AEAD max plaintext chunk (SIP007).
pub const CLASSIC_MAX_CHUNK: usize = 0x3fff;
/// AEAD-2022 max plaintext chunk (SIP022).
pub const V2_MAX_CHUNK: usize = 0xffff;
/// AEAD tag length for every cipher we support.
pub const TAG_LEN: usize = 16;
/// SIP022: request/response timestamps must be within 30 s of now.
pub const TIMESTAMP_MAX_DIFF_SECS: u64 = 30;
/// SIP022: salts are remembered for 60 s (replay window).
pub const SALT_TTL: Duration = Duration::from_secs(60);
/// Salt cache bound; on overflow expired entries are dropped, then
/// the whole window is cleared rather than growing unboundedly.
const SALT_CACHE_MAX: usize = 65_536;
/// Plaintext bytes per AEAD chunk we emit (valid for both editions).
const WRITE_CHUNK: usize = 0x3fff;
/// Encrypted output buffered before `poll_write` applies
/// backpressure instead of accepting more plaintext.
const OUT_BUF_LIMIT: usize = 65_536;
/// BLAKE3 KDF context for the 2022 identity subkey (SIP023).
const EIH_SUBKEY_CONTEXT: &str = "shadowsocks 2022 identity subkey";

// ---------------------------------------------------------------------------
// Cipher names (Go `getCipherFromString`, case-insensitive, + 2022)
// ---------------------------------------------------------------------------

/// Map a panel cipher name to a `CipherKind`. Only the ciphers the
/// Go inbound can actually serve are accepted; anything else
/// (stream ciphers, `none`, `plain`, AES-GCM-SIV, …) is an explicit
/// error instead of a silent `UNKNOWN` account.
pub fn parse_cipher_name(name: &str) -> Result<CipherKind, Error> {
    let lower = name.to_ascii_lowercase();
    Ok(match lower.as_str() {
        "aes-128-gcm" | "aead_aes_128_gcm" => CipherKind::AES_128_GCM,
        "aes-256-gcm" | "aead_aes_256_gcm" => CipherKind::AES_256_GCM,
        "chacha20-poly1305" | "chacha20-ietf-poly1305" | "aead_chacha20_poly1305" => {
            CipherKind::CHACHA20_POLY1305
        }
        "2022-blake3-aes-128-gcm" => CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
        "2022-blake3-aes-256-gcm" => CipherKind::AEAD2022_BLAKE3_AES_256_GCM,
        "2022-blake3-chacha20-poly1305" => CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305,
        _ => {
            return Err(Error::Proxy(format!(
                "shadowsocks: unsupported cipher {name}"
            )));
        }
    })
}

fn decode_base64_key(s: &str) -> Result<Vec<u8>, Error> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(s))
        .map_err(|e| Error::Proxy(format!("shadowsocks: server_key is not valid base64: {e}")))
}

pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Salt replay cache
// ---------------------------------------------------------------------------

/// Remembers salts for [`SALT_TTL`] so a replayed salt (same key +
/// same salt ⇒ same subkey) is rejected. Checked only *after* a
/// chunk authenticated, so garbage cannot flood the filter.
#[derive(Debug, Clone, Default)]
pub struct SaltReplayCache {
    inner: Arc<std::sync::Mutex<HashMap<Vec<u8>, Instant>>>,
}

impl SaltReplayCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record `salt`; `Err` if it was already seen inside the window.
    pub fn check_and_insert(&self, salt: &[u8]) -> Result<(), Error> {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if map.contains_key(salt) {
            return Err(Error::Proxy("shadowsocks: replayed salt".into()));
        }
        if map.len() >= SALT_CACHE_MAX {
            map.retain(|_, t| now.duration_since(*t) < SALT_TTL);
            if map.len() >= SALT_CACHE_MAX {
                map.clear();
            }
        }
        map.insert(salt.to_vec(), now);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Node configuration (panel `cipher` + `server_key`)
// ---------------------------------------------------------------------------

/// A Shadowsocks node's crypto configuration, derived once from the
/// panel (`CommonNode.cipher` / `CommonNode.server_key`) and shared
/// by the TCP handler and the UDP relay.
#[derive(Debug, Clone)]
pub struct ShadowsocksConfig {
    pub kind: CipherKind,
    /// 2022 only: base64-decoded master PSK (`server_key`).
    /// Empty in classic mode.
    pub master_key: Vec<u8>,
    pub salt_cache: SaltReplayCache,
}

impl ShadowsocksConfig {
    /// Build from the panel fields. Validation mirrors the Go
    /// inbound's failure modes, but fails loudly at startup instead
    /// of building broken accounts:
    /// * 2022 cipher + empty `server_key` → error.
    /// * 2022 cipher + `server_key` of the wrong length → error.
    /// * classic cipher + non-empty `server_key` → error (Go would
    ///   silently take the 2022 path with a 0-length key).
    pub fn from_panel(cipher: &str, server_key: &str) -> Result<Self, Error> {
        let kind = parse_cipher_name(cipher)?;
        let master_key = if kind.is_aead_2022() {
            if server_key.is_empty() {
                return Err(Error::Proxy(format!(
                    "shadowsocks: cipher {cipher} is a 2022 cipher but server_key is empty"
                )));
            }
            let raw = decode_base64_key(server_key)?;
            if raw.len() != kind.key_len() {
                return Err(Error::Proxy(format!(
                    "shadowsocks: server_key decodes to {} bytes, expected {} for {cipher}",
                    raw.len(),
                    kind.key_len()
                )));
            }
            raw
        } else if kind.is_aead() {
            if !server_key.is_empty() {
                return Err(Error::Proxy(format!(
                    "shadowsocks: cipher {cipher} is a classic AEAD cipher but server_key is set (Go would take the 2022 path with a 0-length key)"
                )));
            }
            Vec::new()
        } else {
            return Err(Error::Proxy(format!(
                "shadowsocks: unsupported cipher {cipher}"
            )));
        };
        Ok(Self {
            kind,
            master_key,
            salt_cache: SaltReplayCache::new(),
        })
    }

    pub fn is_2022(&self) -> bool {
        self.kind.is_aead_2022()
    }

    /// Only the 2022 AES ciphers support EIH (SIP023 is AES-only;
    /// ChaCha20 has no block cipher for the identity header).
    pub fn supports_eih(&self) -> bool {
        matches!(
            self.kind,
            CipherKind::AEAD2022_BLAKE3_AES_128_GCM | CipherKind::AEAD2022_BLAKE3_AES_256_GCM
        )
    }

    pub fn salt_len(&self) -> usize {
        self.kind.salt_len()
    }

    pub fn max_chunk(&self) -> usize {
        if self.is_2022() {
            V2_MAX_CHUNK
        } else {
            CLASSIC_MAX_CHUNK
        }
    }

    /// Classic AEAD: master key from the user's UUID password via
    /// `EVP_BytesToKey` (MD5, no salt, no iteration — as specified).
    pub fn classic_key(&self, uuid: &str) -> Result<Vec<u8>, Error> {
        let mut key = vec![0u8; self.kind.key_len()];
        v1::openssl_bytes_to_key(uuid.as_bytes(), &mut key);
        Ok(key)
    }

    /// 2022: per-user PSK = first `key_len` bytes of the UUID
    /// *string* (Go: `base64(uuid[:keyLength])`, decoded back).
    pub fn user_key_2022(&self, uuid: &str) -> Result<Vec<u8>, Error> {
        let n = self.kind.key_len();
        if uuid.len() < n {
            return Err(Error::Proxy(format!(
                "shadowsocks: uuid too short for 2022 key length {n}"
            )));
        }
        Ok(uuid.as_bytes()[..n].to_vec())
    }

    /// 2022 identity hash for EIH lookup: `BLAKE3(user_PSK)[..16]`.
    pub fn identity_hash(&self, uuid: &str) -> Result<[u8; 16], Error> {
        let psk = self.user_key_2022(uuid)?;
        let hash = blake3::hash(&psk);
        Ok(hash.as_bytes()[..16].try_into().unwrap())
    }
}

// ---------------------------------------------------------------------------
// Unified AEAD packet cipher (classic v1 / 2022 v2)
// ---------------------------------------------------------------------------

/// One AEAD direction: `encrypt_packet`/`decrypt_packet` work
/// in-place on `plaintext || [tag space]` / `ciphertext || tag`
/// and auto-increment the nonce (starting at 0), exactly matching
/// the Shadowsocks chunk framing for both editions.
pub(crate) enum SsCipher {
    V1(v1::Cipher),
    V2(v2::tcp::TcpCipher),
}

impl SsCipher {
    fn new_v1(kind: CipherKind, key: &[u8], salt: &[u8]) -> Self {
        SsCipher::V1(v1::Cipher::new(kind, key, salt))
    }

    fn new_v2(kind: CipherKind, key: &[u8], salt: &[u8]) -> Self {
        SsCipher::V2(v2::tcp::TcpCipher::new(kind, key, salt))
    }

    fn encrypt_packet(&mut self, buf: &mut [u8]) {
        match self {
            SsCipher::V1(c) => c.encrypt_packet(buf),
            SsCipher::V2(c) => c.encrypt_packet(buf),
        }
    }

    fn decrypt_packet(&mut self, buf: &mut [u8]) -> bool {
        match self {
            SsCipher::V1(c) => c.decrypt_packet(buf),
            SsCipher::V2(c) => c.decrypt_packet(buf),
        }
    }
}

/// Single AES block decrypt (ECB) — used for EIH. `key` must be
/// 16 bytes (AES-128) or 32 bytes (AES-256).
pub fn aes_block_decrypt(key: &[u8], block: &mut [u8; 16]) -> Result<(), Error> {
    let mut b = *Block::from_slice(block);
    match key.len() {
        16 => {
            let c = Aes128::new_from_slice(key)
                .map_err(|e| Error::Proxy(format!("shadowsocks: bad AES-128 key: {e}")))?;
            c.decrypt_block(&mut b);
        }
        32 => {
            let c = Aes256::new_from_slice(key)
                .map_err(|e| Error::Proxy(format!("shadowsocks: bad AES-256 key: {e}")))?;
            c.decrypt_block(&mut b);
        }
        n => return Err(Error::Proxy(format!("shadowsocks: bad AES key length {n}"))),
    }
    *block = b.into();
    Ok(())
}

/// Single AES block encrypt (ECB) — used for EIH (tests) and the
/// 2022 UDP session header.
pub fn aes_block_encrypt(key: &[u8], block: &mut [u8; 16]) -> Result<(), Error> {
    let mut b = *Block::from_slice(block);
    match key.len() {
        16 => {
            let c = Aes128::new_from_slice(key)
                .map_err(|e| Error::Proxy(format!("shadowsocks: bad AES-128 key: {e}")))?;
            c.encrypt_block(&mut b);
        }
        32 => {
            let c = Aes256::new_from_slice(key)
                .map_err(|e| Error::Proxy(format!("shadowsocks: bad AES-256 key: {e}")))?;
            c.encrypt_block(&mut b);
        }
        n => return Err(Error::Proxy(format!("shadowsocks: bad AES key length {n}"))),
    }
    *block = b.into();
    Ok(())
}

// ---------------------------------------------------------------------------
// Shadowsocks addresses (ATYP 1=IPv4, 3=domain, 4=IPv6 — NOT the
// VLESS/Trojan 1/2/3 numbering, so `Address::parse` does not apply)
// ---------------------------------------------------------------------------

/// Parse a Shadowsocks address (`ATYP + address + port BE`).
/// Returns the address, port and bytes consumed.
pub fn parse_ss_address(buf: &[u8]) -> Result<(Address, u16, usize), Error> {
    if buf.is_empty() {
        return Err(Error::Proxy("shadowsocks: truncated address".into()));
    }
    match buf[0] {
        1 => {
            if buf.len() < 7 {
                return Err(Error::Proxy("shadowsocks: truncated ipv4 address".into()));
            }
            let ip = std::net::Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok((Address::Ipv4(ip), port, 7))
        }
        3 => {
            if buf.len() < 2 {
                return Err(Error::Proxy("shadowsocks: truncated domain address".into()));
            }
            let len = buf[1] as usize;
            if buf.len() < 2 + len + 2 {
                return Err(Error::Proxy("shadowsocks: truncated domain address".into()));
            }
            let s = String::from_utf8_lossy(&buf[2..2 + len]).into_owned();
            let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
            Ok((Address::Domain(s), port, 2 + len + 2))
        }
        4 => {
            if buf.len() < 19 {
                return Err(Error::Proxy("shadowsocks: truncated ipv6 address".into()));
            }
            let mut b = [0u8; 16];
            b.copy_from_slice(&buf[1..17]);
            let ip = std::net::Ipv6Addr::from(b);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok((Address::Ipv6(ip), port, 19))
        }
        t => Err(Error::Proxy(format!(
            "shadowsocks: unknown address type {t}"
        ))),
    }
}

/// Encode a Shadowsocks address (`ATYP + address + port BE`).
pub fn encode_ss_address(addr: &Address, port: u16, out: &mut Vec<u8>) {
    match addr {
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

// ---------------------------------------------------------------------------
// Encrypted TCP stream (AsyncRead/AsyncWrite over the chunk framing)
// ---------------------------------------------------------------------------

/// Read side of the chunk framing.
enum ReadState {
    /// Filling the 2-byte length + 16-byte tag chunk.
    Len { filled: usize },
    /// Filling a `len + 16` byte data chunk.
    Data { len: usize, filled: usize },
}

/// A Shadowsocks TCP stream: decrypts incoming AEAD chunks and
/// encrypts outgoing ones, so the generic `relay()` can be reused
/// unchanged (traffic counting + token bucket included).
///
/// One allocation per direction for the whole connection (boxed
/// chunk buffers, sized by the cipher edition); no per-packet
/// allocation on the hot path. `tokio::io::split` serialises
/// `poll_read`/`poll_write` behind a `Mutex`, so no interior
/// mutability is needed.
pub(crate) struct SsTcpStream<S> {
    inner: S,
    dec: SsCipher,
    enc: SsCipher,
    kind: CipherKind,
    max_chunk: usize,
    /// Salt for the response stream (random, sent on first write).
    resp_salt: Vec<u8>,
    resp_salt_sent: bool,
    /// Client's salt, echoed in the 2022 response fixed header.
    request_salt: Vec<u8>,
    /// Decrypted plaintext ready to hand out.
    dec_buf: Vec<u8>,
    dec_pos: usize,
    dec_len: usize,
    /// Scratch for the incoming chunk being assembled.
    read_scratch: Vec<u8>,
    read_state: ReadState,
    /// Encrypted bytes awaiting flush.
    out_buf: Vec<u8>,
    out_pos: usize,
}

impl<S> SsTcpStream<S> {
    /// Build the stream after authentication. `dec` is the request
    /// cipher with its nonce already past the header chunk(s);
    /// `enc` is the response cipher keyed with `resp_salt`;
    /// `pending` is the initial payload already decrypted from the
    /// first chunk (address stripped by the caller).
    pub(crate) fn new(
        inner: S,
        dec: SsCipher,
        enc: SsCipher,
        kind: CipherKind,
        resp_salt: Vec<u8>,
        request_salt: Vec<u8>,
        pending: Vec<u8>,
    ) -> Self {
        let max_chunk = if kind.is_aead_2022() {
            V2_MAX_CHUNK
        } else {
            CLASSIC_MAX_CHUNK
        };
        let mut dec_buf = vec![0u8; max_chunk];
        let dec_len = pending.len();
        dec_buf[..dec_len].copy_from_slice(&pending);
        Self {
            inner,
            dec,
            enc,
            kind,
            max_chunk,
            resp_salt,
            resp_salt_sent: false,
            request_salt,
            dec_buf,
            dec_pos: 0,
            dec_len,
            read_scratch: vec![0u8; max_chunk + TAG_LEN],
            read_state: ReadState::Len { filled: 0 },
            out_buf: Vec::new(),
            out_pos: 0,
        }
    }

    /// Encrypt `plaintext` as one AEAD packet and append it to the
    /// pending output. `plaintext` is copied into `out_buf` with
    /// tag space, then encrypted in place.
    fn push_encrypted(&mut self, plaintext: &[u8]) {
        let start = self.out_buf.len();
        self.out_buf.extend_from_slice(plaintext);
        self.out_buf.resize(start + plaintext.len() + TAG_LEN, 0);
        self.enc.encrypt_packet(&mut self.out_buf[start..]);
    }

    /// Append one plaintext piece as chunk(s): on the first piece
    /// the response salt and the first-chunk header go out first
    /// (classic: the length chunk; 2022: the fixed header chunk
    /// `type=1, timestamp, request_salt, length`, which doubles as
    /// the length chunk for the first payload).
    fn push_chunk(&mut self, piece: &[u8]) {
        if !self.resp_salt_sent {
            self.out_buf.extend_from_slice(&self.resp_salt);
            if self.kind.is_aead_2022() {
                let mut header = Vec::with_capacity(11 + self.request_salt.len());
                header.push(1u8); // server stream
                header.extend_from_slice(&now_unix().to_be_bytes());
                header.extend_from_slice(&self.request_salt);
                header.extend_from_slice(&(piece.len() as u16).to_be_bytes());
                self.push_encrypted(&header);
            } else {
                self.push_encrypted(&(piece.len() as u16).to_be_bytes());
            }
            self.resp_salt_sent = true;
        } else {
            self.push_encrypted(&(piece.len() as u16).to_be_bytes());
        }
        self.push_encrypted(piece);
    }

    /// Try to flush `out_buf` to the inner stream. Returns
    /// `Pending` if the socket is not writable (waker registered).
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while self.out_pos < self.out_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.out_buf[self.out_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "shadowsocks: failed to write response",
                    )));
                }
                Poll::Ready(Ok(n)) => self.out_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.out_buf.clear();
        self.out_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for SsTcpStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        // Serve already-decrypted bytes first.
        if this.dec_pos < this.dec_len {
            let n = std::cmp::min(buf.remaining(), this.dec_len - this.dec_pos);
            buf.put_slice(&this.dec_buf[this.dec_pos..this.dec_pos + n]);
            this.dec_pos += n;
            return Poll::Ready(Ok(()));
        }
        loop {
            match this.read_state {
                ReadState::Len { filled } => {
                    let mut rb = ReadBuf::new(&mut this.read_scratch[filled..2 + TAG_LEN]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Ready(Ok(())) => {}
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                    let n = rb.filled().len();
                    if n == 0 {
                        if filled == 0 {
                            return Poll::Ready(Ok(())); // clean EOF at a chunk boundary
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "shadowsocks: truncated length chunk",
                        )));
                    }
                    let filled = filled + n;
                    if filled < 2 + TAG_LEN {
                        this.read_state = ReadState::Len { filled };
                        continue;
                    }
                    if !this
                        .dec
                        .decrypt_packet(&mut this.read_scratch[..2 + TAG_LEN])
                    {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "shadowsocks: length chunk failed authentication",
                        )));
                    }
                    let len =
                        u16::from_be_bytes([this.read_scratch[0], this.read_scratch[1]]) as usize;
                    if len == 0 {
                        // An empty chunk is the stream terminator.
                        return Poll::Ready(Ok(()));
                    }
                    if len > this.max_chunk {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "shadowsocks: chunk too large",
                        )));
                    }
                    this.read_state = ReadState::Data { len, filled: 0 };
                }
                ReadState::Data { len, filled } => {
                    let want = len + TAG_LEN;
                    let mut rb = ReadBuf::new(&mut this.read_scratch[filled..want]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Ready(Ok(())) => {}
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                    let n = rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "shadowsocks: truncated data chunk",
                        )));
                    }
                    let filled = filled + n;
                    if filled < want {
                        this.read_state = ReadState::Data { len, filled };
                        continue;
                    }
                    if !this.dec.decrypt_packet(&mut this.read_scratch[..want]) {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "shadowsocks: data chunk failed authentication",
                        )));
                    }
                    this.dec_buf[..len].copy_from_slice(&this.read_scratch[..len]);
                    this.dec_pos = 0;
                    this.dec_len = len;
                    this.read_state = ReadState::Len { filled: 0 };
                    let n = std::cmp::min(buf.remaining(), len);
                    buf.put_slice(&this.dec_buf[..n]);
                    this.dec_pos = n;
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SsTcpStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Backpressure: if a lot is still pending, drain first and
        // refuse more plaintext until it drops below the limit.
        let pending = this.out_buf.len() - this.out_pos;
        if pending > OUT_BUF_LIMIT {
            match this.poll_drain(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
            if this.out_buf.len() - this.out_pos > OUT_BUF_LIMIT {
                return Poll::Pending;
            }
        }
        for piece in buf.chunks(WRITE_CHUNK) {
            this.push_chunk(piece);
        }
        // Best-effort flush of what was just buffered; anything
        // left stays in `out_buf` for the next poll/flush. The
        // plaintext is already accepted (like `BufWriter`).
        match this.poll_drain(cx) {
            Poll::Ready(Ok(())) | Poll::Pending => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        match this.poll_drain(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        match this.poll_drain(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

/// Result of authenticating a Shadowsocks TCP connection.
struct Authed {
    uuid: String,
    /// Key for the response cipher: classic = EVP_BytesToKey(uuid),
    /// 2022 = per-user PSK (first `key_len` bytes of the uuid).
    user_key: Vec<u8>,
    /// Request cipher, nonce already past the header chunk(s).
    dec: SsCipher,
    /// Plaintext of the first data chunk: classic = `address +
    /// payload`; 2022 = `address + padding_len + padding + payload`.
    first_payload: Vec<u8>,
    /// Client's salt (2022 response header echoes it); empty for classic.
    request_salt: Vec<u8>,
}

/// Shadowsocks inbound handler. Built once per node from the panel
/// config (`cipher` + `server_key`); the user list comes from the
/// shared `InboundCtx` so sync updates apply live.
#[derive(Debug, Clone)]
pub struct ShadowsocksHandler {
    config: Arc<ShadowsocksConfig>,
}

impl ShadowsocksHandler {
    pub fn new(config: Arc<ShadowsocksConfig>) -> Self {
        Self { config }
    }

    /// Build from the inbound context (the node controller fills
    /// `ctx.shadowsocks` for `shadowsocks` nodes).
    pub fn from_ctx(ctx: &InboundCtx) -> Result<Self, Error> {
        ctx.shadowsocks
            .clone()
            .map(Self::new)
            .ok_or_else(|| {
                Error::Proxy(
                    "shadowsocks: no ShadowsocksConfig in InboundCtx (node did not configure cipher/server_key)"
                        .into(),
                )
            })
    }

    async fn handle_ss<S>(
        &self,
        stream: S,
        ctx: Arc<InboundCtx>,
        meta: &crate::fallback::ConnMeta,
    ) -> Result<(), Error>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let started = std::time::Instant::now();
        let mut stream = stream;
        let cfg = Arc::clone(&self.config);
        let salt_len = cfg.salt_len();
        let mut salt = vec![0u8; salt_len];
        stream
            .read_exact(&mut salt)
            .await
            .map_err(|e| Error::Proxy(format!("shadowsocks: read salt: {e}")))?;

        let authed = if cfg.is_2022() {
            if cfg.supports_eih() {
                self.auth_2022_eih(&mut stream, &salt, &ctx).await?
            } else {
                self.auth_2022_trial(&mut stream, &salt, &ctx).await?
            }
        } else {
            self.auth_classic(&mut stream, &salt, &ctx).await?
        };

        // First plaintext: address, then (2022 only) padding, then payload.
        let (address, port, mut payload_start) = parse_ss_address(&authed.first_payload)?;
        if cfg.is_2022() {
            let rest = &authed.first_payload[payload_start..];
            if rest.len() < 2 {
                return Err(Error::Proxy(
                    "shadowsocks: 2022 header missing padding length".into(),
                ));
            }
            let pad = u16::from_be_bytes([rest[0], rest[1]]) as usize;
            if rest.len() < 2 + pad {
                return Err(Error::Proxy(
                    "shadowsocks: 2022 header padding overruns chunk".into(),
                ));
            }
            payload_start += 2 + pad;
        }
        let initial = authed.first_payload[payload_start..].to_vec();

        // Response stream: fresh random salt, same user key.
        // (Built before dialling; it writes nothing until the
        // relay writes, so a failed dial still drops silently.)
        let mut resp_salt = vec![0u8; salt_len];
        rand::rng().fill_bytes(&mut resp_salt);
        let enc = if cfg.is_2022() {
            SsCipher::new_v2(cfg.kind, &authed.user_key, &resp_salt)
        } else {
            SsCipher::new_v1(cfg.kind, &authed.user_key, &resp_salt)
        };
        let ss_stream = SsTcpStream::new(
            stream,
            authed.dec,
            enc,
            cfg.kind,
            resp_salt,
            authed.request_salt,
            initial,
        );
        let key = crate::node::user_tag(&ctx.tag, &authed.uuid);
        let bucket = ctx.bucket_for(&authed.uuid).await;
        // UDP-over-TCP: sing-box's Shadowsocks outbound with
        // `udp_over_tcp` addresses its TCP connection to the
        // magic UoT target; xray intercepts that target at the
        // outbound dial layer (see `uot.rs`). The decrypted
        // stream then carries UoT, not a TCP relay.
        if let Some(version) = crate::uot::version_for_target(&address) {
            let target = crate::proxy::target_string(&address, port);
            let result =
                crate::uot::relay_uot_stream(ss_stream, version, &key, &ctx.traffic, bucket).await;
            let (up, down) = result.as_ref().copied().unwrap_or((0, 0));
            let reason = match &result {
                Ok(_) => "ok".to_string(),
                Err(e) => format!("{e}"),
            };
            crate::proxy::emit_access(
                &ctx,
                meta,
                "shadowsocks-uot",
                &authed.uuid,
                target,
                started,
                up,
                down,
                &reason,
            )
            .await;
            return result.map(|_| ());
        }
        let upstream = address.connect_tcp(port).await?;
        relay(ss_stream, upstream, &key, &ctx.traffic, bucket).await;
        Ok(())
    }

    /// Classic AEAD auth: trial-decrypt the first length chunk with
    /// each user's key (O(users) per connection — same as xray's
    /// validator), then decrypt the first payload chunk with the
    /// winning key.
    async fn auth_classic<S>(
        &self,
        stream: &mut S,
        salt: &[u8],
        ctx: &Arc<InboundCtx>,
    ) -> Result<Authed, Error>
    where
        S: AsyncRead + Unpin,
    {
        let kind = self.config.kind;
        let mut len_chunk = [0u8; 2 + TAG_LEN];
        stream
            .read_exact(&mut len_chunk)
            .await
            .map_err(|e| Error::Proxy(format!("shadowsocks: read first chunk: {e}")))?;
        let users: Vec<String> = ctx.users.read().await.keys().cloned().collect();
        for uuid in &users {
            let master = self.config.classic_key(uuid)?;
            let mut cipher = SsCipher::new_v1(kind, &master, salt);
            let mut trial = len_chunk;
            if !cipher.decrypt_packet(&mut trial) {
                continue;
            }
            // Tag verified: this is the user (a false positive is
            // cryptographically negligible). From here on, failures
            // are protocol errors, not "try the next user".
            let len = u16::from_be_bytes([trial[0], trial[1]]) as usize;
            if len == 0 || len > CLASSIC_MAX_CHUNK {
                return Err(Error::Proxy(format!(
                    "shadowsocks: invalid first chunk length {len}"
                )));
            }
            let mut payload = vec![0u8; len + TAG_LEN];
            stream
                .read_exact(&mut payload)
                .await
                .map_err(|e| Error::Proxy(format!("shadowsocks: read first payload: {e}")))?;
            if !cipher.decrypt_packet(&mut payload) {
                return Err(Error::Proxy(
                    "shadowsocks: first payload chunk failed authentication".into(),
                ));
            }
            payload.truncate(len);
            self.config.salt_cache.check_and_insert(salt)?;
            return Ok(Authed {
                uuid: uuid.clone(),
                user_key: master,
                dec: cipher,
                first_payload: payload,
                request_salt: Vec::new(),
            });
        }
        Err(Error::Proxy(
            "shadowsocks: authentication failed (no user key decrypted the header)".into(),
        ))
    }

    /// 2022 AES auth via EIH (SIP023): decrypt the identity header
    /// with the identity subkey, look the user up by hash, then
    /// decrypt the fixed header chunk with that user's PSK.
    async fn auth_2022_eih<S>(
        &self,
        stream: &mut S,
        salt: &[u8],
        ctx: &Arc<InboundCtx>,
    ) -> Result<Authed, Error>
    where
        S: AsyncRead + Unpin,
    {
        let kind = self.config.kind;
        // Single read for salt + EIH + fixed header chunk (SIP022 §3.1.4);
        // the salt was already read by the caller, so this is EIH(16)
        // + AEAD(type 1B + timestamp 8B + length 2B + tag 16B).
        let mut head = vec![0u8; 16 + 11 + TAG_LEN];
        stream
            .read_exact(&mut head)
            .await
            .map_err(|e| Error::Proxy(format!("shadowsocks: read 2022 header: {e}")))?;
        let (eih, fixed) = head.split_at_mut(16);

        // Identity subkey = BLAKE3.derive_key("shadowsocks 2022
        // identity subkey", master_PSK + salt).
        let mut key_material = Vec::with_capacity(self.config.master_key.len() + salt.len());
        key_material.extend_from_slice(&self.config.master_key);
        key_material.extend_from_slice(salt);
        let subkey = blake3::derive_key(EIH_SUBKEY_CONTEXT, &key_material);
        let mut eih_block = [0u8; 16];
        eih_block.copy_from_slice(eih);
        let key_len = kind.key_len();
        aes_block_decrypt(&subkey[..key_len], &mut eih_block)?;
        let user_hash = eih_block;

        let users = ctx.users.read().await;
        let mut found: Option<(String, Vec<u8>)> = None;
        for uuid in users.keys() {
            let psk = self.config.user_key_2022(uuid)?;
            if self.config.identity_hash(uuid)? == user_hash {
                found = Some((uuid.clone(), psk));
                break;
            }
        }
        drop(users);
        let Some((uuid, psk)) = found else {
            return Err(Error::Proxy(
                "shadowsocks: unknown user identity (EIH)".into(),
            ));
        };

        let mut cipher = SsCipher::new_v2(kind, &psk, salt);
        if !cipher.decrypt_packet(fixed) {
            return Err(Error::Proxy(
                "shadowsocks: 2022 fixed header failed authentication".into(),
            ));
        }
        let data_len = self.check_2022_fixed_header(fixed)?;
        let mut var = vec![0u8; data_len + TAG_LEN];
        stream
            .read_exact(&mut var)
            .await
            .map_err(|e| Error::Proxy(format!("shadowsocks: read 2022 variable header: {e}")))?;
        if !cipher.decrypt_packet(&mut var) {
            return Err(Error::Proxy(
                "shadowsocks: 2022 variable header failed authentication".into(),
            ));
        }
        var.truncate(data_len);
        self.config.salt_cache.check_and_insert(salt)?;
        Ok(Authed {
            uuid,
            user_key: psk,
            dec: cipher,
            first_payload: var,
            request_salt: salt.to_vec(),
        })
    }

    /// 2022 ChaCha20 auth: no EIH exists for ChaCha (AES-only), so
    /// trial-decrypt the fixed header chunk with each user's PSK,
    /// like classic mode.
    async fn auth_2022_trial<S>(
        &self,
        stream: &mut S,
        salt: &[u8],
        ctx: &Arc<InboundCtx>,
    ) -> Result<Authed, Error>
    where
        S: AsyncRead + Unpin,
    {
        let kind = self.config.kind;
        let mut fixed = [0u8; 11 + TAG_LEN];
        stream
            .read_exact(&mut fixed)
            .await
            .map_err(|e| Error::Proxy(format!("shadowsocks: read 2022 header: {e}")))?;
        let users: Vec<String> = ctx.users.read().await.keys().cloned().collect();
        for uuid in &users {
            let psk = self.config.user_key_2022(uuid)?;
            let mut cipher = SsCipher::new_v2(kind, &psk, salt);
            let mut trial = fixed;
            if !cipher.decrypt_packet(&mut trial) {
                continue;
            }
            let data_len = self.check_2022_fixed_header(&trial)?;
            let mut var = vec![0u8; data_len + TAG_LEN];
            stream.read_exact(&mut var).await.map_err(|e| {
                Error::Proxy(format!("shadowsocks: read 2022 variable header: {e}"))
            })?;
            if !cipher.decrypt_packet(&mut var) {
                return Err(Error::Proxy(
                    "shadowsocks: 2022 variable header failed authentication".into(),
                ));
            }
            var.truncate(data_len);
            self.config.salt_cache.check_and_insert(salt)?;
            return Ok(Authed {
                uuid: uuid.clone(),
                user_key: psk,
                dec: cipher,
                first_payload: var,
                request_salt: salt.to_vec(),
            });
        }
        Err(Error::Proxy(
            "shadowsocks: authentication failed (no user key decrypted the header)".into(),
        ))
    }

    /// Validate a decrypted 2022 fixed header chunk (`type 1B +
    /// timestamp 8B + length 2B`); returns the variable-header
    /// plaintext length.
    fn check_2022_fixed_header(&self, fixed: &[u8]) -> Result<usize, Error> {
        if fixed[0] != 0 {
            return Err(Error::Proxy(format!(
                "shadowsocks: invalid 2022 stream type {}",
                fixed[0]
            )));
        }
        let ts = u64::from_be_bytes(fixed[1..9].try_into().unwrap());
        if now_unix().abs_diff(ts) > TIMESTAMP_MAX_DIFF_SECS {
            return Err(Error::Proxy(format!(
                "shadowsocks: 2022 timestamp {ts} too far from now"
            )));
        }
        let len = u16::from_be_bytes(fixed[9..11].try_into().unwrap()) as usize;
        if len == 0 || len > V2_MAX_CHUNK {
            return Err(Error::Proxy(format!(
                "shadowsocks: invalid 2022 header length {len}"
            )));
        }
        Ok(len)
    }
}

impl crate::proxy::InboundHandler for ShadowsocksHandler {
    fn handle<S>(
        &self,
        stream: S,
        ctx: Arc<InboundCtx>,
        meta: &crate::fallback::ConnMeta,
    ) -> impl std::future::Future<Output = Result<(), Error>> + Send
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        self.handle_ss(stream, ctx, meta)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traffic::TrafficCounter;
    use shadowsocks_crypto::v1 as ss_v1;
    use tokio::io::AsyncWriteExt;

    fn test_config_classic() -> Arc<ShadowsocksConfig> {
        Arc::new(ShadowsocksConfig::from_panel("aes-128-gcm", "").unwrap())
    }

    #[test]
    fn cipher_names_map_like_go() {
        assert_eq!(
            parse_cipher_name("aes-128-gcm").unwrap(),
            CipherKind::AES_128_GCM
        );
        assert_eq!(
            parse_cipher_name("aead_aes_256_gcm").unwrap(),
            CipherKind::AES_256_GCM
        );
        assert_eq!(
            parse_cipher_name("chacha20-poly1305").unwrap(),
            CipherKind::CHACHA20_POLY1305
        );
        assert_eq!(
            parse_cipher_name("CHACHA20-IETF-POLY1305").unwrap(),
            CipherKind::CHACHA20_POLY1305
        );
        assert_eq!(
            parse_cipher_name("2022-blake3-aes-256-gcm").unwrap(),
            CipherKind::AEAD2022_BLAKE3_AES_256_GCM
        );
        assert!(parse_cipher_name("aes-128-cfb").is_err());
        assert!(parse_cipher_name("none").is_err());
        assert!(parse_cipher_name("plain").is_err());
    }

    #[test]
    fn config_validation_mirrors_go_failure_modes() {
        // 2022 cipher without server_key.
        assert!(ShadowsocksConfig::from_panel("2022-blake3-aes-128-gcm", "").is_err());
        // Classic cipher with server_key set (Go would take the broken 2022 path).
        assert!(ShadowsocksConfig::from_panel("aes-128-gcm", "aGVsbG8=").is_err());
        // 2022 server_key of the wrong length (16-byte cipher, 5-byte key).
        assert!(ShadowsocksConfig::from_panel(
            "2022-blake3-aes-128-gcm",
            "aGVsbG8=" // "hello"
        )
        .is_err());
        // 2022 server_key that is not base64 at all.
        assert!(
            ShadowsocksConfig::from_panel("2022-blake3-aes-128-gcm", "!!!not-base64!!!").is_err()
        );
        // Valid 2022 config: 16-byte key, base64.
        let key_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [7u8; 16]);
        let cfg = ShadowsocksConfig::from_panel("2022-blake3-aes-128-gcm", &key_b64).unwrap();
        assert!(cfg.is_2022());
        assert!(cfg.supports_eih());
        assert_eq!(cfg.salt_len(), 16);
        // 2022 user key = first 16 bytes of the uuid string.
        assert_eq!(
            cfg.user_key_2022("00112233-4455-6677-8899-aabbccddeeff")
                .unwrap(),
            b"00112233-4455-66"
        );
        // 2022-ChaCha has no EIH.
        let cfg = ShadowsocksConfig::from_panel(
            "2022-blake3-chacha20-poly1305",
            &base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [7u8; 32]),
        )
        .unwrap();
        assert!(!cfg.supports_eih());
    }

    #[test]
    fn classic_aead_chunk_round_trip_and_wrong_key_fails() {
        let kind = CipherKind::AES_128_GCM;
        let mut master = vec![0u8; kind.key_len()];
        ss_v1::openssl_bytes_to_key(b"00112233-4455-6677-8899-aabbccddeeff", &mut master);
        let salt = [9u8; 16];
        // Client encrypts a length chunk + payload chunk.
        let mut enc = SsCipher::new_v1(kind, &master, &salt);
        let mut len_chunk = vec![0u8; 2 + TAG_LEN];
        len_chunk[..2].copy_from_slice(&5u16.to_be_bytes());
        enc.encrypt_packet(&mut len_chunk);
        let mut payload = b"hello".to_vec();
        payload.resize(5 + TAG_LEN, 0);
        enc.encrypt_packet(&mut payload);
        // Server decrypts with the same key.
        let mut dec = SsCipher::new_v1(kind, &master, &salt);
        assert!(dec.decrypt_packet(&mut len_chunk));
        assert_eq!(u16::from_be_bytes([len_chunk[0], len_chunk[1]]), 5);
        assert!(dec.decrypt_packet(&mut payload));
        assert_eq!(&payload[..5], b"hello");
        // Wrong password: the tag must not verify.
        let mut wrong = vec![0u8; kind.key_len()];
        ss_v1::openssl_bytes_to_key(b"wrong-password", &mut wrong);
        let mut dec2 = SsCipher::new_v1(kind, &wrong, &salt);
        assert!(!dec2.decrypt_packet(&mut len_chunk));
    }

    #[test]
    fn aead2022_tcp_cipher_round_trip() {
        let kind = CipherKind::AEAD2022_BLAKE3_AES_256_GCM;
        let psk = [3u8; 32];
        let salt = [5u8; 32];
        let mut enc = SsCipher::new_v2(kind, &psk, &salt);
        // Fixed header chunk: type 0, timestamp, length 3.
        let mut fixed = vec![0u8; 11 + TAG_LEN];
        fixed[0] = 0;
        fixed[1..9].copy_from_slice(&now_unix().to_be_bytes());
        fixed[9..11].copy_from_slice(&3u16.to_be_bytes());
        enc.encrypt_packet(&mut fixed);
        let mut data = b"abc".to_vec();
        data.resize(3 + TAG_LEN, 0);
        enc.encrypt_packet(&mut data);
        let mut dec = SsCipher::new_v2(kind, &psk, &salt);
        assert!(dec.decrypt_packet(&mut fixed));
        assert_eq!(fixed[0], 0);
        assert_eq!(u16::from_be_bytes([fixed[9], fixed[10]]), 3);
        assert!(dec.decrypt_packet(&mut data));
        assert_eq!(&data[..3], b"abc");
    }

    #[test]
    fn eih_encrypt_decrypt_round_trip() {
        // Client side: EIH = AES-ECB(identity_subkey, identity_hash),
        // identity_subkey = BLAKE3.derive_key(ctx, master + salt).
        let master = [11u8; 16];
        let salt = [13u8; 16];
        let uuid = "00112233-4455-6677-8899-aabbccddeeff";
        let cfg = ShadowsocksConfig::from_panel(
            "2022-blake3-aes-128-gcm",
            &base64::Engine::encode(&base64::engine::general_purpose::STANDARD, master),
        )
        .unwrap();
        let hash = cfg.identity_hash(uuid).unwrap();
        let mut key_material = Vec::new();
        key_material.extend_from_slice(&master);
        key_material.extend_from_slice(&salt);
        let subkey = blake3::derive_key(EIH_SUBKEY_CONTEXT, &key_material);
        let mut eih = hash;
        aes_block_encrypt(&subkey[..16], &mut eih).unwrap();
        // Server side: decrypt with the same subkey → the hash.
        let mut out = eih;
        aes_block_decrypt(&subkey[..16], &mut out).unwrap();
        assert_eq!(out, hash);
        assert_ne!(eih, hash); // the EIH on the wire is not the bare hash
    }

    #[test]
    fn ss_address_round_trip() {
        let mut buf = Vec::new();
        encode_ss_address(&Address::Domain("example.com".into()), 443, &mut buf);
        let (a, p, n) = parse_ss_address(&buf).unwrap();
        assert_eq!(a, Address::Domain("example.com".into()));
        assert_eq!(p, 443);
        assert_eq!(n, buf.len());
        let mut buf = Vec::new();
        encode_ss_address(&Address::Ipv6("::1".parse().unwrap()), 8080, &mut buf);
        let (a, p, _) = parse_ss_address(&buf).unwrap();
        assert_eq!(a, Address::Ipv6("::1".parse().unwrap()));
        assert_eq!(p, 8080);
        assert!(parse_ss_address(&[2, 1, 2, 3]).is_err()); // VLESS-style type 2 is invalid here
    }

    #[test]
    fn salt_replay_is_rejected() {
        let cache = SaltReplayCache::new();
        assert!(cache.check_and_insert(b"salt-1").is_ok());
        assert!(cache.check_and_insert(b"salt-1").is_err());
        assert!(cache.check_and_insert(b"salt-2").is_ok());
    }

    // --- end-to-end TCP tests (client built with the same crypto) ---

    fn test_ctx(users: Vec<(String, i64)>, ss: Option<Arc<ShadowsocksConfig>>) -> Arc<InboundCtx> {
        use std::collections::HashMap;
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

    async fn echo_upstream() -> u16 {
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = upstream.local_addr().unwrap().port();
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
        port
    }

    /// Classic AEAD client: salt + encrypted length/payload chunks.
    struct ClassicClient {
        stream: tokio::net::TcpStream,
        enc: SsCipher,
        dec: SsCipher,
        salt: Vec<u8>,
    }

    impl ClassicClient {
        async fn connect(
            port: u16,
            kind: CipherKind,
            password: &str,
            salt: &[u8],
        ) -> io::Result<Self> {
            let mut master = vec![0u8; kind.key_len()];
            ss_v1::openssl_bytes_to_key(password.as_bytes(), &mut master);
            let stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
            Ok(Self {
                stream,
                enc: SsCipher::new_v1(kind, &master, salt),
                dec: SsCipher::new_v1(kind, &master, salt),
                salt: salt.to_vec(),
            })
        }

        async fn write_chunk(&mut self, plaintext: &[u8]) -> io::Result<()> {
            let mut buf = Vec::with_capacity(plaintext.len() + TAG_LEN);
            buf.extend_from_slice(plaintext);
            buf.resize(plaintext.len() + TAG_LEN, 0);
            self.enc.encrypt_packet(&mut buf);
            self.stream.write_all(&buf).await
        }

        async fn write_len_chunk(&mut self, len: usize) -> io::Result<()> {
            let mut buf = vec![0u8; 2 + TAG_LEN];
            buf[..2].copy_from_slice(&(len as u16).to_be_bytes());
            self.enc.encrypt_packet(&mut buf);
            self.stream.write_all(&buf).await
        }

        /// Send salt + one length/payload chunk pair.
        async fn send_first(&mut self, plaintext: &[u8]) -> io::Result<()> {
            self.stream.write_all(&self.salt).await?;
            self.write_len_chunk(plaintext.len()).await?;
            self.write_chunk(plaintext).await
        }
    }

    #[tokio::test]
    async fn ss_tcp_end_to_end_classic() {
        let upstream_port = echo_upstream().await;
        let uuid_str = "00112233-4455-6677-8899-aabbccddeeff".to_string();
        let ctx = test_ctx(vec![(uuid_str.clone(), 1)], Some(test_config_classic()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inbound_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = crate::proxy::serve_inbound("shadowsocks", listener, ctx).await;
        });

        let kind = CipherKind::AES_128_GCM;
        let salt = [42u8; 16];
        let mut client = ClassicClient::connect(inbound_port, kind, &uuid_str, &salt)
            .await
            .unwrap();
        // First chunk plaintext: SS address (127.0.0.1:upstream_port) + "hello".
        let mut first = Vec::new();
        encode_ss_address(
            &Address::Ipv4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            upstream_port,
            &mut first,
        );
        first.extend_from_slice(b"hello");
        client.send_first(&first).await.unwrap();
        // The server's response uses its own salt: re-key the decrypt cipher.
        // (Read the salt first, then rebuild the cipher with the client password.)
        let mut resp_salt = vec![0u8; 16];
        client.stream.read_exact(&mut resp_salt).await.unwrap();
        let mut master = vec![0u8; kind.key_len()];
        ss_v1::openssl_bytes_to_key(uuid_str.as_bytes(), &mut master);
        client.dec = SsCipher::new_v1(kind, &master, &resp_salt);
        // Now read length + payload chunks (salt already consumed).
        let mut len_chunk = [0u8; 2 + TAG_LEN];
        client.stream.read_exact(&mut len_chunk).await.unwrap();
        assert!(client.dec.decrypt_packet(&mut len_chunk));
        let len = u16::from_be_bytes([len_chunk[0], len_chunk[1]]) as usize;
        assert_eq!(len, 5);
        let mut payload = vec![0u8; len + TAG_LEN];
        client.stream.read_exact(&mut payload).await.unwrap();
        assert!(client.dec.decrypt_packet(&mut payload));
        assert_eq!(&payload[..5], b"hello");

        // Wrong password: the connection is dropped without a response.
        let mut bad = ClassicClient::connect(inbound_port, kind, "wrong-password", &[43u8; 16])
            .await
            .unwrap();
        bad.send_first(&first).await.unwrap();
        // The server drops the connection without a response. It
        // closes with unread data in its buffer (the payload chunk),
        // so Linux sends RST: the client sees EOF *or*
        // ConnectionReset — both mean "no response".
        let mut probe = [0u8; 1];
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            bad.stream.read(&mut probe),
        )
        .await
        .unwrap();
        match res {
            Ok(0) => {}
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
            other => panic!("expected EOF or ConnectionReset, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn ss_tcp_end_to_end_2022_eih() {
        let upstream_port = echo_upstream().await;
        let uuid_str = "00112233-4455-6677-8899-aabbccddeeff".to_string();
        let master_psk = [9u8; 16];
        let key_b64 =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, master_psk);
        let cfg =
            Arc::new(ShadowsocksConfig::from_panel("2022-blake3-aes-128-gcm", &key_b64).unwrap());
        let ctx = test_ctx(vec![(uuid_str.clone(), 1)], Some(cfg.clone()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inbound_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = crate::proxy::serve_inbound("shadowsocks", listener, ctx).await;
        });

        let kind = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
        let user_psk = cfg.user_key_2022(&uuid_str).unwrap();
        let salt = [77u8; 16];
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", inbound_port))
            .await
            .unwrap();
        // salt
        stream.write_all(&salt).await.unwrap();
        // EIH
        let hash = cfg.identity_hash(&uuid_str).unwrap();
        let mut key_material = Vec::new();
        key_material.extend_from_slice(&master_psk);
        key_material.extend_from_slice(&salt);
        let subkey = blake3::derive_key(EIH_SUBKEY_CONTEXT, &key_material);
        let mut eih = hash;
        aes_block_encrypt(&subkey[..16], &mut eih).unwrap();
        stream.write_all(&eih).await.unwrap();
        // Fixed header chunk: type 0, timestamp, length of the variable header.
        let mut var_plain = Vec::new();
        encode_ss_address(
            &Address::Ipv4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            upstream_port,
            &mut var_plain,
        );
        var_plain.extend_from_slice(&0u16.to_be_bytes()); // no padding
        var_plain.extend_from_slice(b"hello");
        let mut enc = SsCipher::new_v2(kind, &user_psk, &salt);
        let mut fixed = vec![0u8; 11 + TAG_LEN];
        fixed[0] = 0;
        fixed[1..9].copy_from_slice(&now_unix().to_be_bytes());
        fixed[9..11].copy_from_slice(&(var_plain.len() as u16).to_be_bytes());
        enc.encrypt_packet(&mut fixed);
        stream.write_all(&fixed).await.unwrap();
        let mut var = var_plain.clone();
        var.resize(var_plain.len() + TAG_LEN, 0);
        enc.encrypt_packet(&mut var);
        stream.write_all(&var).await.unwrap();

        // Response: salt + fixed header (type 1, ts, request salt, len) + payload.
        let mut resp_salt = vec![0u8; 16];
        stream.read_exact(&mut resp_salt).await.unwrap();
        let mut dec = SsCipher::new_v2(kind, &user_psk, &resp_salt);
        let mut resp_fixed = vec![0u8; 11 + 16 + TAG_LEN];
        stream.read_exact(&mut resp_fixed).await.unwrap();
        assert!(dec.decrypt_packet(&mut resp_fixed));
        assert_eq!(resp_fixed[0], 1);
        assert_eq!(&resp_fixed[9..25], &salt[..]); // echoes the request salt
        let resp_len = u16::from_be_bytes([resp_fixed[25], resp_fixed[26]]) as usize;
        assert_eq!(resp_len, 5);
        let mut payload = vec![0u8; resp_len + TAG_LEN];
        stream.read_exact(&mut payload).await.unwrap();
        assert!(dec.decrypt_packet(&mut payload));
        assert_eq!(&payload[..5], b"hello");
    }
}
