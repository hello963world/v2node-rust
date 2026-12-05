//! VMess inbound — AEAD authentication only (Phase 2).
//!
//! Implements the server side of the VMess AEAD protocol as spoken by
//! current xray-core (`proxy/vmess/aead`, `proxy/vmess/encoding`),
//! which is what the Go v2node embeds: its VMess inbound is
//! `VMessInboundConfig{}` (empty) with per-user accounts
//! `VMessAccount{ID: uuid, Security: "auto"}` (see `AUDIT.md` §5.2),
//! so the client picks the body cipher per connection and the server
//! must accept either one.
//!
//! Wire format (server side, per connection):
//!
//! ```text
//! AuthID (16) | AEAD(header length) (18) | nonce (8) | AEAD(header) (L+16)
//! | body chunks … | sealed-empty terminator chunk
//! ```
//!
//! * **AuthID** — `AES-128-ECB` encrypt (key
//!   `KDF16(cmdKey, "AES Auth ID Encryption")`) of
//!   `[timestamp u64 BE][rand u32][CRC32-IEEE(first 12 bytes) u32 BE]`.
//!   `cmdKey = MD5(UUID || "c48619fe-8f02-49e0-b9e9-edf763e17e21")`.
//!   The timestamp must satisfy `|t - now| <= 120 s` — exactly the
//!   window xray's `AuthIDDecoderHolder.Match` enforces
//!   (`proxy/vmess/aead/authid.go`: `> 120` is rejected; Project X
//!   docs say the same: "within 120 seconds of the actual time").
//!   AuthIDs are remembered for 120 s and rejected on replay.
//! * **KDF** — nested HMAC-SHA256 ("VMess AEAD KDF" as the innermost
//!   key, each path element wrapping the previous HMAC as its hash
//!   function), per `proxy/vmess/aead/kdf.go`. Salt constants:
//!   `"VMess Header AEAD Key[_Length]"`, `"VMess Header AEAD
//!   Nonce[_Length]"`, `"AEAD Resp Header Len Key/IV"`,
//!   `"AEAD Resp Header Key/IV"`, `"AES Auth ID Encryption"`.
//!   Header length/payload keys are `KDF16(cmdKey, salt, authID,
//!   nonce)`, nonces `KDF(cmdKey, salt, authID, nonce)[:12]`,
//!   AAD = the encrypted AuthID, cipher always AES-128-GCM.
//! * **Plain header** — version (1) | body IV (16) | body key (16) |
//!   response-header byte (1) | option (1) | `(paddingLen << 4) |
//!   security` (1) | reserved (1) | command (1) | port (2, BE —
//!   **before** the address, unlike Trojan) | address | padding |
//!   FNV-1a-32 checksum (4, BE) over everything before it.
//!   Security byte: `3` = AES-128-GCM, `4` = ChaCha20-Poly1305
//!   (chosen by the client; `"auto"` on the Go account means exactly
//!   these two). Anything else is rejected, as xray's
//!   `DecodeRequestBody` only implements those two.
//!   Options: `0x01` chunk stream (required — the deprecated basic
//!   format is not implemented), `0x04` chunk masking (SHAKE-128
//!   over the body IV), `0x08` global padding (requires masking),
//!   `0x10` authenticated length (length field itself AEAD-sealed
//!   with `KDF16(bodyKey, "auth_len")`).
//! * **Body chunks** — `[length: u16 BE, masked or AEAD-sealed]
//!   [AEAD ciphertext incl. 16-byte tag][padding]`.
//!   Chunk nonce = `count u16 BE || bodyIV[2..12]`, count starting
//!   at 0 and incrementing per chunk, independently for the body
//!   cipher and (when enabled) the length cipher. ChaCha20 key =
//!   `MD5(key) || MD5(MD5(key))` (32 bytes). The stream ends with a
//!   sealed-empty chunk: wire length `== 16 (tag) + padding`,
//!   which the reader treats as EOF *without* consuming the tag /
//!   padding bytes — exactly `xray/common/crypto/auth.go`
//!   `AuthenticationReader.readInternal`.
//!   SHAKE consumption order per chunk (encoder and decoder must
//!   agree): padding-length u16 first, then length-mask u16.
//! * **Response header** — plaintext `[responseHeader, option=0, 0,
//!   0]`; length + payload sealed with AES-128-GCM under keys
//!   derived from `responseBodyKey/IV = SHA256(requestBodyKey/IV)
//!   [:16]`, KDF salts `"AEAD Resp Header Len Key/IV"` and
//!   `"AEAD Resp Header Key/IV"`, no AAD. The response body uses
//!   the same chunk format with the response body key/IV; its
//!   authenticated-length key still derives from the *request*
//!   body key (`server.go EncodeResponseBody`), as implemented here.
//! * **Session replay** — `(user, bodyKey, bodyIV)` is remembered
//!   for 3 minutes (`SessionHistory`, xray `encoding/server.go`)
//!   and a duplicate is rejected.
//!
//! NOT implemented (explicit errors, never silent drops):
//! the legacy MD5/`alterId` authentication (deprecated in xray;
//! current clients send AEAD), the basic (non-chunked) body format,
//! security types other than AES-128-GCM / ChaCha20-Poly1305
//! (legacy CFB, none, zero), UDP command, and Mux
//! (`v1.mux.cool`). VMess over WS/gRPC/XHTTP transports is a
//! transport-layer concern (not in this phase) — this handler
//! speaks VMess over the raw stream it is given (plain TCP or the
//! TLS-decrypted stream from `serve_tls_inbound`).
//!
//! Byte-compatibility evidence: the unit tests pin KDF, AuthID,
//! header-seal, response-header, ChaCha key and chunk vectors
//! computed with an independent Python port of the same spec
//! (`/tmp/vmess_ref.py`, derived from the V2Fly spec and the
//! xray-core sources above) — see the `REFERENCE VECTORS` comment
//! in the tests. No published xray test vector for VMess AEAD was
//! found; the vectors below are cross-implementation checks
//! (Python port vs this Rust code), not xray-issued vectors, and
//! are labelled as such in `RUST_REWRITE_PLAN.md` §4.
//! Interop against a real xray client is still an open Phase 4 gate.

use crate::error::Error;
use crate::limiter::TokenBucket;
use crate::proxy::{Address, InboundCtx, InboundHandler};
use crate::traffic::TrafficCounter;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes128;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use chacha20poly1305::ChaCha20Poly1305;
use md5::Md5;
use sha2::{Digest, Sha256};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// AuthID timestamp window, seconds. Matches xray
/// `proxy/vmess/aead/authid.go` (`> 120` is rejected) and the
/// Project X docs ("within 120 seconds of the actual time").
pub const TIME_WINDOW_SECS: i64 = 120;

/// Session `(user, bodyKey, bodyIV)` replay retention, matching
/// xray `SessionHistory` (`time.Minute * 3`).
pub const SESSION_REPLAY_TTL: Duration = Duration::from_secs(180);

/// Max plaintext bytes per body chunk (spec: length max `2^14`).
pub const MAX_CHUNK_PLAIN: usize = 16384;
/// Max wire bytes of one chunk: plaintext + 16-byte tag + 64 padding.
const MAX_WIRE_CHUNK: usize = MAX_CHUNK_PLAIN + 16 + 64;
/// Max decrypted request-header length we accept (a real header is
/// < 300 bytes; this only bounds the allocation).
pub const MAX_HEADER_LEN: usize = 4096;
/// Max plaintext bytes written per response chunk (xray's
/// `ChunkStreamWriter` slices at 8192).
const WRITE_CHUNK_PLAIN: usize = 8192;

const OPT_CHUNK_STREAM: u8 = 0x01;
const OPT_CHUNK_MASKING: u8 = 0x04;
const OPT_GLOBAL_PADDING: u8 = 0x08;
const OPT_AUTHENTICATED_LENGTH: u8 = 0x10;

const CMD_TCP: u8 = 1;
const CMD_UDP: u8 = 2;
const CMD_MUX: u8 = 3;

const KDF_SALT: &[u8] = b"VMess AEAD KDF";
const CMD_KEY_SUFFIX: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";

// ---------------------------------------------------------------------------
// KDF — nested HMAC-SHA256 (xray proxy/vmess/aead/kdf.go)
// ---------------------------------------------------------------------------

/// One level of the recursive hash: an HMAC-like construction whose
/// underlying hash is itself a [`HashState`] (SHA-256 at the bottom,
/// the previous level above it). Mirrors Go's `hash2` trick and the
/// `RecursiveHash` port in vmess-aead-python.
#[derive(Clone)]
enum HashState {
    Sha256(Sha256),
    Rec(Box<RecState>),
}

#[derive(Clone)]
struct RecState {
    inner: HashState,
    outer: HashState,
    out_pad: [u8; 64],
}

impl HashState {
    fn update(&mut self, data: &[u8]) {
        match self {
            HashState::Sha256(h) => sha2::digest::Update::update(h, data),
            HashState::Rec(r) => r.inner.update(data),
        }
    }

    fn finalize(self) -> [u8; 32] {
        match self {
            HashState::Sha256(h) => h.finalize().into(),
            HashState::Rec(r) => {
                let inner_result = r.inner.finalize();
                let mut outer = r.outer;
                outer.update(&r.out_pad);
                outer.update(&inner_result);
                outer.finalize()
            }
        }
    }
}

fn recursive_hash_create(key: &[u8], hasher: HashState) -> HashState {
    let mut in_pad = [0u8; 64];
    let mut out_pad = [0u8; 64];
    for i in 0..64 {
        let b = if i < key.len() { key[i] } else { 0 };
        in_pad[i] = b ^ 0x36;
        out_pad[i] = b ^ 0x5c;
    }
    let mut inner = hasher.clone();
    inner.update(&in_pad);
    HashState::Rec(Box::new(RecState {
        inner,
        outer: hasher,
        out_pad,
    }))
}

/// `KDF(key, path...)`: innermost HMAC key is `"VMess AEAD KDF"`,
/// each path element wraps the previous level.
pub fn kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    let mut cur = recursive_hash_create(KDF_SALT, HashState::Sha256(Sha256::new()));
    for p in path {
        cur = recursive_hash_create(p, cur);
    }
    cur.update(key);
    cur.finalize()
}

/// First 16 bytes of [`kdf`] (AES-128 key length).
pub fn kdf16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    let full = kdf(key, path);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

/// First 12 bytes of [`kdf`] (AEAD nonce length).
pub fn kdf12(key: &[u8], path: &[&[u8]]) -> [u8; 12] {
    let full = kdf(key, path);
    let mut out = [0u8; 12];
    out.copy_from_slice(&full[..12]);
    out
}

/// `CmdKey = MD5(UUID || "c48619fe-8f02-49e0-b9e9-edf763e17e21")`.
pub fn cmd_key(uuid: &[u8; 16]) -> [u8; 16] {
    let mut input = [0u8; 52];
    input[..16].copy_from_slice(uuid);
    input[16..].copy_from_slice(CMD_KEY_SUFFIX);
    Md5::digest(input).into()
}

/// FNV-1a 32-bit hash (request-header checksum).
pub fn fnv1a32(data: &[u8]) -> u32 {
    let mut h: u32 = 0x811c9dc5;
    for &b in data {
        h ^= b as u32;
        h = h.wrapping_mul(0x01000193);
    }
    h
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// AuthID
// ---------------------------------------------------------------------------

/// Build an AuthID for `timestamp` (client side / tests):
/// AES-128-ECB encrypt of `[timestamp BE u64][rand u32][CRC32-IEEE]`.
pub fn create_auth_id(cmd_key: &[u8; 16], timestamp: i64, rand: [u8; 4]) -> [u8; 16] {
    let key = kdf16(cmd_key, &[b"AES Auth ID Encryption"]);
    let mut plain = [0u8; 16];
    plain[..8].copy_from_slice(&timestamp.to_be_bytes());
    plain[8..12].copy_from_slice(&rand);
    let crc = crc32fast::hash(&plain[..12]);
    plain[12..16].copy_from_slice(&crc.to_be_bytes());
    let cipher = Aes128::new_from_slice(&key).expect("AES-128 key length is 16");
    let mut block = aes::cipher::generic_array::GenericArray::clone_from_slice(&plain);
    cipher.encrypt_block(&mut block);
    block.into()
}

/// Decrypt an AuthID. `Ok` only when the CRC-32 check passes, in
/// which case the timestamp is returned; a CRC failure means this
/// is not this user's AuthID (the caller tries the next user).
pub fn open_auth_id(cmd_key: &[u8; 16], auth_id: &[u8; 16]) -> Result<(i64, [u8; 4]), Error> {
    let key = kdf16(cmd_key, &[b"AES Auth ID Encryption"]);
    let cipher = Aes128::new_from_slice(&key).expect("AES-128 key length is 16");
    let mut block = aes::cipher::generic_array::GenericArray::clone_from_slice(auth_id);
    cipher.decrypt_block(&mut block);
    let plain: [u8; 16] = block.into();
    let crc = crc32fast::hash(&plain[..12]);
    if crc != u32::from_be_bytes(plain[12..16].try_into().unwrap()) {
        return Err(Error::Proxy("vmess: auth id CRC mismatch".into()));
    }
    let ts = i64::from_be_bytes(plain[..8].try_into().unwrap());
    let mut rand = [0u8; 4];
    rand.copy_from_slice(&plain[8..12]);
    Ok((ts, rand))
}

/// xray's timestamp rule: negative timestamps are rejected outright;
/// otherwise `|t - now| > 120` is rejected.
pub fn timestamp_valid(ts: i64, now: i64) -> bool {
    ts >= 0 && (ts - now).abs() <= TIME_WINDOW_SECS
}

// ---------------------------------------------------------------------------
// Request header (AEAD seal / open)
// ---------------------------------------------------------------------------

fn aes_gcm(key: &[u8; 16]) -> Aes128Gcm {
    Aes128Gcm::new_from_slice(key).expect("AES-128-GCM key length is 16")
}

/// Seal a plaintext request header (client side / tests).
/// Returns `AuthID || sealed_len(18) || nonce(8) || sealed_header`.
pub fn seal_request_header(
    cmd_key: &[u8; 16],
    plain_header: &[u8],
    auth_id: &[u8; 16],
    nonce: &[u8; 8],
) -> Vec<u8> {
    let len_key = kdf16(cmd_key, &[b"VMess Header AEAD Key_Length", auth_id, nonce]);
    let len_nonce = kdf12(
        cmd_key,
        &[b"VMess Header AEAD Nonce_Length", auth_id, nonce],
    );
    let sealed_len = aes_gcm(&len_key)
        .encrypt(
            Nonce::from_slice(&len_nonce),
            Payload {
                msg: &(plain_header.len() as u16).to_be_bytes(),
                aad: auth_id,
            },
        )
        .expect("AES-GCM seal cannot fail with a valid key/nonce");
    let hdr_key = kdf16(cmd_key, &[b"VMess Header AEAD Key", auth_id, nonce]);
    let hdr_nonce = kdf12(cmd_key, &[b"VMess Header AEAD Nonce", auth_id, nonce]);
    let sealed_hdr = aes_gcm(&hdr_key)
        .encrypt(
            Nonce::from_slice(&hdr_nonce),
            Payload {
                msg: plain_header,
                aad: auth_id,
            },
        )
        .expect("AES-GCM seal cannot fail with a valid key/nonce");
    let mut out = Vec::with_capacity(16 + 18 + 8 + sealed_hdr.len());
    out.extend_from_slice(auth_id);
    out.extend_from_slice(&sealed_len);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&sealed_hdr);
    out
}

/// Open the sealed header-length field. Returns the plaintext
/// header length in bytes.
pub fn open_header_length(
    cmd_key: &[u8; 16],
    auth_id: &[u8; 16],
    nonce: &[u8; 8],
    sealed_len: &[u8; 18],
) -> Result<u16, Error> {
    let len_key = kdf16(cmd_key, &[b"VMess Header AEAD Key_Length", auth_id, nonce]);
    let len_nonce = kdf12(
        cmd_key,
        &[b"VMess Header AEAD Nonce_Length", auth_id, nonce],
    );
    let plain = aes_gcm(&len_key)
        .decrypt(
            Nonce::from_slice(&len_nonce),
            Payload {
                msg: sealed_len,
                aad: auth_id,
            },
        )
        .map_err(|_| Error::Proxy("vmess: header length AEAD open failed".into()))?;
    Ok(u16::from_be_bytes([plain[0], plain[1]]))
}

/// Open the sealed request header payload.
pub fn open_header(
    cmd_key: &[u8; 16],
    auth_id: &[u8; 16],
    nonce: &[u8; 8],
    sealed_header: &[u8],
) -> Result<Vec<u8>, Error> {
    let hdr_key = kdf16(cmd_key, &[b"VMess Header AEAD Key", auth_id, nonce]);
    let hdr_nonce = kdf12(cmd_key, &[b"VMess Header AEAD Nonce", auth_id, nonce]);
    aes_gcm(&hdr_key)
        .decrypt(
            Nonce::from_slice(&hdr_nonce),
            Payload {
                msg: sealed_header,
                aad: auth_id,
            },
        )
        .map_err(|_| Error::Proxy("vmess: header AEAD open failed".into()))
}

// ---------------------------------------------------------------------------
// Plain request header
// ---------------------------------------------------------------------------

/// Body cipher negotiated by the client (`"auto"` on the Go
/// account resolves to one of these two).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmessSecurity {
    Aes128Gcm = 3,
    ChaCha20Poly1305 = 4,
}

impl VmessSecurity {
    fn from_byte(b: u8) -> Result<Self, Error> {
        match b {
            3 => Ok(VmessSecurity::Aes128Gcm),
            4 => Ok(VmessSecurity::ChaCha20Poly1305),
            other => Err(Error::Proxy(format!(
                "vmess: unsupported body security {other} (only AES-128-GCM(3) and ChaCha20-Poly1305(4) are implemented)"
            ))),
        }
    }
}

/// A decrypted VMess request header.
#[derive(Debug, Clone)]
pub struct VmessRequest {
    pub body_key: [u8; 16],
    pub body_iv: [u8; 16],
    /// Byte the server must echo in the response header.
    pub response_header: u8,
    /// Option bits (chunk stream / masking / padding / auth length).
    pub option: u8,
    pub security: VmessSecurity,
    /// 1 = TCP, 2 = UDP, 3 = Mux.
    pub command: u8,
    pub port: u16,
    pub address: Address,
}

impl VmessRequest {
    pub fn chunk_stream(&self) -> bool {
        self.option & OPT_CHUNK_STREAM != 0
    }
    pub fn chunk_masking(&self) -> bool {
        self.option & OPT_CHUNK_MASKING != 0
    }
    pub fn global_padding(&self) -> bool {
        self.option & OPT_GLOBAL_PADDING != 0
    }
    pub fn authenticated_length(&self) -> bool {
        self.option & OPT_AUTHENTICATED_LENGTH != 0
    }
}

/// Parse a decrypted request header (validates version, FNV-1a
/// checksum and exact length). Layout: version | body IV | body
/// key | response header | option | `(paddingLen << 4) | security`
/// | reserved | command | port (BE) | address | padding | checksum.
/// Note the port comes *before* the address (unlike Trojan).
pub fn parse_plain_header(buf: &[u8]) -> Result<VmessRequest, Error> {
    if buf.len() < 42 {
        return Err(Error::Proxy("vmess: header too short".into()));
    }
    if buf[0] != 1 {
        return Err(Error::Proxy(format!(
            "vmess: unsupported version {}",
            buf[0]
        )));
    }
    let mut body_iv = [0u8; 16];
    body_iv.copy_from_slice(&buf[1..17]);
    let mut body_key = [0u8; 16];
    body_key.copy_from_slice(&buf[17..33]);
    let response_header = buf[33];
    let option = buf[34];
    let padding_len = (buf[35] >> 4) as usize;
    let security = VmessSecurity::from_byte(buf[35] & 0x0F)?;
    // buf[36] is reserved.
    let command = buf[37];
    let (port, address, mut pos) = if command == CMD_MUX {
        // xray maps Mux to v1.mux.cool:0; there is no address/port.
        (0, Address::Domain("v1.mux.cool".into()), 38)
    } else {
        if buf.len() < 41 {
            return Err(Error::Proxy(
                "vmess: header too short for port/address".into(),
            ));
        }
        let port = u16::from_be_bytes([buf[38], buf[39]]);
        let (address, consumed) = Address::parse(buf, 40)?;
        (port, address, 40 + consumed)
    };
    pos += padding_len;
    if buf.len() != pos + 4 {
        return Err(Error::Proxy(format!(
            "vmess: header length mismatch (len {}, expected {})",
            buf.len(),
            pos + 4
        )));
    }
    let expected = fnv1a32(&buf[..buf.len() - 4]);
    let actual = u32::from_be_bytes(buf[buf.len() - 4..].try_into().unwrap());
    if expected != actual {
        return Err(Error::Proxy("vmess: header checksum mismatch".into()));
    }
    Ok(VmessRequest {
        body_key,
        body_iv,
        response_header,
        option,
        security,
        command,
        port,
        address,
    })
}

/// Build a plaintext request header (client side / tests).
#[allow(clippy::too_many_arguments)]
pub fn build_plain_header(
    body_iv: &[u8; 16],
    body_key: &[u8; 16],
    response_header: u8,
    option: u8,
    security: VmessSecurity,
    command: u8,
    port: u16,
    address: &Address,
    padding: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.push(1);
    out.extend_from_slice(body_iv);
    out.extend_from_slice(body_key);
    out.push(response_header);
    out.push(option);
    out.push(((padding.len() as u8) << 4) | (security as u8));
    out.push(0); // reserved
    out.push(command);
    if command != CMD_MUX {
        out.extend_from_slice(&port.to_be_bytes());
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
    out.extend_from_slice(padding);
    let checksum = fnv1a32(&out);
    out.extend_from_slice(&checksum.to_be_bytes());
    out
}

// ---------------------------------------------------------------------------
// Response header
// ---------------------------------------------------------------------------

/// Response body key/IV: `SHA256(requestBodyKey/IV)[:16]`.
pub fn response_body_key_iv(body_key: &[u8; 16], body_iv: &[u8; 16]) -> ([u8; 16], [u8; 16]) {
    let rk = Sha256::digest(body_key);
    let riv = Sha256::digest(body_iv);
    let mut key = [0u8; 16];
    let mut iv = [0u8; 16];
    key.copy_from_slice(&rk[..16]);
    iv.copy_from_slice(&riv[..16]);
    (key, iv)
}

/// Seal the response header: `[responseHeader, option=0, 0, 0]`,
/// length + payload AES-128-GCM sealed with keys derived from the
/// response body key/IV (no AAD). Returns `sealed_len(18) ||
/// sealed_payload(20)`.
pub fn seal_response_header(
    body_key: &[u8; 16],
    body_iv: &[u8; 16],
    response_header: u8,
) -> Vec<u8> {
    let (resp_key, resp_iv) = response_body_key_iv(body_key, body_iv);
    let plain: [u8; 4] = [response_header, 0, 0, 0];
    let len_key = kdf16(&resp_key, &[b"AEAD Resp Header Len Key"]);
    let len_nonce = kdf12(&resp_iv, &[b"AEAD Resp Header Len IV"]);
    let sealed_len = aes_gcm(&len_key)
        .encrypt(
            Nonce::from_slice(&len_nonce),
            Payload {
                msg: &(plain.len() as u16).to_be_bytes(),
                aad: b"",
            },
        )
        .expect("AES-GCM seal cannot fail with a valid key/nonce");
    let pay_key = kdf16(&resp_key, &[b"AEAD Resp Header Key"]);
    let pay_nonce = kdf12(&resp_iv, &[b"AEAD Resp Header IV"]);
    let sealed_pay = aes_gcm(&pay_key)
        .encrypt(
            Nonce::from_slice(&pay_nonce),
            Payload {
                msg: &plain,
                aad: b"",
            },
        )
        .expect("AES-GCM seal cannot fail with a valid key/nonce");
    let mut out = Vec::with_capacity(sealed_len.len() + sealed_pay.len());
    out.extend_from_slice(&sealed_len);
    out.extend_from_slice(&sealed_pay);
    out
}

/// Open a sealed response header (client side / tests). Returns
/// the echoed response-header byte.
pub fn open_response_header(
    body_key: &[u8; 16],
    body_iv: &[u8; 16],
    sealed: &[u8],
) -> Result<u8, Error> {
    if sealed.len() < 18 {
        return Err(Error::Proxy("vmess: response header too short".into()));
    }
    let (resp_key, resp_iv) = response_body_key_iv(body_key, body_iv);
    let len_key = kdf16(&resp_key, &[b"AEAD Resp Header Len Key"]);
    let len_nonce = kdf12(&resp_iv, &[b"AEAD Resp Header Len IV"]);
    let len_plain = aes_gcm(&len_key)
        .decrypt(
            Nonce::from_slice(&len_nonce),
            Payload {
                msg: &sealed[..18],
                aad: b"",
            },
        )
        .map_err(|_| Error::Proxy("vmess: response header length AEAD open failed".into()))?;
    let len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
    if sealed.len() < 18 + len + 16 {
        return Err(Error::Proxy("vmess: response header truncated".into()));
    }
    let pay_key = kdf16(&resp_key, &[b"AEAD Resp Header Key"]);
    let pay_nonce = kdf12(&resp_iv, &[b"AEAD Resp Header IV"]);
    let plain = aes_gcm(&pay_key)
        .decrypt(
            Nonce::from_slice(&pay_nonce),
            Payload {
                msg: &sealed[18..18 + len + 16],
                aad: b"",
            },
        )
        .map_err(|_| Error::Proxy("vmess: response header AEAD open failed".into()))?;
    if plain.len() < 4 {
        return Err(Error::Proxy("vmess: response header too short".into()));
    }
    Ok(plain[0])
}

// ---------------------------------------------------------------------------
// Body chunk crypto
// ---------------------------------------------------------------------------

/// ChaCha20-Poly1305 key from a 16-byte body key (xray
/// `GenerateChacha20Poly1305Key`): `MD5(key) || MD5(MD5(key))`.
pub fn chacha20_key(key16: &[u8; 16]) -> [u8; 32] {
    let first = Md5::digest(key16);
    let second = Md5::digest(first);
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&first);
    out[16..].copy_from_slice(&second);
    out
}

enum BodyCipher {
    Aes(Box<Aes128Gcm>),
    ChaCha(ChaCha20Poly1305),
}

/// One direction's chunk AEAD state: cipher + body IV + the
/// per-chunk counter. The nonce is `count u16 BE || iv[2..12]`
/// (xray `GenerateChunkNonce` overwrites the first two IV bytes
/// with the counter and truncates to 12 bytes).
pub struct ChunkCipher {
    cipher: BodyCipher,
    iv: [u8; 16],
    count: u16,
}

impl ChunkCipher {
    pub fn new(security: VmessSecurity, key: &[u8; 16], iv: &[u8; 16]) -> Self {
        let cipher = match security {
            VmessSecurity::Aes128Gcm => BodyCipher::Aes(Box::new(aes_gcm(key))),
            VmessSecurity::ChaCha20Poly1305 => BodyCipher::ChaCha(
                ChaCha20Poly1305::new_from_slice(&chacha20_key(key))
                    .expect("ChaCha20-Poly1305 key length is 32"),
            ),
        };
        Self {
            cipher,
            iv: *iv,
            count: 0,
        }
    }

    fn nonce(&self) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[..2].copy_from_slice(&self.count.to_be_bytes());
        n[2..12].copy_from_slice(&self.iv[2..12]);
        n
    }

    /// Seal one chunk; advances the counter (also for the empty
    /// terminator chunk — the reader does not advance its counter
    /// for the terminator, matching xray).
    pub fn seal(&mut self, plain: &[u8]) -> Vec<u8> {
        let nonce = self.nonce();
        self.count = self.count.wrapping_add(1);
        match &self.cipher {
            BodyCipher::Aes(c) => c
                .encrypt(Nonce::from_slice(&nonce), plain)
                .expect("AES-GCM seal cannot fail with a valid key/nonce"),
            BodyCipher::ChaCha(c) => c
                .encrypt(Nonce::from_slice(&nonce), plain)
                .expect("ChaCha20-Poly1305 seal cannot fail with a valid key/nonce"),
        }
    }

    /// Open one chunk; advances the counter on success only.
    pub fn open(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        let nonce = self.nonce();
        let out = match &self.cipher {
            BodyCipher::Aes(c) => c.decrypt(Nonce::from_slice(&nonce), ciphertext),
            BodyCipher::ChaCha(c) => c.decrypt(Nonce::from_slice(&nonce), ciphertext),
        }
        .map_err(|_| Error::Proxy("vmess: body chunk AEAD open failed".into()))?;
        self.count = self.count.wrapping_add(1);
        Ok(out)
    }
}

/// SHAKE-128 stream over the body IV, yielding the u16 values the
/// chunk-masking / global-padding options consume. One instance
/// per direction, shared by padding-length and mask reads, in
/// that order per chunk.
pub struct ShakeMasker {
    reader: Box<dyn XofReader + Send>,
}

impl ShakeMasker {
    pub fn new(iv: &[u8; 16]) -> Self {
        let mut h = sha3::Shake128::default();
        h.update(iv);
        Self {
            reader: Box::new(h.finalize_xof()),
        }
    }

    pub fn next_u16(&mut self) -> u16 {
        let mut b = [0u8; 2];
        self.reader.read(&mut b);
        u16::from_be_bytes(b)
    }
}

// ---------------------------------------------------------------------------
// Chunk reader / writer (async, over any stream)
// ---------------------------------------------------------------------------

/// Reads VMess body chunks, returning plaintext. `None` is the
/// sealed-empty terminator chunk (wire length `== 16 + padding`).
pub struct ChunkReader<R> {
    inner: R,
    body: ChunkCipher,
    /// Separate cipher/counter for the length field when the
    /// authenticated-length option is set.
    len_cipher: Option<ChunkCipher>,
    masker: Option<ShakeMasker>,
    global_padding: bool,
    /// Reused wire buffer (ciphertext + padding of one chunk).
    buf: Box<[u8; MAX_WIRE_CHUNK]>,
}

impl<R: AsyncRead + Unpin> ChunkReader<R> {
    /// `len_key_source` is the key the authenticated-length key
    /// derives from — the *request* body key in both directions
    /// (xray `server.go` / `client.go`).
    pub fn new(
        inner: R,
        security: VmessSecurity,
        body_key: &[u8; 16],
        body_iv: &[u8; 16],
        len_key_source: &[u8; 16],
        option: u8,
    ) -> Result<Self, Error> {
        if option & OPT_CHUNK_STREAM == 0 {
            return Err(Error::Proxy(
                "vmess: non-chunked (basic) body format is not implemented".into(),
            ));
        }
        if option & OPT_GLOBAL_PADDING != 0 && option & OPT_CHUNK_MASKING == 0 {
            return Err(Error::Proxy(
                "vmess: global padding without chunk masking is not supported".into(),
            ));
        }
        let len_cipher = if option & OPT_AUTHENTICATED_LENGTH != 0 {
            Some(ChunkCipher::new(
                security,
                &kdf16(len_key_source, &[b"auth_len"]),
                body_iv,
            ))
        } else {
            None
        };
        Ok(Self {
            inner,
            body: ChunkCipher::new(security, body_key, body_iv),
            len_cipher,
            masker: if option & OPT_CHUNK_MASKING != 0 {
                Some(ShakeMasker::new(body_iv))
            } else {
                None
            },
            global_padding: option & OPT_GLOBAL_PADDING != 0,
            buf: Box::new([0u8; MAX_WIRE_CHUNK]),
        })
    }

    /// Read one chunk. `Ok(None)` = terminator (end of stream);
    /// `Ok(Some(bytes))` = one plaintext chunk.
    pub async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, Error> {
        // 1. Length field (2 bytes, or 18 when authenticated-length).
        let field_len = if self.len_cipher.is_some() { 18 } else { 2 };
        let mut field = [0u8; 18];
        self.inner
            .read_exact(&mut field[..field_len])
            .await
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::UnexpectedEof {
                    Error::Proxy("vmess: body chunk: unexpected EOF".into())
                } else {
                    Error::Io(e)
                }
            })?;
        // 2. Padding length (SHAKE u16 % 64) — consumed before the
        //    length is decoded, exactly like xray's readSize().
        let padding_len = if self.global_padding {
            (self.masker.as_mut().unwrap().next_u16() % 64) as usize
        } else {
            0
        };
        // 3. Decode the length.
        let size = if let Some(lc) = self.len_cipher.as_mut() {
            let plain = lc
                .open(&field[..18])
                .map_err(|_| Error::Proxy("vmess: chunk length AEAD open failed".into()))?;
            u16::from_be_bytes([plain[0], plain[1]]) as usize + 16
        } else if let Some(m) = self.masker.as_mut() {
            let raw = u16::from_be_bytes([field[0], field[1]]) as usize;
            raw ^ m.next_u16() as usize
        } else {
            u16::from_be_bytes([field[0], field[1]]) as usize
        };
        // 4. Terminator: sealed-empty chunk (tag only + padding).
        //    Its tag/padding bytes stay unread on the wire — the
        //    peer half-closes after it, as in xray.
        if size == 16 + padding_len {
            return Ok(None);
        }
        if size < 16 + padding_len || size > MAX_WIRE_CHUNK {
            return Err(Error::Proxy(format!(
                "vmess: invalid body chunk size {size}"
            )));
        }
        self.inner.read_exact(&mut self.buf[..size]).await?;
        let ct_len = size - padding_len;
        self.body.open(&self.buf[..ct_len]).map(Some)
    }
}

/// Writes VMess body chunks (plaintext in, framed AEAD out).
pub struct ChunkWriter<W> {
    inner: W,
    body: ChunkCipher,
    len_cipher: Option<ChunkCipher>,
    masker: Option<ShakeMasker>,
    global_padding: bool,
}

impl<W: AsyncWrite + Unpin> ChunkWriter<W> {
    pub fn new(
        inner: W,
        security: VmessSecurity,
        body_key: &[u8; 16],
        body_iv: &[u8; 16],
        len_key_source: &[u8; 16],
        option: u8,
    ) -> Result<Self, Error> {
        if option & OPT_CHUNK_STREAM == 0 {
            return Err(Error::Proxy(
                "vmess: non-chunked (basic) body format is not implemented".into(),
            ));
        }
        if option & OPT_GLOBAL_PADDING != 0 && option & OPT_CHUNK_MASKING == 0 {
            return Err(Error::Proxy(
                "vmess: global padding without chunk masking is not supported".into(),
            ));
        }
        let len_cipher = if option & OPT_AUTHENTICATED_LENGTH != 0 {
            Some(ChunkCipher::new(
                security,
                &kdf16(len_key_source, &[b"auth_len"]),
                body_iv,
            ))
        } else {
            None
        };
        Ok(Self {
            inner,
            body: ChunkCipher::new(security, body_key, body_iv),
            len_cipher,
            masker: if option & OPT_CHUNK_MASKING != 0 {
                Some(ShakeMasker::new(body_iv))
            } else {
                None
            },
            global_padding: option & OPT_GLOBAL_PADDING != 0,
        })
    }

    /// Write one plaintext chunk (split into ≤ 8192-byte pieces).
    pub async fn write_chunk(&mut self, mut data: &[u8]) -> Result<(), Error> {
        if data.is_empty() {
            return Ok(());
        }
        while !data.is_empty() {
            let take = data.len().min(WRITE_CHUNK_PLAIN);
            let (piece, rest) = data.split_at(take);
            data = rest;
            self.write_one(piece).await?;
        }
        Ok(())
    }

    async fn write_one(&mut self, plain: &[u8]) -> Result<(), Error> {
        let sealed = self.body.seal(plain);
        // Padding length first, then the length mask — same SHAKE
        // order as the reader.
        let padding_len = if self.global_padding {
            (self.masker.as_mut().unwrap().next_u16() % 64) as usize
        } else {
            0
        };
        let wire_len = sealed.len() + padding_len;
        let mut frame = Vec::with_capacity(18 + wire_len);
        if let Some(lc) = self.len_cipher.as_mut() {
            let len_plain = (wire_len as u16 - 16).to_be_bytes();
            frame.extend_from_slice(&lc.seal(&len_plain));
        } else if let Some(m) = self.masker.as_mut() {
            let masked = (wire_len as u16) ^ m.next_u16();
            frame.extend_from_slice(&masked.to_be_bytes());
        } else {
            frame.extend_from_slice(&(wire_len as u16).to_be_bytes());
        }
        frame.extend_from_slice(&sealed);
        if padding_len > 0 {
            // Random padding (xray: crypto/rand). Content is
            // discarded by the reader.
            let mut pad = vec![0u8; padding_len];
            rand::RngCore::fill_bytes(&mut rand::rng(), &mut pad);
            frame.extend_from_slice(&pad);
        }
        self.inner.write_all(&frame).await?;
        Ok(())
    }

    /// Write the sealed-empty terminator chunk.
    pub async fn finish(&mut self) -> Result<(), Error> {
        self.write_one(&[]).await
    }

    pub async fn flush(&mut self) -> Result<(), Error> {
        Ok(self.inner.flush().await?)
    }
}

// ---------------------------------------------------------------------------
// Replay protection (AuthID 120 s, session 3 min — xray parity)
// ---------------------------------------------------------------------------

/// Per-inbound replay state, shared via [`InboundCtx`].
/// Pruned lazily on every insert; the maps stay tiny in practice
/// (one entry per connection, expiring in minutes).
/// Session identity for replay protection: (user UUID, body key, body IV).
type SessionId = ([u8; 16], [u8; 16], [u8; 16]);

#[derive(Default)]
pub struct VmessReplay {
    auth_ids: HashMap<[u8; 16], Instant>,
    sessions: HashMap<SessionId, Instant>,
}

impl VmessReplay {
    fn prune(&mut self, now: Instant) {
        self.auth_ids.retain(|_, exp| *exp > now);
        self.sessions.retain(|_, exp| *exp > now);
    }

    /// Returns `false` if this AuthID was already seen.
    pub fn check_auth_id(&mut self, auth_id: [u8; 16]) -> bool {
        let now = Instant::now();
        self.prune(now);
        if self.auth_ids.contains_key(&auth_id) {
            return false;
        }
        self.auth_ids
            .insert(auth_id, now + Duration::from_secs(TIME_WINDOW_SECS as u64));
        true
    }

    /// Returns `false` if this `(user, bodyKey, bodyIV)` session
    /// was already seen.
    pub fn check_session(&mut self, user: [u8; 16], body_key: [u8; 16], body_iv: [u8; 16]) -> bool {
        let now = Instant::now();
        self.prune(now);
        let key = (user, body_key, body_iv);
        if self.sessions.contains_key(&key) {
            return false;
        }
        self.sessions.insert(key, now + SESSION_REPLAY_TTL);
        true
    }
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

/// VMess handler (AEAD only, TCP only).
#[derive(Debug, Clone, Copy)]
pub struct VmessHandler;

impl InboundHandler for VmessHandler {
    fn handle<S>(
        &self,
        stream: S,
        ctx: Arc<InboundCtx>,
        meta: &crate::fallback::ConnMeta,
    ) -> impl std::future::Future<Output = Result<(), Error>> + Send
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        self.handle_vmess(stream, ctx, meta)
    }
}

impl VmessHandler {
    async fn handle_vmess<S>(
        &self,
        mut stream: S,
        ctx: Arc<InboundCtx>,
        meta: &crate::fallback::ConnMeta,
    ) -> Result<(), Error>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let started = std::time::Instant::now();
        // 1. AuthID — try every known user; a CRC match identifies
        //    the user (xray tries each registered decoder the same way).
        let mut auth_id = [0u8; 16];
        stream.read_exact(&mut auth_id).await?;
        let user_keys: Vec<(String, [u8; 16])> = ctx
            .users
            .read()
            .await
            .keys()
            .filter_map(|s| {
                uuid::Uuid::parse_str(s)
                    .ok()
                    .map(|u| (s.clone(), *u.as_bytes()))
            })
            .collect();
        let mut matched: Option<(String, [u8; 16])> = None;
        for (uuid_str, uuid_bytes) in &user_keys {
            match open_auth_id(&cmd_key(uuid_bytes), &auth_id) {
                Ok((ts, _rand)) => {
                    if !timestamp_valid(ts, unix_now_secs()) {
                        return Err(Error::Proxy(
                            "vmess: invalid timestamp, perhaps unsynchronized time".into(),
                        ));
                    }
                    matched = Some((uuid_str.clone(), *uuid_bytes));
                    break;
                }
                Err(_) => continue,
            }
        }
        let Some((uuid_str, uuid_bytes)) = matched else {
            return Err(Error::Proxy("vmess: unknown user".into()));
        };
        if !ctx.vmess_replay.lock().unwrap().check_auth_id(auth_id) {
            return Err(Error::Proxy("vmess: replayed request".into()));
        }
        let ck = cmd_key(&uuid_bytes);

        // 2. Sealed header length + nonce + sealed header.
        let mut sealed_len = [0u8; 18];
        stream.read_exact(&mut sealed_len).await?;
        let mut nonce = [0u8; 8];
        stream.read_exact(&mut nonce).await?;
        let header_len = open_header_length(&ck, &auth_id, &nonce, &sealed_len)?;
        if header_len as usize > MAX_HEADER_LEN {
            return Err(Error::Proxy(format!(
                "vmess: header too long ({header_len} bytes)"
            )));
        }
        let mut sealed_header = vec![0u8; header_len as usize + 16];
        stream.read_exact(&mut sealed_header).await?;
        let plain = open_header(&ck, &auth_id, &nonce, &sealed_header)?;
        let req = parse_plain_header(&plain)?;

        // 3. Command dispatch — only TCP is relayed.
        match req.command {
            CMD_UDP => {
                return Err(Error::Proxy(
                    "vmess: UDP is not implemented (TCP only)".into(),
                ));
            }
            CMD_MUX => {
                return Err(Error::Proxy(
                    "vmess: Mux (v1.mux.cool) is not implemented".into(),
                ));
            }
            CMD_TCP => {}
            other => {
                return Err(Error::Proxy(format!("vmess: unknown command {other}")));
            }
        }
        if !req.chunk_stream() {
            return Err(Error::Proxy(
                "vmess: non-chunked (basic) body format is not implemented".into(),
            ));
        }
        if !ctx
            .vmess_replay
            .lock()
            .unwrap()
            .check_session(uuid_bytes, req.body_key, req.body_iv)
        {
            return Err(Error::Proxy(
                "vmess: duplicated session id, possibly under replay attack".into(),
            ));
        }

        // 3b. UDP-over-TCP: a TCP-command request to the magic
        //     UoT target carries UDP inside the (decrypted) body
        //     — xray intercepts it at the outbound dial layer, so
        //     it is handled here instead of dialling (see
        //     `uot.rs`). The response header goes out first, as
        //     in the TCP path.
        if let Some(version) = crate::uot::version_for_target(&req.address) {
            let target = crate::proxy::target_string(&req.address, req.port);
            let response = seal_response_header(&req.body_key, &req.body_iv, req.response_header);
            stream.write_all(&response).await?;
            stream.flush().await?;
            let key = crate::node::user_tag(&ctx.tag, &uuid_str);
            let bucket = ctx.bucket_for(&uuid_str).await;
            let (up, down) =
                relay_vmess_uot(stream, &req, version, &key, &ctx.traffic, bucket).await;
            crate::proxy::emit_access(
                &ctx,
                meta,
                "vmess-uot",
                &uuid_str,
                target,
                started,
                up,
                down,
                "ok",
            )
            .await;
            return Ok(());
        }

        // 4. Connect upstream, then send the response header (xray
        //    sends it before dispatching the body).
        let target = crate::proxy::target_string(&req.address, req.port);
        let upstream = match req.address.connect_tcp(req.port).await {
            Ok(u) => u,
            Err(e) => {
                crate::proxy::emit_access(
                    &ctx,
                    meta,
                    "vmess",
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
        let response = seal_response_header(&req.body_key, &req.body_iv, req.response_header);
        stream.write_all(&response).await?;
        stream.flush().await?;

        // 5. Chunked relay with traffic counting + throttling.
        let key = crate::node::user_tag(&ctx.tag, &uuid_str);
        let bucket = ctx.bucket_for(&uuid_str).await;
        let (up, down) = vmess_relay(stream, upstream, &req, &key, &ctx.traffic, bucket).await;
        crate::proxy::emit_access(
            &ctx, meta, "vmess", &uuid_str, target, started, up, down, "ok",
        )
        .await;
        Ok(())
    }
}

/// VMess + UDP-over-TCP: the request target is the UoT magic
/// domain, so after the (already written) response header the
/// decrypted body is a UoT stream, not a TCP relay. The VMess
/// chunk layer has no byte-stream adapter, so two pump tasks
/// bridge it to a `tokio::io::duplex`: one decrypts chunks into
/// the duplex, the other seals duplex bytes back into chunks.
/// Counting/throttling happen inside the UoT relay on plaintext
/// bytes — exactly what `vmess_relay` counts for TCP.
async fn relay_vmess_uot<S>(
    client: S,
    req: &VmessRequest,
    version: u8,
    user_key: &str,
    traffic: &Arc<TrafficCounter>,
    bucket: Option<Arc<TokenBucket>>,
) -> (u64, u64)
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (resp_key, resp_iv) = response_body_key_iv(&req.body_key, &req.body_iv);
    let (client_rd, client_wr) = tokio::io::split(client);
    let (plain_a, plain_b) = tokio::io::duplex(64 * 1024);
    let (a_rd, a_wr) = tokio::io::split(plain_a);
    let (sec, body_key, body_iv, option) = (req.security, req.body_key, req.body_iv, req.option);

    // Client chunks -> plaintext into the duplex.
    let read_pump = tokio::spawn(async move {
        let mut a_wr = a_wr;
        let mut reader =
            match ChunkReader::new(client_rd, sec, &body_key, &body_iv, &body_key, option) {
                Ok(r) => r,
                Err(_) => return,
            };
        while let Ok(Some(plain)) = reader.next_chunk().await {
            if a_wr.write_all(&plain).await.is_err() {
                break;
            }
        }
        let _ = a_wr.shutdown().await;
    });

    // Duplex bytes -> sealed chunks back to the client.
    let write_pump = tokio::spawn(async move {
        let mut a_rd = a_rd;
        let mut writer =
            match ChunkWriter::new(client_wr, sec, &resp_key, &resp_iv, &body_key, option) {
                Ok(w) => w,
                Err(_) => return,
            };
        let mut buf = Box::new([0u8; 16384]);
        loop {
            match a_rd.read(&mut *buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if writer.write_chunk(&buf[..n]).await.is_err() {
                        break;
                    }
                    if writer.flush().await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        // End of the UoT session: sealed-empty terminator.
        let _ = writer.finish().await;
        let _ = writer.flush().await;
    });

    let result = crate::uot::relay_uot_stream(plain_b, version, user_key, traffic, bucket).await;
    read_pump.abort();
    write_pump.abort();
    result.unwrap_or((0, 0))
}

/// Bidirectional VMess relay: client chunks are decrypted to the
/// upstream (upload), upstream bytes are sealed into chunks for
/// the client (download). Plaintext bytes are counted per user
/// and both directions share one token bucket, like
/// [`crate::proxy::relay`].
async fn vmess_relay<S>(
    client: S,
    upstream: TcpStream,
    req: &VmessRequest,
    user_key: &str,
    traffic: &Arc<TrafficCounter>,
    bucket: Option<Arc<TokenBucket>>,
) -> (u64, u64)
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (resp_key, resp_iv) = response_body_key_iv(&req.body_key, &req.body_iv);
    let (client_rd, client_wr) = tokio::io::split(client);
    let (up_rd, mut up_wr) = tokio::io::split(upstream);

    let up_key = user_key.to_string();
    let down_key = user_key.to_string();
    let b1 = bucket.clone();
    let b2 = bucket;
    let (sec, body_key, body_iv, option) = (req.security, req.body_key, req.body_iv, req.option);

    // Client -> upstream: decrypt chunks, forward plaintext.
    let up_task = tokio::spawn(async move {
        let mut reader =
            match ChunkReader::new(client_rd, sec, &body_key, &body_iv, &body_key, option) {
                Ok(r) => r,
                Err(_) => return 0u64,
            };
        let mut total: u64 = 0;
        loop {
            match reader.next_chunk().await {
                Ok(Some(plain)) => {
                    let n = plain.len() as u64;
                    if let Some(b) = &b1 {
                        while !b.try_consume(n) {
                            let wait = b.wait_ms(n).max(1);
                            tokio::time::sleep(Duration::from_millis(wait)).await;
                        }
                    }
                    if up_wr.write_all(&plain).await.is_err() {
                        break;
                    }
                    total += n;
                }
                Ok(None) => break, // terminator
                Err(_) => break,
            }
        }
        let _ = up_wr.shutdown().await;
        total
    });

    // Upstream -> client: seal plaintext into chunks.
    let down_task = tokio::spawn(async move {
        let mut writer =
            match ChunkWriter::new(client_wr, sec, &resp_key, &resp_iv, &body_key, option) {
                Ok(w) => w,
                Err(_) => return 0u64,
            };
        let mut total: u64 = 0;
        let mut buf = Box::new([0u8; WRITE_CHUNK_PLAIN]);
        let mut up_rd = up_rd;
        loop {
            match up_rd.read(&mut *buf).await {
                Ok(0) => break,
                Ok(n) => {
                    let n64 = n as u64;
                    if let Some(b) = &b2 {
                        while !b.try_consume(n64) {
                            let wait = b.wait_ms(n64).max(1);
                            tokio::time::sleep(Duration::from_millis(wait)).await;
                        }
                    }
                    if writer.write_chunk(&buf[..n]).await.is_err() {
                        break;
                    }
                    total += n64;
                }
                Err(_) => break,
            }
        }
        // End of upstream: sealed-empty terminator, then close.
        let _ = writer.finish().await;
        let _ = writer.flush().await;
        total
    });

    let (up_n, down_n) = tokio::join!(up_task, down_task);
    let up_n = up_n.unwrap_or(0);
    let down_n = down_n.unwrap_or(0);
    traffic.tx(&up_key, up_n);
    traffic.rx(&down_key, down_n);
    (up_n, down_n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::{Handler, InboundCtx};
    use std::collections::HashMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // REFERENCE VECTORS — computed with an independent Python port
    // of the same spec (V2Fly spec + xray-core aead/encoding
    // sources) in /tmp/vmess_ref.py. Fixed inputs:
    // UUID 00112233-4455-6677-8899-aabbccddeeff,
    // timestamp 1700000000, rand 01020304, nonce a0..a7,
    // body_iv 00..0f, body_key 10..1f, response header 0x5a,
    // options 0x05 (chunk stream + masking), security AES-128-GCM,
    // TCP, port 443, domain example.com, no padding.
    // No published xray-issued VMess AEAD test vector was found;
    // these are cross-implementation (Python port vs Rust) checks.
    const UUID_STR: &str = "00112233-4455-6677-8899-aabbccddeeff";
    const UUID_BYTES: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];
    const BODY_IV: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    const BODY_KEY: [u8; 16] = [
        16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
    ];
    const NONCE: [u8; 8] = [0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7];

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn kdf_matches_reference_port() {
        assert_eq!(
            cmd_key(&UUID_BYTES).as_slice(),
            hex("d34482dca079f1e8ad37ff8d08a382cf").as_slice()
        );
        assert_eq!(
            kdf(&cmd_key(&UUID_BYTES), &[]).as_slice(),
            hex("58e79fbf915b34c31ff405cc6fd75b4df92a78693dd2d95e046b48bcfaaade86").as_slice()
        );
        assert_eq!(
            kdf16(&cmd_key(&UUID_BYTES), &[b"AES Auth ID Encryption"]).as_slice(),
            hex("870e934a0d8e955ec8df4c2ee2390b5d").as_slice()
        );
    }

    #[test]
    fn auth_id_matches_reference_port() {
        let ck = cmd_key(&UUID_BYTES);
        let auth_id = create_auth_id(&ck, 1_700_000_000, [0x01, 0x02, 0x03, 0x04]);
        assert_eq!(
            auth_id.as_slice(),
            hex("4956ee0376ea2ed789ef5a9574dbd77d").as_slice()
        );
        let (ts, rand) = open_auth_id(&ck, &auth_id).unwrap();
        assert_eq!(ts, 1_700_000_000);
        assert_eq!(rand, [0x01, 0x02, 0x03, 0x04]);
        // Another user's key cannot open it (CRC fails).
        let other = cmd_key(&[0x99u8; 16]);
        assert!(open_auth_id(&other, &auth_id).is_err());
        // Flipping one ciphertext byte breaks the CRC.
        let mut bad = auth_id;
        bad[0] ^= 1;
        assert!(open_auth_id(&ck, &bad).is_err());
    }

    #[test]
    fn timestamp_window_is_120s() {
        let now = 1_700_000_000i64;
        assert!(timestamp_valid(now, now));
        assert!(timestamp_valid(now - 120, now));
        assert!(timestamp_valid(now + 120, now));
        assert!(!timestamp_valid(now - 121, now));
        assert!(!timestamp_valid(now + 121, now));
        assert!(!timestamp_valid(-5, now));
    }

    #[test]
    fn header_seal_open_matches_reference_port() {
        let ck = cmd_key(&UUID_BYTES);
        let auth_id = create_auth_id(&ck, 1_700_000_000, [0x01, 0x02, 0x03, 0x04]);
        let plain = build_plain_header(
            &BODY_IV,
            &BODY_KEY,
            0x5a,
            0x05,
            VmessSecurity::Aes128Gcm,
            CMD_TCP,
            443,
            &Address::Domain("example.com".into()),
            &[],
        );
        assert_eq!(
            plain.as_slice(),
            hex("01000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f5a0503000101bb020b6578616d706c652e636f6d332bd5cf").as_slice()
        );
        let sealed = seal_request_header(&ck, &plain, &auth_id, &NONCE);
        assert_eq!(
            sealed.as_slice(),
            hex("4956ee0376ea2ed789ef5a9574dbd77debc318fc2016688f9bd97940f71c8897decaa0a1a2a3a4a5a6a74c97c27d62184ecd8a085fb9dcc7a839d99253c9f5425a43bafe2fe75de0dcd9b50bc36a53022ba9ccd7be7d150bb4d299707a51abf4ac0b6c92b89891520697d78ddc5a4f235b9d86").as_slice()
        );
        // Open it back through the server-side path.
        let len =
            open_header_length(&ck, &auth_id, &NONCE, sealed[16..34].try_into().unwrap()).unwrap();
        assert_eq!(len as usize, plain.len());
        let opened = open_header(&ck, &auth_id, &NONCE, &sealed[42..]).unwrap();
        assert_eq!(opened, plain);
        let req = parse_plain_header(&opened).unwrap();
        assert_eq!(req.port, 443);
        assert_eq!(req.address, Address::Domain("example.com".into()));
        assert_eq!(req.security, VmessSecurity::Aes128Gcm);
        assert_eq!(req.response_header, 0x5a);
        assert!(req.chunk_stream() && req.chunk_masking());
        assert_eq!(req.body_iv, BODY_IV);
        assert_eq!(req.body_key, BODY_KEY);
        // Wrong key fails the AEAD open.
        let other = cmd_key(&[0x77u8; 16]);
        assert!(open_header(&other, &auth_id, &NONCE, &sealed[42..]).is_err());
    }

    #[test]
    fn header_parse_rejects_bad_checksum_version_and_security() {
        let mut plain = build_plain_header(
            &BODY_IV,
            &BODY_KEY,
            0x5a,
            0x01,
            VmessSecurity::Aes128Gcm,
            CMD_TCP,
            80,
            &Address::Ipv4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            &[],
        );
        assert!(parse_plain_header(&plain).is_ok());
        // Bad checksum.
        let last = plain.len() - 1;
        plain[last] ^= 1;
        assert!(parse_plain_header(&plain).is_err());
        // Bad version.
        let mut plain = build_plain_header(
            &BODY_IV,
            &BODY_KEY,
            0x5a,
            0x01,
            VmessSecurity::Aes128Gcm,
            CMD_TCP,
            80,
            &Address::Ipv4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            &[],
        );
        plain[0] = 2;
        // Recompute the checksum so only the version is wrong.
        let c = fnv1a32(&plain[..plain.len() - 4]);
        let start = plain.len() - 4;
        let c_bytes = c.to_be_bytes();
        plain[start..].copy_from_slice(&c_bytes);
        assert!(parse_plain_header(&plain).is_err());
        // Legacy security byte (1 = AES-128-CFB) is rejected.
        let mut plain = build_plain_header(
            &BODY_IV,
            &BODY_KEY,
            0x5a,
            0x01,
            VmessSecurity::Aes128Gcm,
            CMD_TCP,
            80,
            &Address::Ipv4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            &[],
        );
        plain[35] = (plain[35] & 0xf0) | 1;
        let c = fnv1a32(&plain[..plain.len() - 4]);
        let start = plain.len() - 4;
        let c_bytes = c.to_be_bytes();
        plain[start..].copy_from_slice(&c_bytes);
        assert!(parse_plain_header(&plain).is_err());
    }

    #[test]
    fn response_header_matches_reference_port() {
        let sealed = seal_response_header(&BODY_KEY, &BODY_IV, 0x5a);
        assert_eq!(
            sealed.as_slice(),
            hex("9bdfb1639712b6a6348d0087b8d1af379ecf68afb5ebda5d6e4dc9c0f1e136aaf13fa36c72e1")
                .as_slice()
        );
        assert_eq!(
            open_response_header(&BODY_KEY, &BODY_IV, &sealed).unwrap(),
            0x5a
        );
        assert!(open_response_header(&BODY_KEY, &[0u8; 16], &sealed).is_err());
    }

    #[test]
    fn chacha_key_matches_reference_port() {
        assert_eq!(
            chacha20_key(&BODY_KEY).as_slice(),
            hex("1bf42e241816ba29ff5f307bb1bc1d168b39e04ece3e33ab822442d7e6cefd5f").as_slice()
        );
    }

    #[tokio::test]
    async fn body_chunks_match_reference_port() {
        // AES-128-GCM "hello", count 0, then the sealed-empty
        // terminator at count 1.
        let wire = hex("0015c76e58df1d1b6686ac14fce9bcc0f768b9c8beb10f")
            .into_iter()
            .chain(hex("00106334ec174d7c6cd918a0ee0a87d3d8a9").into_iter())
            .collect::<Vec<u8>>();
        let mut reader = ChunkReader::new(
            std::io::Cursor::new(wire),
            VmessSecurity::Aes128Gcm,
            &BODY_KEY,
            &BODY_IV,
            &BODY_KEY,
            0x01,
        )
        .unwrap();
        assert_eq!(
            reader.next_chunk().await.unwrap().as_deref(),
            Some(b"hello".as_slice())
        );
        assert_eq!(reader.next_chunk().await.unwrap(), None);

        // ChaCha20-Poly1305 "hello", count 0.
        let wire = hex("00158aa8b3dd9185f30769fd06639baa587ae610a3c4d5");
        let mut reader = ChunkReader::new(
            std::io::Cursor::new(wire),
            VmessSecurity::ChaCha20Poly1305,
            &BODY_KEY,
            &BODY_IV,
            &BODY_KEY,
            0x01,
        )
        .unwrap();
        // One chunk then EOF (no terminator in this vector).
        assert_eq!(
            reader.next_chunk().await.unwrap().as_deref(),
            Some(b"hello".as_slice())
        );

        // Masked + padded "hello" (options S|M|P), pad is 8 zero bytes.
        let wire = hex("195bc76e58df1d1b6686ac14fce9bcc0f768b9c8beb10f0000000000000000");
        let mut reader = ChunkReader::new(
            std::io::Cursor::new(wire),
            VmessSecurity::Aes128Gcm,
            &BODY_KEY,
            &BODY_IV,
            &BODY_KEY,
            0x0d,
        )
        .unwrap();
        assert_eq!(
            reader.next_chunk().await.unwrap().as_deref(),
            Some(b"hello".as_slice())
        );

        // Authenticated-length "hello" (options S|A).
        let wire =
            hex("a81f0b658605d9d5ea01c3c19e40bfac7f0cc76e58df1d1b6686ac14fce9bcc0f768b9c8beb10f");
        let mut reader = ChunkReader::new(
            std::io::Cursor::new(wire),
            VmessSecurity::Aes128Gcm,
            &BODY_KEY,
            &BODY_IV,
            &BODY_KEY,
            0x11,
        )
        .unwrap();
        assert_eq!(
            reader.next_chunk().await.unwrap().as_deref(),
            Some(b"hello".as_slice())
        );
    }

    /// In-memory round-trip of the chunk codec for every option
    /// combination and both ciphers, including a > 8192-byte
    /// payload (multi-chunk) and the terminator.
    #[tokio::test]
    async fn chunk_codec_roundtrip_all_options() {
        for security in [VmessSecurity::Aes128Gcm, VmessSecurity::ChaCha20Poly1305] {
            for option in [0x01u8, 0x05, 0x0d, 0x11, 0x15, 0x1d] {
                let payload: Vec<u8> = (0..20_000u16).map(|i| (i % 251) as u8).collect();
                let (a, b) = tokio::io::duplex(1 << 20);
                let payload_clone = payload.clone();
                let writer_task = tokio::spawn(async move {
                    let mut w =
                        ChunkWriter::new(a, security, &BODY_KEY, &BODY_IV, &BODY_KEY, option)
                            .unwrap();
                    w.write_chunk(&payload_clone).await.unwrap();
                    w.finish().await.unwrap();
                    w.flush().await.unwrap();
                });
                let mut reader =
                    ChunkReader::new(b, security, &BODY_KEY, &BODY_IV, &BODY_KEY, option).unwrap();
                let mut got = Vec::new();
                while let Some(chunk) = reader.next_chunk().await.unwrap() {
                    got.extend_from_slice(&chunk);
                }
                assert_eq!(got, payload, "security {security:?} option {option:#x}");
                writer_task.await.unwrap();
            }
        }
    }

    #[test]
    fn replay_state_rejects_duplicates_and_expires() {
        let mut replay = VmessReplay::default();
        assert!(replay.check_auth_id([1u8; 16]));
        assert!(!replay.check_auth_id([1u8; 16]));
        assert!(replay.check_auth_id([2u8; 16]));
        assert!(replay.check_session(UUID_BYTES, BODY_KEY, BODY_IV));
        assert!(!replay.check_session(UUID_BYTES, BODY_KEY, BODY_IV));
        assert!(replay.check_session(UUID_BYTES, BODY_KEY, [9u8; 16]));
    }

    // --- end-to-end handler tests ---

    fn test_ctx() -> Arc<InboundCtx> {
        let mut users = HashMap::new();
        users.insert(UUID_STR.to_string(), 1i64);
        Arc::new(InboundCtx {
            users: Arc::new(tokio::sync::RwLock::new(users)),
            traffic: Arc::new(TrafficCounter::new()),
            limiters: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
            tag: "test".to_string(),
            vmess_replay: Arc::new(std::sync::Mutex::new(VmessReplay::default())),
            shadowsocks: None,
            flow: String::new(),
            is_tls: false,
            network: "tcp".to_string(),
            fallbacks: None,
        })
    }

    async fn echo_listener() -> u16 {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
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

    #[allow(clippy::too_many_arguments)]
    fn build_request(
        uuid: &[u8; 16],
        security: VmessSecurity,
        option: u8,
        command: u8,
        port: u16,
        address: Address,
        body_key: [u8; 16],
        body_iv: [u8; 16],
    ) -> Vec<u8> {
        let ck = cmd_key(uuid);
        let auth_id = create_auth_id(&ck, unix_now_secs(), [0x11, 0x22, 0x33, 0x44]);
        let plain = build_plain_header(
            &body_iv,
            &body_key,
            0x5a,
            option,
            security,
            command,
            port,
            &address,
            &[],
        );
        seal_request_header(
            &ck,
            &plain,
            &auth_id,
            &[0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7],
        )
    }

    /// Full client flow against the handler over a duplex stream:
    /// header + one body chunk + terminator, then read the
    /// response header and the echoed chunk.
    async fn run_e2e(
        security: VmessSecurity,
        option: u8,
        ctx: Arc<InboundCtx>,
        upstream_port: u16,
    ) {
        let (client, server) = tokio::io::duplex(1 << 16);
        let handler = Handler::Vmess(VmessHandler);
        let ctx2 = Arc::clone(&ctx);
        let handler_task = tokio::spawn(async move {
            handler
                .handle(server, ctx2, &crate::fallback::ConnMeta::empty())
                .await
        });
        let (mut crd, mut cwr) = tokio::io::split(client);
        let header = build_request(
            &UUID_BYTES,
            security,
            option,
            CMD_TCP,
            upstream_port,
            Address::Ipv4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            BODY_KEY,
            BODY_IV,
        );
        cwr.write_all(&header).await.unwrap();
        // Body bytes are encoded with `encode_body` (the same
        // framing ChunkWriter produces, driven synchronously so
        // this test can keep the write half).
        let body = encode_body(security, option, b"hello vmess");
        cwr.write_all(&body).await.unwrap();
        cwr.flush().await.unwrap();

        // Response header (18-byte sealed length + 20-byte payload).
        let mut resp_raw = [0u8; 38];
        crd.read_exact(&mut resp_raw).await.unwrap();
        assert_eq!(
            open_response_header(&BODY_KEY, &BODY_IV, &resp_raw).unwrap(),
            0x5a
        );
        // Response body chunks.
        let (resp_key, resp_iv) = response_body_key_iv(&BODY_KEY, &BODY_IV);
        let mut reader =
            ChunkReader::new(crd, security, &resp_key, &resp_iv, &BODY_KEY, option).unwrap();
        assert_eq!(
            reader.next_chunk().await.unwrap().as_deref(),
            Some(b"hello vmess".as_slice())
        );
        assert_eq!(reader.next_chunk().await.unwrap(), None);
        let result = tokio::time::timeout(Duration::from_secs(5), handler_task)
            .await
            .expect("handler did not finish")
            .unwrap();
        assert!(result.is_ok(), "handler failed: {result:?}");
    }

    /// Encode one data chunk + terminator synchronously (test
    /// client side), mirroring ChunkWriter's framing.
    fn encode_body(security: VmessSecurity, option: u8, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut body = ChunkCipher::new(security, &BODY_KEY, &BODY_IV);
        let mut len_cipher = if option & OPT_AUTHENTICATED_LENGTH != 0 {
            Some(ChunkCipher::new(
                security,
                &kdf16(&BODY_KEY, &[b"auth_len"]),
                &BODY_IV,
            ))
        } else {
            None
        };
        let mut masker = if option & OPT_CHUNK_MASKING != 0 {
            Some(ShakeMasker::new(&BODY_IV))
        } else {
            None
        };
        let global_padding = option & OPT_GLOBAL_PADDING != 0;
        for plain in [data, b"".as_slice()] {
            let sealed = body.seal(plain);
            let padding_len = if global_padding {
                (masker.as_mut().unwrap().next_u16() % 64) as usize
            } else {
                0
            };
            let wire_len = sealed.len() + padding_len;
            if let Some(lc) = len_cipher.as_mut() {
                out.extend_from_slice(&lc.seal(&(wire_len as u16 - 16).to_be_bytes()));
            } else if let Some(m) = masker.as_mut() {
                out.extend_from_slice(&((wire_len as u16) ^ m.next_u16()).to_be_bytes());
            } else {
                out.extend_from_slice(&(wire_len as u16).to_be_bytes());
            }
            out.extend_from_slice(&sealed);
            out.extend(std::iter::repeat_n(0u8, padding_len));
        }
        out
    }

    #[tokio::test]
    async fn e2e_vmess_aes_gcm_masked() {
        let port = echo_listener().await;
        run_e2e(VmessSecurity::Aes128Gcm, 0x05, test_ctx(), port).await;
    }

    #[tokio::test]
    async fn e2e_vmess_chacha_padded_and_authlen() {
        let port = echo_listener().await;
        run_e2e(VmessSecurity::ChaCha20Poly1305, 0x1d, test_ctx(), port).await;
    }

    #[tokio::test]
    async fn e2e_vmess_rejects_wrong_uuid_and_udp_and_replay() {
        let port = echo_listener().await;
        let ctx = test_ctx();

        // Wrong UUID: header sealed under another user's key.
        {
            let (client, server) = tokio::io::duplex(1 << 16);
            let handler = Handler::Vmess(VmessHandler);
            let ctx2 = Arc::clone(&ctx);
            let task = tokio::spawn(async move {
                handler
                    .handle(server, ctx2, &crate::fallback::ConnMeta::empty())
                    .await
            });
            let mut cwr = client;
            let header = build_request(
                &[0x99u8; 16],
                VmessSecurity::Aes128Gcm,
                0x05,
                CMD_TCP,
                port,
                Address::Ipv4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
                BODY_KEY,
                BODY_IV,
            );
            let _ = cwr.write_all(&header).await;
            let result = tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .expect("handler did not finish")
                .unwrap();
            assert!(result.is_err(), "wrong UUID must be rejected");
        }

        // UDP command: valid auth, unsupported command.
        {
            let (client, server) = tokio::io::duplex(1 << 16);
            let handler = Handler::Vmess(VmessHandler);
            let ctx2 = Arc::clone(&ctx);
            let task = tokio::spawn(async move {
                handler
                    .handle(server, ctx2, &crate::fallback::ConnMeta::empty())
                    .await
            });
            let mut cwr = client;
            let header = build_request(
                &UUID_BYTES,
                VmessSecurity::Aes128Gcm,
                0x05,
                CMD_UDP,
                port,
                Address::Ipv4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
                BODY_KEY,
                BODY_IV,
            );
            let _ = cwr.write_all(&header).await;
            let result = tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .expect("handler did not finish")
                .unwrap();
            assert!(
                result.is_err(),
                "UDP command must be rejected, got {result:?}"
            );
        }

        // Replay: the exact same request bytes twice on one ctx.
        {
            let fixed_header = {
                let ck = cmd_key(&UUID_BYTES);
                let auth_id = create_auth_id(&ck, unix_now_secs(), [0xaa, 0xbb, 0xcc, 0xdd]);
                let plain = build_plain_header(
                    &BODY_IV,
                    &BODY_KEY,
                    0x5a,
                    0x05,
                    VmessSecurity::Aes128Gcm,
                    CMD_TCP,
                    port,
                    &Address::Ipv4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
                    &[],
                );
                seal_request_header(
                    &ck,
                    &plain,
                    &auth_id,
                    &[0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7],
                )
            };
            let body = encode_body(VmessSecurity::Aes128Gcm, 0x05, b"replay me");
            // First connection completes normally.
            {
                let (client, server) = tokio::io::duplex(1 << 16);
                let handler = Handler::Vmess(VmessHandler);
                let ctx2 = Arc::clone(&ctx);
                let task = tokio::spawn(async move {
                    handler
                        .handle(server, ctx2, &crate::fallback::ConnMeta::empty())
                        .await
                });
                let (mut crd, mut cwr) = tokio::io::split(client);
                cwr.write_all(&fixed_header).await.unwrap();
                cwr.write_all(&body).await.unwrap();
                let mut resp_raw = [0u8; 38];
                crd.read_exact(&mut resp_raw).await.unwrap();
                let (resp_key, resp_iv) = response_body_key_iv(&BODY_KEY, &BODY_IV);
                let mut reader = ChunkReader::new(
                    crd,
                    VmessSecurity::Aes128Gcm,
                    &resp_key,
                    &resp_iv,
                    &BODY_KEY,
                    0x05,
                )
                .unwrap();
                assert_eq!(
                    reader.next_chunk().await.unwrap().as_deref(),
                    Some(b"replay me".as_slice())
                );
                assert_eq!(reader.next_chunk().await.unwrap(), None);
                let result = tokio::time::timeout(Duration::from_secs(5), task)
                    .await
                    .expect("handler did not finish")
                    .unwrap();
                assert!(result.is_ok(), "first connection failed: {result:?}");
            }
            // Second connection with identical bytes is a replay.
            {
                let (client, server) = tokio::io::duplex(1 << 16);
                let handler = Handler::Vmess(VmessHandler);
                let ctx2 = Arc::clone(&ctx);
                let task = tokio::spawn(async move {
                    handler
                        .handle(server, ctx2, &crate::fallback::ConnMeta::empty())
                        .await
                });
                let mut cwr = client;
                let _ = cwr.write_all(&fixed_header).await;
                let _ = cwr.write_all(&body).await;
                let result = tokio::time::timeout(Duration::from_secs(5), task)
                    .await
                    .expect("handler did not finish")
                    .unwrap();
                assert!(result.is_err(), "replayed AuthID must be rejected");
            }
        }
    }

    /// Test-only verifier that accepts any server certificate (the
    /// server under test presents an rcgen self-signed cert).
    /// Never use outside tests.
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

    /// VMess over TLS: `serve_tls_inbound("vmess", …)` terminates
    /// TLS and the VMess handler serves the decrypted stream to
    /// the echo upstream — the path `node.rs` uses for
    /// `security == 1` VMess nodes.
    #[tokio::test]
    async fn e2e_vmess_over_tls() {
        use crate::proxy::serve_tls_inbound;
        use tokio_rustls::TlsAcceptor;

        let dir =
            std::env::temp_dir().join(format!("v2node-tls-vmess-test-{}", std::process::id()));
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

        let upstream_port = echo_listener().await;
        let ctx = test_ctx();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inbound_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = serve_tls_inbound("vmess", listener, acceptor, ctx).await;
        });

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

        let header = build_request(
            &UUID_BYTES,
            VmessSecurity::Aes128Gcm,
            0x05,
            CMD_TCP,
            upstream_port,
            Address::Ipv4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            BODY_KEY,
            BODY_IV,
        );
        tls.write_all(&header).await.unwrap();
        tls.write_all(&encode_body(VmessSecurity::Aes128Gcm, 0x05, b"tls vmess"))
            .await
            .unwrap();
        tls.flush().await.unwrap();
        let mut resp_raw = [0u8; 38];
        tls.read_exact(&mut resp_raw).await.unwrap();
        assert_eq!(
            open_response_header(&BODY_KEY, &BODY_IV, &resp_raw).unwrap(),
            0x5a
        );
        let (resp_key, resp_iv) = response_body_key_iv(&BODY_KEY, &BODY_IV);
        let mut reader = ChunkReader::new(
            tls,
            VmessSecurity::Aes128Gcm,
            &resp_key,
            &resp_iv,
            &BODY_KEY,
            0x05,
        )
        .unwrap();
        assert_eq!(
            reader.next_chunk().await.unwrap().as_deref(),
            Some(b"tls vmess".as_slice())
        );
        assert_eq!(reader.next_chunk().await.unwrap(), None);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
