//! ML-DSA-65 signing for REALITY — Phase 3c follow-up.
//!
//! xray's REALITY server can optionally authenticate itself with an
//! ML-DSA-65 signature over the TLS handshake transcript, so a client
//! that configured `mldsa65_verify` can be sure it is talking to the
//! real server (and not a decoy that merely copied the static X25519
//! public key). The protocol, verified against xray-core
//! `transport/internet/reality/reality.go` (`UConn.VerifyPeerCertificate`)
//! and the `xtls/reality` server fork (`handshake_server_tls13.go`):
//!
//! * The server holds an ML-DSA-65 signing key derived from a 32-byte
//!   seed (`xray mldsa65` prints that seed, base64 RawURLEncoding;
//!   the panel sends it as `mldsa65_seed`).
//! * Per connection the server signs, with the ML-DSA-65 key,
//!   `HMAC-SHA512(auth_key, ed25519_pubkey || ClientHello.Raw ||
//!   ServerHello.Raw)` — the HMAC state is cumulative: the Ed25519
//!   public key first, then the raw ClientHello handshake message,
//!   then the raw ServerHello handshake message. The signature is
//!   deterministic with an empty context (`SignDeterministic(msg, nil)`).
//! * The 3309-byte signature is placed in the certificate's **first**
//!   extension (OID `0.0`, a placeholder — the xray client reads
//!   `Extensions[0].Value` regardless of OID), as the value of an
//!   OCTET STRING. The client verifies it with the 1952-byte public
//!   key it configured as `mldsa65_verify`.
//! * Clients without `mldsa65_verify` ignore the extension entirely,
//!   so enabling this is backward-compatible.
//!
//! ## Why this needs a custom rustls provider
//!
//! The signature covers `ServerHello.Raw`, but stock rustls generates
//! the ServerHello internally — after the certificate resolver has
//! already returned the certificate. So the resolver must *predict*
//! the exact ServerHello bytes rustls will emit, sign the prediction,
//! and then make rustls emit exactly that prediction. That is done
//! with a per-connection [`CryptoProvider`]:
//!
//! * The resolver generates the server random (32 bytes) and the
//!   ephemeral X25519 keypair itself, predicts the ServerHello
//!   (see [`predict_server_hello`]), signs, and builds the cert.
//! * A custom [`SecureRandom`] returns the resolver's server random
//!   for the first 32-byte fill (rustls's `ConnectionRandoms::new`
//!   fills exactly 32 bytes for the server random, right after the
//!   resolver runs — verified in rustls 0.23.48 `server/hs.rs`),
//!   and delegates everything else to ring's RNG. The random is
//!   passed through a thread-local because `CryptoProvider.secure_random`
//!   is a `&'static dyn SecureRandom` — it cannot hold per-connection
//!   state. This is sound because the whole ClientHello → ServerHello
//!   flight is generated synchronously inside one
//!   `process_new_packets` poll (no `.await` between the resolver and
//!   the random being consumed), so the resolver and the fill run on
//!   the same thread. If a future rustls ever awaited in between, the
//!   fill would fall back to fresh randomness and the client's ML-DSA
//!   verification would fail closed (handshake rejected, never silently
//!   accepted).
//! * A custom X25519-only [`SupportedKxGroup`] ([`SlottedX25519`])
//!   makes rustls emit exactly the resolver's ephemeral public key:
//!   the resolver registers the ephemeral secret in a global map
//!   keyed by the client's ephemeral public key (fresh random per
//!   connection, so the key is unique in practice), and the group's
//!   `start_and_complete` — which rustls calls with the peer's key
//!   share — looks it up. X25519-only is safe here: REALITY
//!   authentication itself requires the client's X25519 share, and
//!   ring's default provider has no X25519MLKEM768 group, so a
//!   client offering the hybrid share also offers X25519 and rustls
//!   picks X25519 (client `named_groups` order) with no retry.
//!
//! ## Known limitations (honest list)
//!
//! * **HelloRetryRequest is not supported with ML-DSA.** If a client
//!   offered only X25519MLKEM768, rustls would ask it to retry with
//!   X25519 — but the ML-DSA signature is bound to the *first*
//!   ClientHello, whose raw bytes the resolver cannot re-derive on
//!   the second attempt. The resolver returns `None` in that case
//!   (handshake fails) instead of emitting a signature the client
//!   would reject. No real REALITY client does this: xray's client
//!   (Go `crypto/tls`) and the uTLS Chrome fingerprint always offer
//!   X25519 in the first ClientHello.
//! * The ML-DSA signature is only as good as the prediction: any
//!   rustls behaviour change that alters the ServerHello bytes
//!   (new extensions, different ordering) breaks verification, fail
//!   closed. The end-to-end test in `reality::tests` verifies the
//!   signature over the *actual* bytes rustls emits, so a rustls
//!   upgrade that changes the flight fails loudly in CI instead of
//!   silently in production.

use crate::error::Error;
use crate::reality::ClientHelloInfo;
use base64::Engine;
use ml_dsa::{Keypair, MlDsa65, Signer, Verifier};
use pkcs8::EncodePrivateKey;
use ring::hmac;
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, GetRandomFailed, SecureRandom,
    SharedSecret, SupportedKxGroup,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert, ServerSessionMemoryCache};
use rustls::sign::CertifiedKey;
use rustls::version;
use rustls::{CipherSuite, NamedGroup, ServerConfig};
use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, OnceLock};
use x25519_dalek::{PublicKey, StaticSecret};

/// ML-DSA-65 public-key length (bytes), FIPS 204.
pub const MLDSA65_PUBLIC_KEY_LEN: usize = 1952;
/// ML-DSA-65 signature length (bytes), FIPS 204.
pub const MLDSA65_SIGNATURE_LEN: usize = 3309;
/// ML-DSA-65 seed length (bytes): the `xray mldsa65` output.
pub const MLDSA65_SEED_LEN: usize = 32;

/// ML-DSA-65 signing key, derived from a 32-byte seed exactly like
/// Go's `mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)` (FIPS 204
/// `KeyGen_internal`, Algorithm 6 — verified against the `ml-dsa`
/// 0.1.2 crate source: `SigningKey::from_seed`).
#[derive(Clone)]
pub struct Mldsa65Key {
    signing_key: ml_dsa::SigningKey<MlDsa65>,
}

impl fmt::Debug for Mldsa65Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Mldsa65Key").finish_non_exhaustive()
    }
}

impl Mldsa65Key {
    /// Build from a 32-byte seed.
    pub fn from_seed(seed: &[u8; MLDSA65_SEED_LEN]) -> Self {
        let seed_arr: ml_dsa::Seed = seed
            .as_slice()
            .try_into()
            .expect("32-byte seed converts to an ML-DSA seed");
        Self {
            signing_key: ml_dsa::SigningKey::<MlDsa65>::from_seed(&seed_arr),
        }
    }

    /// Build from the panel's `mldsa65_seed`: base64 of the 32-byte
    /// seed. Accepts standard base64 first, then URL-safe without
    /// padding (what `xray mldsa65` prints). Anything else — or the
    /// wrong length — is a hard config error, like a bad X25519 key.
    pub fn from_seed_base64(s: &str) -> Result<Self, Error> {
        let raw = base64::engine::general_purpose::STANDARD
            .decode(s)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s))
            .map_err(|_| Error::Config("reality: mldsa65_seed is not valid base64".into()))?;
        let seed: [u8; MLDSA65_SEED_LEN] = raw.try_into().map_err(|v: Vec<u8>| {
            Error::Config(format!(
                "reality: mldsa65_seed must decode to 32 bytes, got {}",
                v.len()
            ))
        })?;
        Ok(Self::from_seed(&seed))
    }

    /// The 1952-byte verifying (public) key — this is what a client
    /// configures as `mldsa65Verify` (base64 of these bytes).
    pub fn verifying_key_bytes(&self) -> [u8; MLDSA65_PUBLIC_KEY_LEN] {
        let vk = self.signing_key.verifying_key();
        let bytes = ml_dsa::KeyExport::to_bytes(&vk);
        let mut out = [0u8; MLDSA65_PUBLIC_KEY_LEN];
        out.copy_from_slice(bytes.as_slice());
        out
    }

    /// The verifying key as standard base64 (for logging / config
    /// display — never log the seed).
    pub fn verifying_key_base64(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(self.verifying_key_bytes())
    }

    /// Deterministic ML-DSA-65 signature with an empty context
    /// (what xray calls `SignDeterministic(msg, nil)`).
    pub fn sign(&self, msg: &[u8]) -> [u8; MLDSA65_SIGNATURE_LEN] {
        let sig = self.signing_key.sign(msg);
        let encoded = sig.encode();
        let mut out = [0u8; MLDSA65_SIGNATURE_LEN];
        out.copy_from_slice(encoded.as_slice());
        out
    }

    /// Verify a signature against a public key, with an empty
    /// context — the client-side check, used by the tests.
    pub fn verify(public_key: &[u8], msg: &[u8], signature: &[u8]) -> bool {
        // The TryFrom rejects a public key of the wrong length.
        let Ok(enc) = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(public_key) else {
            return false;
        };
        let vk = ml_dsa::VerifyingKey::<MlDsa65>::decode(&enc);
        let Ok(sig) = ml_dsa::Signature::<MlDsa65>::try_from(signature) else {
            return false;
        };
        vk.verify(msg, &sig).is_ok()
    }
}

/// The signed message for ML-DSA-65: `HMAC-SHA512(auth_key,
/// ed25519_pubkey || client_hello_raw || server_hello_raw)`.
/// The HMAC state is cumulative — the public key is written first,
/// then the ClientHello, then the ServerHello — exactly as xray's
/// `VerifyPeerCertificate` does it.
pub fn mldsa_hmac(
    auth_key: &[u8; 32],
    ed25519_pubkey: &[u8; 32],
    client_hello_raw: &[u8],
    server_hello_raw: &[u8],
) -> [u8; 64] {
    let key = hmac::Key::new(hmac::HMAC_SHA512, auth_key);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(ed25519_pubkey);
    ctx.update(client_hello_raw);
    ctx.update(server_hello_raw);
    let tag = ctx.sign();
    let mut out = [0u8; 64];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Predict the exact ServerHello handshake message (122 bytes) that
/// rustls 0.23 will emit for a TLS 1.3 full handshake with the given
/// server random, echoed session id, negotiated cipher suite and
/// X25519 ephemeral public key.
///
/// Byte layout (verified against rustls 0.23.48 `server/tls13.rs`
/// `emit_server_hello` + `msgs/handshake.rs` `ServerExtensions`):
/// `02 | len:u24 | 0303 | random:32 | 20 | session_id:32 |
/// suite:u16 | 00 | ext_len:u16 | 0033 0024 001d 0020 pubkey:32 |
/// 002b 0002 0304`. Only two extensions are ever present on a full
/// handshake with resumption and tickets disabled: key_share, then
/// supported_versions (declaration order). No ALPN in ServerHello
/// (it lives in EncryptedExtensions), no PSK extension.
pub fn predict_server_hello(
    server_random: &[u8; 32],
    session_id: &[u8; 32],
    suite: CipherSuite,
    ephemeral_pub: &[u8; 32],
) -> Vec<u8> {
    let mut exts = Vec::with_capacity(46);
    exts.extend_from_slice(&0x0033u16.to_be_bytes()); // key_share
    exts.extend_from_slice(&36u16.to_be_bytes());
    exts.extend_from_slice(&0x001du16.to_be_bytes()); // X25519
    exts.extend_from_slice(&32u16.to_be_bytes());
    exts.extend_from_slice(ephemeral_pub);
    exts.extend_from_slice(&0x002bu16.to_be_bytes()); // supported_versions
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.extend_from_slice(&0x0304u16.to_be_bytes());

    let mut body = Vec::with_capacity(118);
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    body.extend_from_slice(server_random);
    body.push(32u8); // session-id length
    body.extend_from_slice(session_id);
    body.extend_from_slice(&u16::from(suite).to_be_bytes());
    body.push(0u8); // compression: null
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut msg = Vec::with_capacity(122);
    msg.push(0x02); // ServerHello
    msg.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]); // u24 length
    msg.extend_from_slice(&body);
    msg
}

/// The TLS 1.3 cipher suites the ring provider offers, in the order
/// rustls considers them suitable — the resolver predicts the suite
/// as the first of these that the client offered (rustls follows
/// client order when `ignore_client_order` is false, the default).
const TLS13_SUITES: [CipherSuite; 3] = [
    CipherSuite::TLS13_AES_128_GCM_SHA256,
    CipherSuite::TLS13_AES_256_GCM_SHA384,
    CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
];

// ---------------------------------------------------------------------------
// Per-connection slot plumbing
// ---------------------------------------------------------------------------

// The server random for the in-progress ML-DSA handshake on this
// thread. Set by the resolver, consumed by `MldsaSecureRandom`'s
// first 32-byte fill. See the module docs for why this is a
// thread-local (the `CryptoProvider.secure_random` is `&'static`,
// and the resolver → random-consume path is synchronous in one
// `process_new_packets` poll, so both run on this thread).
thread_local! {
    static MLDSA_SERVER_RANDOM: std::cell::Cell<Option<[u8; 32]>> =
        const { std::cell::Cell::new(None) };
}

/// The process-default crypto provider (ring, in this crate):
/// either the one already installed (e.g. by the first
/// `ServerConfig::builder()` call), or ring's default installed
/// now. Cloned, so the caller can override fields.
fn base_provider() -> CryptoProvider {
    if let Some(provider) = CryptoProvider::get_default() {
        return (**provider).clone();
    }
    // No default installed yet. `ring::default_provider` is
    // deprecated (ring has no post-quantum key exchange), but the
    // deprecation's concern does not apply here: the base provider
    // only supplies the cipher suites, the RNG and key loading —
    // the post-quantum parts (ML-DSA signing, X25519 slotting) are
    // this module's own code.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    // Another thread may have installed one first; either way the
    // installed default is ring's (crate features), so our copy
    // is equivalent.
    let _ = provider.clone().install_default();
    provider
}

/// The process-default provider's secure random, for everything
/// that is not the predicted server random.
fn ring_secure_random() -> &'static dyn SecureRandom {
    static RING_RANDOM: OnceLock<&'static dyn SecureRandom> = OnceLock::new();
    *RING_RANDOM.get_or_init(|| base_provider().secure_random)
}

/// `SecureRandom` that returns the resolver's predicted server
/// random for the first 32-byte fill (rustls's
/// `ConnectionRandoms::new`), and delegates everything else to
/// ring's RNG. A unit struct: it holds no per-connection state, so
/// it can be `&'static` in the provider.
#[derive(Debug)]
struct MldsaSecureRandom;

static MLDSA_SECURE_RANDOM: MldsaSecureRandom = MldsaSecureRandom;

impl SecureRandom for MldsaSecureRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        if buf.len() == 32 {
            let taken = MLDSA_SERVER_RANDOM.with(|c| c.take());
            if let Some(random) = taken {
                buf.copy_from_slice(&random);
                return Ok(());
            }
        }
        ring_secure_random().fill(buf)
    }
}

/// Ephemeral X25519 secrets waiting for their handshake, keyed by
/// the client's ephemeral public key (fresh random per connection).
/// The resolver registers its secret here; [`SlottedX25519`]'s
/// `start_and_complete` takes it out by peer public key; the
/// resolver's `Drop` removes leftovers if the handshake never
/// reached the key exchange (aborted connection).
type EphemeralKeySlots = Mutex<HashMap<[u8; 32], Arc<Mutex<Option<StaticSecret>>>>>;

static MLDSA_EPHEMERAL_KEYS: std::sync::LazyLock<EphemeralKeySlots> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

/// X25519 key exchange group that emits the resolver's predicted
/// ephemeral key instead of generating its own. A unit struct: the
/// per-connection secret comes from [`MLDSA_EPHEMERAL_KEYS`], keyed
/// by the peer public key that rustls passes to `start_and_complete`.
#[derive(Debug)]
struct SlottedX25519;

static SLOTTED_X25519: SlottedX25519 = SlottedX25519;

impl SlottedX25519 {
    /// Take the registered ephemeral secret for this peer public
    /// key, or generate a fresh one (fallback: the handshake can
    /// still complete, but the ML-DSA signature will not verify —
    /// fail closed on the client).
    fn ephemeral_for(peer_pub_key: &[u8]) -> StaticSecret {
        if peer_pub_key.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(peer_pub_key);
            let taken = MLDSA_EPHEMERAL_KEYS
                .lock()
                .ok()
                .and_then(|mut map| map.remove(&key))
                .and_then(|slot| slot.lock().ok().and_then(|mut s| s.take()));
            if let Some(secret) = taken {
                return secret;
            }
        }
        StaticSecret::from(rand::random::<[u8; 32]>())
    }
}

impl SupportedKxGroup for SlottedX25519 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        // No peer key is available here, so no slotted key can be
        // looked up. The TLS 1.3 server flow calls
        // `start_and_complete` instead; this is only a fallback.
        Ok(Box::new(SlottedX25519Kx::new(StaticSecret::from(
            rand::random::<[u8; 32]>(),
        ))))
    }

    fn start_and_complete(
        &self,
        peer_pub_key: &[u8],
    ) -> Result<CompletedKeyExchange, rustls::Error> {
        let kx = Box::new(SlottedX25519Kx::new(Self::ephemeral_for(peer_pub_key)));
        let group = kx.group();
        let pub_key = kx.pub_key().to_vec();
        let secret = kx.complete(peer_pub_key)?;
        Ok(CompletedKeyExchange {
            group,
            pub_key,
            secret,
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

/// An in-progress X25519 key exchange with a predetermined secret.
struct SlottedX25519Kx {
    secret: StaticSecret,
    public: PublicKey,
}

impl SlottedX25519Kx {
    fn new(secret: StaticSecret) -> Self {
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }
}

impl ActiveKeyExchange for SlottedX25519Kx {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, rustls::Error> {
        let peer_bytes: [u8; 32] = peer_pub_key.try_into().map_err(|_| {
            rustls::Error::General("reality: invalid X25519 peer public key".into())
        })?;
        let shared = self.secret.diffie_hellman(&PublicKey::from(peer_bytes));
        Ok(SharedSecret::from(shared.as_bytes().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        self.public.as_bytes()
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

// ---------------------------------------------------------------------------
// Certificate resolver + server config
// ---------------------------------------------------------------------------

/// Per-connection certificate resolver for the ML-DSA path: it
/// predicts the ServerHello, signs it with ML-DSA-65, and returns a
/// certificate carrying the signature as its first extension.
///
/// Created once per accepted connection by
/// [`build_mldsa_server_config`]; dropped with the server config
/// after the handshake, which unregisters the ephemeral key.
pub(crate) struct MldsaResolver {
    auth_key: [u8; 32],
    client_hello_raw: Vec<u8>,
    session_id: [u8; 32],
    sni: String,
    mldsa: Arc<Mldsa65Key>,
    /// The predicted server random + ephemeral secret, shared with
    /// the secure random (random) and the kx group (secret).
    server_random: [u8; 32],
    ephemeral_secret: Arc<Mutex<Option<StaticSecret>>>,
    peer_pubkey: [u8; 32],
    provider: Arc<CryptoProvider>,
    /// The DER of the most recently issued certificate (for tests
    /// and debugging — the handshake flight carries it encrypted,
    /// so a test cannot read it off the wire).
    last_cert: Mutex<Option<Vec<u8>>>,
}

impl fmt::Debug for MldsaResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MldsaResolver")
            .field("sni", &self.sni)
            .finish_non_exhaustive()
    }
}

impl MldsaResolver {
    /// The DER certificate most recently issued by this resolver, if
    /// any. Test/debug aid (see the field docs) — no production
    /// code reads it, hence the allow.
    #[allow(dead_code)]
    pub(crate) fn last_issued_cert(&self) -> Option<Vec<u8>> {
        self.last_cert.lock().ok()?.clone()
    }
}

impl Drop for MldsaResolver {
    fn drop(&mut self) {
        // The handshake never reached the key exchange (or already
        // consumed the secret): drop the registration so the map
        // does not grow with stale entries.
        if let Ok(mut map) = MLDSA_EPHEMERAL_KEYS.lock() {
            if let Some(slot) = map.get(&self.peer_pubkey) {
                if Arc::ptr_eq(slot, &self.ephemeral_secret) {
                    map.remove(&self.peer_pubkey);
                }
            }
        }
    }
}

impl ResolvesServerCert for MldsaResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        // X25519 must be offered: otherwise rustls would send a
        // HelloRetryRequest, and the ML-DSA signature — bound to
        // this first ClientHello — could not survive the retry.
        let groups = client_hello.named_groups()?;
        if !groups.contains(&NamedGroup::X25519) {
            tracing::debug!(
                "reality: ML-DSA client offered no X25519 group; cannot sign ServerHello"
            );
            return None;
        }
        // Predict the suite exactly as rustls will choose it: the
        // first client-offered suite among the provider's TLS 1.3
        // suites (client order, `ignore_client_order` is false).
        let suite = client_hello
            .cipher_suites()
            .iter()
            .find(|s| TLS13_SUITES.contains(s))?;
        // Publish the predicted server random for rustls's
        // `ConnectionRandoms::new` (first 32-byte fill, same poll).
        MLDSA_SERVER_RANDOM.with(|c| c.set(Some(self.server_random)));
        let ephemeral_pub = {
            let guard = self.ephemeral_secret.lock().ok()?;
            let secret = guard.as_ref()?;
            *PublicKey::from(secret).as_bytes()
        };
        let predicted_sh = predict_server_hello(
            &self.server_random,
            &self.session_id,
            *suite,
            &ephemeral_pub,
        );
        // Fresh ephemeral Ed25519 keypair for this connection, as
        // in the non-ML-DSA path.
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&rand::random::<[u8; 32]>());
        let ed_pubkey = signing_key.verifying_key().to_bytes();
        // The REALITY HMAC signature (the cert's outer signature),
        // then the ML-DSA signature over the transcript HMAC.
        let hmac_key = hmac::Key::new(hmac::HMAC_SHA512, &self.auth_key);
        let hmac_sig = hmac::sign(&hmac_key, &ed_pubkey);
        let digest = mldsa_hmac(
            &self.auth_key,
            &ed_pubkey,
            &self.client_hello_raw,
            &predicted_sh,
        );
        let mldsa_sig = self.mldsa.sign(&digest);
        let der = crate::reality::der_reality_cert(
            &ed_pubkey,
            hmac_sig.as_ref(),
            &self.sni,
            Some(&mldsa_sig),
        );
        let pkcs8 = match signing_key.to_pkcs8_der() {
            Ok(pkcs8) => pkcs8,
            Err(e) => {
                tracing::debug!(error = %e, "reality: ML-DSA pkcs8 encode failed");
                return None;
            }
        };
        let certified = match CertifiedKey::from_der(
            vec![CertificateDer::from(der.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.as_bytes().to_vec())),
            &self.provider,
        ) {
            Ok(certified) => certified,
            Err(e) => {
                tracing::debug!(error = %e, "reality: ML-DSA ephemeral certificate rejected");
                return None;
            }
        };
        if let Ok(mut slot) = self.last_cert.lock() {
            *slot = Some(der);
        }
        Some(Arc::new(certified))
    }
}

/// Build the per-connection rustls server config for a REALITY
/// handshake with ML-DSA-65 authentication. `info` is the parsed
/// ClientHello the server already authenticated (its raw bytes are
/// what the signature covers); `sni` is the SNI to put in the cert.
/// Returns the config and the resolver (whose
/// [`MldsaResolver::last_issued_cert`] exposes the issued cert).
pub(crate) fn build_mldsa_server_config(
    auth_key: &[u8; 32],
    info: &ClientHelloInfo,
    sni: &str,
    mldsa: &Arc<Mldsa65Key>,
    alpn_h2: bool,
) -> Result<(Arc<ServerConfig>, Arc<MldsaResolver>), Error> {
    let server_random = rand::random::<[u8; 32]>();
    let ephemeral_secret = Arc::new(Mutex::new(Some(StaticSecret::from(
        rand::random::<[u8; 32]>(),
    ))));
    {
        let mut map = MLDSA_EPHEMERAL_KEYS
            .lock()
            .map_err(|_| Error::Config("reality: ML-DSA slot registry poisoned".into()))?;
        map.insert(info.ephemeral_pubkey, Arc::clone(&ephemeral_secret));
    }
    let mut provider = base_provider();
    provider.kx_groups = vec![&SLOTTED_X25519];
    provider.secure_random = &MLDSA_SECURE_RANDOM;
    let provider = Arc::new(provider);
    let resolver = Arc::new(MldsaResolver {
        auth_key: *auth_key,
        client_hello_raw: info.handshake_msg.clone(),
        session_id: info.session_id,
        sni: sni.to_string(),
        mldsa: Arc::clone(mldsa),
        server_random,
        ephemeral_secret,
        peer_pubkey: info.ephemeral_pubkey,
        provider: Arc::clone(&provider),
        last_cert: Mutex::new(None),
    });
    let mut config = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&version::TLS13])
        .map_err(|e| Error::Config(format!("reality: ML-DSA TLS 1.3 config failed: {e}")))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::clone(&resolver) as Arc<dyn ResolvesServerCert>);
    if alpn_h2 {
        config.alpn_protocols = vec![b"h2".to_vec()];
    }
    // No resumption, no tickets: a REALITY client never resumes,
    // and tickets would only add randomness rustls must generate
    // after the handshake.
    config.session_storage = ServerSessionMemoryCache::new(0);
    config.send_tls13_tickets = 0;
    Ok((Arc::new(config), resolver))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> Mldsa65Key {
        // Fixed seed, so the tests are deterministic.
        Mldsa65Key::from_seed(&[0x42u8; MLDSA65_SEED_LEN])
    }

    #[test]
    fn seed_round_trip_is_deterministic() {
        let a = test_key();
        let b = Mldsa65Key::from_seed(&[0x42u8; MLDSA65_SEED_LEN]);
        assert_eq!(a.verifying_key_bytes(), b.verifying_key_bytes());
        let c = Mldsa65Key::from_seed(&[0x43u8; MLDSA65_SEED_LEN]);
        assert_ne!(a.verifying_key_bytes(), c.verifying_key_bytes());
        assert_eq!(a.verifying_key_bytes().len(), MLDSA65_PUBLIC_KEY_LEN);
    }

    #[test]
    fn seed_base64_accepts_both_encodings_and_rejects_bad_input() {
        let seed_b64 = base64::engine::general_purpose::STANDARD.encode([0x42u8; 32]);
        let key = Mldsa65Key::from_seed_base64(&seed_b64).unwrap();
        assert_eq!(key.verifying_key_bytes(), test_key().verifying_key_bytes());
        // URL-safe without padding (what `xray mldsa65` prints).
        let seed_url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x42u8; 32]);
        assert!(Mldsa65Key::from_seed_base64(&seed_url).is_ok());
        assert!(Mldsa65Key::from_seed_base64("!!!not-base64!!!").is_err());
        assert!(Mldsa65Key::from_seed_base64(&seed_b64[..20]).is_err()); // too short
        assert!(
            Mldsa65Key::from_seed_base64("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").is_ok()
        );
        assert!(
            Mldsa65Key::from_seed_base64("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").is_err()
        );
    }

    #[test]
    fn sign_verify_round_trip_and_tamper() {
        let key = test_key();
        let pubkey = key.verifying_key_bytes();
        let msg = b"HMAC-SHA512 digest over a fake transcript";
        let sig = key.sign(msg);
        assert_eq!(sig.len(), MLDSA65_SIGNATURE_LEN);
        // Deterministic: signing the same message twice gives the
        // same signature (xray signs deterministically too).
        assert_eq!(sig, key.sign(msg));
        assert!(Mldsa65Key::verify(&pubkey, msg, &sig));
        // Tampered message, signature, or key all fail.
        let mut bad_msg = msg.to_vec();
        bad_msg[0] ^= 1;
        assert!(!Mldsa65Key::verify(&pubkey, &bad_msg, &sig));
        let mut bad_sig = sig;
        bad_sig[0] ^= 1;
        assert!(!Mldsa65Key::verify(&pubkey, msg, &bad_sig));
        let other = Mldsa65Key::from_seed(&[0x43u8; MLDSA65_SEED_LEN]);
        assert!(!Mldsa65Key::verify(&other.verifying_key_bytes(), msg, &sig));
        // Wrong lengths fail instead of panicking.
        assert!(!Mldsa65Key::verify(&pubkey[..100], msg, &sig));
        assert!(!Mldsa65Key::verify(&pubkey, msg, &sig[..100]));
    }

    #[test]
    fn hmac_is_cumulative_in_xray_order() {
        // HMAC(auth, pub || CH || SH) — changing any part, or the
        // order, changes the digest.
        let auth = [0x5au8; 32];
        let pubkey = [0x11u8; 32];
        let ch = b"client hello raw";
        let sh = b"server hello raw";
        let digest = mldsa_hmac(&auth, &pubkey, ch, sh);
        assert_ne!(digest, mldsa_hmac(&auth, &pubkey, sh, ch));
        assert_ne!(digest, mldsa_hmac(&auth, &[0x12u8; 32], ch, sh));
        assert_eq!(digest.len(), 64);
    }

    #[test]
    fn predict_server_hello_layout() {
        let random = [0xabu8; 32];
        let session_id = [0x12u8; 32];
        let ephemeral_pub = [0x34u8; 32];
        let msg = predict_server_hello(
            &random,
            &session_id,
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            &ephemeral_pub,
        );
        assert_eq!(msg.len(), 122);
        assert_eq!(msg[0], 0x02); // ServerHello
        assert_eq!(u24(&msg[1..4]), 118);
        assert_eq!(&msg[4..6], &[0x03, 0x03]); // legacy version
        assert_eq!(&msg[6..38], &random);
        assert_eq!(msg[38], 32); // session-id length
        assert_eq!(&msg[39..71], &session_id);
        assert_eq!(&msg[71..73], &[0x13, 0x01]); // suite
        assert_eq!(msg[73], 0); // compression: null
        assert_eq!(&msg[74..76], &46u16.to_be_bytes()); // extensions length
                                                        // key_share extension.
        assert_eq!(&msg[76..78], &[0x00, 0x33]);
        assert_eq!(&msg[78..80], &36u16.to_be_bytes());
        assert_eq!(&msg[80..82], &[0x00, 0x1d]); // X25519
        assert_eq!(&msg[82..84], &32u16.to_be_bytes());
        assert_eq!(&msg[84..116], &ephemeral_pub);
        // supported_versions extension.
        assert_eq!(&msg[116..118], &[0x00, 0x2b]);
        assert_eq!(&msg[118..120], &2u16.to_be_bytes());
        assert_eq!(&msg[120..122], &[0x03, 0x04]);
    }

    fn u24(b: &[u8]) -> usize {
        ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | (b[2] as usize)
    }
}
