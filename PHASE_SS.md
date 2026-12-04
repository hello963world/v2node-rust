# Phase 3a — Shadowsocks inbound + UDP relay

Implemented in the `v2node-rust-rewrite-ss` copy (branch work, **not pushed**;
the parent integrates and pushes). All work is in
`crates/v2node/src/{shadowsocks,udp}.rs`, with wiring in `lib.rs`,
`proxy.rs`, `node.rs` and the workspace `Cargo.toml`.

Status: `cargo test` 54 passed / 3 ignored, `cargo clippy --all-targets`
clean, `cargo build --release` OK. The 3 ignored tests are the UDP
socket round-trips — the sandbox blocks UDP `send_to` (EPERM, IPv4 and
IPv6; verified with a standalone Rust program and Python). Run them
where UDP is permitted: `cargo test -- --ignored`.

## 1. Research sources (EN + ZH)

### English
- SIP022 AEAD-2022 Ciphers — https://shadowsocks.org/doc/sip022.html
  (PSK format, BLAKE3 subkey derivation, TCP fixed/variable header
  chunks, 30 s timestamp rule, UDP session design, EIH pointer)
- SIP022 DeepWiki — https://deepwiki.com/shadowsocks/shadowsocks-org/2.3.2-sip022%3A-aead-2022-ciphers
- Shadowsocks 2022 explained (tunnelhq, tested against
  shadowsocks-rust 1.24/1.25, Xray-core 26.10.31, sing-box 1.13/1.14) —
  https://tunnelhq.com/blog/shadowsocks-2022-explained/
  (2022 vs 2017 table, EIH, replay rules, multi-user notes)
- Proxy Wiki, Shadowsocks chapter — https://mfsga.github.io/Proxy_WIKI/protocols/shadowsocks.html
  (classic AEAD chunk framing, salt/subkey, address encoding)
- `shadowsocks-crypto` 0.8 API (read from the vendored crate source):
  `v1::Cipher::new(kind, key, salt)` (HKDF-SHA1 subkey, auto-increment
  nonce), `v1::openssl_bytes_to_key`, `v2::tcp::TcpCipher`,
  `v2::udp::UdpCipher`, `CipherKind::{key_len, salt_len, tag_len,
  nonce_len, is_aead, is_aead_2022}`
- `shadowsocks` 1.25 relay source (vendored): `tcprelay/aead_2022.rs`
  (single-read header, EIH decrypt, 30 s window, salt check *after*
  decrypt), `udprelay/aead_2022.rs` (ECB session header, EIH XOR,
  nonce = header[4..16], ChaCha nonce prefix), `config.rs`
  (`ServerUser` identity hash = `BLAKE3(user_PSK)[..16]`)

### Chinese
- Shadowsocks 与 Shadowsocks 2022 (Xray-core DeepWiki) —
  http://opendeep.wiki/XTLS/Xray-core/4-proxy-protocols.shadowsocks
  （经典 AEAD 分块、IV/盐值、双解密路径、SS2022 EIH 多用户、TCP/UDP 帧结构）

### Go audit (in-repo)
- `AUDIT.md` §5.2 (Shadowsocks builder quirks: random default password,
  `ServerKey` interplay) and §5.4 (per-user accounts: classic
  `Password = uuid` + `getCipherFromString`; 2022
  `Key = base64(uuid[:keyLength])`, keyLength 16/32/0).

## 2. Design decisions

### Crypto dependency: `shadowsocks-crypto`, not the full `shadowsocks` crate
`RUST_REWRITE_PLAN.md` §1 names the `shadowsocks` crate, but the full
crate pulls a proxy framework (relay, manager, hickory DNS, tokio-tfo).
`shadowsocks-crypto` 0.8 is the same project's cipher core and is all
this phase needs: classic AEAD + 2022, pure-Rust backends (no `aws-lc`
or `ring` features → no C build). Added: `blake3` (EIH/identity hash),
`base64` (`server_key` decode). See §6 for exact versions.

### Authentication: trial-decrypt where EIH cannot apply
- **Classic AEAD**: no identity in the header, so the server must
  trial-decrypt the first length chunk with each user's key — O(users)
  tiny AEAD opens per *connection* (one HKDF-SHA1 + one 18-byte open
  per candidate). This is what xray's validator does too. Once the tag
  verifies, that user is fixed; later failures are protocol errors.
- **2022 AES**: EIH (SIP023) gives O(1) lookup — the identity subkey
  is `BLAKE3.derive_key("shadowsocks 2022 identity subkey",
  master_PSK + salt)`, the EIH is one AES block holding
  `BLAKE3(user_PSK)[..16]`.
- **2022 ChaCha20**: no EIH exists (AES-only by spec), so it falls
  back to trial-decrypt like classic mode.
- **2022 user PSK** = first `key_len` bytes of the UUID *string*
  (Go: `base64(uuid[:keyLength])` decoded back — the base64 round-trip
  is the identity). **Master PSK** = base64-decoded `server_key`,
  used only for EIH (TCP) / the UDP session-header ECB (UDP).

### Go quirks: fixed loudly, not preserved
- Classic cipher + non-empty `server_key` → startup error (Go would
  silently take the 2022 path with a 0-length key).
- 2022 cipher + empty/wrong-length `server_key` → startup error.
- Unknown/stream ciphers → startup error (Go builds an `UNKNOWN`
  account). Validation happens once in
  `ShadowsocksConfig::from_panel`, called by `node.rs` at startup.

### Salt replay cache
`SaltReplayCache`: salts remembered 60 s, checked *after* the first
successful decrypt (like shadowsocks-rust — checking before would let
an attacker flood the filter with garbage). Bounded at 65,536 entries
(expired entries dropped, then whole-window clear). Shared by TCP and
UDP (same cache in `ShadowsocksConfig`).

### TCP stream: `SsTcpStream` reuses the existing `relay()`
The handler authenticates, parses the address, dials upstream, then
wraps the socket in `SsTcpStream` (an `AsyncRead`/`AsyncWrite` that
decrypts incoming chunks and encrypts outgoing ones) and calls the
existing `relay()` — so traffic counting and the token bucket come
for free. One allocation per direction per connection (chunk buffers
sized by edition: 16 KiB classic, 64 KiB 2022); no per-packet
allocation. `tokio::io::split` serialises read/write behind a
`Mutex`, so no interior mutability is needed. An empty (0-length)
chunk is treated as the stream terminator. A failed-auth connection
is dropped with unread data in the buffer, so the peer sees RST —
same as shadowsocks-rust (and the test accepts EOF *or* RST).

### UDP: sessions, not per-packet trial
- Session table keyed by (client, target) for VLESS/classic and by
  (client, client-session-id) for 2022; per-session connected
  upstream socket + task; 60 s idle timeout; per-user traffic
  counting on plaintext bytes. **UDP is throttled** on the shared
  per-user token bucket (both directions, blocking wait — Go's
  dispatcher wraps both writers of every session, UDP included;
  only the *device* limit is exempt for plain UDP). The bucket is
  snapshotted at session creation (`udp.rs`, `limiter::wait_for_tokens`).
- Classic UDP: user identified once per client address
  (trial-decrypt, then cached in `classic_users`; falls back to
  trial-decrypt if the cached key stops working).
- 2022 UDP: full SIP022 §3.2 — AES header ECB + EIH (+ XOR with the
  header), AEAD nonce = header[4..16], per-session `UdpCipher`
  (subkey from user PSK + session id); ChaCha = 24-byte nonce prefix,
  PSK directly, trial-decrypt on session establishment. Packet-id
  replay filter per session (HashSet, cleared past 4,096 entries).
  Replies carry the server's own session id and echo the client's.
- **VLESS UDP is project framing, not the standard**: the first
  datagram carries a VLESS request header (command 2); later
  datagrams are raw payload; replies are raw payload. The standard
  VLESS UDP-over-TCP (`[len:u16be][packet]` records inside the TCP
  connection) is a different code path and is still TODO — the TCP
  handler still rejects command 2.

## 3. What is implemented vs not

Implemented:
- Classic AEAD TCP (`aes-128-gcm`, `aes-256-gcm`,
  `chacha20-ietf-poly1305`, incl. Go's alias spellings) + UDP.
- AEAD-2022 TCP + UDP (`2022-blake3-aes-128-gcm`,
  `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305`),
  incl. EIH multi-user for the AES ciphers, 30 s timestamp checks,
  salt replay cache, response-header request-salt echo.
- `Handler::Shadowsocks`, `serve_udp_inbound` (vless + shadowsocks),
  node wiring (SS always plain TCP — Go forces `Security == 0` —
  plus UDP on the same port; VLESS also gets a UDP relay).
- Tests: cipher-name mapping, config validation, classic + 2022
  chunk round-trips, EIH round-trip, SS address round-trip, salt
  replay, SS TCP e2e (classic + 2022/EIH) against a local echo
  upstream incl. wrong-password rejection, VLESS/classic/2022 UDP
  round-trips, socket-free 2022 UDP reply-crypto round-trips.

NOT implemented (honest):
- Standard VLESS UDP-over-TCP and Mux (TCP handler still rejects
  command 2/3).
- Shadowsocks HTTP obfuscation (`NetworkSettings` Path/Host → TCP
  stream with HTTP header) — Go-only transport tweak, no client
  impact on the AEAD framing; the node still serves plain SS.
- `2022-blake3-chacha8-poly1305` / `chacha12` (need the
  `v2-extra` feature) and AES-GCM-SIV / stream ciphers (rejected
  at config time).
- Multi-EIH chains (SIP023 allows several EIH blocks for relay
  chains); single EIH only.
- Interop test against a real client (sing-box / v2rayNG /
  shadowsocks-rust client) — Phase 4 gate. The crypto paths are
  verified against the shadowsocks-rust reference implementation's
  documented framing, not against a live peer.

## 4. Files changed (in this copy)

| File | Change |
|---|---|
| `Cargo.toml` (workspace) | Added `base64 = "0.22"`, `blake3 = "1"`, `shadowsocks-crypto = { version = "0.8", features = ["v2"] }` |
| `crates/v2node/Cargo.toml` | Added the three deps above (`.workspace = true`) |
| `crates/v2node/src/lib.rs` | `pub mod shadowsocks; pub mod udp;` |
| `crates/v2node/src/shadowsocks.rs` | **New** (~1,450 lines): `ShadowsocksConfig`, `SaltReplayCache`, `SsCipher`, SS address parse/encode, `SsTcpStream`, `ShadowsocksHandler`, EIH helpers, 9 tests |
| `crates/v2node/src/udp.rs` | **New** (~1,170 lines): `serve_udp_inbound`, VLESS/SS-classic/SS-2022 datagram handling, session tasks, `ReplyCrypto`, 7 tests (3 socket e2e `#[ignore]`d — sandbox blocks UDP) |
| `crates/v2node/src/proxy.rs` | `InboundCtx.shadowsocks` field; `Handler::Shadowsocks` variant (`Handler` is now `Clone`, no longer `Copy` — handlers are cloned per connection); `serve_inbound`/`serve_tls_inbound` arms; doc updates; test ctx updated |
| `crates/v2node/src/node.rs` | `"shadowsocks"` in the protocol match; SS config validated at startup; SS forces plain TCP (no TLS); UDP socket bound on the same port and `serve_udp_inbound` spawned for `shadowsocks` and `vless` |
| `crates/v2node/src/vmess.rs` | Test-only: `shadowsocks: None` in its `test_ctx` |
| `Cargo.lock` | Regenerated (new deps + transitive: `blake3`, `hkdf`, `sha1`, `shadowsocks-crypto`, …) |
| `PHASE_SS.md` | This file |

## 5. How to add "shadowsocks" elsewhere (integration notes)

`node.rs::start_inbound` already handles it: the match arm is
`"vless" | "trojan" | "vmess" | "shadowsocks"`. The only
preconditions are the panel fields `cipher` (string) and `server_key`
(base64, 2022 only) on `CommonNode` — both already exist in
`panel.rs`. No other call sites need changes: `Handler::from_ctx`
reads the config from `InboundCtx.shadowsocks`, which `node.rs`
fills. If a future protocol needs the same pattern, copy the
`ss_config` block in `start_inbound` and add the field to
`InboundCtx`.

## 6. Exact dependency versions (from `Cargo.lock`)

- `shadowsocks-crypto 0.8.0` (features: default `v1` + `v1-aead`,
  plus `v2`; pure-Rust `aes-gcm`/`chacha20poly1305`/`hkdf`/`sha1`
  backends — `aws-lc`/`ring` NOT enabled)
- `blake3 1.8.9`, `base64 0.22.1`
- Transitive additions: `hkdf 0.12.4`, `sha1 0.10.6`
  (via `shadowsocks-crypto`'s `v1-aead`), plus their deps.
  No other workspace dependency changed version.

## 7. Verification

- `cargo test`: **54 passed, 0 failed, 3 ignored** (57 total).
  Ignored: `udp::tests::{vless_udp_round_trip,
  ss_classic_udp_round_trip, ss_2022_udp_round_trip_aes}` —
  sandbox blocks UDP `send_to` (EPERM); the same crypto is covered
  by the socket-free `reply_crypto_*_round_trip` tests, which pass.
- `cargo clippy --all-targets`: clean (0 warnings).
- `cargo build --release`: OK (`target/release/v2node`,
  5,534,992 bytes, `v2node --version` → `0.1.0`).
- `cargo fmt`: the repo is not rustfmt-clean with rustfmt 1.11
  (pre-existing files differ too); only the two new files were
  formatted, plus the edited hunks in `node.rs`/`proxy.rs`.
  Do not run `cargo fmt` on the whole tree — it would reformat
  unrelated files.

## 8. Known gotchas for the integrator

- `Handler` lost its `Copy` derive (the SS variant holds an
  `Arc<ShadowsocksConfig>`); `serve_inbound`/`serve_tls_inbound`
  now `handler.clone()` per connection. No other code relied on
  `Copy`.
- `rand::rng()` (`ThreadRng`) is `!Send`: never hold it across an
  `.await` (temporaries in a `foo(...).await` expression live across
  the await). The code hoists `next_u64()`/`fill_bytes()` calls into
  locals where needed.
- `tokio::time::Sleep` is `!Unpin` in tokio 1.54: the UDP session
  task pins it with `tokio::pin!` before `reset`/`select!`.
- The `shadowsocks-crypto` v1 `Cipher::decrypt_packet` mutates the
  buffer in place and returns `bool`; on success the plaintext is
  `buf[..len - tag_len]` (the tag bytes remain in the tail — callers
  must `truncate`).
- The 2022 UDP AES nonce is `header[4..16]` of the *plaintext*
  (decrypted) session header — encrypt and decrypt sides must both
  use the plaintext header for the nonce, ECB-encrypting the header
  only after the AEAD step.
