# Phase 3c — Transports + REALITY + XTLS Vision

Status: **implemented, 73 tests passing, `cargo clippy --all-targets` clean.**
Release build compiles (`cargo build --release` OK; binary 8,127,016
bytes, ~7.7 MB — up from the 4.8 MB baseline, the new transports and
their dependencies account for the growth).

This phase adds the network transports (WebSocket, gRPC, XHTTP/SplitHTTP,
HTTPUpgrade), the REALITY handshake, and XTLS Vision support to the Rust
rewrite of v2node, in `hello963world/v2node-rust`, branch `rust-rewrite`.

Work was done in an isolated copy (`v2node-rust-rewrite-transport`); the
parent integrates and pushes. No Go code was executed, no real panel or
real credentials were used.

## 1. Research sources

English and Chinese sources were read before implementing. The
implementation follows xray-core behaviour; where xray's docs and code
disagree, the code wins.

### REALITY

- Xray-core (amnezia fork) `transport/internet/reality/reality.go` —
  server-side auth, fallback, xver:
  `https://github.com/amnezia-vpn/amnezia-xray-core/blob/74076c81/transport/internet/reality/reality.go`
- xtls/reality fork `tls.go` (original REALITY patch set):
  `https://raw.githubusercontent.com/ironcloak/REALITY/main/tls.go`
- REALITY wiki (Chinese original, English mirror read):
  `https://mfsga.github.io/Proxy_WIKI/transport-security/reality.html`
- xray-lite (Rust) REALITY authentication, deepwiki:
  `https://deepwiki.com/undead-undead/xray-lite/5.1.2-reality-authentication`
- XTLS Chinese docs (`xtls.github.io/zh`, REALITY configuration) and
  Chinese community write-ups of the REALITY handshake were consulted
  for the ClientHello layout and the short-id placement.

Key facts established (and verified against xray-core source):

- Client auth lives in the 32-byte ClientHello legacy Session ID.
  Plaintext (16 B): `[0..3]` Xray version, `[3]` reserved 0,
  `[4..8]` Unix timestamp BE, `[8..16]` short ID (padded to 8).
  Wire value = those 16 B sealed with AES-256-GCM (16 B ciphertext +
  16 B tag).
- Auth key: X25519 ECDH (server static private key × client's
  ephemeral public key from KeyShare) → HKDF-SHA256
  (salt = `ClientHello.Random[0:20]`, info = `"REALITY"`) → 32 B.
- AES-256-GCM: key = auth key, nonce = `Random[20:32]`, AAD = the
  entire ClientHello handshake message (starting with the `0x01` type
  byte) **with the 32 session-id bytes zeroed** (session id at
  handshake-message offset 39: 1 type + 3 len + 2 version + 32 random
  + 1 len byte).
- Checks: SNI must be in `server_names` (empty = accept any), TLS 1.3
  must be in `supported_versions`, session-id length exactly 32,
  short-id match at `[8:16]` (xray-lite also checks `[4:12]` as a
  fallback — implemented). Timestamp check skipped (MaxTimeDiff 0 =
  no check, xray default).
- KeyShare: prefer plain X25519 group `0x001d` (32 B). Chrome-fingerprint
  clients send BOTH X25519MLKEM768 (`0x11eb`, 1216 B: 32 B X25519 +
  1184 B ML-KEM-768) and plain X25519; REALITY auth uses the plain
  X25519 ephemeral key. If only the hybrid is present, its first 32
  bytes are used.
- Server cert: ephemeral Ed25519 cert; the cert's **signature field is
  HMAC-SHA512(auth_key, cert Ed25519 public key)** (64 bytes), NOT a
  real signature. rustls sends the cert as-is and signs
  CertificateVerify with the ephemeral Ed25519 private key; it does
  not verify the cert's self-signature on load, and
  `with_single_cert` only checks key↔SPKI match.
- Client verification (xray-core `VerifyPeerCertificate`): ONLY
  `HMAC-SHA512(authKey, cert[0] Ed25519 pubkey) == cert[0].Signature`
  (+ optional ML-DSA-65, not implemented here). **No
  ServerHello.Random check on the client** — so the ServerHello-random
  auth-tag injection (which needs a patched TLS stack) is NOT
  required. REALITY is fully implementable with stock rustls 0.23
  except ML-DSA-65.
- Fallback: on ANY verification failure, connect to `dest`
  (host:port, default 443), replay ALL buffered bytes verbatim,
  bidirectional copy until close. `xver` 1/2 = prepend PROXY protocol
  header (v1 text / v2 binary). Timeouts: ClientHello read 5 s,
  fallback connect 10 s, TLS handshake 5 s.

### XTLS Vision

- Xray-core `proxy/proxy.go` (flow handling):
  `https://github.com/XTLS/Xray-core/blob/74cbdf46/proxy/proxy.go`
- Xray-core `proxy/vless/encoding/addons.go` (addons protobuf):
  `https://github.com/XTLS/Xray-core/blob/74cbdf46/proxy/vless/encoding/addons.go`
- Vision traffic state machine, deepwiki:
  `https://deepwiki.com/XTLS/Xray-core/3.1.2-xtls-vision-traffic-state-machine`

Key facts:

- Flow strings: `xtls-rprx-vision`, `xtls-rprx-vision-udp443`.
  Requires RAW TCP + TLS 1.3 or REALITY; only VLESS; no mux. Node
  flow in `CommonNode.flow`; client flow arrives in VLESS addons.
- VLESS addons: 1 length byte + protobuf `Addons{Flow}`; Flow is
  protobuf field 1, length-delimited string. Non-Vision clients send
  length 0.
- Padding block format: first block of the connection prepends the
  16-byte user UUID; each block:
  `[command:1B][content_len:2B BE][padding_len:2B BE][content][random padding]`.
  Commands: `0x00` continue, `0x01` end, `0x02` direct.
- Downstream padding NOT required (client reader passes unpadded data
  through unchanged). Relay is already a direct copy in this codebase;
  kernel splice(2) is not exposed by tokio. UDP443 variant's QUIC
  passthrough is not implemented (no UDP relay at all yet).
- Flow mismatch errors (xray wording): client flow empty vs node
  Vision → reject; client Vision vs node no-flow → reject; Vision
  without TLS/REALITY → "XTLS only supports TLS and REALITY directly
  for now".

### WebSocket / gRPC / XHTTP / HTTPUpgrade

- WS docs: `https://xtls.github.io/en/config/transports/websocket.html`
- gRPC docs: `https://xtls.github.io/en/config/transports/grpc.html`
- XHTTP docs: `https://lcuwx2016.github.io/xtls/en/config/transports/xhttp.html`
- Hiddify XHTTP: `https://hiddify.com/core/features/transports/xhttp/`

Key facts:

- WS: HTTP Upgrade, path check (default `"/"`), optional Host check,
  `Sec-WebSocket-Accept` =
  base64(SHA1(key + `"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"`)), reply
  101, then binary-message byte stream. Early data: path query
  `?ed=<n>`; first packet base64url in `Sec-WebSocket-Protocol`
  header (no padding). Max 8192. RFC 6455 vector: key
  `dGhlIHNhbXBsZSBub25jZQ==` → accept
  `s3pPLMBiTxaQ9kYGzzhZRbK+xOo=`.
- gRPC: method path `/<serviceName>/Tun` (default `GunService`);
  custom path if the service name starts with `/`; strip at `|` for
  multi mode (TunMulti NOT implemented). HTTP/2 (h2), bidi streaming.
  gRPC frame: `[0x00 compressed flag][4B BE length][protobuf Hunk]`;
  Hunk = field 1, wire type 2 (`0x0A` + varint len + data).
  Uncompressed only. Client sends POST,
  `content-type: application/grpc`, `TE: trailers`. Server replies
  200 + `content-type: application/grpc`, data frames, trailers
  `grpc-status: 0`. TLS+gRPC needs ALPN `h2`. Flow control: must
  `release_capacity(n)` after consuming DATA frames.
- XHTTP/SplitHTTP: modes `packet-up` (chunked POSTs + streaming GET;
  most compatible, works over HTTP/1.1), `stream-up` (streaming POST
  + separate GET; needs h2/CDN gRPC support per docs), `stream-one`
  (single POST, both directions; needs h2/h3 per docs, but works over
  direct HTTP/1.1 chunked). Client `auto`: TLS H2 → stream-up;
  REALITY → stream-one (stream-up if downloadSettings present);
  otherwise packet-up. Server `auto` accepts all three; a fixed mode
  accepts only itself (stream-up also takes stream-one).
- XHTTP session: random UUID under path; default placement `path`:
  download GET `/<path>/<session-id>`, packet-up POST
  `/<path>/<session-id>/<seq>`. Seq placement alternatives
  (query/header/cookie) NOT implemented — path only. Padding carried
  in headers/query/cookies, NOT body — server accepts-and-ignores
  padding headers (not validated). Download GET response default
  `Content-Type: text/event-stream` (SSE header). Packet-up:
  `scMaxEachPostBytes` default 1,000,000; `scMaxBufferedPosts`
  default 30. No Vision with XHTTP. HTTP/1.1 only (no h2/h3, no ALPN
  offered).
- HTTPUpgrade: like WS upgrade but no framing after 101: raw bytes.
  Config: path, host, `ed` (early data). Early data arrives as the
  request body when `ed` is set; server replays body as stream
  prefix. Response `101 Switching Protocols` with
  `Upgrade: websocket` / `Connection: Upgrade`.

## 2. Design decisions

### Dependencies (workspace `Cargo.toml`, `crates/v2node/Cargo.toml`)

New in this phase (resolved versions from `Cargo.lock`, Dec 4, 2026):

| Crate | Declared | Resolved | Notes |
|---|---|---|---|
| `base64` | `0.22` | 0.22.1 | REALITY key/short-id decoding, WS early data |
| `bytes` | `1` | 1.12.2 | gRPC/XHTTP `Bytes`/`BytesMut` |
| `ed25519-dalek` | `2`, features `["pkcs8"]` | 2.2.0 | REALITY ephemeral cert keypair |
| `futures-channel` | `0.3`, features `["sink"]` | 0.3.34 | XHTTP download channel (`sink` off by default) |
| `futures-util` | `0.3`, default-features=false, features `["std", "sink"]` | 0.3.34 | `StreamExt`, `SinkExt` |
| `h2` | `0.4`, features `["stream"]` | 0.4.21 | gRPC server (+ client in tests). h2 0.4 has NO default features; the `stream` feature is required for the `Stream` impl on `RecvStream` |
| `http` | `1` | 1.6.0 | gRPC request/response building |
| `pkcs8` | `0.10` | 0.10.2 | `EncodePrivateKey` for the REALITY key |
| `ring` | `0.17` | 0.17.14 | HKDF-SHA256 + HMAC-SHA512 for REALITY |
| `sha1` | `0.11` | 0.11.0 | WS `Sec-WebSocket-Accept` |
| `tokio-tungstenite` | `0.27` | 0.27.0 | WS framing (`WebSocketStream::from_raw_socket` is async in 0.27) |
| `x25519-dalek` | `2`, features `["static_secrets"]` | 2.0.1 | REALITY ECDH |

**`hkdf` 0.13 and `hmac` 0.13 were REMOVED.** They pull `digest`
0.11, while the rest of the crate uses `sha2` 0.10 (`digest` 0.10),
so `Hkdf::<sha2::Sha256>` cannot compile. `ring` (already in the
tree as rustls's provider) is used instead:
`ring::hkdf::Salt::new(HKDF_SHA256, salt).extract(secret)` →
`prk.expand(&[b"REALITY"], HKDF_SHA256).fill(&mut out)`;
`ring::hmac::Key::new(HMAC_SHA512, key)` + `ring::hmac::sign`.

Existing crates reused: `aes-gcm` 0.10.3 (REALITY AES-256-GCM),
`rustls` 0.23.48, `tokio-rustls` 0.26.6, `sha2`, `rand`.
`rcgen` 0.14.10 is a dev-dependency only (used in tests).

### Layering / serve refactor

Single unified serve in `proxy.rs`: accept TCP → apply security
(Plain / TLS / REALITY) → `Transport::serve_stream(secured_stream,
ctx, handler)`. `Transport::serve_stream` is generic over
`S: AsyncRead + AsyncWrite + Send + Unpin + 'static`; per network:
tcp/ws/httpupgrade = one handler call; grpc = h2 accept loop
spawning a handler per stream; xhttp = HTTP/1.1 request loop routing
into a shared session registry. Legacy `serve_inbound` /
`serve_tls_inbound` are kept as thin wrappers (transport = raw TCP).

`Security` enum in `proxy.rs`: `Plain`, `Tls(TlsAcceptor)`,
`Reality(Arc<RealityConfig>)`. REALITY outcome enum in `reality.rs`:
`Proxied(Box<TlsStream<PrefixedStream<TcpStream>>>)` (note:
`tokio_rustls::server::TlsStream`, NOT the top-level
`tokio_rustls::TlsStream` enum; boxed because the stream is far
larger than the `Fallback` variant) vs `Fallback` (relay done inside
`reality::accept`).

### REALITY cert construction

Hand-rolled minimal DER X.509 (Ed25519 SPKI, CN=SNI, fixed validity
UTCTime 2024–2049, basicConstraints CA:false critical, SAN DNS:SNI)
with signature = HMAC-SHA512(auth_key, pubkey); per-connection fresh
Ed25519 keypair. **Verified to load in rustls**
(`reality_cert_loads_in_rustls` test).

Bug found and fixed during this phase: the hand-rolled cert initially
failed `with_single_cert` with `BadEncoding`. Root cause was a missing
**validity SEQUENCE wrapper** — the two UTCTime values were emitted
bare as TBS children instead of wrapped in a `SEQUENCE`. webpki's
`Cert::from_der` expects a SEQUENCE tag there and rejects the cert.
(An earlier bug in the same function — `AttributeTypeAndValue`
missing its inner SEQUENCE — was fixed the same way.) Debugging
method, for the record: cross-testing cert/key pairs proved the
PKCS#8 key was fine and the cert parse was at fault; a known-good
rcgen Ed25519 cert loaded fine; byte-level comparison of the
`openssl asn1parse` dumps showed the validity SEQUENCE was absent.
The rcgen + overwrite-last-64-bytes fallback (xray-lite approach)
was prepared but **not needed**.

### WS

tokio-tungstenite for framing (`WebSocketStream::from_raw_socket`
after a manual HTTP upgrade for path/host/early-data control) + own
`WsByteStream` AsyncRead/AsyncWrite adapter (binary only; text frames
rejected; Ping auto-answered by tungstenite; Close → EOF). Early data
is the first packet of the stream.

### gRPC

`h2` crate 0.4 server, own `GrpcStream` AsyncRead/AsyncWrite with
gRPC frame codec; flow control via `reserve_capacity` /
`poll_capacity` loop on write (`poll_capacity` returns
`Poll<Option<Result<usize, Error>>>` — the Ok carries capacity),
`release_capacity(usize)` on read.

### XHTTP

Hand-rolled HTTP/1.1 (no hyper) — session registry, ordered upload
queue, chunked framing. Download channel: `futures_channel::mpsc`
(bounded 64) for `poll_ready_unpin` + `try_send` backpressure.
Session `download_tx` is behind a `std::sync::Mutex` (poll_write is
synchronous, needs a non-async lock; single writer, uncontended).

**Server-side mode disambiguation under `auto`:** mirror the
client's auto selection by security layer — REALITY/TLS → stream-one
semantics for seq-less POSTs (POST response streams the download);
plain → packet-up. An explicit mode follows config exactly.

### Vision

`flow: String`, `is_tls: bool`, `network: String` added to
`InboundCtx`; flow match + TLS + TCP enforced in the VLESS handler;
upload-side unpadding only; downstream raw. In `node.rs`, if
network != `"tcp"` and flow is Vision, warn and clear flow.

VLESS handler restructure: split stream with `tokio::io::split` at
top; BufReader over the read half; after header+auth+upstream
connect, write the response header to the write half; Vision path:
`PrefixedStream(extra_bytes, read_half)` → `VisionUnpadReader` →
`SplitStream{read: unpadder, write: write_half}` → `relay()`;
non-Vision: replay extra bytes to upstream, relay `SplitStream` of
the halves. Trojan handler unchanged (no Vision for Trojan).

Two real bugs were fixed in `VisionUnpadReader` during this phase:

1. `poll_read` had a `if buf.filled().len() > 0 { return Ready }`
   shortcut — WRONG: tokio's `read_to_end` passes a `ReadBuf` whose
   `filled` region already holds the vector's contents, so the
   shortcut returned "EOF" after the first chunk. Replaced with a
   `buf.remaining() == 0` check (caller's buffer full). Verified
   against tokio 1.54.1 `read_to_end.rs`.
2. After a CONTINUE block the state returned to `Initial`, which
   requires the 16-byte UUID prefix — but later blocks carry no UUID,
   so the second block passed through raw. Added a `Header` state
   (expect a 5-byte block header directly): Initial → Header after
   UUID strip; CONTINUE → Header; END/DIRECT → `Raw` (permanent —
   documented deviation from xray, which resets to Initial; no real
   Vision client sends a second padded segment, padding covers the
   first packet only). EOF fallback now emits leftover staged bytes
   raw regardless of state.

### TLS ALPN

`load_server_config_alpn(cert, key, alpn)` added in `tls.rs`;
`load_server_config` delegates with empty ALPN. `node.rs` uses ALPN
`["h2"]` when network == grpc and security == 1. `RealityConfig`
has `alpn_h2: bool` for the same.

### node.rs `start_inbound` rewrite

Builds `Transport` from `info.common.network` +
`network_settings`; security 0 → Plain, 1 → TLS, 2 → REALITY
(`RealityConfig` from `tls_settings`; bad config logs an error and
doesn't serve); flow cleared with a warning if Vision + non-TCP;
sets `InboundCtx{flow, is_tls: security != 0, network}`; calls
unified `proxy::serve`.

## 3. What is implemented

- **WebSocket transport** — server-side upgrade, path/host checks,
  early data (`Sec-WebSocket-Protocol` base64url), binary framing.
- **gRPC transport** — h2 server, `/<service>/Tun` (custom path,
  `|` multi suffix stripped), gRPC frame codec, flow control,
  trailers `grpc-status: 0` on shutdown, wrong path/method/
  content-type → 404.
- **XHTTP / SplitHTTP** — HTTP/1.1, modes packet-up / stream-up /
  stream-one / auto (see disambiguation rule above), session
  registry with 120 s idle sweep, out-of-order packet-up reordering
  (max 32 buffered), 1,000,000 B max POST, chunked download
  (`text/event-stream`), 409 on double download claim.
- **HTTPUpgrade** — 101 upgrade, early data from the request body.
- **REALITY** — full server-side handshake: ClientHello parse
  (records, SNI, supported_versions, KeyShare incl. X25519MLKEM768
  fallback), X25519 ECDH, HKDF-SHA256 auth key, AES-256-GCM session-id
  open, short-id verification (incl. `[4:12]` fallback), per-connection
  ephemeral Ed25519 cert with HMAC-SHA512 signature field (loads in
  rustls), dest fallback with verbatim replay, PROXY protocol v1/v2
  (`xver`), timeouts (5 s ClientHello, 10 s fallback connect, 5 s
  handshake).
- **XTLS Vision** — flow enforcement (mismatch rejected, TLS
  required, TCP only), VLESS addons protobuf parsing, upload-side
  unpadding (continue/end/direct blocks, UUID prefix strip, split
  reads, raw passthrough for unpadded streams).
- **Unified serve path** — one accept loop for all security ×
  transport combinations.

## 4. What is NOT implemented (honest limits)

- **REALITY: ML-DSA-65 not implemented.** `mldsa65_seed` is stored
  in `RealityConfig` but ignored with a warning. A client that
  requires ML-DSA-65 verification will fail. (xray-core supports it
  as an optional second signature.)
- **REALITY: no interop test against a real REALITY client.**
  Verification used a hand-built fake ClientHello (ECDH + HKDF +
  AES-256-GCM seal, built in the test) and a local TCP listener as
  the fallback dest. The cert loads in rustls and the HMAC signature
  field is produced per spec, but no real client (v2rayNG, sing-box,
  xray) has verified it end-to-end. **Do not claim REALITY works in
  the wild until that interop test passes.**
- **REALITY: timestamp check skipped** (matches xray default
  MaxTimeDiff 0, but a stricter deployment may want it).
- **Vision: downstream padding not applied.** xray pads downstream
  in some configurations; this implementation relays downstream raw
  (the client reader accepts unpadded data, so this is compatible).
- **Vision: `xtls-rprx-vision-udp443` QUIC passthrough not
  implemented** — there is no UDP relay in the codebase at all yet.
- **Vision: no kernel splice(2).** `relay()` is a tokio userspace
  copy; xray uses splice on Linux for Vision. Performance work for
  later.
- **Vision: END/DIRECT blocks switch the unpadder to `Raw`
  permanently** (see §2). Deviation from xray's reset-to-Initial;
  harmless in practice (padding covers the first packet only).
- **gRPC: uncompressed frames only** (compressed flag → error);
  TunMulti rejected; no server reflection; no `grpc-status` detail
  strings.
- **XHTTP: HTTP/1.1 only** (no h2/h3, no ALPN offered); session-id
  placement is path-only (query/header/cookie placements not
  implemented); padding headers accepted-and-ignored, not validated;
  XMUX not implemented; `downloadSettings` not implemented; a fixed
  `stream-up` mode also accepts `stream-one` (xray parity).
- **No UDP relay at all** — so no UDP over any transport, no
  Vision-UDP443, no UDP-based protocols yet.
- **No ACME, no config watch, no benchmarks, no release workflow**
  (unchanged from before this phase).

## 5. Tests (73 total; 41 before this phase, +32 new)

`cargo test` — 73 passed, 0 failed. `cargo clippy --all-targets` —
clean, 0 warnings. `cargo build --release` — OK.

New tests by module (30 in the new modules + 2 Vision tests in
`proxy.rs`):

| Module | Tests | What they cover |
|---|---|---|
| `reality::tests` | 8 | ClientHello round-trip (fake client: ECDH + HKDF + AES-256-GCM seal), wrong short id / tampered session id / wrong SNI / no TLS 1.3 rejected, cert loads in rustls, config rejects bad private key / short id, fallback relays to a local dest verbatim |
| `transport::grpc::tests` | 5 | frame round-trip, split-across-reads, compressed rejection, expected-path rules, **gRPC VLESS echo end-to-end** (real `h2::client` over duplex → `/GunService/Tun` → echo upstream; asserts 2-byte VLESS response header + `"hello"`) |
| `transport::ws::tests` | 3 | accept-key RFC 6455 vector, full WS upgrade round-trip over duplex (masked client frame, early data `"HELLO"`), wrong-path rejection |
| `transport::httpupgrade::tests` | 1 | upgrade round-trip with early data `"HELLO"` |
| `transport::xhttp::tests` | 2 | packet-up POSTs out of order → ordered delivery to a VLESS echo upstream, unknown path → 404 |
| `transport::tests` | 5 | HTTP head parsing, chunked reader, body framing, transport config parsing |
| `vision::tests` | 6 | addons parse (vision, empty, zero-length, unknown-field skip, truncation error), unpadder strips continue+end blocks then raw tail, unpadded passthrough, split reads via 3-byte chunked reader |
| `proxy::tests` | 2 | Vision over TLS relays padded packets (TLS inbound, flow `xtls-rprx-vision`, VLESS addons `[0x0A, 0x10, "xtls-rprx-vision"]`, first packet = UUID prefix + continue block + end block; echo upstream receives exactly `"hello"`), Vision flow-mismatch rejected (3 cases) |

## 6. Exact integration notes for the parent

This phase lives in the isolated copy
`~/workspace/v2node-rust-rewrite-transport` (no `.git`). Integrate
by copying the files below into `hello963world/v2node-rust`, branch
`rust-rewrite`, on top of the current `main` Go code state (the
`rust-rewrite` branch already contains the earlier phases: CLI/config,
panel client, node sync, traffic/limiter, dispatcher, VLESS+Trojan
TCP, TLS, VMess).

### Files added

- `crates/v2node/src/transport.rs` (2554 lines) — transports
  (WS/gRPC/XHTTP/HTTPUpgrade), `Transport`, `PrefixedStream`,
  `SplitStream`, HTTP/1.1 helpers.
- `crates/v2node/src/reality.rs` (1154 lines) — REALITY handshake,
  `RealityConfig`, `RealityAccept`, hand-rolled DER cert.
- `crates/v2node/src/vision.rs` (533 lines) — Vision flow parsing +
  `VisionUnpadReader`.

### Files changed

- `crates/v2node/src/lib.rs` — add `pub mod reality; pub mod
  transport; pub mod vision;`.
- `crates/v2node/src/proxy.rs` — `InboundCtx` gains `flow: String`,
  `is_tls: bool`, `network: String`; new `Security` enum
  (`Plain` / `Tls(TlsAcceptor)` / `Reality(Arc<RealityConfig>)`) and
  unified `serve(protocol, listener, ctx, transport, security)`;
  VLESS handler restructured (split + Vision unpadder path);
  `serve_inbound` / `serve_tls_inbound` kept as thin wrappers; old
  `serve(Vec<Inbound>)` stub removed (it collided with the new
  `serve`). `vmess.rs` `test_ctx()` updated with the three new
  `InboundCtx` fields.
- `crates/v2node/src/tls.rs` — new `load_server_config_alpn(cert,
  key, alpn: &[&str])`; `load_server_config` delegates with `&[]`.
- `crates/v2node/src/node.rs` — `start_inbound` rewritten: builds
  `Transport` from `info.common.network` + `network_settings`;
  security 0 → Plain, 1 → TLS, 2 → REALITY; ALPN `["h2"]` when
  network == grpc and security == 1; Vision flow cleared with a
  warning if network != `"tcp"`.
- `Cargo.toml` (workspace) — new `[workspace.dependencies]` entries
  (see table in §2): `base64 0.22`, `bytes 1`,
  `ed25519-dalek 2` (features `pkcs8`), `futures-channel 0.3`
  (features `sink`), `futures-util 0.3` (default-features=false,
  features `std`+`sink`), `h2 0.4` (features `stream`), `http 1`,
  `pkcs8 0.10`, `ring 0.17`, `sha1 0.11`, `tokio-tungstenite 0.27`,
  `x25519-dalek 2` (features `static_secrets`). `hkdf`/`hmac`
  REMOVED (digest 0.10 vs 0.11 conflict — see §2).
- `crates/v2node/Cargo.toml` — the same crates as
  `*.workspace = true` dependencies.
- `Cargo.lock` — regenerated by `cargo fetch`/`cargo test`; take the
  copy's lockfile (resolved versions in §2).

### Verification before pushing

```sh
export PATH="$HOME/.cargo/bin:$PATH"
cargo test            # 73 passed, 0 failed
cargo clippy --all-targets   # clean, 0 warnings
cargo build --release # OK
```

### Known follow-ups (not this phase)

1. REALITY interop test against a real client (v2rayNG / sing-box /
   xray) — the highest-value next verification.
2. ML-DSA-65 support if clients require it.
3. UDP relay (enables Vision-UDP443 and UDP over all transports).
4. Kernel splice for the Vision fast path.
5. XHTTP: h2 support, non-path session-id placements, padding
   validation, XMUX.
6. Benchmarks + interop tests against xray-core.
