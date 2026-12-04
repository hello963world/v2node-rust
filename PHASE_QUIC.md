# Phase 3b — QUIC protocols: Hysteria2, TUIC, AnyTLS

Status: **implemented, wired in, tested**. `cargo check --workspace` clean,
`cargo clippy -p v2node --all-targets` clean (0 warnings),
`cargo test -p v2node --lib`: **61 passed, 0 failed** (was 41 before this
phase; 20 new tests). Work was done in the isolated copy
`~/workspace/v2node-rust-rewrite-quic`; nothing was pushed to GitHub.

> **Honesty note (read first).** All three protocols relay TCP and (where
> stated) UDP against **our own** test clients. They have **never** been
> tested against a real Hysteria2 / TUIC / AnyTLS client, a real panel, or
> a real server of the opposite side. The QUIC end-to-end tests additionally
> **skip** in this sandbox (see §7): the handshake path is exercised only
> in code review, not by a passing test, until run somewhere UDP works.
> Treat real-client interop as the Phase 4 gate, not as done.

## 1. Research sources

### Hysteria2 (English + Chinese)

- Official protocol spec — `PROTOCOL.md`, apernet/hysteria repo
  (`github.com/apernet/hysteria/blob/master/PROTOCOL.md`) and
  `hy2.io/docs/developers/Protocol/`: QUIC (RFC 9000) + datagrams
  (RFC 9221), ALPN `h3`; auth is HTTP/3 `POST /auth`, host `hysteria`,
  headers `Hysteria-Auth` (password), `Hysteria-CC-RX`; success = status
  **233** with `Hysteria-Udp: true` and `Hysteria-CC-RX` (bytes/s or
  `"auto"`); anything else must look like a normal web server (404).
- `core/server/server.go` (hysteria repo, read via DeepWiki/GitHub):
  the reference server runs a quic-go `http3.Server` with a
  `StreamDispatcher` (`ProxyStreamHijacker`) that peeks the first frame
  of each bidi stream and hijacks TCPRequest streams away from HTTP/3.
  The Rust `HyQuicConn` adapter in this phase is a port of that model.
- Chinese write-ups on the Hy2 handshake / auth / UDP datagram flow
  (web search, zh): consistent with the spec above; no contradictions.

### TUIC v5 (English)

- Official spec — `SPEC.md`, tuic-protocol/tuic repo
  (`github.com/tuic-protocol/tuic/blob/master/SPEC.md`). **Authoritative.**
  It contradicts an earlier DeepWiki claim (a `EXPORTER_LABEL_TUIC_V5_AUTH`
  + SHA-256(password) token scheme); that claim was discarded.
- `mfsga.github.io/Proxy_WIKI/protocols/tuic.html` and the Surge manual:
  ALPN default `h3`; consistent with the spec.
- Go/xray mapping (from `AUDIT.md`): `tuic.Account{Uuid, Password}` —
  both are the user UUID.

### AnyTLS (Chinese-first; the spec is in Chinese)

- Official spec — `docs/protocol.md`, anytls/anytls-go repo (in Chinese,
  read in full): TLS transport, auth, frame format, v1/v2 commands,
  padding scheme, UDP-over-TCP v2 domain.
- `www.ermao.net/en/article/anytls-guide/` and DeepWiki
  `anytls/anytls-go/2-protocol-design`: consistent with the spec.
- Go/xray mapping (from `AUDIT.md`): account password = user UUID;
  `PaddingScheme` panel field; transport = panel `network`.

### Rust crates (verified against vendored sources, not just docs.rs)

- `quinn 0.11.12` / `quinn-proto 0.11.19`, `h3 0.0.8`,
  `h3-quinn 0.0.10`, `rustls 0.23.48`, `bytes 1.12.2`, `http 1.6.0`
  (resolved versions in `Cargo.lock`): `quinn::Connection::
  export_keying_material`, `Endpoint::server`, `accept_bi`/`accept_uni`/
  `read_datagram`/`send_datagram`, `TransportConfig` setters,
  `h3::server::Connection::new`/`accept`/`resolve_request`, h3 client
  `new` + `poll_close`. Key API facts that shaped the code are recorded
  in the source comments (e.g. quinn `IdleTimeout` is **milliseconds**;
  `SendStream::finish()` is synchronous; tokio `read_exact` returns
  `usize`).

## 2. Protocol details found

### Hysteria2

- Transport: QUIC, ALPN `h3`. Auth: HTTP/3 `POST /auth` (host
  `hysteria`); success 233 + `Hysteria-Udp` + `Hysteria-CC-RX`.
- TCP: client opens a bidi stream and sends TCPRequest
  `[varint 0x401][varint addr len][addr "host:port"][varint pad len][pad]`;
  server replies TCPResponse
  `[u8 status 0=OK/1=Error][varint msg len][msg][varint pad len][pad]`
  and then relays. The client sends payload immediately after the
  request; there is no separate "connected" handshake.
- UDP: UDPMessage over QUIC datagrams:
  `[u32 session id][u16 packet id][u8 frag id][u8 frag count]
  [varint addr len][addr][payload]`; fragments share a packet id; no
  explicit session close; the server assigns one UDP socket per
  session id.
- Congestion: the client advertises its receive rate; the server
  answers its own receive rate or `"auto"`. Brutal CC = send at the
  declared bandwidth and compensate loss by ack rate (5 × 1 s slots).
- Salamander obfuscation: `[8 B salt][payload]`,
  `hash = BLAKE2b-256(key + salt)`, `payload[i] ^= hash[i % 32]`,
  applied at the UDP packet level under QUIC.
- Panel mapping: Hy2 account password = user UUID; bandwidth from
  `up_mbps`/`down_mbps`; `ignore_client_bandwidth` → server uses its
  own CC; `obfs` + `obfs_password` → Salamander.

### TUIC v5

- Transport: QUIC. Version byte `0x05`. Commands: `0x00` Authenticate,
  `0x01` Connect, `0x02` Packet, `0x03` Dissociate, `0x04` Heartbeat.
  No command gets a success reply.
- Authenticate (uni stream): `05 00 | UUID[16] | TOKEN[32]`, where
  **TOKEN = TLS keying-material exporter, label = client UUID bytes,
  context = raw password bytes, 32 bytes** (RFC 5705;
  `Connection::export_keying_material`). Auth failure → server closes
  the connection.
- Connect (bidi stream): `05 01 | ADDR`, no success frame; the client
  sends payload immediately. Address types: `0x00` domain, `0x01`
  IPv4, `0x02` IPv6, `0xff` None (later fragments, no port).
- Packet: `05 02 | ASSOC_ID[2] | PKT_ID[2] | FRAG_TOTAL[1] |
  FRAG_ID[1] | SIZE[2] | ADDR | PAYLOAD`, via uni stream ("quic" mode)
  or datagram ("native" mode). The first packet of an association
  fixes the reply mode. Dissociate: `05 03 | ASSOC_ID[2]`. Heartbeat:
  `05 04` via datagram, no reply.
- Auth may overlap relay setup — tasks must wait for auth before
  serving (a 5 s grace is used here, then the stream is dropped).

### AnyTLS

- Transport: plain TLS 1.2/1.3, no ALPN. Right after the handshake the
  client sends `[SHA-256(password) 32 B][padding0 length u16 BE]
  [padding0]`. Auth failure → close (a fallback to another L7 service
  is possible in the reference server but is NOT implemented here).
- Session frames, 7-byte header + data:
  `[cmd u8][stream id u32 BE][data length u16 BE][data]`, max payload
  65535. Commands (v1): `0` cmdWaste (padding, discard), `1` cmdSYN
  (open stream), `2` cmdPSH (stream data), `3` cmdFIN (close stream,
  no reply FIN needed), `4` cmdSettings (client settings, **first
  frame of every session**), `5` cmdAlert (warning text, then both
  sides close), `6` cmdUpdatePaddingScheme (server → client).
  Added in v2: `7` cmdSYNACK (server reports the outbound TCP
  handshake result after cmdSYN; empty = success, data = error),
  `8` cmdHeartRequest / `9` cmdHeartResponse (keep-alive),
  `10` cmdServerSettings (server sends `v=2` right after receiving
  the client's cmdSettings).
- `cmdSettings` data is UTF-8 `key=value` lines separated by `\n`
  (e.g. `v=2\nclient=anytls/0.0.1\npadding-md5=<md5>`). A server MUST
  reject a session that sends cmdSYN before cmdSettings (cmdAlert +
  close). Version negotiation: v2 server + v1 client → v2 features
  disabled; v1 server + v2 client → client falls back to v1.
- After cmdSYN, the first cmdPSH carries the destination in SOCKS5
  address form (ATYP `1`=IPv4, `3`=domain, `4`=IPv6, then port), then
  bidirectional relay in cmdPSH frames. UDP uses the sing-box
  UDP-over-TCP v2 protocol against the special domain
  `sp.v2.udp-over-tcp.arpa`.
- Padding: the server may push a scheme with cmdUpdatePaddingScheme
  when the client's `padding-md5` differs. Default scheme (from the
  spec): `stop=8`, `0=30-30`, `1=100-400`,
  `2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000`,
  `3=9-9,500-1000`, `4=500-1000`, `5=500-1000`, `6=500-1000`,
  `7=500-1000` (`c` = stop the current Write if no user data remains;
  packet 1 = cmdSettings + first SYN+PSH).

## 3. Design decisions

- **Hy2 HTTP/3 vs raw streams.** Rust `h3` has no StreamDispatcher
  hook, so `h3::quic::Connection` is implemented from scratch
  (`HyQuicConn` in `hysteria2.rs`): a router task owns
  `accept_bi`/`accept_uni`, peeks the first byte of each bidi stream
  (`0x01` = HEADERS frame → h3, byte replayed via prefix; `0x44` =
  first byte of varint `0x401` → TCP handler, byte replayed). The peek
  runs in a spawned task so a silent stream cannot stall acceptance.
  Concurrent accept loops would race and misroute streams (h3 would
  kill the connection with `H3_FRAME_UNEXPECTED` on a TCPRequest
  stream).
- **Hy2 congestion.** quinn has no Brutal CC. The server always runs
  **BBR** and advertises `"auto"` unless panel `down_mbps` is set and
  `ignore_client_bandwidth` is false, in which case it advertises
  `down_mbps × 125000` B/s (the client paces itself to it).
  `advertised_rx()` in `hysteria2.rs` encodes this.
- **Salamander obfs: refused, not faked.** It cannot be layered under
  quinn's public API (`Endpoint` takes a plain `std::net::UdpSocket`,
  no packet hook). A node configured with `obfs` is refused at startup
  in `node.rs` with a clear error log; it syncs but never serves
  without its obfuscation.
- **TUIC ALPN.** Offer `["h3", "tuic"]` (Go sets only `h3`; offering
  both is a superset). `zero_rtt_handshake` is accepted; quinn/rustls
  handle 0-RTT via session resumption, no separate switch — but the
  exporter token is unavailable until the handshake completes, so
  0-RTT data arriving before that fails auth and the client falls back
  to 1-RTT.
- **AnyTLS fits the existing `InboundHandler` trait** over a
  TLS-terminated stream (reuses `serve_tls_inbound`, like
  Trojan/VLESS). One session loop owns the read half; each stream task
  owns relay with a shared `Arc<Mutex<W>>` writer (mutex held for one
  `write_frame` only). v2 features negotiated from cmdSettings `v=`.
  Never sends cmdUpdatePaddingScheme (default scheme; padding only
  shapes early-packet sizes, a client keeping its own scheme still
  interoperates).
- **UDP (Hy2 + TUIC).** Per-session/association UDP sockets, fragment
  reassembly bounded at 128 entries (oldest evicted), 60 s idle
  expiry, traffic counted via `TrafficCounter`. **Known gap: the
  limiter bucket is NOT applied to UDP** (only TCP relay goes through
  `relay()`/bucket); documented here, fix in a later phase if needed.
- **QUIC transport settings** (`quic::server_config`): 1024 concurrent
  bidi streams, 30 s idle timeout, 15 s keep-alive, explicit 4 MiB
  datagram buffers (datagrams are on by default in quinn 0.11; the
  explicit buffers guard against a future default change).
- **Error handling.** quinn's `ReadExactError` is not an `io::Error`;
  converted via a helper (`tuic::read_exact_error`). quinn
  `SendStream::finish()` is synchronous; `tokio::io::AsyncWrite` for
  `QuicStream` calls the trait method explicitly because quinn's
  inherent `poll_write` (returning `WriteError`) shadows it.

## 4. What is implemented vs not (brutally honest)

| Area | Status |
|---|---|
| Hysteria2 auth (`POST /auth`, 233 / 404 masquerade) | ✅ implemented |
| Hysteria2 TCP relay (TCPRequest → dial → `relay()`, traffic + limiter) | ✅ implemented |
| Hysteria2 UDP relay (UDPMessage, fragments, per-session sockets) | ✅ implemented |
| Hysteria2 Brutal congestion control | ❌ **not implemented** — server runs BBR, advertises `auto` / `down_mbps×125000` |
| Hysteria2 Salamander obfuscation | ❌ **not implemented** — node with `obfs` set is refused at startup |
| TUIC v5 Authenticate (exporter token) + Connect + relay | ✅ implemented |
| TUIC Packet/UDP, both reply modes (quic uni-stream + native datagram) | ✅ implemented |
| TUIC Dissociate, Heartbeat (accepted, no reply per spec) | ✅ implemented |
| TUIC 0-RTT | ⚠️ accepted via rustls resumption; exporter token unavailable pre-handshake, client falls back to 1-RTT |
| AnyTLS v1 + v2 sessions (settings, SYNACK, ServerSettings, multi-stream, FIN/half-close, heartbeat) | ✅ implemented |
| AnyTLS UDP-over-TCP v2 (`sp.v2.udp-over-tcp.arpa`) | ❌ **not implemented** — stream fails with a v2 SYNACK error / is closed |
| AnyTLS padding-scheme push (cmdUpdatePaddingScheme) | ❌ not implemented — default scheme only (cosmetic, interoperable) |
| AnyTLS fallback service on auth failure | ❌ not implemented — connection is closed |
| UDP limiter bucket (Hy2 + TUIC) | ❌ **not applied** — UDP traffic is counted but not throttled |
| Interop vs real hysteria / tuic / anytls clients | ❌ **not tested** — self-to-self only; see §7 |

A QUIC protocol that only handshakes but cannot relay would not count
as implemented; all three here relay (TCP everywhere, UDP for Hy2/TUIC).

## 5. Files

New (3,817 lines total, incl. tests):

- `crates/v2node/src/quic.rs` (448 lines) — shared QUIC helpers: RFC 9000
  varint encode/decode + async `read_varint`; `Congestion` enum
  (Bbr/Cubic/NewReno, `parse()` incl. empty/unknown → Cubic) with
  factory; `server_config()` / `server_config_for_node()`; `QuicStream`
  (combined quinn bidi stream implementing AsyncRead+AsyncWrite, with
  optional read prefix, usable with `proxy::relay()`); `QuicProtocolConfig`
  enum; `serve_quic_inbound()` accept loop (takes a pre-bound Endpoint
  so tests can learn the port). Test helpers under `#[cfg(test)]
  pub(crate) mod tests`: `AcceptAnyCert`, `test_cert_files()`,
  `test_quinn_client()`, `udp_loopback_available()`.
- `crates/v2node/src/hysteria2.rs` (1,511 lines) — `Hysteria2Config`
  (up/down_mbps, ignore_client_bandwidth; `advertised_rx()`),
  TCPRequest/TCPResponse/UDPMessage encode/parse, h3 transport adapter
  (`HyQuicConn`, `HyOpenStreams`, `HyBidiStream`, `HySendStream`,
  `HyRecvStream`), router task, HTTP/3 auth handler, TCP handler, UDP
  manager. `Hysteria2Handler` is not a `Handler` enum variant — Hy2
  runs on the QUIC path (see §6).
- `crates/v2node/src/tuic.rs` (976 lines) — `TuicConfig`
  (congestion_control, zero_rtt_handshake), TUIC v5 frames
  (Authenticate/Connect/Packet/Dissociate/Heartbeat), `expected_token()`
  via `export_keying_material`, three concurrent loops (accept_bi →
  Connect, accept_uni → Authenticate/Packet/Dissociate, read_datagram →
  Packet native / Heartbeat), UDP assoc table. Same QUIC-path note as Hy2.
- `crates/v2node/src/anytls.rs` (882 lines) — frame parse/encode,
  settings parse/encode, SOCKS5 address parse/encode, `password_hash`
  (SHA-256 of UUID), session loop + per-stream relay tasks,
  `AnyTlsHandler` implementing `InboundHandler`.

Changed:

- `crates/v2node/src/lib.rs` — added
  `pub mod anytls; pub mod hysteria2; pub mod quic; pub mod tuic;`
  (alphabetical order with the existing mods).
- `crates/v2node/src/proxy.rs` — `Handler` enum gains
  `AnyTls(AnyTlsHandler)`; arms added in `Handler::handle`,
  `serve_inbound`, `serve_tls_inbound`.
- `crates/v2node/src/node.rs` — `start_inbound` match gains
  `"anytls"` (TCP/TLS group) and `"hysteria2" | "tuic"` (QUIC branch
  → new `start_quic_inbound`); new `inbound_ctx()` helper shared by
  both paths; AnyTLS is refused when `security != 1` (TLS-only).
- `Cargo.toml` (workspace) + `crates/v2node/Cargo.toml` + `Cargo.lock`
  — see §6. **No changes** to `panel.rs`, `error.rs`, `tls.rs`.

## 6. Integration notes for the parent (exact)

### 6.1 ⚠️ Merge warning — staging moved on

This copy was made from staging before the Shadowsocks phase landed.
Staging now has `PHASE_SS.md`, `crates/v2node/src/shadowsocks.rs`,
`crates/v2node/src/udp.rs`, a modified `vmess.rs`, and Shadowsocks
dependencies (`base64`, `blake3`, `shadowsocks-crypto`) that this copy
does **not** have. **Do not overwrite staging's `Cargo.toml` /
`Cargo.lock` / `vmess.rs` with this copy's versions.** Merge:

- Workspace `[workspace.dependencies]`: keep staging's
  `base64 = "0.22"`, `blake3 = "1"`,
  `shadowsocks-crypto = { version = "0.8", features = ["v2"] }`,
  **and add**: `bytes = "1"`, `h3 = "0.0.8"`, `h3-quinn = "0.0.10"`,
  `http = "1"`, `quinn = "0.11"`.
- Crate `[dependencies]`: keep staging's `base64`/`blake3`/
  `shadowsocks-crypto` (`.workspace = true`), **and add**:
  `bytes.workspace = true`, `h3.workspace = true`,
  `http.workspace = true`, `quinn.workspace = true`.
- Crate `[dev-dependencies]`: **add** `h3-quinn.workspace = true`
  (test-only — see below).
- Copy in the four new files (§5) and apply the `lib.rs` / `proxy.rs` /
  `node.rs` changes (§5). Then regenerate the lockfile with
  `cargo check` — do not copy this copy's `Cargo.lock` wholesale
  (it lacks the Shadowsocks deps).

Resolved versions (this copy's `Cargo.lock`): quinn **0.11.12**,
quinn-proto **0.11.19**, h3 **0.0.8**, h3-quinn **0.0.10**,
rustls **0.23.48** (already a dep), bytes **1.12.2**, http **1.6.0**.
`prost` was considered for Hysteria2 frames and **not** needed (frames
are hand-encoded varints); `blake2` was added then removed (Salamander
is not implementable under quinn — see §3).

Why `h3-quinn` is a dev-dependency: the server uses the hand-written
`HyQuicConn` adapter, not h3-quinn. Only the Hysteria2 E2E test uses
it (`h3::client::new(h3_quinn::Connection::new(...))`) to drive the
server with a real h3 client. As a normal dependency it triggers
cargo's `unused_dependencies` warning; as a dev-dependency it does not.

### 6.2 Wiring (what `node.rs` does)

Two inbound paths, deliberately separate:

- **TCP/TLS path** (`serve_inbound` / `serve_tls_inbound`):
  `vless` / `trojan` / `vmess` / **`anytls`**. AnyTLS requires
  `security == 1`; a plain-TCP AnyTLS node is refused (warn + sync
  only). TLS config is loaded once via `tls::load_server_config`
  before binding; a bad cert fails loudly at startup, never falls
  back to plain.
- **QUIC path** (`start_quic_inbound` → `quic::serve_quic_inbound`):
  `hysteria2` / `tuic`. Requires `security == 1` (QUIC needs the
  cert) and refuses `obfs` non-empty (Salamander). Builds the quinn
  server config via `quic::server_config_for_node` with ALPN
  `[b"h3"]` for Hy2 / `[b"h3", b"tuic"]` for TUIC, congestion BBR for
  Hy2 / `Congestion::parse(congestion_control)` for TUIC, binds
  `quinn::Endpoint::server` on `listen_ip:server_port` (UDP), spawns
  the accept loop. quinn spawns its `EndpointDriver` internally, so
  no manual driver polling is needed.

`Handler` enum variants are only for stream-based protocols; Hy2/TUIC
are intentionally **not** `Handler` variants (a QUIC connection
multiplexes many streams + datagrams and has no single
`AsyncRead + AsyncWrite` stream to hand to `InboundHandler::handle`).

### 6.3 Verification (all run in the isolated copy)

- `cargo check --workspace` — clean, 0 warnings.
- `cargo clippy -p v2node --all-targets` — clean, 0 warnings.
- `cargo test -p v2node --lib` — **61 passed, 0 failed**, 3 consecutive
  runs stable. New tests per module: `quic` 3, `hysteria2` 6, `tuic` 4,
  `anytls` 7 (frame round-trips + E2E: Hy2 auth 404/233 + TCP echo +
  UDP echo; TUIC exporter-token auth + TCP echo + native UDP echo +
  bad-token close; AnyTLS v2 relay + v1 relay + bad auth + SYN-before-
  settings rejection).

## 7. Known limitations / open questions for the parent

1. **QUIC E2E tests skip in this sandbox.** UDP `sendto` to loopback
   is blocked here (`EPERM`, verified with a plain Python UDP socket;
   TCP loopback works). The three QUIC E2E tests therefore print
   `SKIPPED: UDP loopback is blocked in this sandbox (sendto EPERM);
   QUIC E2E cannot run here` and return early, via
   `quic::tests::udp_loopback_available()`. They exercise the real
   handshake/relay wherever UDP works; **run the suite once outside
   this sandbox (or in CI with UDP allowed) before trusting the QUIC
   path**. Until then the handshake code is review-verified only.
2. **No interop testing against real clients.** The h3-adapter peek
   approach and the AnyTLS v2 negotiation (SYNACK/ServerSettings
   ordering) are unproven against real hysteria/tuic/anytls clients.
   Phase 4 should test against the real clients (and a real panel)
   before any production use.
3. **UDP limiter gap** (§3): UDP traffic is counted but not throttled.
4. **Brutal CC / Salamander**: not implementable with quinn 0.11's
   public API; if either becomes a hard requirement, the QUIC stack
   would need quic-go (via FFI — out of scope for a pure-Rust
   rewrite) or a fork of quinn with a packet hook.
5. **A test flake was found and fixed**: `test_cert_files()` used one
   temp dir per process, so parallel tests shared cert filenames and
   one test's cleanup could delete another's cert mid-read. It now
   uses a per-call unique dir (atomic counter). The suite is stable
   across repeated runs since.
6. **Bugs fixed while getting the suite green** (for the record):
   `IdleTimeout::from(VarInt(30))` is 30 **ms**, not 30 s — the server
   killed handshakes mid-flight (all three QUIC E2E tests timed out);
   fixed to `IdleTimeout::try_from(Duration::from_secs(30))`.
   `datagram_send_buffer_size` takes `usize`, not `Option<usize>`
   (receive takes `Option`); `congestion_controller_factory` wants
   `Arc<dyn ControllerFactory + Send + Sync>`; `h3::stream` is a
   private module — `WriteBuf` lives at `h3::quic::WriteBuf`.
