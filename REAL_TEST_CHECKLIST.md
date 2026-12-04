# Real-panel / real-client test checklist

This checklist covers what **cannot** be verified with the mock
panel and the in-repo test clients: a real V2Board panel, real
xray-core / sing-box clients, and the public internet. Everything
in `cargo test` (lib unit tests + `tests/interop.rs` against a mock
panel) is already green; this file is the remaining manual gate
before the `rust-rewrite` branch is merged.

**Rules for running it**

- Use a **staging** V2Board panel and throwaway accounts. Never
  paste a production panel URL, API token, UUID, or private key
  into the repo, a test, or a chat log.
- Run the Rust node as a drop-in replacement for the Go v2node on
  the same panel node entry, one protocol at a time, and compare
  against the Go node's behaviour on the same panel.
- Record results in the table at the bottom (date, client version,
  pass/fail, notes). A check is only "pass" when a real client
  completed a real transfer through the node.

## 0. Panel sync (all protocols)

- [ ] Node pulls its config from the real panel (`node_info`,
  users, routes) and reports online.
- [ ] Adding / disabling / deleting a user on the panel takes
  effect on the node within one pull interval, without restart.
- [ ] Traffic (up/down per user, per node) reported by the node
  matches the panel's numbers within rounding, after a
  multi-MB transfer.
- [ ] Node survives a panel outage (5xx / timeout) and resumes
  syncing when the panel returns; no user traffic is lost
  beyond in-flight connections.
- [ ] Speed limits from the panel (`speed_limit` / device limit)
  are enforced on TCP **and** UDP (see §7).

## 1. VLESS / Trojan over TCP (plain, TLS, REALITY)

- [ ] VLESS TCP plain: official xray-core client connects,
  browses, downloads a 100 MB file.
- [ ] VLESS TCP + TLS (cert mode `file` and `dns`): same, with a
  real CA-issued certificate; check the node serves the right
  chain and SNI routing works.
- [ ] VLESS + REALITY (no ML-DSA): xray-core client with
  `reality` settings connects; the node is indistinguishable
  from the Go node to a TLS fingerprint probe (uTLS Chrome).
- [ ] VLESS + REALITY + **ML-DSA-65**: xray-core client with
  `mldsa65Seed` configured connects and transfers data.
  This exercises the predicted-ServerHello signing path
  (`crates/v2node/src/mldsa.rs`); the in-repo test only proves
  the signature verifies over a synthetic transcript, not that
  a real xray client accepts it.
- [ ] REALITY fallback: a non-REALITY TLS client (plain browser)
  to the REALITY port is served the fallback destination
  (`dest`), not dropped.
- [ ] Trojan TCP + TLS: xray-core and sing-box clients connect.
- [ ] XTLS Vision (`flow: xtls-rprx-vision`): xray-core client
  with Vision connects and sustains a high-throughput download
  without corruption (compare checksums of a 1 GB file).
- [ ] SNI fallback routing (`fallbacks`): configure a fallback
  map on the panel (or node config) with distinct SNI / ALPN /
  path rules; a browser to each SNI lands on the right
  destination, an unknown SNI lands on the default, and a
  VLESS client still authenticates normally. Wrong-UUID VLESS
  and wrong-password Trojan connections fall back instead of
  being dropped.

## 2. VMess

- [ ] VMess + AES-128-GCM: xray-core client connects (TCP).
- [ ] VMess + ChaCha20-Poly1305: same.
- [ ] VMess over WS / gRPC / XHTTP: same, one transport at a
  time (see §5).
- [ ] VMess UDP (in-game / DNS): a UDP flow through the node
  works (e.g. DNS query via the proxy, or a game client).

> **Note on test vectors.** No published xray-issued VMess AEAD
> test vector was found during the rewrite, so the in-repo VMess
> tests are self-generated vectors (same code paths, both ends
> using this crate's framing). They prove panel→node wiring and
> internal consistency, **not** cross-implementation byte
> compatibility. The checks above are the real cross-implementation
> proof; if any of them fails, capture the first 64 bytes of the
> client handshake and compare against the AEAD construction in
> `crates/v2node/src/vmess.rs` before assuming a client bug.

## 3. Shadowsocks

- [ ] SS AEAD (`aes-128-gcm`, `aes-256-gcm`,
  `chacha20-ietf-poly1305`) via a real client (Shadowsocks /
  sing-box / xray-core): connects and transfers.
- [ ] SS UDP relay through the node works (DNS query test).
- [ ] A wrong password / wrong cipher is rejected, not silently
  proxied.

## 4. Hysteria2 / TUIC (QUIC)

- [ ] Hysteria2: official hysteria2 client connects over UDP,
  transfers at line rate; `up_mbps` / `down_mbps` from the
  panel are honoured (client-reported speed test).
- [ ] Hysteria2 Brutal congestion control: with a client that
  sends a download rate, confirm server→client throughput
  holds under induced packet loss. **Known gap:** the server
  always runs BBR and does not apply Brutal server→client
  (see `RUST_REWRITE_PLAN.md` §5); if the client-side rate
  does not hold under loss, that is the expected failure mode,
  not a surprise.
- [ ] TUIC v5: official tuic client connects, transfers, and
  UDP relay works.
- [ ] Salamander obfuscation: a node configured with `obfs`
  must **refuse to serve** (loud error, sync continues). This
  is deliberate — quinn exposes no packet hook — verify the
  refusal happens rather than silently serving unobfuscated.

## 5. Transports (WS / gRPC / XHTTP)

- [ ] VLESS over WS: xray-core and sing-box clients connect;
  large download completes (this caught a real bug during the
  rewrite — tungstenite buffers frames until flush — so
  re-verify after any transport change).
- [ ] VLESS over WS with `?ed=` early data: client sends the
  first packet in `Sec-WebSocket-Protocol`; the node accepts
  it.
- [ ] VLESS over gRPC: xray-core client connects (HTTP/2,
  `gun` service); check `h2` ALPN is negotiated.
- [ ] VLESS over XHTTP: xray-core client connects with session
  id in **path**, **query** (`x_session`/`x_seq`), **header**
  (`X-Session`/`X-Seq`), and **cookie** placements — one run
  per placement. Confirm uploads and downloads both work in
  each placement.
- [ ] XHTTP `downloadSettings` / `xmux`: a client configured
  with separate download settings still works against this
  server (server-side, these are just more GETs against the
  same session namespace).

## 6. AnyTLS

- [ ] AnyTLS TCP: sing-box client connects and transfers.
- [ ] AnyTLS UDP-over-TCP v2 (`sp.v2.udp-over-tcp.arpa`):
  a UDP flow (DNS query) through the AnyTLS client works in
  both connect and datagram modes.
- [ ] AnyTLS legacy UoT v1 (`sp.udp-over-tcp.arpa`): same DNS
  test with a v1 client.
- [ ] AnyTLS auth failure falls back to the configured
  fallback destination (or closes cleanly when none is
  configured), matching the Go node's behaviour.

## 7. UDP relay, throttling, traffic

- [ ] UDP relay through VLESS/VMess/SS works for DNS and for a
  sustained UDP flow; sessions expire after the idle timeout
  without leaking sockets (watch the node's open FD count
  over an hour of mixed traffic).
- [ ] A user with a 1 Mbps limit is throttled to ~1 Mbps on TCP
  **and** on UDP, in both directions, sharing one bucket
  (the Go behaviour; the Rust node snapshots the bucket when
  the UDP session starts, so a limit change applies to new
  sessions only).
- [ ] Traffic counters survive a node restart (panel-side
  totals are not double-counted after a restart).

## 8. TLS / ACME / operations

- [ ] ACME `dns` mode obtains and renews a certificate; the
  node picks the renewed certificate up on the next full
  reload (cert hot-reload is not implemented — same as Go).
- [ ] Config watch: editing the node config file triggers a
  reload without dropping already-established connections
  more than the Go node does.
- [ ] `pprof` endpoint (if enabled) responds; node memory stays
  flat over a 24 h soak with mixed traffic.
- [ ] Release binary (`cargo build --release`) runs on the
  target host (glibc / musl as deployed) with no missing
  dynamic libraries.

## 9. ML-DSA-65 cross-check (FIPS 204)

- [ ] Cross-check the `ml-dsa` crate's ML-DSA-65 against a
  FIPS 204 known-answer test (e.g. the NIST ACVP vectors or
  another implementation's output for a fixed seed): same
  seed → same verifying key and same deterministic signature
  for the same message. The in-repo tests only prove
  internal consistency (sign/verify round-trip with the same
  crate), not FIPS 204 conformance.
- [ ] A real xray-core client with `mldsa65Seed` connects to
  this node (see §1). If it fails, capture the ClientHello /
  ServerHello and check the predicted-ServerHello logic in
  `crates/v2node/src/mldsa.rs` (`predict_server_hello`) and
  the HMAC transcript in `mldsa_hmac`.

## Results

| Date | Check | Client (version) | Result | Notes |
|------|-------|------------------|--------|-------|
|      |       |                  |        |       |
