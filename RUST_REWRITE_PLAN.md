# v2node — Full Rust Rewrite Plan

> **Status:** in progress. `main` branch (Go) is untouched and working.
> All Rust work happens on branch `rust-rewrite` in
> `hello963world/v2node-rust`. Local staging:
> `~/workspace/v2node-rust-rewrite/`.
> User decisions are all approved in advance — no further questions;
> blockers are recorded here instead of stopping to ask.

## 0. What the original is

v2node (Go, module `github.com/hello963world/v2node-rust` at HEAD
`86af0b93`) is a thin daemon that:

1. Polls a **modified V2Board panel** for node config + user list.
2. Builds/updates **xray-core inbounds in-process** (VMess / VLESS /
   Trojan / Shadowsocks / Hysteria2 / TUIC / AnyTLS) via the
   `github.com/xtls/xray-core` library — it constructs xray's internal
   protobuf config objects in memory and drives `core.Instance`,
   `inbound.Manager`, `outbound.Manager`, `proxy.UserManager` and a
   **forked copy of xray's dispatcher** (`core/app/dispatcher`).
3. Enforces per-user speed/device limits and counts traffic in that
   forked dispatcher.
4. Reports traffic + online devices back to the panel, with ACME
   (lego) / self-signed / remote / file TLS certificates.

Full audit: `AUDIT.md` (Go codebase, 60 files). Panel-side audit:
`V2BOARD_AUDIT.md` (hello963world/v2board, v2board-plus).

**Hardest part (audit caveat):** replacing the in-process xray-core
library. There is no cheap line-by-line translation. The rewrite
therefore implements the proxy protocols itself in Rust (see §3).

### CLI / config compatibility (must preserve)

- Commands: `v2node server` (`-c/--config`, default
  `/etc/v2node/config.json`; `-w/--watch`, default `true`) and
  `v2node version` (prints `v2node <version> (A V2board backend based
  on modified xray-core) `).
- Config file (JSON): `{"Log": {"Level", "Output", "Access"},
  "Nodes": [{"ApiHost", "NodeID", "ApiKey", "Timeout", "RetryCount"}],
  "PprofPort"}`. Defaults: `Log.Level="info"`, `Access="none"`,
  `Timeout=15s`, `RetryCount=1`. Multiple nodes supported, one
  shared core.
- Startup: print version → load config → set log level/output →
  optional pprof → fetch every node's info synchronously → start
  core → start nodes → watch config (debounced) / wait SIGINT/SIGTERM.

### Panel API (modified V2Board)

- v2node hardcodes `node_type=v2node` and calls
  `GET /api/v2/server/config` (query: `node_id`, `node_type`,
  `token` = `ApiKey`), with ETag + body-hash dedup.
- User list / traffic push / online users: endpoints and payload
  shapes per `api/v2board/user.go` — see `AUDIT.md` §3 and
  `V2BOARD_AUDIT.md`. (The generic UniProxy namespace
  `/api/v1/server/UniProxy/{config,user,alivelist,alive,push}` is what
  XrayR/V2bX use; v2node's modified panel uses `/api/v2/server/*` —
  do not conflate them.)
- Traffic push payload: map `user_id -> [upload_bytes,
  download_bytes]`; alive payload: map `user_id -> [ip, ...]`.
  Sync interval: panel-provided, default 60 s. ETag caching on
  config/user GETs.

## 1. Architecture (Rust)

```
v2node (binary, tokio multi-thread)
├── cli        — clap subcommands: server / version
├── config     — Config/LogConfig/NodeConfig (serde_json, Go-compatible)
├── panel      — reqwest (rustls) V2Board client: config/user fetch,
│                traffic + alive reporting, ETag cache, retry/timeout
├── node       — per-node Controller: sync tasks, user diff
│                (add/delete/modify by UUID), cert handling
├── limiter    — token bucket (atomic, per-user + per-node),
│                dynamic speed limit (min of node/user limit),
│                online-device tracking
├── proxy      — TcpListener inbounds, protocol handlers,
│                relay via tokio::io::copy_bidirectional
├── dispatcher — routing rules (dns/block/block_ip/block_port/
│                protocol/route/route_ip/default_out), sniffing
└── cert       — ACME (acme2 crate or lego-equivalent), self-signed
                 (rcgen), file/remote certs
```

**Crates (chosen, with reasons):**

| Need | Crate | Why |
|---|---|---|
| Async runtime | `tokio` (full) | Work-stealing multi-thread scheduler; the standard for high-concurrency proxies |
| CLI | `clap` 4 (derive) | Matches cobra subcommand shape |
| HTTP client | `reqwest` (rustls-tls, no default features) | Panel API; rustls avoids OpenSSL deployment issues |
| TLS server | `rustls` + `tokio-rustls` | Pure-Rust TLS 1.3; session tickets, 0-RTT where safe |
| Serialization | `serde` / `serde_json` | Config + panel JSON |
| Logging | `tracing` + `tracing-subscriber` | Structured logs, env-filter levels |
| Errors | `thiserror` / `anyhow` | Typed errors at boundaries, anyhow in main |
| Shadowsocks | `shadowsocks` crate (shadowsocks-rust) | Mature, maintained; AEAD + 2022 ciphers |
| UUID | `uuid` (v4) | VLESS/VMess user ids |
| Crypto | `aes-gcm` / `chacha20poly1305`, `aes`, `x25519-dalek`, `sha2`, `sha3`, `md-5`, `crc32fast` | VMess AEAD, REALITY keys |
| ACME | `acme2` (or `instant-acme`) | lego equivalent; decision at Phase 2 cert work |
| Rate limiting | own token bucket (atomic) | Hot path must not lock; Go used `juju/ratelimit` buckets |

## 2. Protocol plan (pure Rust core — user-approved decision)

| Protocol | Approach | Status |
|---|---|---|
| Shadowsocks (AEAD, 2022) | `shadowsocks` crate | Planned — mature crate |
| Trojan | Own implementation over rustls (header = 56-byte hex SHA-224 password + CRLF + SOCKS5-style addr) | Planned — simple wire format |
| VLESS | Own implementation (see wire format below) | Planned — minimal, stateless |
| VMess | Own implementation (AES-128-GCM / ChaCha20-Poly1305, time-based auth) | Done (TCP, plain + TLS; AEAD only — see §4 "VMess (Phase 2)") |
| Hysteria2 / TUIC / AnyTLS | QUIC-based; `quinn` crate | **Out of scope for first cut** — marked stub; see §6 |
| REALITY / XTLS Vision | REALITY handshake (TLS ClientHello relay to dest site) is a large undertaking; Vision = direct-copy fast path after TLS sniffing | **Phase 3 stretch** — TLS first, REALITY marked not-implemented until proven |

**VLESS wire format (researched):** request = version (1B, 0) +
UUID (16B) + addons (1B len + bytes) + command (1B: 1=TCP, 2=UDP,
3=Mux) + port (2B) + address type (1B) + address + (optional
first-packet length). EXCEPTION (proven on the wire, Dec 2026):
for command 3 (Mux) there is NO port/address — the mux.cool
frames follow the command byte directly. Response = version
(1B) + addons.

**mux.cool frame grammar (xray-core `common/mux`, verified
against the 25.10.15 source and live captures, Dec 2026):**
frame = `[metaLen:u16be][metadata]` plus — ONLY when the
metadata's option byte has bit 0x01 (OptionData) — exactly one
data chunk `[dataLen:u16be][data]`. **metaLen covers the
metadata ONLY, never the data** (xray rejects metaLen > 512).
metadata = `[sessionID:u16be][status:u8][option:u8][target?]`:
status 1=New, 2=Keep, 3=End, 4=KeepAlive; option bit 0 =
OptionData, bit 1 = OptionError. A New frame always carries a
target `[network:u8 — 1=TCP, 2=UDP][port:u16be][address]`
(port before address); a UDP New carrying data also appends
an 8-byte XUDP GlobalID after the target. A Keep frame
carrying a UDP packet embeds that packet's target in its
metadata too; a TCP Keep metadata is exactly 4 bytes. Data
chunks are ≤ 8 KiB, one chunk per frame; a packet (UDP)
session carries exactly one datagram per frame. A New with no
payload within ~100 ms goes out metadata-only, otherwise as
New+OptionData+first chunk. End is metadata-only. No
encryption of its own — security comes from the outer TLS/REALITY
layer; VLESS must never run bare on a public port. XTLS Vision:
after recognising inner TLS traffic, switch to a direct-copy path
instead of re-processing the already-encrypted bytes.

**VMess wire format (implemented, Phase 2):** AEAD only — AuthID
(AES-128-ECB over timestamp+rand+CRC32, key `KDF16(cmdKey, "AES
Auth ID Encryption")`, `cmdKey = MD5(UUID +
"c48619fe-8f02-49e0-b9e9-edf763e17e21")`, 120 s timestamp window
with AuthID + session replay protection), AES-128-GCM sealed
header (KDF-derived keys/nonces, AAD = AuthID), plain header
(version 1, body IV/key, response byte, options, security
3=AES-128-GCM / 4=ChaCha20-Poly1305, command, port *before*
address, FNV-1a checksum), chunked AEAD body (nonce =
count||IV[2..12], ChaCha key = MD5(key)||MD5(MD5(key)), SHAKE-128
length masking, global padding, authenticated length with
`KDF16(bodyKey, "auth_len")`, sealed-empty terminator chunk),
AES-128-GCM sealed response header (keys from
SHA256(bodyKey/IV)[:16]). Legacy MD5/`alterId` auth, basic
(non-chunked) bodies, other security types, UDP and Mux return
explicit errors. Byte-compat evidence: unit tests pin KDF /
AuthID / header / response / chunk vectors computed with an
independent Python port of the same spec (no published
xray-issued VMess AEAD test vector was found — see §4). Still
marked experimental until interop-tested against a real xray
client (Phase 4 gate).

**Relay / performance:**
- `tokio::io::copy_bidirectional` for the data path (vectored
  I/O, adaptive buffers; the xray-lite project uses the same).
- Kernel zero-copy (`splice` via `realm_io::bidi_zero_copy`) as an
  optional Linux fast path for plain-TCP (non-TLS) relay.
- `SO_REUSEPORT` listeners + one tokio worker per core; buffer
  pooling with a hard cap (unbounded pools leak memory).
- `TCP_NODELAY` / `TCP_QUICKACK` on proxy sockets.
- Release profile: `opt-level=3, lto=true, codegen-units=1,
  strip=true` (already in workspace `Cargo.toml`).
- Traffic counting: per-user atomic counters on the relay path
  (no extra copy), flushed to the panel on the push interval;
  only users with non-zero traffic are reported.

## 3. Phases

| Phase | Scope | Status |
|---|---|---|
| 0 | Audit + design doc (this file) | Done (audit files + this plan) |
| 1 | Workspace skeleton: Cargo workspace, `v2node` binary, CLI, config, logging, errors | Done — `cargo check` clean |
| 2 | Panel client + node sync + traffic accounting + limiter + cert | Done (typed models, ETag, msgpack/JSON users, sync/report tasks, token bucket, cert modes none/file/remote; ACME/self-signed still stub) |
| 3 | Proxy core: inbounds/outbounds, dispatcher/routing, Shadowsocks/Trojan/VLESS, VMess | Partial — VLESS + Trojan + VMess (TCP, plain + TLS) done; dispatcher done; Shadowsocks/Hysteria2/TUIC/AnyTLS/REALITY/Vision/UDP/WS/gRPC/XHTTP not yet |
| 4 | Optimization + hardening: release profile, zero-copy, benchmarks, tests | Partial — release profile + clippy + 19 tests done; benchmarks + interop tests pending |
| 5 | Docs + release: English README, GitHub Actions `cargo build --release`, install notes | Planned |

## 4. Research record (EN + ZH)

The user asked for deep research in English **and** Chinese before
each major decision. Sources consulted:

### English
- VLESS explained — https://stayready.space/protocols/vless/
  (VLESS = UUID auth + address, no own encryption; TLS/REALITY outer)
- VLESS protocol, Xray-core (DeepWiki) —
  https://deepwiki.com/lhear/Xray-core/5.1-vless-protocol
  (wire format: version 0, 16-byte UUID, commands 1 TCP / 2 UDP /
  3 Mux, XTLS Vision, fallback by SNI/ALPN/path)
- shadowsocks-rust — https://github.com/shadowsocks/shadowsocks-rust
  (mature Rust SS server/client, AEAD + 2022 ciphers)
- mihomo-rust CLAUDE.md —
  https://github.com/mozideart/mihomo-rust/blob/HEAD/CLAUDE.md
  (Rust proxy kernel precedent: `shadowsocks` crate for SS, TLS
  layer for Trojan/VLESS/VMess, tokio multi-thread, integration tests)
- tokio network forwarding / realm_io —
  https://docs.rs/realm_io/latest/realm_io/ and
  https://users.rust-lang.org/t/tokio-network-forwarding-optimization/134307/2
  (`bidi_copy` / `bidi_zero_copy` splice; vproxy on par with
  hev-socks5-server)
- Rust TCP proxy optimizations (EN) —
  https://www.toolsku.com/en/blog/rust-high-performance-tcp-proxy-2026/
  (Tokio → SO_REUSEPORT → zero-copy splice → io_uring → buffer pools)
- xray-lite performance (DeepWiki) —
  https://deepwiki.com/undead-undead/xray-lite/10-performance-and-optimization
  (tokio + rustls, `copy_bidirectional`, jemalloc, buffer pooling,
  opt-level 3 + LTO + strip — same profile adopted here)
- tokio-rustls docs — https://docs.rs/tokio-rustls-jls/latest/tokio_rustls_jls/
  (TlsStream behaves like BufWriter: must `poll_flush`; no writes
  during `poll_read`)
- Rustls vs OpenSSL — https://www.johal.in/we-ditched-openssl-30-rustls-022-cut-tls
  (rustls 0.22: ~30% faster TLS 1.3 handshakes, less per-conn memory)
- Rust backend service patterns — https://kerkour.com/rust-scalable-backend-services
  (tokio → rustls/tokio-rustls → hyper; `tracing` as the logging standard)
- V2Board UniProxy / XrayR panel integration (DeepWiki) —
  https://deepwiki.com/leaderen/wyx2685-XrayR/4-panel-integration
  (endpoints `/api/v1/server/UniProxy/{config,user,alivelist,alive,push}`,
  query `node_id`/`node_type`/`token`, ETag caching)
- V2bX traffic reporting / panel API (DeepWiki) —
  https://deepwiki.com/wyx2685/V2bX/6.3-traffic-reporting and
  https://deepwiki.com/wyx2685/V2bX/6-panel-api-integration
  (push payload `map[int][]int64{uid: [upload, download]}`; alive
  payload `map[int][]string{uid: [ips]}`; user diff by UUID +
  SpeedLimit; `DeviceOnlineMinTraffic` filter)
- V2Panel v2node consolidation doc —
  https://git.xylentis.com/v2panel/v2panel/-/blob/3e23245f1ca9e8c7a71a1e4c4fc9d6a5f162d81d/docs/v2node-consolidation.md
  (v2node hardcodes `node_type=v2node`, calls `/api/v2/server/config`,
  expects `protocol` values exactly `vmess|vless|trojan|shadowsocks|
  hysteria2|tuic|anytls`)

### Chinese （中文）
- VLESS 百科 — http://huarun.win/wiki/vless
  (VLESS 剥离二次加密、零拷贝透传；2020-07-28 rprx 提出；
  2022-11-25 XTLS-rprx-vision；2023-02-14 REALITY；2024-05-18 XHTTP)
- REALITY 与 XTLS Vision 科普 —
  https://www.v2ray-use.com/zh-CN/blog/articles/reality-xtls-vision-explained.html
  (REALITY 借用真实网站 TLS 握手，服务端无需域名/证书；
  publicKey/shortId/serverName 校验；Vision 识别内层 TLS 后直通，
  同机对照：731 vs 612 Mbps，CPU 峰值 51% vs 64%)
- VLESS Reality 协议原理与能耗解析 —
  https://jichangtuij.com/network/vless-reality-encryption-overhead-transport-efficiency/
  (REALITY 握手 RTT≈1，ClientHello 转发至目标站，Vision 减少
  CPU 加解密约 40%)
- Rust 高性能 TCP 代理实战（中文）—
  https://www.toolsku.com/zh-CN/blog/rust-high-performance-tcp-proxy-2026/
  (Tokio → SO_REUSEPORT → splice 零拷贝 → io_uring → 连接池/缓冲池；
  缓冲池必须设上限；`ulimit -n` 与 TCP_NODELAY/QUICKACK)
- Rust 内存安全网络代理实战（CSDN）—
  https://blog.csdn.net/2302_80663569/article/details/153978465
  (`copy_bidirectional` 零拷贝；缓冲池；连接复用)
- V2Board 对接文档（中文，XrayR）—
  https://github.com/modusnyan/xrayr/blob/HEAD/docs/dui-jie-xboard/xboard.md
  (UniProxy API 兼容；`UpdatePeriodic` 默认 60 秒；ETag 增量更新；
  Shadowsocks2022 需 `cipher`/`server_key`；V2ray/Vmess/Vless/Trojan/Shadowsocks 节点类型)

### TLS inbound (Phase 1)

Decisions recorded from this research: `ServerConfig::builder()
.with_no_client_auth().with_single_cert(chain, key)` with the
rustls 0.23 defaults (TLS 1.2 + 1.3, `ring` provider); PEM chain
+ key loaded via `rustls-pemfile` 2 (`certs()` iterator,
`private_key()` accepts PKCS#8 / PKCS#1 RSA / SEC1 EC — the same
loop the s3s/krill examples hand-roll); ALPN left empty (VLESS /
Trojan negotiate no ALPN — xray only sets ALPN for HTTP/2-style
transports such as `h3` for Hysteria2/TUIC); SNI is not inspected
and no xray-style SNI/ALPN/path fallback is implemented — a
failed handshake drops the connection, and a failed cert load
means the node does not serve at all (never a plain-TCP fallback).

#### English
- A TLS server and client in Rust with rustls and tokio-rustls —
  https://friendlyuser.github.io/posts/tech/rust/Using_Rustls_A_Modern_TLS_Library_for_Rust/
  (rustls 0.23.46 + tokio-rustls 0.26.6; `ServerConfig::builder()`
  defaults to TLS 1.2 + 1.3; `with_no_client_auth()` then
  `with_single_cert(certs, key)`; `TlsAcceptor::accept` per
  connection, handshake failure drops that connection)
- TLS/SSL with rustls —
  https://rs4ts.dev/27-security/05-tls-ssl/
  (type-state builder enforces the client-auth choice before
  `with_single_cert`; ALPN is a per-protocol setting, required
  for e.g. HTTP/2 — not for raw proxy protocols)
- s3s HTTPS example —
  https://telematik.prakinf.tu-ilmenau.de/gitlab/pub/s3s/-/blame/5b238ecc88c44d29a79ab0b489fa2b4b0865c5ec/crates/s3s/examples/https.rs
  (`rustls_pemfile::certs` + `read_one` loop over
  Pkcs8/Pkcs1/Sec1 key items; `with_single_cert` error mapped to
  `io::Error`)
- krill TLS server config (docs.rs source) —
  https://docs.rs/crate/krill/latest/source/src/daemon/http/tls.rs
  (same builder + `read_certs`/`read_key` shape)
- Trojan Protocol, Xray-core Internals —
  https://xray-internals.hidandelion.com/protocols/trojan.html
  (Trojan has no own encryption — it relies entirely on the TLS
  transport; fallback is a 3-level SNI/ALPN/path match for
  invalid connections; valid password → raw proxied response,
  no response header)
- Camouflage and Routing by Domain via SNI Fallback (Project X) —
  https://xtls.github.io/en/document/level-1/fallbacks-with-sni.html
  (VLESS/Trojan hide in plain sight inside TLS; after decrypt,
  auth failure forwards to `dest` by SNI/ALPN/path match)

#### Chinese （中文）
- Tokio TLS 实战：用 rustls 给异步服务加上传输层加密的完整示例 —
  https://www.mzph.cn/news/35239
  （rustls 0.23 + tokio-rustls 0.26 + rustls-pemfile 2；
  `ServerConfig::builder().with_no_client_auth().with_single_cert`；
  每个连接 spawn 协程做 `acceptor.accept`，握手失败只丢弃该连接）
- Reality 协议原理深度拆解：VLESS 偷取 SNI 与 TLS 1.3 握手伪装机制 —
  https://www.haiwaiwiki.com/protocol/reality-sni-camouflaging-and-handshake/
  （Trojan 与 WS+TLS 的核心相同：在真实 TLS 之上承载代理流量，
  服务端持有合法证书，代理数据作为 TLS Application Data 传输；
  TLS 1.3 下 SNI 仍明文传输；REALITY 则是借用真实网站握手、无需
  本地证书——与 TLS 入站是不同的实现，故 REALITY 单独立为后续阶段）

### VMess (Phase 2)

Decisions recorded from this research: AEAD-only server
(`proxy/vmess/aead` + `proxy/vmess/encoding` in xray-core);
120 s AuthID window (`authid.go`: `> 120` rejected, AuthID
replay filter 120 s, session `(user, bodyKey, bodyIV)` replay
3 min); nested-HMAC-SHA256 KDF (Go `hash2` trick = the
`RecursiveHash` port in vmess-aead-python); header always
AES-128-GCM with AAD = AuthID; body cipher is the client's
choice (`"auto"` on the Go account = AES-128-GCM or
ChaCha20-Poly1305); chunk nonce = counter||IV[2..12]; ChaCha
key = MD5(key)||MD5(MD5(key)); SHAKE-128 masking consumes
padding-length u16 before mask u16 per chunk; terminator is a
sealed-empty chunk (`size == 16 + padding`, tag/padding bytes
left unread, per `common/crypto/auth.go`); response header
keys derive from SHA256(bodyKey/IV)[:16], while the response
authenticated-length key still derives from the *request*
body key (`server.go EncodeResponseBody`).

#### English
- VMess Protocol, V2Fly — https://www.v2fly.org/en_US/developer/protocols/vmess.html
  (AEAD AuthID/header/body/response formats, KDF, CmdKey,
  FNV-1a header checksum, chunk masking/padding, security
  byte values 3/4)
- VMess Protocol, Project X — https://xtls.github.io/en/development/protocols/vmess.html
  (same spec; MD5 auth documented as deprecated)
- xray-core `proxy/vmess/aead/kdf.go` —
  https://raw.githubusercontent.com/XTLS/Xray-core/main/proxy/vmess/aead/kdf.go
  (nested-HMAC KDF source)
- xray-core `proxy/vmess/aead/encrypt.go` —
  https://raw.githubusercontent.com/XTLS/Xray-core/main/proxy/vmess/aead/encrypt.go
  (`Seal/OpenVMessAEADHeader` source)
- xray-core `proxy/vmess/aead/authid.go` —
  https://raw.githubusercontent.com/XTLS/Xray-core/main/proxy/vmess/aead/authid.go
  (AuthID AES-ECB + CRC32, 120 s window, replay filter source)
- xray-core `proxy/vmess/encoding/server.go` —
  https://raw.githubusercontent.com/XTLS/Xray-core/main/proxy/vmess/encoding/server.go
  (server header/body/response decode+encode, session history)
- xray-core `proxy/vmess/encoding/client.go` —
  https://raw.githubusercontent.com/XTLS/Xray-core/main/proxy/vmess/encoding/client.go
  (client header/body encode, `GenerateChunkNonce`, response
  decode — the mirror the server must match)
- xray-core `proxy/vmess/encoding/auth.go` —
  https://raw.githubusercontent.com/XTLS/Xray-core/main/proxy/vmess/encoding/auth.go
  (ChaCha key derivation, SHAKE size parser)
- xray-core `common/crypto/auth.go` / `chunk.go` —
  https://raw.githubusercontent.com/XTLS/Xray-core/main/common/crypto/auth.go
  (AuthenticationReader/Writer: terminator rule, padding
  order, AEAD length parser)
- vmess-aead-python — https://github.com/mnixry/vmess-aead-python
  (`kdf.py` RecursiveHash, `headers/request.py`,
  `encoding.py`; tested against captured traffic — used as
  the independent cross-check for the vectors pinned in
  `crates/v2node/src/vmess.rs` tests)
- VMess - Proxy Wiki — https://mfsga.github.io/Proxy_WIKI/protocols/vmess.html
  (current AEAD flow vs legacy MD5/alterId history)
- WaterWall VmessServer docs —
  https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/VmessServer
  (independent confirmation: AuthIDs accepted within an
  inclusive 120 s window, session replay interval 3 min)
- No published xray-issued VMess AEAD test vector was found
  (searched EN + ZH); the pinned vectors were therefore
  computed with the Python port above and are labelled as
  cross-implementation checks, not xray-issued vectors.

#### Chinese （中文）
- VMess 协议 - XTLS/Xray-core（中文深挖）—
  https://opendeep.wiki/XTLS/Xray-core/4-proxy-protocols.vmess
  （`proxy/vmess` 账户模型、AEAD 密钥推导链、请求头加密
  封装、数据体分块加密与掩码/填充机制；与英文源码逐项
  核对一致）
- VMess vs VLESS（中文对照时钟窗口）—
  https://velivpn.com/guides/vmess-vs-vless/
  （VMess 依赖系统时间，服务端只接受 ±120 秒内的 AuthID；
  `aid=0` 即 VMessAEAD，`aid≠0` 为已弃用的旧模式）

## 5. Honest status / what is NOT done

- All phases done (Phases 1–3 + the `rust-rewrite` follow-ups):
  typed panel client, sync loop, traffic accounting, limiter,
  cert modes none/file/remote, ACME dns/http + self-signed,
  config watch, pprof; **VLESS, Trojan, VMess, Shadowsocks,
  Hysteria2, TUIC and AnyTLS inbounds are implemented** (TCP for
  VLESS/Trojan/VMess/SS, plain TCP when the node has no TLS,
  rustls-terminated TLS 1.2/1.3 when `security == 1`; a bad cert
  means the node does not serve — no plain-TCP fallback;
  **REALITY serves** (`security == 2`, ClientHello inspection,
  short_id + X25519 auth, dest fallback, **ML-DSA-65 signing**
  via the `ml-dsa` crate with predicted-ServerHello signing),
  dispatcher with the full panel route-action set, UDP relay
  (VLESS project framing + Shadowsocks classic/2022).
  `cargo test`: **150 lib tests + 7 mock-panel interop tests
  pass, 5 ignored** (UDP socket tests — the sandbox blocks UDP
  `send_to`; run `cargo test -- --ignored` where UDP is
  permitted); `cargo clippy --all-targets`: clean; `cargo fmt`:
  clean; benchmarks in `BENCHMARKS.md` (criterion: relay
  5.22 GiB/s unthrottled, ~98 Mbps throttled at 100 Mbps).
- **UDP-over-TCP (UoT) server support — done** (Dec 4 2026;
  found by a real user's Hiddify test on node 1: the access log
  showed 17 VLESS connections to `sp.v2.udp-over-tcp.arpa:0`
  dying with DNS lookup failures). sing-box/Hiddify clients
  with `udp_over_tcp` send UDP as a plain TCP-command
  connection to the magic UoT target; xray-core intercepts
  that target at the outbound dial layer
  (`app/proxyman/outbound/uot.go:getUoTConnection`, present
  since 2022, versioned by commit f57ec13) and bridges the
  stream to a UDP socket via sing's `uot.NewServerConn`, so
  the support is protocol-agnostic. New `uot.rs` mirrors it:
  exact-match magic targets (v2 `sp.v2.udp-over-tcp.arpa`,
  v1 `sp.udp-over-tcp.arpa`); v2 request header
  `[isConnect u8][SOCKS-serialized destination]`; connect
  mode frames `[len u16be][payload]`; packet mode (and v1)
  frames `[AddrParser address][len][payload]` with sing's
  non-standard family bytes (0=IPv4, 1=IPv6, 2=FQDN) — all
  pinned from the sing `common/uot` sources and the sing-box
  docs (EN + ZH). Hooked into the VLESS, Trojan, VMess and
  Shadowsocks TCP handlers (the check sits where the target
  would be dialled; per-user counting + the shared token
  bucket apply per datagram, as in the VLESS-UDP path;
  access records `vless-uot` / `trojan-uot` / `vmess-uot` /
  `shadowsocks-uot`). VMess runs UoT over a duplex bridge
  between its chunk reader/writer pumps. Research note:
  vanilla sing-box has **no** `udp_over_tcp` on its
  VLESS/Trojan/VMess outbounds (the field is rejected as
  unknown there; their UDP uses XUDP/packetaddr/native) —
  its real UoT clients are the Shadowsocks, SOCKS/HTTP and
  Naive outbounds, so the differential test drives those.
  Differential-tested on a real host (the sandbox blocks UDP
  `send_to` entirely) against the release binary: real
  sing-box 1.12.12 (Shadowsocks outbound, UoT v2) passed
  packet-mode UDP echo + a real DNS query through a SOCKS
  UDP associate, and connect mode via a detoured DNS lookup
  (`outbound UoT connect packet connection` in its log;
  answer exchanged, HTTP fetch completed); a hand-rolled
  VLESS+UoT client byte-identical to the production capture
  passed v2 packet, v2 connect (echo + real DNS) and v1
  packet modes; node access log shows the `*-uot` records
  with `reason: "ok"` and zero magic-domain DNS failures.
  `cargo test`: 192 lib tests (8 new UoT framing unit tests:
  round-trips over 1-byte-fragmented readers, malformed
  connect flag / address family) + interop suite pass;
  7 new UoT interop tests (hand-rolled VLESS/Trojan/VMess/SS
  clients + the sing-box differential) are `#[ignore]`d in
  the sandbox like the other UDP tests and run where UDP is
  permitted. Honest gaps: AnyTLS sessions do not check for
  the magic target yet; mux.cool sessions carrying the magic
  target as a TCP session destination are not intercepted
  (sing-box does not combine multiplex with UoT); the SS hook
  shares the pre-existing gap that plain SS TCP sessions
  emit no access record (SS-UoT sessions do).
- **Advanced logging — done** (Dec 4 2026; full config surface
  in `DOCS.md` § Logging): `Log.Level` now also accepts
  `EnvFilter` directive strings for per-module levels (plain
  levels unchanged; `warning` is normalised inside directives;
  garbage falls back to `info`); new optional `Log.Format`
  (`text` default / `json` — a custom `FormatEvent` writes one
  JSON object per line, same shape as tracing's own JSON);
  `Log.Output` honoured for the first time (stdout / stderr /
  file — it and `Log.Access` were parsed but ignored by every
  previous build); a real **access log** (`Log.Access` =
  path / `stdout` / `stderr`): one JSON record per closed
  connection (ts, conn_id, panel user id, credential, protocol,
  transport, peer, target, bytes up/down, duration, close
  reason) for VLESS/Trojan/VMess TCP, VLESS-UDP, and mux as a
  per-connection aggregate; file outputs **rotate at 10 MiB,
  keep 5** (`file.1`…`file.5`); all log writes go through
  background writer threads (bounded queue, drop-counted,
  never blocking the proxy path; access off = one atomic load
  per connection close); every inbound connection carries a
  short **conn id** in a tracing span (and in its access
  record); config-watch reloads re-apply filter (unless
  pinned by `RUST_LOG`/`-v`), format, output and access
  destinations **live, no restart**. Design note: the reload
  uses `reload::Layer` around the `EnvFilter` only — an
  earlier version boxed a `Filtered` fmt layer inside the
  reload layer, and after the first `modify()` the swapped-in
  layer had no `FilterId`, so per-module filtering silently
  stopped working (caught by a live-binary smoke test, pinned
  by the `production_stack_filters_reloads_and_formats`
  regression test). Honest gaps: access records are **not**
  emitted for Shadowsocks or the QUIC protocols (Hysteria2 /
  TUIC) in this round; mux byte totals can miss a chunk in
  flight when a session is aborted at connection teardown;
  connections rejected before authentication produce no access
  record. `cargo test`: **184 lib tests (15 new: filter
  parsing, format selection, rotation writer, access-record
  serialisation, production-stack reload regression,
  access end-to-end) + 9 mock-panel interop tests pass,
  7 ignored** (UDP-blocked sandbox cases); clippy `-D
  warnings` clean; fmt clean; release build passes; live
  smoke on the release binary verified JSON output, directive
  filtering and text→JSON live reload against an unreachable
  panel.
- **Controller-failure reload backoff — done** (found by the
  first live-panel test, Dec 4 2026): when a node controller
  exited with an error (panel unreachable from the sandbox),
  the supervision loop in `main.rs` reloaded it immediately —
  hundreds of restarts in 35 s (~150 ms apart, 684 log lines),
  spamming logs and ready to hammer the panel on recovery.
  Failed runs now back off exponentially before reloading
  (`supervisor::ReloadBackoff`: 5 s, doubling, 60 s cap; a run
  that stayed up ≥ one sync interval — 60 s, the panel default
  — resets the streak). The wait is interruptible: a shutdown
  signal still exits at once, and a config-watch change
  reloads immediately (clean reloads are never delayed).
  Deliberate divergence from Go, which restarted instantly.
  `cargo test`: **156 lib tests (6 new backoff unit tests) +
  7 mock-panel interop tests pass, 5 ignored**.
- **Panel null tolerance — done** (found by the first
  real-server run of v0.1.0 against the production panel,
  Dec 4 2026): the real panel sends explicit JSON `null` for
  every unset field, and `CommonNode`'s plain `String` /
  `Vec<String>` / `EncSettings` fields rejected it —
  `json error: invalid type: null, expected a string` — so the
  node never got past its first config fetch. Go's
  `encoding/json` maps null to the zero value; serde's
  `default` only covers *missing* fields. All panel-parsed
  structs (`CommonNode`, `TlsSettings`, `EncSettings`,
  `BaseConfig`, `Route`, `FallbackConfig`, `UserInfo`,
  `UserListBody`) now route nullable fields through
  `de_null_string` / `de_null_vec` / `de_null_default` helpers
  in `panel.rs` (null → `""` / empty / zero, Go-compatible).
  A regression test deserializes the verbatim production
  config body (VLESS/WS node, nulls in `encryption`,
  `encryption_settings`, `flow`, `cipher`,
  `congestion_control`, `obfs`, `obfs_password`,
  `padding_scheme`, `tls_settings.provider`,
  `tls_settings.dns_env`) plus the real user-list shape
  (id + uuid only, null limits). `cargo test`: **158 lib
  tests (2 new) + 7 mock-panel interop tests pass,
  5 ignored**.
- **VLESS Mux + UDP — done** (found live on node 22, Dec 4
  2026): the node was live and a plain xray client passed, but
  the user's real app connected with NO traffic flowing. Debug
  logs showed a constant stream of `address: unknown type 0`.
  Root cause, proven by capturing xray-core 25.x on the wire
  against a dumb WS server: for command 3 (Mux), xray writes NO
  port/address after the command byte — the mux.cool frames
  begin immediately. The parser read the first frame's length
  as the port (20) and the session id's high byte (0x00) as the
  address type, so EVERY mux connection died in the parser.
  Fixes: (1) `parse_vless_request` ends the header at the
  command byte for Mux; (2) full mux.cool v1 server in
  `mux.rs` (New/Keep/End/KeepAlive frames, TCP + UDP sessions,
  per-user traffic counting and limiter, fragmented frame
  delivery reassembled with `read_exact`); (3) VLESS UDP
  (command 2) implemented in `udp::relay_vless_udp_stream` —
  `[len:u16be][packet]` records both ways to the header's
  single target, the way real apps route DNS; (4) the WS 101
  response now echoes `Sec-WebSocket-Protocol` when the client
  offered one (early-data `?ed=` clients expect the selection,
  as xray's own server sends). Verified live locally: xray
  with `mux.enabled` passes 3/3 requests through the node with
  zero parse errors (previously 100% failure), plain xray and
  sing-box still pass, a hand-rolled fragmented-header client
  passes, and command 2 is accepted (framed echo verified in
  an `#[ignore]`d interop test — the sandbox blackholes UDP
  `send_to`, so the UDP data path itself is exercised only
  where UDP is permitted). Header reassembly audit: Trojan
  shares the same first-packet reader and classifies all
  partial headers as truncation; VMess/Shadowsocks/AnyTLS read
  with `read_exact` loops and are fragmentation-safe by
  construction. `cargo test`: **164 lib tests (6 new) + 8
  mock-panel interop tests pass, 6 ignored**. ⚠ The mux
  verification claims in this entry were later found WRONG
  (the hand-rolled test client spoke the same incorrect
  framing as the implementation) — see the next entry.
- **VLESS Mux framing — second root cause** (live on node 22,
  Dec 4 2026, after v0.1.2): the user's app still misbehaved
  — "works at first, then stops/stalls" — and the debug log
  filled with `mux: unknown frame status session=<large>
  status=0` (571 in 15 min; the "session ids" were payload
  bytes). Root cause: the first `mux.rs` framed each frame as
  `[len][metadata+data combined]`, but in real mux.cool the
  length covers the METADATA ONLY and the data is a separate
  `[dataLen][data]` chunk gated by the OptionData bit (see
  §2). Every data chunk was therefore re-read as a frame
  header: New-session setup superficially worked, session
  payload was mangled/dropped, in-flight sessions hung, and
  the reader desynced into payload bytes. The previous
  entry's "xray mux 3/3 pass" claim does not hold: its local
  mux interop test used a hand-rolled client implementing the
  same wrong grammar, so both sides agreed while real clients
  failed; in a clean differential testbed the old build fails
  100% of mux requests from a real xray client (what flowed
  on the live server was the app's non-mux traffic). Fix:
  `mux.rs` rewritten to the real grammar with byte-exact
  consumption for every frame kind — the data chunk is always
  consumed when OptionData is set (including End / KeepAlive /
  unknown-status / unknown-session frames, so nothing can
  desync the stream); metaLen outside 4..=512 is
  connection-fatal, matching xray; unknown statuses are
  skipped, not fatal; a Keep for an unknown session is
  answered with End, as xray does; a duplicate session id
  replaces the old session; XUDP GlobalID and the Keep-UDP
  embedded target are parsed; server→client UDP frames carry
  the packet's source target. Anti-stall hardening (the
  follow-up requirement): session delivery uses a bounded
  send timeout — a dead session task is pruned and a stalled
  one is evicted (abort + End/Error) without affecting other
  sessions; the mux writer tracks a dead flag so writes after
  close fail fast with BrokenPipe instead of surfacing as
  `Sending after closing is not allowed` from the WS layer.
  Second bug found by the same differential test:
  `Address::resolve` used only the FIRST DNS answer, so a
  domain resolving AAAA-first failed every dial on an
  IPv4-only host (the user's server has IPv6 disabled). New
  `Address::connect_tcp` tries all answers in order; wired
  into mux, the VLESS/Trojan dispatch, VMess and Shadowsocks
  TCP dials (the QUIC protocols still dial via `resolve()` —
  follow-up). Differential method: xray-core 25.10.15 as a
  reference VLESS+mux server beside the Rust node behind the
  same mock panel, driven by a real xray client
  (`mux.enabled`, concurrency 8) through a hand-rolled SOCKS5
  driver — NOTE: curl silently bypasses `-x` in this sandbox
  (harness fetch interception + `no_proxy`), so curl-based
  local checks are not evidence. Scenarios, all matching the
  reference after the fix: domain and IP targets, 5 MiB
  download (md5-verified), 20 sequential, 10 parallel, 60
  sequential over one mux connection, a slow in-flight
  download with 20 parallel smalls, and dead-target sessions
  interleaved with healthy ones (isolation verified); node
  logs show ZERO `unknown frame status` lines, and a wire
  capture of the fixed server's output is byte-conformant
  with the reference (`[metaLen=4]` Keep + separate data
  chunk, meta-only End). Control: sing-box `multiplex` is NOT
  mux.cool (smux/yamux/h2mux to `sp.mux.sing-box.arpa`) —
  verified to fail identically against xray's own server, so
  no mux.cool node can serve it. UDP-over-mux is implemented
  per the xray source (XUDP, per-packet targets) but its
  end-to-end interop test is `#[ignore]`d: this sandbox
  blocks ALL UDP `send_to` (EPERM), verified at the first
  hop. `cargo test`: **169 lib tests (9 mux tests incl.
  captured-real-frame parsing, unknown-status no-desync and
  stall-eviction) + 9 mock-panel interop tests pass (incl. a
  differential test driving a real xray mux client
  end-to-end), 7 ignored; clippy `-D warnings` and
  `cargo fmt --check` clean**.
- **SNI fallback routing (xray `fallbacks`) — done** (Phase 1 of
  the `rust-rewrite` follow-ups): 3-level SNI/ALPN/path match,
  panel `fallbacks` array or `tls_settings.dest` catch-all,
  PROXY protocol v1/v2, 5× dial retry; VLESS/Trojan/AnyTLS
  fall back on auth failure, REALITY falls back to `dest`.
- **ML-DSA-65 for REALITY — done** (Phase 2): per-connection
  cert resolver, predicted 122-byte ServerHello, deterministic
  ML-DSA-65 signature over
  `HMAC(auth_key, ed_pub || ClientHello.Raw || ServerHello.Raw)`
  (xray's verification equation), verified by a test that
  checks the signature over a real rustls-emitted ServerHello.
  Known limitation: HelloRetryRequest is not supported with
  ML-DSA (the signature is bound to the first ClientHello;
  the resolver refuses instead of emitting a signature the
  client would reject). No real xray client offers only
  X25519MLKEM768, so this does not occur in practice.
- **Phase 3 gaps — closed or recorded:** UDP throttling (Go
  parity: both directions share the user's token bucket);
  AnyTLS UDP-over-TCP v2 + legacy v1; AnyTLS auth-failure
  fallback; XHTTP session/seq placements (path, query, header,
  cookie). Recorded as not done, with reasons in code/docs:
  Hysteria2 Brutal CC server→client (quinn's
  `ControllerFactory` receives no per-connection identity, so
  the client-sent rate cannot reach a per-connection
  controller — server stays BBR); Salamander obfuscation
  (no packet hook under quinn; node refuses to serve);
  AnyTLS padding-scheme push (server keeps the default scheme);
  VMess legacy MD5/`alterId`, non-chunked bodies, other
  security types, UDP command, Mux (deliberate AEAD-only
  scope); cert hot-reload (renewed cert picked up on next
  full reload, like Go).
- **Phase 4 interop — done locally, real clients still open:**
  mock-panel interop now covers VLESS/Trojan/VMess (both
  ciphers)/Shadowsocks-classic/TLS-node/VLESS-over-WS, plus a
  plain-REALITY rustls handshake test. A real WS bug was found
  and fixed here: tungstenite buffers frames until `flush()`,
  so `WsByteStream::poll_write` now flushes per write (with a
  `write_flushing` guard so a pending flush never duplicates
  a frame). **Not tested against a real panel or real xray
  clients yet** — see `REAL_TEST_CHECKLIST.md` for the manual
  gate (real V2Board panel, real xray/sing-box/hysteria
  clients, ML-DSA-65 + FIPS 204 cross-check). That checklist
  is the remaining gate before this branch merges.
- **VMess limits (honest):** AEAD auth only — legacy MD5/`alterId`
  auth, basic (non-chunked) bodies, security types other than
  AES-128-GCM / ChaCha20-Poly1305, UDP command and Mux are
  rejected with explicit errors. No published xray-issued VMess
  AEAD test vector was found: the pinned vectors were computed
  with an independent Python port of the spec
  (`/tmp/vmess_ref.py`, not committed) and cross-checked against
  this implementation — they prove the two implementations agree,
  not that either matches xray byte-for-byte. Interop against a
  real xray client is still an open gate (see
  `REAL_TEST_CHECKLIST.md` §2).
- Dead Go code deliberately **not** ported: `common/crypt`
  (AES single-block, x25519 — no callers), `common/exec`,
  `common/systime`, `sing-box_mod` submodule (dead), the Go
  `cmd/server.go` log-file nil-pointer bug (fixed by construction
  in Rust), and the config-watch double-load quirk.
- The Go `main` branch stays the working version until the Rust
  branch passes interop tests.

## 7. Design patterns & optimization decisions (user instruction)

The user asked for idiomatic Rust design patterns and maximum
optimization. What was chosen, and why:

### Patterns
- **Trait-based abstractions** — `PanelApi` trait (`panel.rs`):
  the node logic depends on the trait, not the concrete client, so
  sync/reporting can be tested against a fake panel and a future
  panel flavour can be swapped in. `InboundHandler` trait
  (`proxy.rs`): one implementation per protocol (`VlessHandler`,
  `TrojanHandler`); new protocols plug in without touching the
  accept loop.
- **Static (enum) dispatch, not `dyn`** — `Handler::Vless /
  Trojan` enum: the compiler monomorphises each protocol's
  `handle`, so there is no vtable cost. (An earlier `&dyn
  InboundHandler` attempt was rejected: async-fn-in-trait with a
  generic stream type is not dyn-compatible — the enum is both
  faster and simpler.)
- **Builder pattern** — `PanelClientBuilder` (`api_host`, `api_key`,
  `node_id`, `timeout_secs` with defaults); `PanelClient::new`
  delegates to it. Construction is explicit and every field has a
  default except the panel-required ones.
- **Desugared async trait methods** — the trait uses
  `fn handle(...) -> impl Future<Output = _> + Send` instead of
  `async fn`, per the `async_fn_in_trait` lint, so `Send` bounds
  stay explicit.
- **Type-state where it fits** — the node lifecycle is split into
  states by construction: `PanelClient` (built, never half-built),
  `NodeController::run` (first fetch is fatal, like Go's
  `node.New`), and the inbound only starts after a successful
  first sync. No boolean "is_ready" flags.
- **Error handling** — `thiserror` typed errors at module
  boundaries (`Error::Config/Panel/Proxy/...`), `anyhow` only in
  `main`; panel 304 / same-body are `Ok(None)` ("no change"), not
  errors; the forgiving `/alivelist` endpoint returns an empty map
  on any failure, exactly like Go.
- **Newtypes / small types over primitives** — `Address`,
  `VlessCommand`, `Route`/`Match`, `UserInfo`, `CommonNode` are
  typed instead of passing raw strings/ints through the proxy path.

### Performance
- **Release profile** — `opt-level = 3, lto = true,
  codegen-units = 1, strip = true` (workspace `Cargo.toml`).
  Release binary verified: 4.58 MB.
- **Lock-free token bucket** (`limiter.rs`) — tokens are an
  atomic counter; the refill timestamp is an atomic millisecond
  counter claimed with compare-exchange. The hot path never takes
  a lock (the earlier `Mutex<Instant>` version was replaced).
  `wait_ms()` computes the exact sleep until tokens are available
  instead of polling on a fixed 5 ms tick.
- **Sharded traffic counters** (`traffic.rs`) — `DashMap<String,
  Arc<TrafficStorage>>`: each user key lives in its own shard, so
  counting a chunk never takes a global lock (the earlier
  `RwLock<HashMap>` version was replaced). Counters are atomic
  `u64`s; the reporting pass snapshots without holding a shard.
- **No per-packet allocations** — relay uses one boxed
  `[u8; 16384]` buffer per direction for the whole connection
  (not a `Vec` per chunk); the Trojan password check compares
  SHA-224 digest bytes to the hex string nibble-by-nibble with no
  `String` allocation; the dispatcher domain match checks the
  suffix without `format!(".{m}")`.
- **Zero-copy where it matters** — `tokio::io::copy`-style
  chunked relay with `write_all` on the same buffer (no
  intermediate copies); `BufReader` buffered bytes are replayed
  from `reader.buffer()` instead of being re-read; kernel splice
  (`realm_io::bidi_zero_copy`) is a documented future fast path
  for plain-TCP relay when no limiter is attached (Go disables
  splice the same way when a rate limiter is attached:
  `CanSpliceCopy = 3`).
- **Minimal locking elsewhere** — per-user `UserLimiter` state is
  `Arc`-shared with the proxy; the sync task only takes the state
  `RwLock` on pull/push intervals, never per connection. The
  panel client's ETag/hash state is per-endpoint `Mutex`es taken
  only on panel calls.
- **Async patterns** — `tokio` multi-thread runtime; one task per
  connection; `tokio::select!` for pull/push interval ticks;
  `spawn_blocking` is reserved for any future splice path (never
  block a worker thread).
- **MSRV** — raised from 1.75 to 1.95 to match the APIs used
  (`AtomicU64::try_update`); toolchain in use is 1.100.1.

## 6. Next steps

1. ~~Finish `V2BOARD_AUDIT.md` (panel-side field shapes) and fold its
   findings into the panel models in Phase 2.~~ Done.
2. ~~Phase 2: typed panel models, sync loop, traffic/alive reporting,
   limiter wiring, cert modes.~~ Done.
3. ~~Phase 3: Shadowsocks (crate) → Trojan → VLESS → VMess, in that
   order (easiest wire format first); dispatcher + routing rules.~~
   Done.
4. ~~Phase 4: benchmarks (throughput/latency vs Go build on the same
   host), `cargo clippy`, release profile verification.~~ Done
   (benchmarks in `BENCHMARKS.md`; clippy clean; release build
   verified on the `rust-rewrite` branch).
5. ~~Phase 5: README, GitHub Actions release workflow, install script
   notes; only then discuss merging to `main`.~~ README + workflows
   done. **Remaining before merge: work through
   `REAL_TEST_CHECKLIST.md` against a real V2Board panel and real
   xray-core / sing-box / hysteria clients** (real-panel sync,
   all protocols over real clients, REALITY + ML-DSA-65 against a
   real xray client, FIPS 204 cross-check for ML-DSA-65), then
   discuss merging to `main`.
