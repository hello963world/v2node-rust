# v2node-rust

A V2Board backend node server, rewritten in Rust for performance:
tokio multi-thread runtime, lock-free token-bucket limiter, sharded
traffic counters, `copy`-based relay with per-user accounting.

## Status

| Area | State |
|---|---|
| CLI (`server` / `version`), Go-compatible config | ✅ Done |
| Panel client (V2 `/api/v2/server/config`, UniProxy user/push/alive/alivelist, ETag, msgpack/JSON) | ✅ Done |
| Node sync, user diff, traffic + online reporting | ✅ Done |
| Limiter (per-user speed + device limits) | ✅ Done |
| Dispatcher / routing rules | ✅ Done |
| VLESS + Trojan inbounds (TCP, plain) | ✅ Done |
| TLS inbounds (VLESS/Trojan/VMess over rustls TLS 1.2/1.3, PEM cert/key) | ✅ Done |
| VMess inbound (TCP, plain + TLS; AEAD only, AES-128-GCM / ChaCha20-Poly1305, 120 s auth window) | ✅ Done |
| ACME certs (`dns`/`http` via Let's Encrypt, `instant-acme`) + self-signed (`self`, RSA-2048 via rcgen) + 24 h renewal check | ✅ Done |
| Config-file watch + reload (`-w/--watch`, `notify`, 2 s debounce) | ✅ Done |
| pprof endpoint (`PprofPort`, loopback only: `/debug/pprof/`, profile protobuf, flamegraph) | ✅ Done |
| Benchmarks (`cargo bench`, criterion) + interop tests (mock panel + VLESS/VMess/Trojan/SS/WS clients) | ✅ Done — see [`BENCHMARKS.md`](BENCHMARKS.md) and [`PHASE_OPS.md`](PHASE_OPS.md) |
| SNI fallback routing (xray `fallbacks`, PROXY v1/v2) | ✅ Done — VLESS/Trojan/AnyTLS fall back on auth failure; REALITY falls back to `dest` |
| ML-DSA-65 for REALITY (predicted-ServerHello signing) | ✅ Done — see [`REAL_TEST_CHECKLIST.md`](REAL_TEST_CHECKLIST.md) §1/§9 for the remaining real-client check |
| Real-panel / real-client checklist | 📋 [`REAL_TEST_CHECKLIST.md`](REAL_TEST_CHECKLIST.md) — manual gate before merge |
| Shadowsocks (classic AEAD + AEAD-2022, TCP; UDP relay) | ✅ Done — see [`PHASE_SS.md`](PHASE_SS.md) |
| Hysteria2 + TUIC (QUIC via quinn) | ✅ Done — see [`PHASE_QUIC.md`](PHASE_QUIC.md) |
| AnyTLS (v1+v2 over TLS) | ✅ Done — see [`PHASE_QUIC.md`](PHASE_QUIC.md) |
| UDP relay (VLESS project framing + Shadowsocks) | ✅ Done — see [`PHASE_SS.md`](PHASE_SS.md) |
| Transports (WS / gRPC / XHTTP / HTTPUpgrade) | ✅ Done — see [`PHASE_TRANSPORT.md`](PHASE_TRANSPORT.md) |
| REALITY inbounds + XTLS Vision | ✅ Done — see [`PHASE_TRANSPORT.md`](PHASE_TRANSPORT.md) |

### Protocol table (what a panel node can serve today)

| Protocol | Plain TCP | TLS | Notes |
|---|---|---|---|
| VLESS | ✅ | ✅ | TCP only; no UDP/Mux, no Vision; UDP relay uses project framing (first-datagram header) |
| Trojan | ✅ | ✅ | CONNECT only; password = user UUID |
| VMess | ✅ | ✅ | AEAD only; AES-128-GCM / ChaCha20-Poly1305; no legacy MD5/`alterId`, no UDP/Mux |
| Shadowsocks | ✅ | — | Classic AEAD + AEAD-2022 (SIP022, EIH); UDP relay included |
| Hysteria2 | — | ✅ (QUIC) | QUIC via quinn; BBR congestion; no Salamander obfs, no Brutal CC |
| TUIC | — | ✅ (QUIC) | QUIC via quinn; Authenticate/Connect/Packet |
| AnyTLS | — | ✅ | v1+v2 session protocol over TLS |
| REALITY (`security == 2`) | — | ✅ | ClientHello inspection, short_id + X25519 auth, dest fallback, ML-DSA-65 signing (predicted ServerHello; no HRR support) |
| Transports (WS / gRPC / XHTTP / HTTPUpgrade) | ✅ | ✅ | Wrap VLESS/VMess/Trojan streams; gRPC needs ALPN `h2` |
| Vision (`xtls-rprx-vision`) | — | ✅ | VLESS over TLS/REALITY, raw TCP only; flow agreement enforced |

### Certificate modes (`tls_settings.cert_mode`)

| Mode | Behaviour |
|---|---|
| `none` / `file` | No issuance; `file` expects operator-provided cert/key paths |
| `remote` | Panel-provided `tls_cert`/`tls_key` written to `cert_file`/`key_file` |
| `self` | RSA-2048 self-signed, CN = server name (or node tag), 30-year validity |
| `http` | ACME HTTP-01 (Let's Encrypt, serves `/.well-known/acme-challenge/` on port 80) |
| `dns` | ACME DNS-01 via Cloudflare (`CLOUDFLARE_DNS_API_TOKEN` / `CF_API_TOKEN` in `dns_env`) |
| other | Logged as `unsupported certmode`; any other `provider` is an explicit error |

ACME account credentials persist at
`<dir(cert_file)>/user/user-node@v2board.com.json` (0600). Certs
are renewed when they expire within 30 days (24 h check); a
renewed cert is picked up on the next full reload, like Go.

Full plan, research record and honest status:
[`RUST_REWRITE_PLAN.md`](RUST_REWRITE_PLAN.md). Go audit:
[`AUDIT.md`](AUDIT.md). Panel audit:
[`V2BOARD_AUDIT.md`](V2BOARD_AUDIT.md). This phase's notes:
[`PHASE_OPS.md`](PHASE_OPS.md).

## Install

### One-click installation

```sh
wget -N https://raw.githubusercontent.com/hello963world/v2node-rust/main/script/install.sh && bash install.sh
```

The script detects your architecture, downloads the latest
release (`v2node-linux-64.zip` or `v2node-linux-arm64-v8a.zip`),
installs the binary to `/usr/local/v2node/`, sets up the
`v2node` systemd service (or OpenRC on Alpine), and installs the
management script as `/usr/bin/v2node`. To install a specific
version, pass it as the first argument (`bash install.sh v0.1.0`).
To generate `/etc/v2node/config.json` non-interactively, pass
`--api-host`, `--node-id` and `--api-key`:

```sh
bash install.sh --api-host https://example.com/ --node-id 1 --api-key <key>
```

Management script usage:

```
v2node              - Show the management menu (more features)
v2node start        - Start v2node
v2node stop         - Stop v2node
v2node restart      - Restart v2node
v2node status       - Check v2node status
v2node enable       - Enable v2node to start on boot
v2node disable      - Disable v2node from starting on boot
v2node log          - View v2node logs
v2node generate     - Generate the v2node configuration file
v2node update       - Update v2node
v2node update x.x.x - Update v2node to a specific version
v2node install      - Install v2node
v2node uninstall    - Uninstall v2node
v2node version      - Check the v2node version
```

### From a release (manual)

Download the asset for your architecture from the
[releases page](https://github.com/hello963world/v2node-rust/releases)
(`v2node-linux-64.zip` or `v2node-linux-arm64-v8a.zip`), unzip,
and run it. The zip contains the `v2node` binary and this README.

```sh
unzip v2node-linux-64.zip
cd v2node-linux-64
./v2node version
./v2node server --config /etc/v2node/config.json
```

### With Docker

The image is published to GHCR on every release
(`ghcr.io/hello963world/v2node-rust`). Put your node config at
`./config.json` and use the bundled `docker-compose.yml`:

```sh
docker compose up -d
docker compose logs -f
```

The compose file uses host networking and mounts `config.json`
read-only at `/etc/v2node/config.json`. To build the image
yourself: `docker build -t v2node-rust .`

### From source

Requires a Rust toolchain (1.95+; CI uses stable).

```sh
cargo build --release
./target/release/v2node version
./target/release/v2node server --config /etc/v2node/config.json
```

Config format is identical to the Go version:

```json
{
  "Log": {"Level": "warning", "Output": "", "Access": "none"},
  "Nodes": [{"ApiHost": "https://example.com/", "NodeID": 1,
             "ApiKey": "<key>", "Timeout": 15}],
  "PprofPort": 0
}
```

`server` flags: `-c/--config` (default
`/etc/v2node/config.json`), `-w/--watch` (default on: reload
when the config file changes), `-v` for verbosity. `PprofPort`
(non-zero) exposes the pprof endpoint on `127.0.0.1:<port>`
only.

## Develop

```sh
cargo test            # unit + integration tests (mock panel, no real panel)
cargo test --lib      # unit tests only
cargo clippy --all-targets
cargo fmt --check
cargo bench           # criterion benchmarks (relay / VMess KDF / routing)
```

## Design notes

- Pure Rust core: no xray-core, no Go sidecar.
- `PanelApi` trait + `InboundHandler` trait with enum (static)
  dispatch; `PanelClientBuilder` for construction.
- Lock-free token bucket (atomic refill) and `DashMap` traffic
  counters; boxed 16 KiB relay buffers; allocation-free Trojan
  password check and dispatcher domain matching.
- Release profile: `opt-level = 3`, LTO, `codegen-units = 1`,
  `strip = true`.
