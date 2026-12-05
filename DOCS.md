# v2node-rust — full documentation

Complete reference for the Rust rewrite of v2node (the V2Board
backend node). For installation only, see the [README](README.md).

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
| Benchmarks (`cargo bench`, criterion) + interop tests (mock panel + real xray clients) | ✅ Done — see [`BENCHMARKS.md`](BENCHMARKS.md) and [`PHASE_OPS.md`](PHASE_OPS.md) |
| SNI fallback routing (xray `fallbacks`, PROXY v1/v2) | ✅ Done — VLESS/Trojan/AnyTLS fall back on auth failure; REALITY falls back to `dest` |
| ML-DSA-65 for REALITY (predicted-ServerHello signing) | ✅ Done |
| Shadowsocks (classic AEAD + AEAD-2022, TCP; UDP relay) | ✅ Done — see [`PHASE_SS.md`](PHASE_SS.md) |
| Hysteria2 + TUIC (QUIC via quinn) | ✅ Done — see [`PHASE_QUIC.md`](PHASE_QUIC.md) |
| AnyTLS (v1+v2 over TLS) | ✅ Done — see [`PHASE_QUIC.md`](PHASE_QUIC.md) |
| Transports (WS / gRPC / XHTTP / HTTPUpgrade) | ✅ Done — see [`PHASE_TRANSPORT.md`](PHASE_TRANSPORT.md) |
| REALITY inbounds + XTLS Vision | ✅ Done — see [`PHASE_TRANSPORT.md`](PHASE_TRANSPORT.md) |

### Protocol table (what a panel node can serve today)

| Protocol | Plain TCP | TLS | Notes |
|---|---|---|---|
| VLESS | ✅ | ✅ | TCP + UDP (command 2) + UDP-over-TCP (UoT, see below) + Mux (mux.cool v1, TCP/UDP sessions) |
| Trojan | ✅ | ✅ | CONNECT + UDP-over-TCP (UoT); password = user UUID |
| VMess | ✅ | ✅ | AEAD only; AES-128-GCM / ChaCha20-Poly1305; UDP-over-TCP (UoT); no legacy MD5/`alterId`, no native UDP command/Mux |
| Shadowsocks | ✅ | — | Classic AEAD + AEAD-2022 (SIP022, EIH); UDP relay included; UDP-over-TCP (UoT) |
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

## Configuration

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

## Docker installer script

`script/install-docker.sh` is the one smart entry point. It
inspects the server and picks the right path:

- **Fresh install** — nothing found: installs Docker (+ the
  compose plugin) and prerequisites when missing, prompts for
  the panel address / node ID / node key (or takes
  `--api-host`, `--node-id`, `--api-key`), writes `config.json`
  and `docker-compose.yml` under `/opt/v2node-docker/`, and
  starts the node from `ghcr.io/hello963world/v2node-rust:latest`
  with the access log enabled at
  `/opt/v2node-docker/logs/access.log`. Docker container logs
  are capped (10 MB × 3) so logs can never fill the disk.
- **Migration** — an old Go v2node is found, either as a
  systemd/OpenRC service or as a Docker container mounting
  `/etc/v2node`: see "Migrating from the old Go v2node" below.
- **Update** — v2node-rust is already installed (our compose
  file or a container from our image): it pulls the latest
  image, recreates the container, verifies it, and reports
  the version before and after.

`--dry-run` prints everything it would do without changing
the system. `script/migrate.sh` is kept as a thin wrapper
that downloads and runs this installer.

## Migrating from the old Go v2node

The migration path of `script/install-docker.sh` upgrades an
existing Go v2node server in place:

1. Detects the old install — a systemd or OpenRC service
   `v2node`, and/or a running Docker container that mounts
   `/etc/v2node` and does not run the v2node-rust image —
   and prints the settings it found (API key masked).
2. Backs up the config, binary dir, unit file and management
   script to `/opt/v2node-migration-backup-<timestamp>`.
3. Installs Docker + prerequisites if missing.
4. Stops the old node: service disabled, and/or the old
   container stopped with its restart policy disabled so it
   cannot retake the port.
5. Deploys the Rust node in Docker reusing the **same**
   `config.json` verbatim — same panel host, node ID and key,
   same log level.
6. Verifies the new node (listening socket owned by the
   v2node process, no ERROR/panic in the logs — independent
   of the configured log level). On failure it automatically
   rolls back: new container removed, old service/container
   started again.
7. After a verified migration it removes the old deployment
   completely: old containers and their images, the old
   service entry in its compose project (validated with
   `docker compose config`), the systemd/OpenRC unit, old
   binaries and the old config dir, and the migration backup
   itself. `--keep-old` skips the cleanup and keeps the old
   install plus the backup.

## Logging

The `Log` section controls logging. All fields are optional
and old configs keep working unchanged:

```json
"Log": {
  "Level": "warning",
  "Output": "",
  "Access": "none",
  "Format": "text"
}
```

- **`Level`** — either a plain level (`error` | `warning` |
  `info` | `debug` | `trace`, exactly as before) **or** a
  filter-directive string in `tracing` `EnvFilter` syntax for
  per-module levels: comma-separated directives of the form
  `target=level`, with an optional bare level as the global
  default. Module targets are Rust module paths, e.g.
  `v2node::mux`, `v2node::proxy`, `v2node::node`. Examples:
  `"warning,v2node::mux=debug"` (quiet, except mux at debug),
  `"v2node::proxy=trace,info"` (proxy at trace, everything
  else info). The Go-style `warning` spelling is accepted
  inside directives too. An unparseable value falls back to
  `info` with a note on stderr — it never stops the node.
  `RUST_LOG` and the `-v` CLI flag override `Level`; when
  either is set at startup it also *pins* the filter, so
  config reloads do not change it.
- **`Format`** — `text` (default; the human format the node
  has always emitted) or `json` (one JSON object per line:
  `timestamp`, `level`, `target`, `fields` with `message` and
  the event's fields, plus `span`/`spans` when the event was
  emitted inside a span). Any other value behaves as `text`.
- **`Output`** — where the main log goes: empty or `stdout`
  = stdout (the default; the systemd unit and Docker capture
  it), `stderr`, or a **file path**. Files rotate by size:
  at 10 MiB the file is renamed to `<file>.1` … `<file>.5`
  (newest backup is `.1`; older ones are shifted and the
  oldest dropped). All writes go through a background writer
  thread, so logging never blocks the proxy hot path; if the
  writer's queue ever saturates, records are dropped (and
  counted) instead of stalling connections.
- **`Access`** — the access log: `none` (default) disables it
  completely — the per-connection cost is a single atomic
  load. `stdout`, `stderr`, or a **file path** (same 10 MiB /
  5-file rotation, same background writer) enables it. When
  enabled, **one JSON record is written per closed
  connection**:

  ```json
  {"ts":"2026-12-04T21:16:54.123Z","conn_id":"3f9a-0001c4","user_id":11,"user":"<uuid>","protocol":"vless","transport":"ws","peer":"203.0.113.7:5000","target":"example.com:443","bytes_up":1024,"bytes_down":51200,"duration_ms":3210,"reason":"eof"}
  ```

  Fields: `ts` (close time, UTC), `conn_id` (the connection
  id below), `user_id` (panel user id; `0` if unresolved),
  `user` (the credential presented — UUID or trojan
  password), `protocol`, `transport` (the node's configured
  network: `ws` | `grpc` | `xhttp` | `tcp`), `peer`, `target`,
  `bytes_up`/`bytes_down` (payload bytes, same counters that
  are reported to the panel), `duration_ms`, and `reason`
  (`eof` for a clean close, `error` when the session ended
  with an error — including dial failures, which are recorded
  with zero bytes).

  Coverage: VLESS, Trojan and VMess over TCP (including their
  TLS/REALITY/WS/gRPC/XHTTP transports), VLESS-UDP sessions
  (`protocol: "vless-udp"`, target is the first datagram's
  destination), UDP-over-TCP sessions (`protocol:
  "vless-uot"` / `"trojan-uot"` / `"vmess-uot"` /
  `"shadowsocks-uot"`, target is the magic UoT domain — the
  per-datagram destinations are inside the session, like
  mux), and **mux connections as one aggregate
  record** (`protocol: "vless-mux"`, `target: "mux"`, bytes
  summed over all mux sessions of the connection — mux
  sessions are multiplexed, so per-session records are not
  emitted). Not covered in this round: plain Shadowsocks TCP
  sessions and the QUIC protocols (Hysteria2/TUIC). Connections that
  fail before authentication produce no record (there is no
  user to attribute them to); their failures are in the main
  log.

- **Connection ids** — every inbound connection gets a short
  id (e.g. `3f9a-0001c4`). It is attached to the connection's
  log span, so in text format it appears in the span context
  of the connection's lines (`conn{conn_id=… protocol=…}`),
  in JSON output under `span.fields`, and in the access
  record as `conn_id` — one id follows a session through the
  proxy, mux and UDP logs.

- **Live reload** — with config watching on (the default),
  editing the config file re-applies, *without a restart*:
  the level/filter (unless pinned by `RUST_LOG`/`-v`), the
  format, the output destination, and the access-log
  destination and on/off state. Access-destination changes
  apply to records emitted after the reload; connections
  already in flight report to the new destination when they
  close.

### Examples

Default (warnings to stdout, no access log):

```json
"Log": {"Level": "warning", "Output": "", "Access": "none"}
```

Debug one module (everything else stays at warning):

```json
"Log": {"Level": "warning,v2node::mux=debug", "Output": "", "Access": "none"}
```

Production: JSON logs to a rotating file + access log:

```json
"Log": {
  "Level": "info",
  "Output": "/var/log/v2node/v2node.log",
  "Access": "/var/log/v2node/access.log",
  "Format": "json"
}
```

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
- **UDP-over-TCP (UoT)** — sing-box/Hiddify clients that enable
  `udp_over_tcp` send UDP as a plain TCP connection to the
  magic target `sp.v2.udp-over-tcp.arpa` (v2) or
  `sp.udp-over-tcp.arpa` (v1, legacy) and speak the UoT
  protocol inside the stream. Like xray-core (which intercepts
  the magic target at its outbound dial layer), the VLESS,
  Trojan, VMess and Shadowsocks handlers recognise the exact
  magic target and bridge the stream to real UDP datagrams
  instead of resolving the name — both v2 modes (connect:
  `[len][payload]` frames to one destination; packet:
  per-datagram addressed frames) and v1 framing are supported,
  with the usual per-user traffic counting and speed limiting.
  This is **not** mux.cool XUDP (a different protocol, also
  supported) and not VLESS command 2 (native UDP over the
  stream, also supported).

## Project documents

- Full plan, research record and honest status:
  [`RUST_REWRITE_PLAN.md`](RUST_REWRITE_PLAN.md)
- Go audit: [`AUDIT.md`](AUDIT.md)
- Panel audit: [`V2BOARD_AUDIT.md`](V2BOARD_AUDIT.md)
- Phase notes: [`PHASE_OPS.md`](PHASE_OPS.md),
  [`PHASE_SS.md`](PHASE_SS.md), [`PHASE_QUIC.md`](PHASE_QUIC.md),
  [`PHASE_TRANSPORT.md`](PHASE_TRANSPORT.md)
- Real-test checklist: [`REAL_TEST_CHECKLIST.md`](REAL_TEST_CHECKLIST.md)
- Benchmarks: [`BENCHMARKS.md`](BENCHMARKS.md)
