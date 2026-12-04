# v2node-rust — Rust rewrite (branch `rust-rewrite`)

> **Work in progress — not production-ready.** The Go version on
> `main` stays the working version until this Rust branch passes
> interop tests against a real V2Board panel and real clients.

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
| TLS inbounds (VLESS/Trojan over rustls TLS 1.2/1.3, PEM cert/key) | ✅ Done |
| VMess inbound (TCP, plain + TLS; AEAD only, AES-128-GCM / ChaCha20-Poly1305, 120 s auth window) | ✅ Done |
| Shadowsocks, Hysteria2, TUIC, AnyTLS | ⏳ Not yet |
| REALITY inbounds, XTLS Vision | ⏳ Not yet |
| ACME / self-signed certs, config watch, pprof | ⏳ Not yet |

Full plan, research record and honest status:
[`RUST_REWRITE_PLAN.md`](RUST_REWRITE_PLAN.md). Go audit:
[`AUDIT.md`](AUDIT.md). Panel audit:
[`V2BOARD_AUDIT.md`](V2BOARD_AUDIT.md).

## Build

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
             "ApiKey": "<key>", "Timeout": 15}]
}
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
