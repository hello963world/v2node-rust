# Benchmarks

Measured with `cargo bench` (criterion 0.8.2, release profile with
LTO) on this VM: 1.5 shared vCPUs, Linux, Rust 1.100.1. First
measured 2026-12-04, **re-measured later the same day** after the
`rust-rewrite` follow-ups (fallbacks, ML-DSA-65, WS flush fix).
Numbers are **machine-specific** — re-run on your own hardware
before quoting them; run-to-run variance on this shared box is
large for the sub-µs benches (e.g. `vmess/kdf-32` measured
1.11–1.76 µs within the hour; `create_auth_id` was 3.46 µs in
the first run and ~1.25 µs in both runs today), so treat the
crypto/limiter/dispatcher tables as order-of-magnitude, and
the relay numbers as ±10%.

## Relay (`benches/relay.rs`)

Duplex copy of 1 MiB each way through the relay (both directions
simultaneously, 16 KiB chunks, `tokio::io::copy`-style loop with
per-chunk accounting).

| Bench | Median | Throughput |
|---|---|---|
| `relay/duplex-1MiB-each-way` (unthrottled) | 373.94 µs | 5.22 GiB/s |
| `relay/duplex-1MiB-throttled-100Mbps` | 170.59 ms | 11.72 MiB/s (~98 Mbps) |

The throttled bench uses the production bucket shape
(`TokenBucket::new(rate, rate)`, capacity = 1 s of rate) and
pre-drains it, so the 100 Mbps limit genuinely binds: 2 MiB
through one shared 12.5 MB/s bucket takes ~170 ms. The measured
11.72 MiB/s is ~2% under the 11.92 MiB/s (100 Mbps) target —
the deficit is the limiter's 10 ms refill window plus sleep
overhead. (First run, 2026-12-04: 414.29 µs / 4.71 GiB/s
unthrottled, 178.24 ms / 11.22 MiB/s throttled.)

Two measurement traps, found by doing this wrong first:

1. A fresh bucket starts **full**: with capacity = rate, the
   whole 1 MiB transfer fits in the initial burst and the first
   throttled run measured 399 µs — i.e. no throttling at all.
   The bench now pre-drains the bucket.
2. The limiter refills in **10 ms windows** (`limiter.rs`):
   with a small capacity the effective throughput is bounded by
   capacity / 10 ms, not by the configured rate (a 16 KiB
   capacity caps at ~1.6 MB/s whatever the rate). The production
   shape (capacity = rate) is unaffected, but a config that sets
   a tiny burst capacity would be.

## VMess crypto (`benches/crypto.rs`)

| Bench | Median |
|---|---|
| `vmess/kdf-32` (SHA-256 KDF, 32 B out) | 1.11 µs |
| `vmess/kdf16` (MD5-based KDF, 16 B out) | 1.13 µs |
| `vmess/create_auth_id` (AES-128-GCM seal) | 1.25 µs |
| `vmess/open_auth_id` (AES-128-GCM open) | 1.28 µs |
| `vmess/seal_request_header` (full header seal, AES-128-GCM) | 19.05 µs |

Per-connection handshake cost is dominated by
`seal_request_header` (~19 µs); the KDFs are ~1 µs each.
(First run, 2026-12-04: 1.34 / 1.63 / 3.46 / 2.86 / 18.49 µs —
the `create/open_auth_id` gap is shared-box noise, not a code
change; nothing in the crypto path changed between runs.)

## Limiter (`benches/crypto.rs`)

| Bench | Median |
|---|---|
| `limiter/try_consume-16KiB` (token check, bucket full) | 55.6 ns |
| `limiter/try_consume-empty-then-wait_ms` (failed consume + wait calc) | 117.9 ns |

The hot path is ~60 ns per 16 KiB chunk — negligible next to a
network round-trip. (First run: 57.1 / 111.8 ns.)

## Dispatcher (`benches/routing.rs`)

| Bench | Median |
|---|---|
| `dispatcher/route-miss-to-catch-all` (no rule matches) | 55.3 ns |
| `dispatcher/route-domain-block-hit` (first-rule domain block) | 21.7 ns |
| `dispatcher/route-port-53-dns-out` (port rule) | 14.8 ns |
| `dispatcher/route-100-rules-last-match` (100 rules, last one matches) | 518 ns |

Routing is linear in the rule count (~5 ns/rule); a 100-rule
list still costs only ~0.5 µs per connection.
(First run: 54.6 / 19.2 / 13.3 / 505 ns.)
