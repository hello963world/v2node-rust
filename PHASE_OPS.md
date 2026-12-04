# Phase 4/5 Ops — ACME, config watch, pprof, benchmarks, interop tests, release

Work in `crates/v2node/src/{acme,watch,pprof}.rs`, `benches/`,
`tests/interop.rs`, `.github/workflows/rust-*.yml`, `README.md`,
`BENCHMARKS.md`. Parent integration notes are at the bottom.

## Research sources

### English

- ACME RFC 8555 — https://www.rfc-editor.org/rfc/rfc8555.html
  (account → order → authorizations → challenges → finalize →
  certificate; HTTP-01 serves `/.well-known/acme-challenge/<token>`
  on port 80; DNS-01 publishes `_acme-challenge.<domain>` TXT;
  wildcards only via DNS-01, §7.1.3)
- instant-acme 0.8.6 (docs.rs + vendored source) —
  `Account::builder()?.create(&NewAccount{...}, directory_url, None)`,
  `Account::builder()?.from_credentials(creds)`,
  `account.new_order(&NewOrder::new(&[Identifier::Dns(d)]))`,
  `order.authorizations()` stream,
  `authz.challenge(ChallengeType::Http01|Dns01)`,
  `challenge.key_authorization()` (`.as_str()` for HTTP-01,
  `.dns_value()` for DNS-01), `challenge.set_ready()`,
  `order.poll_ready(&RetryPolicy::default())`,
  `order.finalize()` (rcgen feature; generates CSR + ECDSA P-384
  key), `order.poll_certificate(&RetryPolicy::default())`;
  `LetsEncrypt::Production.url()`; `AccountCredentials` is
  serde-serializable (PKCS#8 key as base64url). Only P-256 ECDSA
  account keys are supported.
- Provisioning TLS Certificates in Rust With ACME (Shuttle) —
  https://www.shuttle.dev/blog/2025/02/06/provisioning-tls-certificates-with-acme-in-rust
  (instant-acme walkthrough, HTTP-01 + DNS-01 explanation)
- Automatic HTTPS in Rust (arc2proxy) —
  https://arc2proxy.com/blog/automatic-https-in-rust-with-acme-and-sni
  (challenge table, HTTP-01 responder pattern)
- rcgen 0.14.10 (docs.rs + vendored source) —
  `CertificateParams::new(names)`, `params.self_signed(&key)`,
  `KeyPair::generate()` (ECDSA P-256),
  `KeyPair::from_pkcs8_der_and_sign_algo(&key, &PKCS_RSA_SHA256)`,
  `DistinguishedName::push(DnType::CommonName, …)`,
  `date_time_ymd(y, m, d)`, `SerialNumber::from(u64)`.
  **Key finding:** ring has no RSA key generation
  (`KeyPair::generate_for(&PKCS_RSA_SHA256)` →
  `Error::KeyGenerationUnavailable`; only aws-lc-rs can generate
  RSA in rcgen) — see Decisions.
- Cloudflare API v4 DNS —
  https://developers.cloudflare.com/api/resources/dns/subresources/records/methods/create/
  (`POST /zones/{id}/dns_records`, `type: "TXT"`, Bearer token,
  `ttl: 1` = automatic; `GET /zones?name=` for zone lookup;
  `DELETE /zones/{id}/dns_records/{record_id}`).
- notify 9.0.0 (docs.rs + vendored source) —
  `notify::recommended_watcher(handler)`,
  `Watcher::watch(path, RecursiveMode::NonRecursive)`,
  `EventKind::{Create,Modify,Remove}`; debouncer crates
  (`notify-debouncer-mini` 0.7) exist but a hand-rolled
  trailing-edge debounce was used instead (one less dep, 15 lines).
- pprof 0.15.0 (tikv/pprof-rs, docs.rs + vendored source) —
  `ProfilerGuardBuilder::default().frequency(100).blocklist(…).build()`,
  `guard.report().build()`, `report.flamegraph(writer)`,
  `report.pprof()` (needs `prost-codec`; encode with
  `pprof::protos::Message::encode_to_vec()`). **The profiler is a
  process global: a second guard fails with `Error::Running`
  while one is active; dropping the guard stops it.**
- criterion 0.8.2 (docs.rs + vendored source) — `criterion_group!`
  / `criterion_main!`, `b.to_async(&tokio_runtime)` (needs the
  `async_tokio` feature), `Throughput::Bytes`;
  `criterion::black_box` is deprecated in 0.8 → use
  `std::hint::black_box`.
- rsa 0.10.0 (RustCrypto, docs.rs) — `PrivateKey::new(&mut rng,
  bits)`, `pkcs8::EncodePrivateKey::to_pkcs8_der()`;
  **rsa 0.10 needs rand_core 0.10 RNGs**; the workspace `rand`
  is 0.9 (rand_core 0.9), so the OS RNG comes from
  `getrandom::SysRng` (getrandom 0.4, `sys_rng` feature,
  `TryCryptoRng`).

### Chinese

- ACME / instant-acme 教程 (ZH search) — the Chinese-language
  results for “Rust instant-acme ACME 证书申请 HTTP-01 DNS-01
  教程” surface the same Shuttle article and the instant-acme
  docs (the Rust ACME literature in Chinese is thin; the
  authoritative sources are the English RFC + crate docs above).
  No separate Chinese-only source changed any decision.
- Rust pprof / 火焰图 / criterion 基准测试 (ZH search) —
  https://aiagentskills.net/zh-TW/skill/mohitmishra786-low-level-dev-skills-rust-profiling
  (release + debug symbols for profiling, `cargo flamegraph`,
  criterion `[[bench]] harness = false`, `black_box` discipline);
  andi-zimmerer.com criterion + pprof flamegraph integration
  (custom `criterion::profiler::Profiler` → `PProfProfiler`
  in pprof ≥ 0.4.2 — noted, not wired into the benches; the
  pprof HTTP endpoint covers profiling instead).

## Decisions

- **ACME crate: `instant-acme` 0.8.6** (not `acme2`, not
  `rustls-acme`): pure Rust, tokio + rustls, actively maintained,
  leaves challenge-serving to the caller — the exact shape this
  daemon needs. Features: `hyper-rustls` + `ring` (matches the
  workspace's rustls/ring) + `rcgen` (for `Order::finalize()`).
- **Issued cert key: ECDSA P-384** (instant-acme's
  `finalize()`), **not** Go/lego's RSA-2048. Same trust, smaller
  key; documented in `acme.rs` and the README.
- **Self-signed: RSA-2048 kept** (Go parity) via the `rsa` crate
  (pure Rust) + rcgen load-from-PKCS#8, because ring cannot
  generate RSA keys. The Go `EC PRIVATE KEY` PEM-label quirk is
  **not** reproduced (rcgen emits a correct `PRIVATE KEY`
  PKCS#8 block).
- **DNS-01: Cloudflare only.** Any other `provider` is an
  explicit error naming the provider. Token from
  `tls_settings.dns_env`: `CLOUDFLARE_DNS_API_TOKEN`, fallback
  `CF_API_TOKEN`. Fixed 10 s propagation wait before
  `set_ready` (lego polls up to 60 s; a fixed wait is simpler
  and sufficient for Cloudflare's fast propagation — if a CA
  reports a missing TXT, raise this constant).
- **Cert files:** cert 0644, key 0600 (Go's `writeCert` uses
  0644 for both; the key is 0600 here — Go's `remote` mode
  already writes the key 0600).
- **Renewal:** 24 h tick in the node loop, renew when expiry ≤
  30 days; renewal failure is logged and swallowed, and a
  renewed cert is **not** hot-reloaded (Go's lifecycle gap,
  kept deliberately — picked up on the next full reload).
- **ACME failure is non-fatal:** the node keeps syncing and
  reporting; the inbound will not serve TLS without a usable
  cert (existing `start_inbound` behaviour). Go failed
  `Controller.Start` on issuance errors; failing the whole node
  because the CA is unreachable was judged worse than serving
  nothing on that node.
- **Config watch:** `notify` 9, parent directory watched (not
  the file — editors that save by rename replace the inode),
  2 s trailing-edge debounce (Go: 10 s ignore window + 5 s
  sleep). The watcher only *signals*; `main.rs` re-reads the
  file exactly once per reload. **The Go double-load quirk is
  not reproduced** (AUDIT.md calls it a bug).
- **Reload loop in `main.rs`:** `run_once()` loads config,
  spawns one controller per node in a `JoinSet`, and returns on
  signal (shutdown), config change (reload), or first
  controller exit (reload — same as Go, which reloads the whole
  process when a node's config changes). Controllers are
  aborted before the next iteration. pprof is started once,
  before the loop.
- **pprof:** `pprof` 0.15, `flamegraph` + `prost-codec`
  features, loopback-only bind (Go parity), guard lives for
  the process. `/debug/pprof/profile?seconds=N` sleeps N
  seconds (default 30, Go-compatible) then snapshots the
  **cumulative** profile — Go samples a fresh window; the
  difference is documented in `pprof.rs`. A flamegraph over
  zero samples is an empty SVG (sampler needs ~100 ms of CPU
  time first); the unit test burns CPU before requesting one.
- **`version()` fix:** was `std::env::var("V2NODE_VERSION")`
  (a *runtime* env read); now `option_env!("V2NODE_VERSION")`
  (build-time injection, as the old comment claimed) with
  fallback to `CARGO_PKG_VERSION`. The release workflow sets
  `V2NODE_VERSION=$tag` for the build.
- **Benchmarks:** criterion 0.8 (`cargo_bench_support` +
  `async_tokio`), three bench binaries (`relay`, `crypto`,
  `routing`). The throttled-relay bench pre-drains the bucket:
  a full bucket would absorb the whole 1 MiB transfer without
  throttling (found by measurement — first run showed 399 µs,
  i.e. no throttle at all). The limiter refills in **10 ms
  windows**, so a small bucket capacity quantizes throughput to
  capacity/10 ms; the bench uses the production shape
  (capacity = rate) so the configured rate binds.
- **Mock panel:** hand-rolled HTTP/1.1 on a tokio
  `TcpListener` (no web framework), `Connection: close` per
  response. Serves msgpack or JSON user lists (client asks for
  msgpack via `X-Response-Format: msgpack`), ETag/304 on
  config + user endpoints, `{"alive":{"1":2}}` alivelist,
  records push/alive POST bodies.

## Implemented vs not

### Implemented (this phase)

- `crates/v2node/src/acme.rs` — self-signed (RSA-2048, 30 y,
  CN = server name or node tag), ACME http/dns issuance
  (instant-acme, Let's Encrypt production), account persistence
  (`<dir>/user/user-node@v2board.com.json`, 0600), 30-day
  renewal check (`renew_if_needed`), HTTP-01 responder on :80,
  Cloudflare DNS-01 (`DnsProvider` trait), `cert_needs_renewal`
  / `cert_days_until_expiry` (x509-parser), `parse_params`
  (`{domain}`/`{email}` substitution).
- `crates/v2node/src/watch.rs` — `ConfigWatcher` (notify 9,
  parent-dir watch, 2 s debounce, signals only).
- `crates/v2node/src/pprof.rs` — loopback pprof server:
  `/debug/pprof/` index, `/debug/pprof/profile` (protobuf),
  `/debug/pprof/flamegraph` (SVG), `/debug/pprof/text`.
- `crates/v2node/src/node.rs` — `request_cert` wires
  `self`/`dns`/`http`; 24 h renewal tick (dns/http only).
- `crates/v2node/src/main.rs` — pprof start (when
  `PprofPort != 0`), watch + reload loop (`run_once`,
  `JoinSet`, abort-all on reload/shutdown).
- `crates/v2node/src/lib.rs` — `acme`/`watch`/`pprof`
  modules; `version()` build-time injection.
- `crates/v2node/benches/{relay,crypto,routing}.rs` —
  criterion benches (see BENCHMARKS.md).
- `crates/v2node/tests/interop.rs` + `tests/common/mod.rs`
  — mock panel + VLESS/VMess/Trojan echo tests + TLS
  self-signed test (see Interop coverage).
- `.github/workflows/rust-ci.yml` (test + clippy + fmt) and
  `rust-release.yml` (release publish → Linux x86_64 +
  aarch64, friendly-name assets).
- `README.md` — Rust status, protocol table, cert-mode table,
  install notes, Go-`main` warning.
- `BENCHMARKS.md` — measured numbers (this machine only).

### NOT implemented (explicit)

- Other DNS-01 providers (Route53, Aliyun, DNSPod, …):
  explicit error. Only Cloudflare.
- ACME staging directory / external account binding / ARI
  (RFC 9773): instant-acme supports ARI, not wired in.
- TLS-ALPN-01 challenges.
- Hot-reload of a renewed cert into a running inbound (Go
  gap, kept).
- Dynamic SNI cert resolution (`ResolvesServerCert`): one
  cert per node, loaded at inbound start.
- `LICENSE` file: the repo has none yet (Cargo.toml declares
  AGPL-3.0-or-later). The release workflow copies it only if
  present; add the AGPL-3.0 text before the first real release.

## Benchmark numbers

See `BENCHMARKS.md` (measured with `cargo bench` on this VM;
numbers are machine-specific, not claims).

## Interop coverage

### Tested

- Mock panel (fake token only, no real panel): config fetch,
  msgpack user list, JSON user list, alivelist, ETag 304 on
  config + users (controller stays up, no reload), auth query
  string (`node_type=v2node&node_id=1&token=…`), traffic push
  (`{uid: [upload, download]}`) after real VLESS traffic.
- VLESS/VMess/Trojan clients (built from the crate's own
  public functions) against the real inbound through the real
  `NodeController`, echoing through a local TCP echo server.
- TLS node with `cert_mode: "self"`: cert/key generated by the
  node, VLESS over TLS with a test-only accept-any verifier.
- Unknown-UUID VLESS connection is dropped (proves the synced
  user list is enforced, not just fetched).

### NOT tested

- No real V2Board panel, no real xray/v2ray clients (still an
  open gate before `main` is ever replaced).
- No real ACME issuance (no Let's Encrypt contact, no real
  domain, no real Cloudflare token): `obtain()` is exercised
  only through its offline parts in unit tests (self-signed,
  expiry, file writes, provider errors). HTTP-01 responder +
  DNS-01 present/cleanup paths are **untested against a CA**.
- No cross-check of VMess bytes against xray (same caveat as
  RUST_REWRITE_PLAN.md §5: vectors are cross-checked against
  an independent Python port, not xray).
- Online-device (`/alive`) reporting: the inbound never
  records peer IPs into the limiter (`check_device` has no
  caller in the proxy path — pre-existing Phase 3 gap), so the
  mock never receives a non-empty alive POST. Traffic push is
  covered; alive push is not.
- Release workflow files are **unrun** (they can only run on
  GitHub after push); the aarch64 runner label
  (`ubuntu-24.04-arm`) and the `softprops/action-gh-release@v2`
  step are as documented by GitHub, not verified here.

## Integration notes for the parent (EXACT)

### Cargo.toml changes

Workspace (`Cargo.toml` `[workspace.dependencies]`, new):

```toml
anyhow = "1"            # (already there)
async-trait = "0.1"
instant-acme = { version = "0.8", default-features = false, features = ["hyper-rustls", "ring", "rcgen"] }
notify = "9"
pprof = { version = "0.15", features = ["flamegraph", "prost-codec"] }
rcgen = "0.14"          # moved from dev-deps to main deps (used by acme.rs)
rsa = "0.10"
getrandom = { version = "0.4", features = ["sys_rng"] }
x509-parser = "0.18"
```

`crates/v2node/Cargo.toml`:

- `[dependencies]`: `async-trait`, `getrandom`, `instant-acme`,
  `notify`, `pprof`, `rcgen`, `rsa`, `x509-parser` (all
  `.workspace = true`).
- `[dev-dependencies]`: `criterion = { version = "0.8",
  default-features = false, features = ["cargo_bench_support",
  "async_tokio"] }`; the old `rcgen = "0.14"` dev-dep line was
  removed (now a main dep). `tokio` test-util unchanged.
- `[[bench]]` sections (all `harness = false`): `relay`,
  `crypto`, `routing`.

Resolved versions (Cargo.lock): instant-acme 0.8.6, notify
9.0.0, pprof 0.15.0, criterion 0.8.2, rcgen 0.14.10, rsa 0.10.0,
x509-parser 0.18.1, getrandom 0.4.3, async-trait 0.1.92.

### Files added

- `crates/v2node/src/acme.rs`
- `crates/v2node/src/watch.rs`
- `crates/v2node/src/pprof.rs`
- `crates/v2node/benches/relay.rs`, `benches/crypto.rs`,
  `benches/routing.rs`
- `crates/v2node/tests/interop.rs`,
  `crates/v2node/tests/common/mod.rs`
- `.github/workflows/rust-ci.yml`,
  `.github/workflows/rust-release.yml`
- `BENCHMARKS.md`, `PHASE_OPS.md` (this file)

### Files changed

- `crates/v2node/src/error.rs` — new `Error::Acme(String)`.
- `crates/v2node/src/lib.rs` — `pub mod acme/watch/pprof`;
  `version()` now `option_env!("V2NODE_VERSION")`.
- `crates/v2node/src/node.rs` — `request_cert` handles
  `self`/`dns`/`http`; 24 h `renew_tick` in the run loop.
- `crates/v2node/src/main.rs` — rewritten: pprof start,
  `run_once()` + reload loop with `ConfigWatcher` + `JoinSet`.
- `Cargo.toml`, `crates/v2node/Cargo.toml` — deps above.
- `README.md` — rewritten (status, protocol/cert tables,
  install notes).
- `Cargo.lock` — updated (new deps).

### Workflow files (must be applied via PAT — cannot be pushed via MCP)

Both live at `.github/workflows/` in this copy:

- `rust-ci.yml` — push/PR on `rust-rewrite`: `cargo test
  --all-targets`, `cargo clippy --all-targets -- -D warnings`,
  `cargo fmt --check` (stable + clippy/rustfmt components,
  `Swatinem/rust-cache@v2`).
- `rust-release.yml` — `release: types: [published]`:
  matrix `x86_64-unknown-linux-gnu` on `ubuntu-24.04` and
  `aarch64-unknown-linux-gnu` on `ubuntu-24.04-arm`;
  `V2NODE_VERSION=${{ github.ref_name }}`; `cargo build
  --release --target …`; zips `v2node` + `README.md` (+
  `LICENSE` if present) as `v2node-linux-64.zip` /
  `v2node-linux-arm64-v8a.zip` (+ `.sha256` files) and
  uploads via `softprops/action-gh-release@v2`. Friendly
  names verified against the Go repo's
  `.github/build/friendly-filenames.json` (`linux-amd64` →
  `linux-64`, `linux-arm64` → `linux-arm64-v8a`). Releases
  must be cut from tags on `rust-rewrite` (e.g.
  `rust-v0.1.0`); the Go `release.yml` is separate.

### Verification done in this copy

- `cargo test` — 52 lib tests + 4 integration tests pass
  (see Interop coverage). Baseline before this phase: 41.
- `cargo clippy --all-targets` — clean (0 warnings).
- `cargo fmt --check` — clean (rustfmt was installed via
  `rustup component add rustfmt` for this toolchain).
- `cargo bench` — all 13 benchmarks ran; numbers in
  `BENCHMARKS.md`.
- `cargo build --release` — exercised implicitly by
  `cargo bench` (release profile, LTO); the binary was not
  separately measured for size this phase.

### Known follow-ups (not done here)

1. Add a `LICENSE` (AGPL-3.0) file before the first release.
2. Wire the online-IP recording in the proxy inbound
   (`check_device` has no caller) so `/alive` reporting works.
3. Test ACME issuance against Let's Encrypt staging with a
   real domain before relying on `dns`/`http` modes.
4. Interop against a real panel + real xray clients (the
   standing Phase 4/5 gate).
5. Consider raising the limiter refill window question: the
   10 ms refill window quantizes throughput when capacity is
   small (see BENCHMARKS.md); production shape (capacity =
   rate) is unaffected.
