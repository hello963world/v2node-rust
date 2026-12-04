# v2node-rust — Go-codebase audit for the Rust rewrite

- **Repo:** `hello963world/v2node-rust`, branch `main`, **HEAD `86af0b93`** (`86af0b93ff319d69df6cfcdd5353cabb031b3182`)
- **What it is (per `README.md`):** “A V2Board node server based on a modified xray-core”, “must be used together with the [modified V2Board](https://github.com/wyx2685/v2board)”.
- **Audited state:** the HEAD is still **Go code** — module `github.com/hello963world/v2node-rust`, `go 1.27.3`, `godebug multipathtcp=0`. No Rust code exists at this HEAD.
- **Method:** read-only, via the GitHub MCP connector (`get_file_contents`) only. No clone, build, run, or execution of the Go code. All ~60 files in the tree were enumerated recursively and read, except `go.sum` (260,901-byte lockfile, not behaviour) and `LICENSE` (16,725 bytes, not behaviour) — both listed in the inventory but not quoted.
- **One-line summary:** a thin daemon that (1) polls a modified-V2Board panel for node config + user list, (2) builds/updates Xray-core inbounds (VMess/VLESS/Trojan/Shadowsocks/Hysteria2/TUIC/AnyTLS) in-process via the `github.com/xtls/xray-core v1.261031.0` library, (3) enforces per-user speed/device limits and counts traffic in a **forked copy of xray's dispatcher**, and (4) reports traffic + online devices back to the panel, with ACME (lego) / self-signed / remote / file TLS certificates.

> Caveat for the rewrite: the single hardest part is **not** the panel API — it is replacing the in-process xray-core library. The Go code does not shell out to an `xray` binary and does not generate a JSON config file; it constructs xray's internal protobuf config objects in memory (`infra/conf` builders) and drives `core.Instance`, `inbound.Manager`, `outbound.Manager`, `proxy.UserManager` and a custom `routing.Dispatcher`. A Rust rewrite must either (a) embed/port the equivalent proxy protocols itself, (b) drive an external xray/sing-box process and re-implement user add/remove + traffic accounting + limiting around it, or (c) keep a Go/xray sidecar. There is no cheap “translate line-by-line” path for §5/§6.

---

## 1. File inventory (60 files)

Sizes are the GitHub `size` field (bytes).

### Root

| Path | Size | Purpose |
|---|---|---|
| `main.go` | 97 | Entry point only: `cmd.Run()`. |
| `go.mod` | 13,910 | Module `github.com/hello963world/v2node-rust`, Go 1.27.3, direct deps (see §5.5). |
| `go.sum` | 260,901 | Dependency lockfile (not read in detail). |
| `README.md` | 744 | One-click install + build command only; no config docs. |
| `Dockerfile` | 490 | Multi-stage Go 1.27.3-alpine build; `ENTRYPOINT ["v2node","server","--config","/etc/v2node/config.json"]`, TZ `Asia/Shanghai`, `mkdir /etc/v2node/`. |
| `LICENSE` | 16,725 | Licence text (not read in detail). |
| `.gitignore` | 279 | Ignores `example/*`, `*.bak`, `.lego/` dirs, `.vscode/`, `.idea/`, `output/*`, `new.sh`, `quick_update.sh`. |
| `.gitmodules` | 99 | Submodule `sing-box_mod` → `https://github.com/wyx2685/sing-box_mod.git`, path `sing-box_mod`. **Dead:** no code in the tree references it and the directory does not exist at HEAD. |

### `cmd/` — CLI

| Path | Size | Purpose |
|---|---|---|
| `cmd/cmd.go` | 256 | Root cobra command `Use: "v2node"`; `Run()` executes it and logs `Execute command failed` on error. |
| `cmd/server.go` | 4,841 | `server` subcommand: config load, logging, pprof, limiter init, node fetch, core start, node start, config-watch reload, SIGINT/SIGTERM loop. |
| `cmd/version.go` | 480 | `version` subcommand; `version = "TempVersion"` (replaced by `-ldflags -X .../cmd.version=$version`), `codename = "v2node"`, `intro = "A V2board backend based on modified xray-core"`; prints `"%s %s (%s) \n"`. |

### `conf/`

| Path | Size | Purpose |
|---|---|---|
| `conf/conf.go` | 1,429 | Config structs + viper load; defaults and `RetryCount` defaulting. |
| `conf/watch.go` | 1,034 | fsnotify watcher: debounce 10 s, 5 s delay, reload config then invoke callback. |

### `api/v2board/` — panel client (`package panel`)

| Path | Size | Purpose |
|---|---|---|
| `api/v2board/panel.go` | 1,561 | `Client` struct, `New()`: resty client, base URL, query params, retry/timeout, User-Agent. |
| `api/v2board/node.go` | 6,970 | `NodeInfo`/`CommonNode`/TLS/route structs; `GetNodeInfo()` (`GET /api/v2/server/config`), ETag + body-hash dedup, `intervalToTime()`. |
| `api/v2board/user.go` | 4,098 | `UserInfo`/`UserListBody`/`AliveMap`/`UserTraffic`; `GetUserList()`, `GetUserAlive()`, `ReportUserTraffic()`, `ReportNodeOnlineUsers()`. |

### `node/` — per-node controller

| Path | Size | Purpose |
|---|---|---|
| `node/node.go` | 1,273 | `Node` (slice of `*Controller` + `[]*panel.NodeInfo`); `New()` fetches every node's info up front; `Start()`/`Close()`. |
| `node/controller.go` | 2,959 | `Controller`: first user fetch, alive fetch, limiter creation, cert request, `AddNode`/`AddUsers`, starts periodic tasks. |
| `node/task.go` | 3,740 | `startTasks()`: node-info monitor, traffic report, cert renewal (24 h); `nodeInfoMonitor()` diffs users and triggers full reload on node change. |
| `node/user.go` | 2,750 | `reportUserTrafficTask()`: traffic push + online-device push with min-traffic filtering; `compareUserList()` (added/deleted/modified by UUID). |
| `node/cert.go` | 3,490 | `requestCert()` cert-mode switch; `generateSelfSslCertificate()` (RSA 2048, 30-year self-signed); `renewCertTask()`. |
| `node/lego.go` | 6,704 | ACME via `go-acme/lego/v4`: `Lego`, `NewLegoUser()`, `CreateCert()`/`RenewCert()`/`CheckCert()` (≤30 days), `writeCert()`, user JSON persistence. |

### `core/` — xray-core embedding

| Path | Size | Purpose |
|---|---|---|
| `core/core.go` | 3,505 | `V2Core` struct; `New()`/`Start()`/`Close()`; `getCore()` builds the xray `core.Config` in memory (log, custom dispatcher, stats, proxyman, policy, DNS, router, outbounds). |
| `core/node.go` | 554 | `AddNode()`/`DelNode()`: `buildInbound()` + `addInbound()` / `removeInbound()`. |
| `core/inbound.go` | 16,441 | `buildInbound()` + per-protocol builders (`buildVLess`, `buildVMess`, `buildTrojan`, `buildShadowsocks`, `buildHysteria2`, `buildTuic`, `buildAnyTLS`); TLS/Reality, sniffing, PROXY-protocol, `TrustedXForwardedFor`. |
| `core/outbound.go` | 1,108 | `buildDefaultOutbound()` (`freedom`, tag `Default`, `DomainStrategy: "UseIPv4v6"`), `buildBlockOutbound()` (`blackhole`, tag `block`), `buildDnsOutbound()` (`dns`, tag `dns_out`). |
| `core/user.go` | 9,233 | `GetUserManager()`/`AddUsers()`/`DelUsers()`/`GetUserTrafficSlice()`; per-protocol `protocol.User` builders. |
| `core/custom.go` | 6,333 | `GetCustomConfig()`: DNS config, default/block/dns outbounds, router rules from panel `Routes` (`dns`/`block`/`block_ip`/`block_port`/`protocol`/`route`/`route_ip`/`default_out`). |
| `core/distro/all/all.go` | 2,824 | Blank imports registering xray features/proxies/transports (the “distro” list). |
| `core/app/dispatcher/dispatcher.go` | 90 | Package stub only (`//go:generate …errorgen`). |
| `core/app/dispatcher/default.go` | 17,621 | **Forked xray dispatcher** `DefaultDispatcher`: per-connection limiter check, rate-limit wrapping, traffic counting, sniffing, routing. |
| `core/app/dispatcher/countreader.go` | 703 | `CounterReader`: counts bytes read into an `atomic.Int64`. |
| `core/app/dispatcher/linkmanager.go` | 1,075 | `LinkManager`/`ManagedWriter`: tracks live links per user so `DelUsers` can `CloseAll()` them. |
| `core/app/dispatcher/sniffer.go` | 3,887 | `Sniffer`: HTTP/TLS/BitTorrent/QUIC/UTP + FakeDNS sniffers, `CompositeResult`. |
| `core/app/dispatcher/fakednssniffer.go` | 3,833 | FakeDNS metadata sniffer + `fakedns+others` composite. |
| `core/app/dispatcher/v2node_dispatcher_config.proto` | 374 | Proto: `message SessionConfig { reserved 1; }`, `message Config { SessionConfig settings = 1; }`, package `v2node.core.app.dispatcher`. |
| `core/app/dispatcher/v2node_dispatcher_config.pb.go` | 7,279 | Generated protobuf for the above (empty config). |

### `limiter/`

| Path | Size | Purpose |
|---|---|---|
| `limiter/limiter.go` | 6,756 | Global `limiter map[string]*Limiter`; `Limiter`/`UserLimitInfo`; `AddLimiter`/`GetLimiter`/`DeleteLimiter`/`UpdateUser`/`UpdateDynamicSpeedLimit`/`CheckLimit`/`GetOnlineDevice`. |
| `limiter/dynamic.go` | 414 | `determineSpeedLimit(limit1, limit2 int)`: minimum non-zero value, 0 if either is 0 and the other is 0 / if one is 0 returns the other. |

### `common/`

| Path | Size | Purpose |
|---|---|---|
| `common/counter/traffic.go` | 1,516 | `TrafficCounter` (`sync.Map` of `TrafficStorage{UpCounter, DownCounter atomic.Int64}`), `GetCounter`/`Rx`/`Tx`/`Reset`/`Delete`/`Len`. |
| `common/counter/xraytraffic.go` | 433 | `XrayTrafficCounter` adapter implementing xray `features/stats.Counter` over `*atomic.Int64`. |
| `common/crypt/aes.go` | 579 | `AesEncrypt`/`AesDecrypt` (single-block AES, base64). **Dead code** — no caller in the tree. |
| `common/crypt/x25519.go` | 181 | `GenX25519Private(data []byte)`: SHA-256 then X25519 clamping. **Dead code** — no caller. |
| `common/exec/exec.go` | 483 | `RunCommandByShell` (bash, fallback sh), `RunCommandStd`. **Dead code** — no caller. |
| `common/file/file.go` | 129 | `IsExist(path)`: `os.Stat` err is nil or not `IsNotExist` (note: any non-`NotExist` error counts as “exists”). |
| `common/format/user.go` | 124 | `UserTag(tag, uuid)`: `fmt.Sprintf("%s|%s", tag, uuid)` — the canonical per-user key everywhere. |
| `common/rate/conn.go` | 1,128 | `Conn` wrapping `net.Conn` with a `ratelimit.Bucket.Wait(len)` on Read/Write. (PacketConn part is commented out.) |
| `common/rate/writer.go` | 1,071 | `DynamicBucket` (atomic `*ratelimit.Bucket`, `NewDynamicBucket`/`Update`), `Writer` (`buf.Writer` that `Wait(mb.Len())` before `WriteMultiBuffer`). |
| `common/systime/time_stub.go` | 155 | `SetSystemTime` → `os.ErrInvalid` (non-windows/linux/darwin). **Dead code.** |
| `common/systime/time_unix.go` | 226 | `SetSystemTime` via `unix.Settimeofday`. **Dead code.** |
| `common/systime/time_windows.go` | 774 | `SetSystemTime` via `kernel32.dll` `SetSystemTime`. **Dead code.** |
| `common/task/task.go` | 1,695 | `Task{Name, Interval, Execute, ReloadCh, Stop}`: timer loop, `ExecuteWithTimeout` (`min(5*Interval, 5m)`), on timeout signals `ReloadCh` or `log.Panic("Reload failed")`. |

### `script/`

| Path | Size | Purpose |
|---|---|---|
| `script/install.sh` | 14,557 | One-click installer: OS/arch detect, deps, download latest (or given) release zip from GitHub, systemd/OpenRC unit, config generation, installs `/usr/bin/v2node` management script. |
| `script/v2node.sh` | 16,957 | Management script (`/usr/bin/v2node`): interactive menu 0–15 + CLI subcommands (start/stop/restart/status/enable/disable/log/update/install/uninstall/version/generate/config/update_shell), `open_ports`, `check_status`. |

### `.github/`

| Path | Size | Purpose |
|---|---|---|
| `.github/workflows/release.yml` | 5,565 | Build+release: triggers on push/PR to `main` touching `**/*.go`/`go.mod`/`go.sum`/itself, `workflow_dispatch`, `release: published`; matrix windows/freebsd/linux/darwin × amd64/386 + arm/arm64/riscv64/mips*/ppc64*/s390x; `GOEXPERIMENT=jsonv2 go build -trimpath -ldflags "-X '.../cmd.version=$version' -s -w -buildid="`; downloads `geoip.dat`/`geosite.dat` from `Loyalsoldier/v2ray-rules-dat/release`; zips per friendly name; md5/sha1/sha256/sha512 `.dgst`; uploads on release. Version = release tag, else commit SHA. |
| `.github/workflows/Publish Docker image.yml` | 3,276 | On `release: published` / `workflow_dispatch` / PR to `master`: buildx linux/amd64+arm64, push by digest to `ghcr.io/<owner>/v2node`, merge manifest. |
| `.github/workflows/codeql-analysis.yml` | 2,524 | CodeQL (standard template; behaviour-irrelevant). |
| `.github/build/friendly-filenames.json` | 1,796 | Map `"<goos>-<goarch>[<goarm>|softfloat]"` → friendly name, e.g. `linux-amd64 → linux-64`, `linux-arm64 → linux-arm64-v8a`, `windows-amd64 → windows-64`, `darwin-arm64 → macos-arm64-v8a`. |
| `.github/ISSUE_TEMPLATE/bug-report.md` | 473 | Bug-report template (behaviour-irrelevant). |

---

## 2. CLI, config file, config fields

### CLI (cobra, root `Use: "v2node"`)

| Command | Flags | Behaviour |
|---|---|---|
| `v2node server` | `-c/--config string` (default `"/etc/v2node/config.json"`), `-w/--watch bool` (default `true`) | The only real command. See startup sequence below. `Args: cobra.NoArgs`. |
| `v2node version` | — | Prints `v2node <version> (A V2board backend based on modified xray-core) ` (note trailing space + newline, `fmt.Printf("%s %s (%s) \n", codename, version, intro)`). Default `version = "TempVersion"`; release builds set it via `-ldflags "-X 'github.com/hello963world/v2node-rust/cmd.version=$version'"`. |
| (no args) | — | Cobra prints usage/help; `cmd.Run()` logs `Execute command failed` with field `err` if `Execute()` errors. |

**`server` startup sequence (`cmd/server.go: serverHandle`):**
1. `showVersion()` (prints version line even on server start).
2. `conf.New()` + `LoadFromPath(config)`; on error logs `Load config file failed` (field `err`) and returns (exit code 0 — it does **not** `os.Exit(1)`).
3. Logrus formatter: `TextFormatter{DisableTimestamp: true, DisableQuote: true, PadLevelText: false}`.
4. Log level from `Log.Level`: `"debug"`→Debug, `"info"`→Info, `"warn"/"warning"`→Warn, `"error"`→Error; anything else leaves the logrus default (Info). No level validation.
5. If `Log.Output != ""`, opens it `O_CREATE|O_WRONLY|O_APPEND, 0644` and `log.SetOutput(f)`; on error logs `Open log file failed, using stdout instead` — **bug:** it still calls `log.SetOutput(f)` with a nil `f` in that branch (the reload path in the same file guards with `else`; the startup path does not).
6. If `PprofPort != 0`, starts `http.ListenAndServe("127.0.0.1:<port>", nil)` in a goroutine (imports `_ "net/http/pprof"`); logs `Starting pprof server on :%d`, failure logs `pprof server failed`.
7. `limiter.Init()` (creates the global `map[string]*Limiter`).
8. `node.New(c.NodeConfigs)` — fetches **every** node's info from its panel synchronously; any failure logs `Get node info failed` and returns.
9. Logs `Got nodes info from server`; `core.New(c)`, `ReloadCh = make(chan struct{}, 1)` (buffered, size 1), `v2core.Start(nodes.NodeInfos)`; on error logs `Start core failed` and returns.
10. `nodes.Start(c.NodeConfigs, v2core)`; logs `Nodes started`.
11. If `watch`, `c.Watch(config, func(){ non-blocking send on reloadCh })`; on error logs `start watch failed` and returns.
12. `runtime.GC()`, then blocks on `signal.Notify(SIGINT, SIGTERM)` vs `reloadCh`:
    - Signal → logs `Received an exit signal, shutting down...` and `os.Exit(0)` (no graceful core/node close — `defer v2core.Close()` never runs).
    - Reload → logs `Received a restart signal, reloading the configuration...`, calls `reload()`; on error `log.Panic("Restart failed")`.

**`reload()` (same file):** preserves the old `ReloadCh`; `nodes.Close()` then `v2core.Close()` (either error aborts, leaving the process in a half-closed state); re-reads config with `conf.New()`; re-applies log level and log file (here it **does** close the old log file if it is an `*os.File` other than stdout/stderr); `node.New()` + `core.New()` + reattach `ReloadCh` + `Start()` + `nodes.Start()`; `runtime.GC()`.

### Config file format

- **Format:** JSON (despite the name, viper reads it; `LoadFromPath` uses `viper.New()`, `SetConfigFile(filePath)`, `ReadInConfig()`, `Unmarshal(p)`). Keys are case-insensitive via viper/mapstructure, but the canonical spelling is as below.
- **Default path:** `/etc/v2node/config.json`. The install scripts generate exactly this shape (see §7).
- **Example (generated by `script/install.sh: generate_v2node_config`, `Log.Level: "warning"`):**

```json
{
    "Log": {"Level": "warning", "Output": "", "Access": "none"},
    "Nodes": [{"ApiHost": "https://example.com/", "NodeID": 1, "ApiKey": "<key>", "Timeout": 15}]
}
```

### Config fields (`conf/conf.go`)

```go
const DefaultNodeRetryCount = 1
const DefaultNodeTimeout = 15   // seconds

type Conf struct {
    LogConfig   LogConfig    `mapstructure:"Log"`
    NodeConfigs []NodeConfig `mapstructure:"Nodes"`
    PprofPort   int          `mapstructure:"PprofPort"`
}
type LogConfig struct {
    Level  string `mapstructure:"Level"`   // default "info" (from New()); "debug"|"info"|"warn"|"warning"|"error"
    Output string `mapstructure:"Output"`  // default ""; file path for logrus output (append, 0644); "" = stdout
    Access string `mapstructure:"Access"`  // default "none"; passed verbatim as xray core LogConfig.AccessLog
}
type NodeConfig struct {
    APIHost    string `mapstructure:"ApiHost"`
    NodeID     int    `mapstructure:"NodeID"`
    Key        string `mapstructure:"ApiKey"`
    Timeout    int    `mapstructure:"Timeout"`    // seconds; <=0 => DefaultNodeTimeout (15)
    RetryCount *int   `mapstructure:"RetryCount"` // nil => DefaultNodeRetryCount (1); pointer so "absent" is distinguishable from 0
}
```

Notes:
- `New()` only pre-fills `LogConfig{Level:"info", Output:"", Access:"none"}`; `PprofPort` defaults to 0 (disabled), `Nodes` to nil.
- `LoadFromPath` after unmarshal: any `NodeConfig` with `RetryCount == nil` gets `intPtr(1)`. `Timeout` is **not** defaulted here — the defaulting to 15 happens in the panel client (`panel.New`: `if c.Timeout > 0 { SetTimeout(Timeout s) } else { SetTimeout(15s) }`).
- `Timeout`/`RetryCount` semantics are per-panel-client (resty), not per-request.
- Multiple nodes are supported (`Nodes` is a list); each gets its own panel client, controller, limiter, and xray inbound tag. There is **one** shared xray `core.Instance` for all nodes.
- **Config watch (`conf/watch.go`):** fsnotify on the file itself; `Chmod` events ignored; events within 10 s of the previous one ignored; otherwise after a 5 s sleep it does `*p = *New()` then `p.LoadFromPath(filePath)` (logging `reload config error` via std `log` on failure, but still calling `reload()`), then invokes the callback and logs `reload config success` / `config file changed, reloading...`. Errors go to the std logger, not logrus. Note the watch callback in `cmd/server.go` only signals `reloadCh`; the actual reload is done by the main loop's `reload()` which re-reads the file **again** — so a file change is effectively loaded twice (once by the watcher goroutine, once by `reload()`), and the watcher's in-place `*p = *New()` mutates the old `Conf` while the server may still be using it.


---

## 3. V2Board API surface

All panel traffic goes through `api/v2board/panel.go: Client` (resty v2) — there is no other HTTP client to the panel.

### Base URL / auth construction (`panel.New(c *conf.NodeConfig)`)

```go
client := resty.New()
retryCount := conf.DefaultNodeRetryCount            // 1, unless c.RetryCount != nil
client.SetRetryCount(retryCount)
client.SetHeader("User-Agent", fmt.Sprintf("v2node go-resty/%s (https://github.com/go-resty/resty)", resty.Version))
if c.Timeout > 0 { client.SetTimeout(time.Duration(c.Timeout) * time.Second) } else { client.SetTimeout(15 * time.Second) }
client.OnError(func(req, err) { var v *resty.ResponseError; if errors.As(err, &v) { logrus.Error(v.Err) } })
client.SetBaseURL(c.APIHost)                        // ApiHost verbatim, e.g. "https://example.com/"
client.SetQueryParams(map[string]string{
    "node_type": "v2node",
    "node_id":   strconv.Itoa(c.NodeID),
    "token":     c.Key,                             // ApiKey
})
```

- **Auth is query-string only:** every request carries `?node_type=v2node&node_id=<NodeID>&token=<ApiKey>`. No header auth, no TLS-client-cert, no signing.
- Retries: resty default retry behaviour with `SetRetryCount` (1 by default); note resty only retries on transport errors / 5xx by default, not on 4xx.
- `Client` also keeps `nodeEtag`, `userEtag`, `responseBodyHash` (SHA-256 hex of last node-config body), `UserList *UserListBody`, `AliveMap *AliveMap` — the ETag/hash state is per-`Client` (per node).

### Endpoints (all relative to `ApiHost`)

| Method | Path | Caller | Purpose |
|---|---|---|---|
| `GET` | `/api/v2/server/config` | `Client.GetNodeInfo(ctx)` | Node config (protocol, ports, TLS, routes, intervals). Sends `If-None-Match: <nodeEtag>`, `ForceContentType("application/json")`. |
| `GET` | `/api/v1/server/UniProxy/user` | `Client.GetUserList(ctx)` | User list. Sends `If-None-Match: <userEtag>`, `X-Response-Format: msgpack`, `SetDoNotParseResponse(true)`. |
| `GET` | `/api/v1/server/UniProxy/alivelist` | `Client.GetUserAlive(ctx)` | Per-user alive-IP counts. `ForceContentType("application/json")`. |
| `POST` | `/api/v1/server/UniProxy/push` | `Client.ReportUserTraffic(ctx, []UserTraffic)` | Traffic report. JSON body. |
| `POST` | `/api/v1/server/UniProxy/alive` | `Client.ReportNodeOnlineUsers(ctx, *map[int][]string)` | Online devices. JSON body. |

### `GET /api/v2/server/config` — request/response

- **304 handling:** returns `(nil, nil)` — caller treats nil as “no change”.
- **Body-hash dedup (in addition to ETag):** `sha256(body)` hex; if equal to `c.responseBodyHash`, returns `(nil, nil)` even on a 200. On a real change it stores the new hash and the response `ETag` header.
- **Response JSON → `CommonNode`** (unmarshalled directly from the response body; the body is the node object itself, not wrapped in a `data` envelope):

```go
type CommonNode struct {
    Protocol   string      `json:"protocol"`    // "vmess"|"vless"|"trojan"|"shadowsocks"|"hysteria2"|"tuic"|"anytls"
    ListenIP   string      `json:"listen_ip"`
    ServerPort int         `json:"server_port"`
    Routes     []Route     `json:"routes"`
    BaseConfig *BaseConfig `json:"base_config"`
    Tls                  int         `json:"tls"`            // 0=None, 1=Tls, 2=Reality (consts None=0, Tls=1, Reality=2)
    TlsSettings          TlsSettings `json:"tls_settings"`
    CertInfo             *CertInfo   // derived, NOT from JSON
    Network              string          `json:"network"`     // "tcp"|"ws"|"grpc"|"httpupgrade"|"splithttp"|"xhttp"|"hysteria"|"tuic"
    NetworkSettings      json.RawMessage `json:"network_settings"`
    TrustedXForwardedFor []string        `json:"trusted_x_forwarded_for"`
    Encryption           string          `json:"encryption"`  // VLESS: "" or "mlkem768x25519plus"
    EncryptionSettings   EncSettings     `json:"encryption_settings"`
    ServerName           string          `json:"server_name"`
    Flow                 string          `json:"flow"`        // VLESS flow, e.g. "xtls-rprx-vision"
    Cipher    string `json:"cipher"`        // shadowsocks
    ServerKey string `json:"server_key"`    // shadowsocks
    CongestionControl string `json:"congestion_control"` // tuic
    ZeroRTTHandshake  bool   `json:"zero_rtt_handshake"`  // tuic
    PaddingScheme []string `json:"padding_scheme,omitempty"` // anytls
    UpMbps                  int    `json:"up_mbps"`        // hysteria2
    DownMbps                int    `json:"down_mbps"`      // hysteria2
    Obfs                    string `json:"obfs"`           // hysteria2
    ObfsPassword            string `json:"obfs_password"`   // hysteria2
    Ignore_Client_Bandwidth bool   `json:"ignore_client_bandwidth"` // hysteria2
}
type Route struct {
    Id          int      `json:"id"`
    Match       []string `json:"match"`
    Action      string   `json:"action"`       // "dns"|"block"|"block_ip"|"block_port"|"protocol"|"route"|"route_ip"|"default_out"
    ActionValue *string  `json:"action_value"` // DNS server addr, or a JSON-encoded xray OutboundDetourConfig
}
type BaseConfig struct {
    PushInterval           any `json:"push_interval"`            // int|string|float64 seconds — see intervalToTime
    PullInterval           any `json:"pull_interval"`
    DeviceOnlineMinTraffic int `json:"device_online_min_traffic"`
    NodeReportMinTraffic   int `json:"node_report_min_traffic"`
}
type TlsSettings struct {
    ServerName       string   `json:"server_name"`
    ServerNames      []string `json:"server_names"`
    Dest             string   `json:"dest"`
    ServerPort       string   `json:"server_port"`
    ShortId          string   `json:"short_id"`
    ShortIds         []string `json:"short_ids"`
    PrivateKey       string   `json:"private_key"`
    Mldsa65Seed      string   `json:"mldsa65Seed"`
    Xver             uint64   `json:"xver,string"`   // JSON string-encoded number
    CertMode         string   `json:"cert_mode"`     // "none"|"file"|"dns"|"http"|"self"|"remote"
    CertFile         string   `json:"cert_file"`
    KeyFile          string   `json:"key_file"`
    TlsCert          string   `json:"tls_cert"`
    TlsKey           string   `json:"tls_key"`
    Provider         string   `json:"provider"`      // lego DNS provider name
    DNSEnv           string   `json:"dns_env"`       // comma-separated "K=V,K=V"
    RejectUnknownSni string   `json:"reject_unknown_sni"` // "1" => true
}
type EncSettings struct {
    Mode          string `json:"mode"`
    Ticket        string `json:"ticket"`
    ServerPadding string `json:"server_padding"`
    PrivateKey    string `json:"private_key"`
}
```

- **Derived `CertInfo`** (built in `GetNodeInfo`, not from JSON):

```go
type CertInfo struct {
    CertMode string; CertFile string; KeyFile string; TlsCert string; TlsKey string
    Email string; CertDomain string; DNSEnv map[string]string; Provider string
    RejectUnknownSni bool
}
// CertFile/KeyFile default (when empty in JSON): /etc/v2node/<protocol><nodeID>.cer / .key
//   e.g. /etc/v2node/vless1.cer  (filepath.Join("/etc/v2node/", protocol+strconv.Itoa(NodeId)+".cer"))
// Email is hardcoded: "node@v2board.com"
// CertDomain = TlsSettings.PrimaryServerName()  (first of ServerNames, else ServerName, else "")
// DNSEnv parsed from TlsSettings.DNSEnv by splitting on "," then SplitN("=",2)
// Provider = TlsSettings.Provider; RejectUnknownSni = (TlsSettings.RejectUnknownSni == "1")
// CertMode "remote": TlsCert/TlsKey copied from TlsSettings.
```

- **Protocol validation:** `switch cm.Protocol { case "vmess","trojan","hysteria2","tuic","anytls","vless": Type=protocol, Security=cm.Tls; case "shadowsocks": Type=protocol, Security=0; default: error "unsupport protocol: %s" }` — note Shadowsocks ignores the `tls` field (forced 0) and there is **no** `hysteria` (v1) support.
- **Tag:** `node.Tag = fmt.Sprintf("[%s]-%s:%d", APIHost, node.Type, node.Id)` — e.g. `[https://example.com/]-vless:1`. This tag is the xray inbound tag, the limiter key, and the prefix of every user key (`UserTag`).
- **Intervals:** `node.PushInterval = intervalToTime(cm.BaseConfig.PushInterval)`, `node.PullInterval = intervalToTime(cm.BaseConfig.PullInterval)`. `intervalToTime(any)`: `int`→seconds, `string`→`strconv.Atoi` seconds (error ignored → 0), `float64`→seconds, **default → `reflect.ValueOf(i).Int()` seconds** (panics on nil / non-int kinds — if `base_config` is absent, `cm.BaseConfig` is nil and this dereferences nil; if the value is nil-typed, `reflect.TypeOf(i)` is nil and `.Kind()` panics. The panel is therefore required to always send both intervals as numbers/strings).
- Helpers: `EffectiveServerNames()` (prefers `ServerNames`, else `[ServerName]`), `EffectiveShortIds()` (same pattern), `PrimaryServerName()` (first effective name or `""`).

### `GET /api/v1/server/UniProxy/user` — response

- **304:** returns `(nil, nil)` — “no change”.
- **Content negotiation:** sends `X-Response-Format: msgpack`. If response `Content-Type` contains `application/x-msgpack`, decodes with `msgpack/v5` into `UserListBody`; otherwise falls back to a streaming JSON decoder (`encoding/json/v2` + `jsontext`) that scans tokens until the `"users"` key, then decodes each array element into `UserInfo`. Any decode error → `decode user list error: %w`.
- **Shape:**

```go
type UserInfo struct {
    Id          int    `json:"id" msgpack:"id"`
    Uuid        string `json:"uuid" msgpack:"uuid"`
    SpeedLimit  int    `json:"speed_limit" msgpack:"speed_limit"`   // Mbps, 0 = unlimited
    DeviceLimit int    `json:"device_limit" msgpack:"device_limit"` // max devices/IPs, 0 = unlimited
}
type UserListBody struct { Users []UserInfo `json:"users" msgpack:"users"` }
```

- `userEtag` is updated from the response `ETag` header on every successful (non-304) fetch.

### `GET /api/v1/server/UniProxy/alivelist` — response

```go
type AliveMap struct { Alive map[int]int `json:"alive"` }  // uid -> alive_ip count
```
- **Very forgiving:** on request error (except context cancel/deadline, which is returned), on nil response, on status ≥ 399, or on unmarshal error (prints `unmarshal user alive list error: %s` to stdout via `fmt.Printf`), it returns an **empty map**, not an error. Callers treat a nil/empty map as “no alive data”.

### `POST /api/v1/server/UniProxy/push` — traffic report

```go
type UserTraffic struct { UID int; Upload int64; Download int64 }  // no json tags — never marshalled directly
// Body actually sent: map[int][]int64  { UID: [Upload, Download] }   e.g. {"123":[456,7890]}
```
- `ReportUserTraffic(ctx, []UserTraffic)` builds that map and POSTs it as JSON (`SetBody(data)`, `ForceContentType("application/json")`). Transport error is returned; HTTP error status is **not** checked (resty error only on transport failure).

### `POST /api/v1/server/UniProxy/alive` — online users

```go
// Body: *map[int][]string  { UID: ["ip1","ip2",...] }   e.g. {"123":["1.2.3.4","5.6.7.8"]}
// type OnlineUser struct { UID int; IP string }  (internal; converted to the map by node/user.go)
```
- Same POST/JSON pattern; transport error returned, status unchecked.

### Sync intervals / periodic tasks (`node/task.go`, `node/controller.go`, `common/task/task.go`)

All tasks are `task.Task{Name, Interval, Execute func(context.Context) error, ReloadCh}`. `Task.Start(first bool)`: if `first`, executes immediately, then ticks every `Interval`; each execution gets a context timeout of `min(5*Interval, 5*time.Minute)` (`ExecuteWithTimeout`); if an execution **times out**, it sends on `ReloadCh` (non-blocking) or `log.Panic("Reload failed")` if `ReloadCh` is nil; if an execution returns a context-cancel/deadline error it is swallowed (`return nil` in `ExecuteWithTimeout` — actually it returns nil, so the task loop continues; other errors are logged `Task %s execution error` and the task goroutine **exits permanently** — `return` inside the loop).

| Task | Name | Interval | First run | What it does |
|---|---|---|---|---|
| Node-info monitor | `nodeInfoMonitor` | `node.PullInterval` (from panel `base_config.pull_interval`) | delayed (`Start(false)`) | `nodeInfoMonitor()` (§3.1) |
| Traffic report | `reportUserTrafficTask` | `node.PushInterval` (from panel `base_config.push_interval`) | delayed (`Start(false)`) | `reportUserTrafficTask()` (§3.2) |
| Cert renewal | `renewCertTask` | `24h` (`time.Hour * 24`) | **immediate** (`Start(true)`) | `renewCertTask()` — only if `Security == Tls` and `CertMode` is **not** one of `"none", "", "file", "self", "remote"` (i.e. only `dns`/`http` modes; any other unknown mode also gets a renewal task) |

#### 3.1 `nodeInfoMonitor` (per `PullInterval`)

1. `GetNodeInfo(ctx)`; transport/context errors other than cancel/deadline are logged (`Get node info failed`, fields `tag`, `err`) and swallowed (return nil).
2. If `newN != nil` (node config changed — new ETag/hash): logs `Got new node info, reload` (at **Error** level) and sends on `server.ReloadCh` (non-blocking; if `ReloadCh` is nil → `log.Panic("Reload failed")`). **It does not wait for the reload; the whole process reloads (see §2).**
3. If unchanged, logs `Node info no change` (Debug).
4. `GetUserList(ctx)`; on error logs `Get user list failed` and returns nil (swallowed). If the returned list is `nil` (304 → no change) **and** the alive fetch also succeeds, `len(newU)==0` → logs `User list no change` and returns — note: an actually-empty user list is indistinguishable from “no change”.
5. `GetUserAlive(ctx)`; on error logs `Get alive list failed`, returns nil. On success, `c.limiter.AliveList = newA` (replaces the map).
6. `compareUserList(old, new)`: keyed by `Uuid`; `added` = UUID not in old; `deleted` = UUID in old but not new; `modified` = UUID in both but `SpeedLimit` or `DeviceLimit` differs (UUID change = delete+add; `Id` change alone is **not** detected as modified — but `AddUsers` re-records `uidMap[UserTag]=Id` for added users only, so an Id change for an existing UUID is silently ignored unless the user is deleted/re-added).
7. Applies: `DelUsers(deleted)`, `AddUsers(added)` (modified users are **not** re-added to xray — only the limiter is updated for them), then `limiter.UpdateUser(tag, added, deleted, modified)` if any of the three is non-empty; `c.userList = newU`; logs `"%d user deleted, %d user added, %d user modified"`.

#### 3.2 `reportUserTrafficTask` (per `PushInterval`)

1. `reportmin`/`devicemin` from `info.Common.BaseConfig` (`NodeReportMinTraffic` / `DeviceOnlineMinTraffic`; 0 if `BaseConfig == nil`).
2. `server.GetUserTrafficSlice(tag, reportmin)` — see §5.4 for the `> reportmin*1000` bytes threshold and counter reset. If non-empty, `ReportUserTraffic(ctx, ...)`; on error logs `Report user traffic failed` (Info level) and returns the error only if it is context cancel/deadline, otherwise swallows it. On success logs `Report %d users traffic`.
3. `limiter.GetOnlineDevice()` — **drains** `UserOnlineIP` (see §6). On error logs `Get online device failed`; if non-empty, filters out any `OnlineUser` whose UID had total traffic `< devicemin*1000` in **this** reporting window (`nocountUID` built from the just-fetched `userTraffic` slice — a user with no traffic entry at all is *not* filtered, only users present in the slice with low total are), groups remaining IPs by UID into `map[int][]string`, and `ReportNodeOnlineUsers(ctx, &data)` if non-empty. Logs `Total %d online users, %d Reported`.

---

## 4. Data model

### Node (`api/v2board/node.go`)

```go
type NodeInfo struct {
    Id int; Type string; Security int   // 0=None, 1=Tls, 2=Reality
    PushInterval time.Duration; PullInterval time.Duration
    Tag string; Common *CommonNode
}
// Tag = fmt.Sprintf("[%s]-%s:%d", APIHost, Type, Id)
```
`node.Node{ controllers []*Controller; NodeInfos []*panel.NodeInfo }` — one `Controller` per configured node; `New()` fails the whole process if **any** node's first `GetNodeInfo` fails.

### User

- Panel `UserInfo{Id int, Uuid string, SpeedLimit int, DeviceLimit int}` (§3). `SpeedLimit` is in **Mbps** (0 = unlimited); `DeviceLimit` is a count of concurrent IPs (0 = unlimited).
- In-core identity: `format.UserTag(tag, uuid) = "<tag>|<uuid>"`, used as the xray `protocol.User.Email`, the limiter map key, the traffic-counter key, and the `LinkManager` key. `V2Core.users.uidMap: map[string]int` maps that tag to the panel `Id` (UID), guarded by `sync.RWMutex`.
- Xray users are always `Level: 0`.

### Traffic

- `counter.TrafficCounter{Counters sync.Map}` → `TrafficStorage{UpCounter, DownCounter atomic.Int64}` (bytes). `Rx(uuid, n)` adds to **Down**, `Tx(uuid, n)` adds to **Up** — note the naming is from the proxy's perspective in the dispatcher: see §5.4 for which direction each counter actually records.
- Counters are **reset to 0 after a successful report window** only for users whose `up+down > mintraffic*1000` (see `GetUserTrafficSlice`); users below the threshold keep accumulating (their counters are *not* reset, so they will eventually cross the threshold and be reported with the cumulative total).
- `XrayTrafficCounter{V *atomic.Int64}` adapts a counter to xray's `features/stats.Counter` (`Value`/`Set`/`Add`).

### Speed limits

- Node-level limit: `Limiter.SpeedLimit int` — **never set anywhere in the tree** (always 0; `AddLimiter` does not take a node limit). Effective node limit is therefore always “unlimited” unless a future panel field populates it. Per-user limit comes from `UserInfo.SpeedLimit` (Mbps) or a dynamic override (§6).
- Conversion: `limitBytesPerSec = int64(determineSpeedLimit(nodeLimit, userLimit)) * 1000000 / 8`. `determineSpeedLimit(a, b)`: min of the non-zero values; 0 if both are 0 (i.e. 0 = unlimited, and a single non-zero value wins).

### Certificates / ACME (lego) — `node/cert.go`, `node/lego.go`

`Controller.Start` calls `requestCert()` **before** `AddNode`, but only if `node.Security == panel.Tls` (Reality nodes never request certs; `Security == None` neither).

`requestCert()` by `CertInfo.CertMode`:
| `CertMode` | Behaviour |
|---|---|
| `"none"`, `""` | No-op. (TLS is still configured in the inbound with whatever `CertFile`/`KeyFile` are set — see §5.2; with mode `none` the TLS block is skipped there.) |
| `"file"` | Error `cert file path or key file path not exist` if either path is empty; otherwise assumes files exist (no existence check, no generation). |
| `"dns"`, `"http"` | Error if either path empty; if **both** files already exist → return nil (no-op); else `NewLego(cert)` + `CreateCert()`. |
| `"self"` | Error if either path empty; if both exist → nil; else `generateSelfSslCertificate(CertDomain, CertFile, KeyFile)`. |
| `"remote"` | Error if either path empty; if both exist → nil; else error `tls cert or tls key not exist` if `TlsCert`/`TlsKey` empty; else writes `TlsCert` to `CertFile` (0644) and `TlsKey` to `KeyFile` (**0600**). |
| anything else | Error `unsupported certmode: %s` — **fatal at startup** (`Controller.Start` returns the error). |

`generateSelfSslCertificate(domain, certPath, keyPath)`: RSA 2048 (`rsa.GenerateKey(rand, 2048)`), serial = `time.Now().Unix()`, `Subject.CommonName = domain`, `DNSNames = [domain]`, `BasicConstraintsValid: true`, `KeyUsage: DigitalSignature|KeyEncipherment`, `ExtKeyUsage: [ServerAuth]`, `NotBefore: now`, `NotAfter: now.AddDate(30, 0, 0)` (**30 years**). PEM `CERTIFICATE` to cert path (0644), PEM block labelled **`"EC PRIVATE KEY"`** containing `x509.MarshalPKCS1PrivateKey` (i.e. an RSA key mislabelled as EC — a quirk the rewrite must decide whether to preserve or fix; xray/TLS parsing tolerates the label, it reads the DER). Note: errors from `rsa.GenerateKey` are ignored (`key, _ :=`).

`Lego` (`node/lego.go`, `go-acme/lego/v4 v4.35.2`):
- `NewLego(config *CertInfo)`: ACME user file at `<dir(CertFile)>/user/user-<email>.json` (email is always `node@v2board.com`); `NewLegoUser` loads it if present, else registers a new user (ECDSA P256 key, `TermsOfServiceAgreed: true`) and saves it as JSON `{Email, Registration, Key}` where `Key` is the PEM `EC PRIVATE KEY` (cleared in memory after save: `u.KeyEncoded = ""`). `lego.NewConfig(user)`, `Certificate.KeyType = certcrypto.RSA2048` (the **issued cert key** is RSA-2048; the **account key** is ECDSA P256). `SetProvider()` then runs.
- `SetProvider()`: `"http"` → `http01.NewProviderServer("", "80")` (listens on port 80, all interfaces); `"dns"` → sets each `DNSEnv` entry into the process environment (`os.Setenv(k, v)`) then `dns.NewDNSChallengeProviderByName(Provider)` (lego's provider registry — provider name comes verbatim from the panel); other modes → no provider.
- `CreateCert()`: `Obtain({Domains: [CertDomain], Bundle: true})`, then `writeCert`.
- `RenewCert()`: reads `CertFile`; `CheckCert` → renew only if the cert expires within **30 days** (`int(time.Until(NotAfter).Hours()/24) <= 30`); `Renew({Domain, Certificate: file}, true, false, "")`, then `writeCert`. Errors in `renewCertTask` are logged (`new lego error` / `renew cert error`, Info) and swallowed (returns nil) — renewal failure never reloads or stops the node.
- `writeCert()`: `checkPath` (`MkdirAll(dir, 0755)` if missing), writes cert to `parseParams(CertFile)` and key to `parseParams(KeyFile)`, both **0644**, where `parseParams` substitutes `{domain}` → `CertDomain` and `{email}` → `Email` in the paths.
- `CheckCert(file []byte) (bool, error)`: `certcrypto.ParsePEMCertificate`; `(notAfterDays > 30) → (false, nil)` (no renewal needed); else `(true, nil)`.
- **Important lifecycle gap:** after a cert is created/renewed, nothing reloads the xray inbound — the new cert is only picked up on the next full process reload (config change / node-info change / restart). The 24 h renewal task does not signal `ReloadCh`.


---

## 5. Core / proxy — how xray-core is embedded and used

### 5.1 Embedding model

- **Library, not a subprocess, not a config file.** `github.com/xtls/xray-core v1.261031.0` is a Go module dependency. There is no `xray` binary, no JSON config written to disk, and no `geoip.dat`/`geosite.dat` handling in code (those files are only shipped in the release zip by `release.yml` and copied to `/etc/v2node/` by `install.sh`; the core never references them — routing is by panel `Routes` only).
- `core/distro/all/all.go` is a copy of xray's own `main/distro/all` import list (blank imports), with the commander/observatory/wireguard imports commented out. Registered: dispatcher (the **custom** one — see §5.4 — via `core/app/dispatcher`, which registers itself over xray's), `proxyman/inbound|outbound`, `dns`, `dns/fakedns`, `log`, `metrics`, `policy`, `reverse`, `router`, `stats`, `taggedimpl`; proxies `anytls, blackhole, dns, dokodemo, freedom, http, hysteria, loopback, shadowsocks, shadowsocks_2022, socks, trojan, tuic, vless/inbound|outbound, vmess/inbound|outbound`; transports `grpc, kcp, reality, splithttp, tcp, tls, tuic, udp, websocket`; headers `http, noop`. **Not** registered: `wireguard`, commander/stats-command services, observatory.
- `core/core.go: getCore()` builds the instance **programmatically**:

```go
coreLogConfig := &coreConf.LogConfig{ LogLevel: c.LogConfig.Level, AccessLog: c.LogConfig.Access, ErrorLog: c.LogConfig.Output }
levelPolicyConfig := &coreConf.Policy{
    StatsUserUplink: true, StatsUserDownlink: true,
    Handshake: proto.Uint32(4), ConnectionIdle: proto.Uint32(120),
    UplinkOnly: proto.Uint32(2), DownlinkOnly: proto.Uint32(4),
    BufferSize: proto.Int32(128),
}
corePolicyConfig := &coreConf.PolicyConfig{}; corePolicyConfig.Levels = map[uint32]*coreConf.Policy{0: levelPolicyConfig}
config := &core.Config{ App: []*serial.TypedMessage{
    serial.ToTypedMessage(coreLogConfig.Build()),
    serial.ToTypedMessage(&dispatcher.Config{}),          // the CUSTOM dispatcher (empty Config)
    serial.ToTypedMessage(&stats.Config{}),
    serial.ToTypedMessage(&proxyman.InboundConfig{}),
    serial.ToTypedMessage(&proxyman.OutboundConfig{}),
    serial.ToTypedMessage(policyConfig),
    serial.ToTypedMessage(dnsConfig),
    serial.ToTypedMessage(routeConfig),
}, Inbound: nil /* inBoundConfig, empty at boot */, Outbound: outBoundConfig }
server, err := core.New(config)   // panics (log.Panic) on error: "failed to create instance"
log.Info("Xray Core Version: ", core.Version())
```

  - Inbounds start **empty** (`Inbound: inBoundConfig` where the slice is nil); each node is added afterwards via `AddNode` → `buildInbound` → `core.CreateObject(v.Server, config)` → `ihm.AddHandler(ctx, handler)` (10 s timeout). Removal is `ihm.RemoveHandler(ctx, tag)` (10 s timeout).
  - `V2Core.Start` grabs features: `inbound.Manager`, `outbound.Manager`, and `routing.Dispatcher` cast to `*dispatcher.DefaultDispatcher` (the custom one). `Close()` nils the fields and calls `Server.Close()`.
  - DNS/router/outbounds come from `GetCustomConfig(infos)` (§5.3); a failure there `log.Panic("failed to build custom config")`.

### 5.2 Inbounds — `core/inbound.go: buildInbound(nodeInfo, tag)`

Common to **all** protocols (applied after the per-protocol builder):
- `in.PortList = {From: ServerPort, To: ServerPort}` (single port); `in.ListenOn = net.ParseAddress(ListenIP)`.
- Sniffing **always on**: `SniffingConfig{Enabled: true, DestOverride: ["http","tls","quic"]}`.
- `in.Tag = tag` (the `[...]-[type]:[id]` tag).
- `NetworkSettings` (`json.RawMessage`): if it unmarshals to `{AcceptProxyProtocol bool}` and that is true, a `StreamConfig` is created/patched with `SocketSettings.AcceptProxyProtocol = true` (creating the `StreamConfig` with `Network = TransportProtocol(Common.Network)` if it was nil, else overwriting `SocketSettings` wholesale — note the `else` branch sets `SocketSettings` even when `AcceptProxyProtocol` is false, which can clobber a builder-set `SocketSettings`).
- `TrustedXForwardedFor` (non-empty): requires `StreamSetting != nil` else error `stream settings must be configured to set trusted X-Forwarded-For headers`; sets `StreamSetting.SocketSettings.TrustedXForwardedFor`.
- Security (`nodeInfo.Security`, from `CommonNode.Tls`):
  - `Tls (1)`: if `CertInfo == nil` → error `the CertInfo is not vail` [sic]. If `CertMode` is `"none"` or `""` → **no TLS settings at all** (plain inbound despite `Security==Tls`). Otherwise `StreamSetting.Security = "tls"`, `TLSSettings = {Certs: [{CertFile, KeyFile, OcspStapling: 3600}], RejectUnknownSNI: CertInfo.RejectUnknownSni}`; for `hysteria2`/`tuic` additionally `ALPN = ["h3"]`.
  - `Reality (2)`: `StreamSetting.Security = "reality"`, `REALITYSettings = {Dest: json.Marshal("<dest>:<server_port>"), Xver, Show: false, ServerNames: EffectiveServerNames(), PrivateKey: TlsSettings.PrivateKey, MinClientVer: "0.0.1", ShortIds: EffectiveShortIds(), Mldsa65Seed}`. `Dest` defaults to `PrimaryServerName()` when `TlsSettings.Dest` is empty. Note `Dest` is a **JSON-encoded string** (`"\"host:443\""`), as xray's `REALITYConfig.Dest` expects.
  - `None (0)` / anything else: no security settings.

Per-protocol builders (all return `(*core.InboundHandlerConfig, error)` via `in.Build()`; unknown type → `unsupported node type: %s`):

| Protocol (`NodeInfo.Type`) | xray inbound `Protocol` | Settings | Transports (`Network` → xray `StreamConfig` fields) |
|---|---|---|---|
| `vless` | `"vless"` | `VLessInboundConfig{Decryption}` — `Decryption = "none"` unless `Encryption == "mlkem768x25519plus"`, then `"mlkem768x25519plus.<Mode>.<Ticket>[.<ServerPadding>].<PrivateKey>"` (from `EncryptionSettings{Mode, Ticket, ServerPadding, PrivateKey}`); any other `Encryption` value → error `vless decryption method %s is not support`. | `tcp`→`TCPSettings`, `ws`→`WSSettings`, `grpc`→`GRPCSettings`, `httpupgrade`→`HTTPUPGRADESettings`, `splithttp`/`xhttp`→`SplitHTTPSettings`, all by `json.Unmarshal(NetworkSettings, &...)`; anything else → error `the network type is not vail` [sic]. If `NetworkSettings` is empty, returns early with **no** `StreamSetting` (so a bare VLESS inbound). |
| `vmess` | `"vmess"` | `VMessInboundConfig{}` (empty). | Same transport table as VLESS. |
| `trojan` | `"trojan"` | `TrojanServerConfig{}` (empty). | `Network` defaults to `"tcp"` when empty; `tcp`/`ws`/`grpc` only — `httpupgrade`/`splithttp` are **not** supported here (→ `the network type is not vail`). |
| `shadowsocks` | `"shadowsocks"` | `ShadowsocksServerConfig{Cipher, Password?, Users: [default user], NetworkList: ["tcp","udp"]}` — see quirks below. | Only via `NetworkSettings` parsed as `ShadowsocksHTTPNetworkSettings{AcceptProxyProtocol bool, Path string, Host string}`: if `Path` or `Host` set → `NetworkList` restricted to `["tcp"]` and a TCP `StreamConfig` with `TCPSettings.AcceptProxyProtocol` + an HTTP header `{"type":"http","request":{"path":[path or "/"],"headers":{"Host":[host]}}}` (marshalled into `TCPSettings.HeaderConfig`). |
| `hysteria2` | `"hysteria"` (xray protocol name) | `HysteriaServerConfig{Version: 2}`; `StreamConfig{Network: "hysteria", FinalMask, HysteriaSettings: &HysteriaConfig{Version: 2}}`. | Transport fixed `"hysteria"` (no `Network` field consulted). Bandwidth: `conf.Bandwidth(strconv.Itoa(UpMbps)+"mbps")` / same for down; if `!Ignore_Client_Bandwidth && (UpMbps>0 \|\| DownMbps>0)` → `FinalMask.QuicParams = {Congestion: "force-brutal", BrutalUp, BrutalDown}`. If `Obfs != "" && ObfsPassword != ""` → `FinalMask.Udp = [{Type: Obfs, Settings: {"password": ObfsPassword}}]` (note: password interpolated into JSON with `fmt.Sprintf` — no escaping). |
| `tuic` | `"tuic"` | `TuicServerConfig{CongestionControl, ZeroRttHandshake}`; transport fixed `"tuic"`. | — |
| `anytls` | `"anytls"` | `AnyTLSServerConfig{PaddingScheme}`; transport = `TransportProtocol(v.Network)` (may be empty). | Same transport table as VLESS (tcp/ws/grpc/httpupgrade/splithttp/xhttp). |

**Shadowsocks quirks (preserve or consciously fix):**
- A random password is generated per inbound build: 32 random bytes hex-encoded, except 16 bytes for cipher `2022-blake3-aes-128-gcm`. `defaultSSuser = {Cipher: cipher, Password: randomPasswd}`.
- If `ServerKey != ""`: `settings.Password = ServerKey`, `randomPasswd` is **reassigned** to `base64.StdEncoding.EncodeToString(p)` (the same random bytes, now base64), and `cipher = ""` — so the default user ends up `{Cipher: "", Password: <base64 random>}` while `settings.Password` holds the panel `ServerKey`. (The `settings.Password` field is the legacy single-password field; the per-user password is what clients actually use in multi-user mode.)
- `NetworkList` defaults to `["tcp","udp"]`.

### 5.3 Outbounds, DNS, routing — `core/custom.go: GetCustomConfig(infos)`, `core/outbound.go`

Outbounds (built once at core creation, from `GetCustomConfig`):
- `Default`: `freedom`, tag `"Default"`, `StreamSetting.SocketSettings.DomainStrategy = "UseIPv4v6"`.
- `block`: `blackhole`, tag `"block"`.
- `dns_out`: `dns`, tag `"dns_out"`.
- Plus one custom outbound per distinct `Route.ActionValue` tag for `route`/`route_ip`/`default_out` actions (see below).

DNS (`coreConf.DNSConfig`):
- First server is always `localhost` (no domains, i.e. the default/fallback resolver).
- `QueryStrategy`: `"UseIPv4v6"` if the host has a public IPv6 address (`hasPublicIPv6()`: an interface address that is IPv6, not loopback, not link-local, not private/ULA), else `"UseIPv4"`.

Router (`coreConf.RouterConfig`, `DomainStrategy: "AsIs"`):
- Always first rule (JSON): `{"port": "53", "network": "udp", "outboundTag": "dns_out"}`.
- Then, per node, per `CommonNode.Routes` entry (only if `len(Routes) > 0`):
  - `"dns"`: append a `NameServerConfig{Address: *ActionValue, Domains: Match (if any), SkipFallback: true (only when Match non-empty)}` to the DNS config. `ActionValue == nil` → skipped.
  - `"block"`: rule `{inboundTag: info.Tag, domain: Match, outboundTag: "block"}`.
  - `"block_ip"`: rule `{inboundTag, ip: Match, outboundTag: "block"}`.
  - `"block_port"`: rule `{inboundTag, port: strings.Join(Match, ","), outboundTag: "block"}`.
  - `"protocol"`: rule `{inboundTag, protocol: Match, outboundTag: "block"}`.
  - `"route"`: `ActionValue` JSON-unmarshalled into an `OutboundDetourConfig`; rule `{inboundTag, domain: Match, outboundTag: outbound.Tag}`; the outbound is appended (via `outbound.Build()`) unless an outbound with that tag already exists (`hasOutboundWithTag`).
  - `"route_ip"`: same, but rule uses `ip: Match`.
  - `"default_out"`: same, but rule is `{inboundTag, network: "tcp,udp", outboundTag: outbound.Tag}` (no domain/ip match — a catch-all detour for that inbound).
  - anything else: skipped silently. Unmarshal/build failures are skipped silently (`continue`).

### 5.4 Users, traffic counting, dispatcher — `core/user.go`, `core/app/dispatcher/*`

**Adding users** (`V2Core.AddUsers(p *AddUsersParams{Tag, Users []panel.UserInfo, *panel.NodeInfo})`):
1. Records `users.uidMap[UserTag(tag, uuid)] = Id` for every user **before** building accounts (so a later failure still leaves the map populated).
2. Builds `[]*protocol.User{Level: 0, Email: UserTag(tag, uuid), Account: serial.ToTypedMessage(...)}` per protocol:
   - `vmess`: `conf.VMessAccount{ID: uuid, Security: "auto"}` (`.Build()`).
   - `vless`: `vless.Account{Id: uuid, Flow: Common.Flow}`.
   - `trojan`: `trojan.Account{Password: uuid}`.
   - `shadowsocks`, `ServerKey == ""`: `shadowsocks.Account{Password: uuid, CipherType: getCipherFromString(Cipher)}`; `getCipherFromString` maps (case-insensitive) `aes-128-gcm`/`aead_aes_128_gcm` → `AES_128_GCM`, `aes-256-gcm`/`aead_aes_256_gcm` → `AES_256_GCM`, `chacha20-poly1305`/`aead_chacha20_poly1305`/`chacha20-ietf-poly1305` → `CHACHA20_POLY1305`, else `UNKNOWN`.
   - `shadowsocks`, `ServerKey != ""` (2022 mode): `shadowsocks_2022.Account{Key: base64.StdEncoding.EncodeToString([]byte(uuid[:keyLength]))}` where `keyLength` is 16 for `2022-blake3-aes-128-gcm`, 32 for `2022-blake3-aes-256-gcm` / `2022-blake3-chacha20-poly1305`, and **0 for any other cipher** (so `uuid[:0]` → empty key). Note this truncates the UUID string bytes, not a decoded UUID.
   - `hysteria2`: `hysteria/account.Account{Auth: uuid}`.
   - `tuic`: `tuic.Account{Uuid: uuid, Password: uuid}`.
   - `anytls`: `anytls.Account{Password: uuid}`.
   - Unknown type → error `unsupported node type: %s`.
3. `GetUserManager(tag)`: `ihm.GetHandler(ctx, tag)` (30 s timeout) → must implement `proxy.GetInbound` → its `GetInbound()` must implement `proxy.UserManager`; else `no such inbound tag: %s` / `handler %s is not implement proxy.GetInbound` / `... proxy.UserManager`.
4. Each user: `u.ToMemoryUser()`, then `man.AddUser(ctx, mUser)` (30 s timeout each). Returns `len(users)`.

**Deleting users** (`DelUsers(users, tag, _ *NodeInfo)`): for each user, `userManager.RemoveUser(ctx, UserTag)` (30 s timeout; **any single failure aborts the whole batch** — `return err`), `delete(uidMap, UserTag)`, delete the user's `TrafficCounter` entry for the tag, and `LinkManager.CloseAll()` + delete the `LinkManagers` entry for that user (kills live connections).

**Traffic reporting slice** (`GetUserTrafficSlice(tag, mintraffic int)`):
- Looks up `dispatcher.Counter[tag]` (`*counter.TrafficCounter`); absent → `(nil, nil)`.
- Iterates all counters: `up = UpCounter.Load()`, `down = DownCounter.Load()`; **only if `up+down > int64(mintraffic*1000)`** (i.e. `NodeReportMinTraffic` is in KB — threshold is `mintraffic` kilobytes) it resets both counters to 0 and, if `uidMap[email] != 0`, appends `UserTraffic{UID: uidMap[email], Upload: up, Download: down}`; entries with `uidMap == 0` are deleted from the counter instead of reported. Below-threshold users are **not** reset and not reported.
- Returns `(nil, nil)` when the resulting slice is empty.

**Custom dispatcher** (`core/app/dispatcher/default.go`, `package dispatcher`, registered as the `routing.Dispatcher` feature via `init()` + `RegisterConfig((*Config)(nil), …)`; `Config` is the empty proto in `v2node_dispatcher_config.proto` — `SessionConfig{reserved 1}`, `Config{settings = 1}`):
- `DefaultDispatcher{ohm outbound.Manager, router routing.Router, policy policy.Manager, stats stats.Manager, fdns dns.FakeDNSEngine, Counter sync.Map /* tag -> *TrafficCounter */, LinkManagers sync.Map /* UserTag -> *LinkManager */}`.
- `Dispatch(ctx, destination)`: validates destination (panics on invalid), ensures an outbound session entry, calls `getLink(ctx)` (see below), then if sniffing is disabled `go routedDispatch(...)`, else spawns a goroutine that sniffs (see sniffer paragraph) and then `routedDispatch`. Returns the inbound `transport.Link` immediately.
- `DispatchLink(ctx, destination, outbound *transport.Link)`: same limiter/traffic/sniffing logic but reuses the supplied link (used by e.g. Dokodemo/loopback paths); sniffing runs **synchronously** here (not in a goroutine); note the counting asymmetry — see below.
- `getLink(ctx)` (the enforcement point):
  1. Creates two `pipe` links (inbound/outbound).
  2. If `sessionInbound.User != nil && len(user.Email) > 0`: `limiter.GetLimiter(sessionInbound.Tag)` — on error, closes/interrupts both links and returns `get limiter <tag> error`.
  3. `limit.CheckLimit(user.Email, sourceIP, source.Network == net.Network_TCP)` — the third argument is named `noUDPsource` in the limiter; callers pass **true for TCP** (see §6). On `reject`, closes/interrupts both links, returns `Limited <email> by conn or ip`.
  4. `LinkManager` per user (`LinkManagers[UserTag]`): creates one if absent; wraps the uplink writer in a `ManagedWriter` and registers `(ManagedWriter, outbound.Reader)` so user deletion can kill the connection.
  5. If a speed bucket was returned (`w != nil`): `sessionInbound.CanSpliceCopy = 3` (disables splice/zero-copy so the writer wrapper sees the bytes) and wraps **both** writers: `inboundLink.Writer = rate.NewRateLimitWriter(inboundLink.Writer, w)`, `outboundLink.Writer = rate.NewRateLimitWriter(outboundLink.Writer, w)` — i.e. the same token bucket throttles **both directions combined** (up+down share one bucket).
  6. Traffic counting: `Counter[tag]` → `TrafficCounter`, `GetCounter(user.Email)` → `TrafficStorage`; wraps `inboundLink.Writer` in `dispatcher.SizeStatWriter{Counter: upcounter}` and `outboundLink.Writer` in `SizeStatWriter{Counter: downcounter}`. **Direction note:** the inbound link's writer carries client→server bytes (counted as “Up”), the outbound link's writer carries server→client bytes (counted as “Down”). In `DispatchLink` the asymmetry differs: the supplied link's **reader** is wrapped in `CounterReader{Counter: &UpCounter}` (uplink counted on read) and its **writer** in `SizeStatWriter{Counter: downcounter}`; only the outbound writer gets the rate limiter there (no inbound-side writer exists to wrap).
  7. If there is no user (e.g. unauthenticated / non-user inbound), no limiter, no counting, no `LinkManager` — the link passes through untouched.
- `routedDispatch(ctx, link, destination)`: forced-outbound tag from context wins (`isPickRoute=1`); else `router.PickRoute` (`isPickRoute=2`); if the picked outbound tag does not exist, the link is closed and **no** fallback to default is made (comment: “DO NOT CHANGE: the traffic shouldn't be processed by default outbound if the specified outbound tag doesn't exist (yet), e.g. VLESS Reverse Proxy”); else the default handler. Sets the access-log detour string (`"<in> ==> <out>"` for forced, `"->"` for route, `">>"` for default) and calls `handler.Dispatch(ctx, link)`.
- `cachedReader`: buffers sniffed bytes so they can be replayed to the outbound; `Cache(b, deadline)` reads with timeout and merges into an internal cache.
- **Sniffing** (`sniffer()` + `sniffer.go`): sniffers in order — HTTP (TCP), TLS (TCP), BitTorrent (TCP), QUIC (UDP), UTP (UDP), plus FakeDNS (metadata sniffer, prepended as `fakedns+others` when a FakeDNS engine exists). `sniffer()` first runs `SniffMetadata` (FakeDNS only), then content sniffing with a **200 ms** cache deadline and at most **2 attempts** (`totalAttempt >= 2 || cacheDeadline <= 0` → `errSniffingTimeout` = `timeout on sniffing`); `ErrNoClue` keeps the sniffer pending, `ErrProtoNeedMoreData` does not consume an attempt. If content sniffing fails but metadata succeeded, the metadata result is returned; if both succeed, a `CompositeResult` (domain from metadata, protocol from content). `shouldOverride()`: overrides the destination with the sniffed domain when the protocol is in `SniffingRequest.OverrideDestinationForProtocol` (prefix match either way) or when the protocol is `fakedns` and the destination IP is in the FakeDNS pool; respects `ExcludeForDomain`/`ExcludeForIP`; if `RouteOnly` and protocol is not `fakedns`/`fakedns+others` and not a fake IP, only `RouteTarget` is changed, else `Target` is changed.
- `LinkManager.CloseAll()`: closes every registered writer and interrupts every reader for that user (used on user deletion).
- `CounterReader` (`countreader.go`): `ReadMultiBuffer[Timeout]` adds `mb.Len()` to its counter; the timeout variant always uses a **1 s** timeout regardless of the argument.

### 5.5 Go dependencies (direct, `go.mod`)

```text
module github.com/hello963world/v2node-rust
go 1.27.3
godebug multipathtcp=0
github.com/fsnotify/fsnotify v1.10.1
github.com/go-acme/lego/v4 v4.35.2
github.com/go-resty/resty/v2 v2.17.2
github.com/juju/ratelimit v1.0.2
github.com/sirupsen/logrus v1.10.2
github.com/spf13/cobra v1.10.2
github.com/spf13/viper v1.21.0
github.com/vmihailenco/msgpack/v5 v5.4.1
github.com/xtls/xray-core v1.261031.0
golang.org/x/sys v0.49.0
google.golang.org/protobuf v1.36.12
```
- The build requires `GOEXPERIMENT=jsonv2` (README, Dockerfile, release.yml) because `api/v2board/user.go` uses `encoding/json/v2` + `encoding/json/v2/jsontext` (Go 1.27's new JSON API). Note: `go.mod` says `go 1.27.3`, Dockerfile builds with `golang:1.27.3-alpine`, `CGO_ENABLED=0`.
- Indirect deps are dominated by lego's DNS providers (Azure SDK, AWS, GCP, etc.) — see `go.mod` for the full list; a Rust ACME replacement only needs the providers actually used via `Provider` (lego `dns.NewDNSChallengeProviderByName`).


---

## 6. Limiter

`limiter/limiter.go` + `limiter/dynamic.go`, `common/rate/writer.go` (`DynamicBucket`), `common/rate/conn.go` (unused by the limiter path).

### State

```go
var limiter map[string]*Limiter        // global, keyed by node tag; guarded by limitLock sync.RWMutex
func Init() { limiter = map[string]*Limiter{} }   // called once in cmd/server.go before node start

type Limiter struct {
    Nodetype      string         // e.g. "v2ray", "trojan", "shadowsocks" (comment) — actually the NodeInfo.Type: vmess/vless/...
    SpeedLimit    int            // Node speed limit in Mbps — NEVER SET (always 0)
    UserOnlineIP  *sync.Map      // key: TagUUID ("<tag>|<uuid>"), value: *sync.Map{ ip -> uid }
    OldUserOnline *sync.Map      // key: IP, value: UID — snapshot taken by GetOnlineDevice
    UUIDtoUID     map[string]int // key: UUID, value: UID
    UserLimitInfo *sync.Map      // key: TagUUID, value: *UserLimitInfo
    SpeedLimiter  *sync.Map      // key: TagUUID, value: *rate.DynamicBucket
    AliveList     map[int]int    // key: UID, value: alive_ip (from /alivelist, refreshed each PullInterval)
}
type UserLimitInfo struct {
    UID int; SpeedLimit int; DeviceLimit int
    DynamicSpeedLimit int; ExpireTime int64; OverLimit bool   // OverLimit is written (false) but never read
}
```

`AddLimiter(nodetype, tag, users, aliveList)`: builds `UUIDtoUID` and a `UserLimitInfo` per user (only copying `SpeedLimit`/`DeviceLimit` when non-zero — so a 0 from the panel means “leave at 0/unlimited”, and a user with both 0 still gets an entry with `OverLimit: false`); registers in the global map under `tag`; returns the limiter. `GetLimiter(tag)` → error `not found` if absent. `DeleteLimiter(tag)` on controller close.

### `UpdateUser(tag, added, deleted, modified)`

- Deleted: removes `UserLimitInfo`, `UserOnlineIP`, `SpeedLimiter` entries, `UUIDtoUID[uuid]`, `AliveList[uid]`.
- Modified: updates `SpeedLimit`/`DeviceLimit` in place; recomputes the bucket limit `determineSpeedLimit(nodeLimit, modified.SpeedLimit) * 1_000_000 / 8` and either `Update()`s the existing `DynamicBucket` or creates one — or **deletes** the bucket if the computed limit is ≤ 0.
- Added: creates a fresh `UserLimitInfo{UID, SpeedLimit (if !=0, ExpireTime=0), DeviceLimit (if !=0), OverLimit: false}` and `UUIDtoUID[uuid] = Id`.
- `UpdateDynamicSpeedLimit(tag, uuid, limit, expire)`: sets `DynamicSpeedLimit` + `ExpireTime = expire.Unix()` on the user's `UserLimitInfo`; error `not found` if absent. **Dead in practice:** no caller in the tree sets a dynamic limit (no API exposes it).

### `CheckLimit(taguuid, ip, noUDPsource bool) (DynamicBucket *rate.DynamicBucket, Reject bool)`

Called from the dispatcher on **every new connection** for an authenticated user (both `Dispatch` and `DispatchLink`). `ip` is `sessionInbound.Source.Address.IP().String()`; `noUDPsource` is passed as `source.Network == net.Network_TCP` (i.e. **true for TCP, false for UDP** — the name is misleading: it really means “this connection has a meaningful source IP to track”, which for UDP the code treats as not-trackable).

1. `ip = strings.TrimPrefix(ip, "::ffff:")` (IPv4-mapped IPv6 normalisation).
2. Load `UserLimitInfo[taguuid]`; absent → `(nil, true)` — **reject unknown users** (defence: a user removed from the limiter but still in xray is cut off at the next connection).
3. Expiry: if `ExpireTime != 0 && ExpireTime < now`: if the user has a static `SpeedLimit != 0`, restore `userLimit = SpeedLimit`, clear `DynamicSpeedLimit`/`ExpireTime`; else **delete the whole `UserLimitInfo` entry** (the user is then rejected on the next connection — note the current call continues with `userLimit` still 0 and proceeds to the device check with `uid` from the deleted entry).
   Otherwise `userLimit = determineSpeedLimit(u.SpeedLimit, u.DynamicSpeedLimit)`.
4. Device-limit tracking — only if `noUDPsource || Nodetype == "hysteria2" || Nodetype == "tuic"` (so: all TCP connections, plus all Hysteria2/TUIC connections regardless of network; plain UDP for other protocols is **not** device-tracked):
   - `aliveIp = AliveList[uid]` (panel-reported alive count; 0 if absent).
   - First connection for this user: `LoadOrStore(taguuid, newMap{ip: uid})`; if an entry already existed and this IP is new (`LoadOrStore(ip, uid)` returns not-loaded): if `OldUserOnline[ip] == uid`, clear that stale entry; **else if `deviceLimit > 0 && deviceLimit <= aliveIp` → delete the IP from the map and return `(nil, true)`** (reject). Note the check is `deviceLimit <= aliveIp` — i.e. it rejects when the panel already reports at least `deviceLimit` devices, regardless of how many IPs this node has seen locally; the local map is **not** counted, only the panel's `aliveIp` is.
   - The `else` branch (user had no `UserOnlineIP` entry yet but `LoadOrStore` raced / the initial store path): checks `OldUserOnline[ip]` similarly, else if `deviceLimit > 0 && deviceLimit <= aliveIp` → `UserOnlineIP.Delete(taguuid)` and reject.
   - Net effect: the *first* new IP per user per reporting window is recorded; subsequent new IPs are only rejected based on the panel's alive count, not on local count. `DeviceLimit == 0` disables the check.
5. Speed bucket: `limit = determineSpeedLimit(nodeLimit, userLimit) * 1_000_000 / 8` bytes/s (node limit is always 0, so this is just the user limit, or 0). If `limit > 0`: return the cached `SpeedLimiter[taguuid]` bucket, or create `rate.NewDynamicBucket(limit)` and store it; `(bucket, false)`. If `limit == 0`: `(nil, false)` — no throttling.

`rate.DynamicBucket`: wraps `atomic.Value` holding a `*ratelimit.Bucket` from `github.com/juju/ratelimit`; `NewDynamicBucket(rate)` = `ratelimit.NewBucketWithQuantum(time.Second, rate, rate)` (token bucket, 1 s quantum, capacity = rate); `Update(rate)` swaps in a fresh bucket (discarding accumulated tokens); `Get()` returns the current bucket. The dispatcher wraps writers so `Wait(mb.Len())` blocks until enough tokens exist — **blocking throttling, not dropping**; both directions share the one bucket (see §5.4).

### `GetOnlineDevice() (*[]panel.OnlineUser, error)`

- **Snapshots and drains:** `OldUserOnline = new(sync.Map)` (fresh map), then ranges over `UserOnlineIP`, copying every `(ip, uid)` into `OldUserOnline` and into the returned `[]OnlineUser{UID, IP}`, and **deletes each user's entry from `UserOnlineIP`** (so the next call only sees IPs seen since the last call). This is what `reportUserTrafficTask` sends to `/alive` (after the `devicemin` filter). `OldUserOnline` is what lets a re-appearing IP be recognised as “not new” in `CheckLimit` step 4 (it is cleared/rebuilt on every `GetOnlineDevice` call, i.e. every `PushInterval`).

### Enforcement points (summary)

| Enforcement | Where | When |
|---|---|---|
| Unknown user → reject connection | `CheckLimit` step 2, via dispatcher `getLink`/`DispatchLink` | Every new connection |
| Device limit → reject connection | `CheckLimit` step 4, via dispatcher | Every new TCP connection (+ all Hy2/TUIC); UDP for other protocols exempt |
| Speed limit → token-bucket throttle (both directions, one bucket) | `rate.NewRateLimitWriter` in dispatcher, `CanSpliceCopy = 3` | Per connection, for the connection's lifetime; bucket cached per user, updated on `modified` users |
| User deletion → kill live connections | `DelUsers` → `LinkManager.CloseAll()` | On user-list diff |
| Traffic accounting → panel report | `SizeStatWriter`/`CounterReader` → `GetUserTrafficSlice` → `/push` | Per `PushInterval`, only above `NodeReportMinTraffic` KB |

---

## 7. Other behaviour the Rust rewrite must preserve

### Logging
- logrus, `TextFormatter{DisableTimestamp: true, DisableQuote: true, PadLevelText: false}` — log lines have **no timestamp** and unquoted field values.
- Level mapping (§2); default `info`; `Log.Output` = file (append 0644) or stdout; `Log.Access` is passed through to xray as its access-log setting (`"none"` by default — xray interprets that as “no access log”).
- Notable log lines (exact strings, grep-able): `Load config file failed`, `Open log file failed, using stdout instead`, `Starting pprof server on :%d`, `pprof server failed`, `Get node info failed`, `Got nodes info from server`, `Start core failed`, `Run nodes failed`, `Nodes started`, `start watch failed`, `Received an exit signal, shutting down...`, `Received a restart signal, reloading the configuration...`, `Restart succeeded`, `Restart failed` (panic), `Xray Core Version: `, `failed to build custom config` / `failed to create instance` (panics), `Added %d new users` (field `tag`), `Start monitor node status`, `Start report node status`, `Start renew cert`, `Got new node info, reload` (Error level), `Node info no change` (Debug), `Get node info failed` / `Get user list failed` / `Get alive list failed` (fields `tag`, `err`), `%d user deleted, %d user added, %d user modified`, `Report %d users traffic`, `Report user traffic failed`, `Get online device failed`, `Report online users failed`, `Total %d online users, %d Reported`, `Task %s execution error: %v`, `Task %s stopped` (Warning), `config file changed, reloading...` / `reload config error: %s` / `reload config success` (std `log`, not logrus), `new lego error: ` / `renew cert error: ` (Info), `Limited <email> by conn or ip` (dispatcher), `get limiter <tag> error: ` (dispatcher), `unmarshal user alive list error: %s` (stdout `fmt.Printf`).
- Panic paths (process dies): `reload()` failure (`log.Panic("Restart failed")`), xray config creation failure, task-execution **timeout** when `ReloadCh` is nil, `nodeInfoMonitor` node-change when `ReloadCh` is nil (`log.Panic("Reload failed")`).

### Signals / lifecycle
- Only `SIGINT` and `SIGTERM` are handled, via `os.Exit(0)` — no graceful shutdown, no `SIGHUP` handling (config reload is file-watch only). `SIGHUP` default behaviour (terminate) applies.
- Exit on startup failure is by **returning from `serverHandle`** (exit code 0), not `os.Exit(1)` — a supervisor sees a clean exit. (The systemd unit uses `Restart=always`, so it restarts anyway.)
- `runtime.GC()` is called explicitly after startup and after each reload.

### Version flag
- `v2node version` prints `v2node <version> (A V2board backend based on modified xray-core) `; `server` also prints it at startup. Version is injected at build time; default `TempVersion`. The same `-ldflags -X` string is used by README, Dockerfile (via `go build` without the flag — so Docker images report `TempVersion` unless overridden) and `release.yml`.

### pprof
- `PprofPort != 0` → `http.ListenAndServe("127.0.0.1:<port>")` with `_ "net/http/pprof"` imported (so `/debug/pprof/` is served on loopback only).

### Install / update scripts
- `script/install.sh` — usage: `bash install.sh [version] [--api-host URL] [--node-id ID] [--api-key KEY]`; `-h/--help` prints that usage; unknown `--*` → exit 1; extra positionals ignored.
  - OS detection: `redhat-release` → centos; `/etc/issue` / `/proc/version` matching alpine/debian/ubuntu/centos|red hat|redhat|rocky|alma|oracle linux/arch; else exit 1. Version guards: CentOS ≤ 6 rejected, Ubuntu < 16 rejected, Debian < 8 rejected (note: the `os_version` parsing is fragile — `awk -F'[= ."]' '/VERSION_ID/{print $3}'`).
  - Arch: `x86_64|x64|amd64 → 64`; `aarch64|arm64 → arm64-v8a`; `s390x → s390x`; else `64` with a warning. 32-bit check: `[ "$(getconf WORD_BIT)" != '32' ] && [ "$(getconf LONG_BIT)" != '64' ]` → exit 2 with “does not support 32-bit systems (x86)”.
  - Deps (`install_base`): apt → `wget curl unzip tar cron socat ca-certificates pv`; yum → `+ epel-release, cronie`; apk → `wget curl unzip tar socat ca-certificates pv`; installs only missing packages (batch check via `dpkg-query`/`rpm -qa`/`apk info`).
  - Download: no version → latest tag from `https://api.github.com/repos/hello963world/v2node-rust/releases/latest` (`tag_name`); else `v<version>` (a leading `v` is stripped then re-added). URL: `https://github.com/hello963world/v2node-rust/releases/download/<tag>/v2node-linux-<arch>.zip` — note the asset name uses the **friendly name** (`linux-64`, `linux-arm64-v8a`, `linux-s390x`), downloaded with `curl -sL | pv -s 30M` into `/usr/local/v2node/v2node-linux.zip`, unzipped there, `chmod +x v2node`, `geoip.dat`/`geosite.dat` copied to `/etc/v2node/`. Existing `/usr/local/v2node/` is `rm -rf`'d first.
  - Service: Alpine → OpenRC `/etc/init.d/v2node` (`command="/usr/local/v2node/v2node"`, `command_args="server"`, `command_user="root"`, `pidfile="/run/v2node.pid"`, `command_background="yes"`, `depend(){ need net; }`, `rc-update add v2node default`); otherwise systemd `/etc/systemd/system/v2node.service` (`Description=v2node Service`, `After=network.target nss-lookup.target`, `User=root`, `Group=root`, `Type=simple`, `LimitAS/RSS/CORE=infinity`, `LimitNOFILE=999999`, `WorkingDirectory=/usr/local/v2node/`, `ExecStart=/usr/local/v2node/v2node server`, `Restart=always`, `RestartSec=10`, `WantedBy=multi-user.target`; `daemon-reload`, `stop`, `enable`).
  - Config: if `/etc/v2node/config.json` does not exist and all three of `--api-host/--node-id/--api-key` were given → generate it (see template in §2, `Level: "warning"`, `Timeout: 15`); if it does not exist and no CLI params → copies the `config.json` shipped in the release zip, sets `first_install=true`, starts the service. If it already exists, the file is left untouched and the service is restarted.
  - First install: prompts `Detected that this is your first time installing v2node. Automatically generate /etc/v2node/config.json? (y/n): ` — if yes, prompts for `api_host`/`node_id`/`api_key` interactively and generates the file; if no, prints `Skipped automatic configuration generation. To generate it later, run: v2node generate`.
  - Finally downloads the management script to `/usr/bin/v2node` (`curl -o /usr/bin/v2node -Ls https://raw.githubusercontent.com/hello963world/v2node-rust/main/script/v2node.sh`, `chmod +x`), `rm -f install.sh`, and prints the command list.
- `script/v2node.sh` — management script, must run as root (`EUID != 0` → exit 1), same OS/arch detection (plus a CentOS 7 warning that hysteria1/2 cannot be used). Commands: `start|stop|restart|status|enable|disable|log|update [version]|config|generate|install|uninstall|version|update_shell` (no args → interactive menu 0–15). `log` = `journalctl -u v2node.service -e --no-pager -f` (Alpine: “Log viewing is not supported on Alpine systems yet”, exit 1). `config` = `vi /etc/v2node/config.json` then restart + status check. `generate` prompts interactively (`api_host` default `https://example.com/`, `node_id` default `1`, `api_key` no default) and writes the same config template. `update [x.x.x]` re-runs `install.sh` with the version (empty = latest). `install` re-runs `install.sh` via `curl`. `update_shell` re-downloads `v2node.sh` itself. `open_ports` (menu 14 only): stops/disables firewalld, `setenforce 0`, `ufw disable`, sets all iptables policies to ACCEPT and flushes all tables, `netfilter-persistent save`. `check_status` returns 0 running / 1 not running / 2 not installed (installed = `/usr/local/v2node/v2node` exists). **Advertised but unimplemented:** the usage text lists `v2node x25519 — Generate an x25519 key`, but there is no `x25519` case in the dispatch — it falls through to `show_usage`. The interactive menu lists the same 0–15 items.
- `Dockerfile`: `golang:1.27.3-alpine` builder (`CGO_ENABLED=0`, `GOEXPERIMENT=jsonv2 go mod download`, `GOEXPERIMENT=jsonv2 go build -v -o v2node` — **no** `-trimpath`/`-ldflags`, so the image binary reports `TempVersion`); runtime `alpine` + `tzdata ca-certificates`, timezone `Asia/Shanghai` (`cp /usr/share/zoneinfo/Asia/Shanghai /etc/localtime`), `mkdir /etc/v2node/`, binary to `/usr/local/bin`, entrypoint `v2node server --config /etc/v2node/config.json`.
- Release artefacts: per-arch zip `v2node-<friendlyName>.zip` containing the binary (+ `README.md`, `LICENSE`, `geoip.dat`, `geosite.dat` from `Loyalsoldier/v2ray-rules-dat/release`), plus a `.dgst` file with md5/sha1/sha256/sha512 digests; mips/mipsle also get a `v2node_softfloat` build (`GOMIPS=softfloat`); Windows binaries renamed to `v2node.exe`. Docker images: `ghcr.io/<owner>/v2node`, linux/amd64+arm64, on release.

### Dead code / quirks to decide on (do not silently “fix” without noting)
- `common/crypt` (AES single-block encrypt/decrypt, X25519 private-key derivation), `common/exec`, `common/systime.SetSystemTime` — **no callers** anywhere in the tree. The `v2node x25519` script command is likewise unimplemented. These can be dropped in Rust unless the coordinator wants them.
- `.gitmodules` `sing-box_mod` — no code, no directory; ignore.
- `Limiter.SpeedLimit` (node-level) is never populated — effective node limit is always unlimited.
- `UserLimitInfo.OverLimit` is never read; `UpdateDynamicSpeedLimit` has no caller.
- `common/rate.Conn` (net.Conn rate limiter) has no caller; the dispatcher uses `rate.Writer` instead. Its commented-out `PacketConnCounter` is dead.
- `core/inbound.go` shadowsocks `settings.Password` vs per-user password interplay (§5.2) and the `2022-blake3` key-length-0 case (§5.4) are likely bugs — flag for the coordinator, don't silently change semantics.
- `intervalToTime` panics on nil/missing `base_config` intervals; `GetNodeInfo`'s body-hash dedup means a panel that returns the same body with a new ETag is still treated as unchanged.
- `nodeInfoMonitor` logs “Got new node info, reload” at Error level and panics if `ReloadCh` is nil; a node-config change triggers a **full process reload** (all nodes, all users, core restart), not a targeted inbound rebuild.
- `Task.ExecuteWithTimeout`: a task that errors (non-context) **stops forever** (goroutine returns); a task that times out triggers a full reload or panics.
- `conf/watch.go` mutates the live `Conf` in place (`*p = *New()`) while the server runs, and the file is then loaded a second time by `reload()`.

---

## 8. Prioritised list — core vs peripheral for a Rust rewrite

### P0 — Core: without this, it is not v2node
1. **Panel client** (`api/v2board`): base URL + `?node_type=v2node&node_id=&token=` auth, the 5 endpoints, ETag (node/user) + SHA-256 body-hash dedup, msgpack-first user-list decoding with JSON fallback, forgiving `alivelist`, exact request/response shapes (§3). Retry=1, timeout default 15 s, resty-style UA.
2. **Config + CLI** (`conf`, `cmd`): `/etc/v2node/config.json` shape and field names/defaults, `server -c/--config -w/--watch`, `version` output, log-level/output mapping, pprof-on-loopback, SIGINT/SIGTERM handling, config-watch reload semantics (debounce, full reload preserving `ReloadCh`).
3. **Node controller loop** (`node/`): per-node `Controller`, pull/push intervals from `base_config`, user diff (added/deleted/modified by UUID), traffic push with `NodeReportMinTraffic` (KB) threshold + counter reset, online-device push with `DeviceOnlineMinTraffic` filter, full-reload-on-node-change.
4. **Proxy core — the hard part** (§5): inbounds for **VMess, VLESS, Trojan, Shadowsocks, Hysteria2, TUIC, AnyTLS** with the exact transport table (tcp/ws/grpc/httpupgrade/splithttp/xhttp), TLS (incl. `OcspStapling: 3600`, `RejectUnknownSNI`, ALPN `h3` for Hy2/TUIC) and REALITY (`Dest` JSON-string, `Xver`, `Show: false`, `MinClientVer: "0.0.1"`, short IDs, `Mldsa65Seed`), sniffing (`http/tls/quic` dest-override), PROXY-protocol + `TrustedXForwardedFor`, Shadowsocks quirks, VLESS `mlkem768x25519plus` decryption string, Hysteria2 brutal/Obfs, per-user account construction (incl. SS-2022 `uuid[:keyLength]` key), dynamic user add/remove + connection killing on delete, default (`freedom`)/`block` (`blackhole`)/`dns_out` outbounds, DNS (`localhost` fallback, IPv6-dependent query strategy) and panel-`Routes` routing (all 8 actions). **Decision required:** embed/port protocols in Rust, drive an external xray/sing-box process, or keep a sidecar — this choice dominates the whole rewrite (see headnote).
5. **Custom dispatcher behaviour** (§5.4): per-connection limiter check + reject, shared up+down token bucket with `CanSpliceCopy`-equivalent behaviour, per-user traffic counters, FakeDNS/HTTP/TLS/BitTorrent/QUIC/UTP sniffing with 200 ms / 2-attempt budget, routing (forced tag → router → default; no fallback on missing picked tag).
6. **Limiter** (§6): `determineSpeedLimit` (min non-zero), Mbps→B/s `*1_000_000/8`, device-limit logic (TCP + Hy2/TUIC only, panel `aliveIp`-based, `::ffff:` stripping, `OldUserOnline` snapshot across push windows), `GetOnlineDevice` drain semantics, dynamic-bucket update on modified users.
7. **Certificates** (§4): cert-mode switch (`none/file/dns/http/self/remote`), default paths `/etc/v2node/<protocol><nodeID>.cer/.key`, email `node@v2board.com`, ACME via lego semantics (RSA-2048 cert key, ECDSA-P256 account, user JSON at `<dir>/user/user-<email>.json`, HTTP-01 on :80, DNS-01 by provider name + `DNSEnv`, renew ≤ 30 days, 24 h task), 30-year self-signed RSA-2048 (incl. the `EC PRIVATE KEY` label quirk), remote cert/key file writes (0644/0600).

### P1 — Important, but separable / later
8. **Routing/DNS extras:** custom outbounds from `route`/`route_ip`/`default_out` `ActionValue` JSON, DNS-server routes (`dns` action, `SkipFallback`), `block_port`/`protocol` rules.
9. **Release/packaging parity:** multi-arch builds (windows/freebsd/linux/darwin × amd64/386/arm/arm64/riscv64/mips*/ppc64*/s390x), friendly zip names, `.dgst` digests, `geoip.dat`/`geosite.dat` bundling, Docker image (`ghcr.io/<owner>/v2node`, amd64+arm64, `Asia/Shanghai` TZ, entrypoint `server --config /etc/v2node/config.json`), version ldflags injection.
10. **Install/management scripts** (`script/install.sh`, `script/v2node.sh`): OS/arch detection, systemd/OpenRC units, config generation template, `v2node` subcommands + menu, update/uninstall/log behaviour. (These are shell, not Rust — port as scripts, keeping paths/URLs/flags identical; note the unimplemented `x25519` command.)

### P2 — Peripheral / droppable unless the coordinator says otherwise
11. Dead code: `common/crypt` (AES, X25519), `common/exec`, `common/systime.SetSystemTime`, `common/rate.Conn`, `sing-box_mod` submodule, `UpdateDynamicSpeedLimit` / `OverLimit` / node-level `SpeedLimit` plumbing (keep the fields, but they currently do nothing).
12. `.github/workflows/codeql-analysis.yml`, issue template, `friendly-filenames.json` (only needed if release naming is preserved — P1), `LICENSE`/`go.sum` (regenerate in Rust).
13. `core/app/dispatcher/v2node_dispatcher_config.proto` + `.pb.go` — an empty config; in Rust this is just “dispatcher takes no config”.

### Open questions for the coordinator (do not guess)
- **Proxy engine strategy** (the P0 decision above): pure-Rust protocols vs external xray/sing-box process vs sidecar. This determines whether §5.4's dispatcher/limiter can stay in-process at all.
- Should the Shadowsocks `ServerKey`/2022 key-length-0 and `intervalToTime` nil-panic quirks be preserved bug-for-bug or fixed?
- Should `v2node x25519` be implemented (it is advertised but dead) or removed from the usage text?
- Is the `Asia/Shanghai` Docker timezone and the `Loyalsoldier` geoip/geosite bundling to keep?
- ACME DNS providers: which lego provider names must the Rust ACME client support (`Provider` is panel-driven, arbitrary string)?
