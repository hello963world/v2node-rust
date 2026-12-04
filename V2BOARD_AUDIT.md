# V2Board panel API audit — contract for the v2node Rust rewrite

Audit date: 2026-12-03. Method: read-only via the GitHub MCP connector
(`get_file_contents`); no code was executed, built, run, cloned, or installed.

## Sources

| Repo | Version (from `config/app.php`) | Default branch HEAD seen by MCP |
|---|---|---|
| `hello963world/v2board` (primary) | `1.7.5.2685.2222-en1` | `5d421a3fb15704c5fabd8127e1865d955b951c0c` |
| `hello963world/v2board-plus` | `1.7.5.2685.2333` | `c4dfbbfd0be98cf3d2218d65f6b20661f91a44a9` |

**v2board-plus verdict (one line):** v2board-plus is the same panel at a newer
upstream version (wyx2685/v2board `99f8526e`, v1.7.5.2685.2333) with owner
customizations — it is NOT a different panel API, but its node API differs from
`v2board` in a few specific ways listed in §9.

Cross-checked against the Go client the panel talks to:
`hello963world/v2node`, `api/v2board/{panel,node,user}.go`, `node/{controller,task}.go`,
`conf/conf.go`. (The Go code is the ground truth for what the client actually
sends/expects; §8 lists where panel and client disagree.)

There is **no `docs/` directory and no node-API documentation** in either repo.
The READMEs only list supported backends
(VLESS, VMess, Trojan, Shadowsocks, Hysteria, TUIC, AnyTLS, `v2node`).

---

## 1. Authentication (all node endpoints)

Every node request carries the same three query parameters (the Go client sets
them once on the REST client via `SetQueryParams`, so they are sent on **every**
request, GET and POST):

```
?node_type=v2node&node_id=<int>&token=<server_token>
```

- `token` — compared with `config('v2board.server_token')` (the panel's
  "server token" setting, configured in the admin UI).
- `node_id` — the row id in the node table for the node type.
- `node_type` — `v2node` for this project. The V1 `UniProxyController`
  translates two aliases before lookup: `v2ray` → `vmess`,
  `hysteria2` → `hysteria`. `v2node` is passed through unchanged.

Failure behaviour differs between the two repos (important for the Rust client):

| Situation | `v2board` | `v2board-plus` |
|---|---|---|
| `token` missing | HTTP 500, body `token is null` (`abort(500, ...)`) | HTTP **200** JSON `{"status":"fail","message":"token is null"}` |
| `token` wrong | HTTP 500, `token is error` | HTTP **200** JSON `{"status":"fail","message":"token is error"}` |
| node not found | HTTP 500, `server is not exist` | HTTP **200** JSON `{"status":"fail","message":"server is not exist"}` |

So the Rust client **must not treat HTTP 200 as success unconditionally** —
check for a `status: "fail"` body on the plus panel, and handle HTTP 500 on the
older panel. The Go client does neither (it only checks for 304 and then tries
to JSON-decode the body), which is one of its bugs (§8).

Where the `v2board.*` config values (`server_token`, `server_push_interval`,
`server_pull_interval`, `server_node_report_min_traffic`,
`server_device_online_min_traffic`, `device_limit_mode`) are stored could **not**
be determined from the repo: there is no `config/v2board.php`, no `v2_config`
table in `database/install.sql`, and nothing matching in `.env.example`.
They are presumably loaded from the database at runtime by panel code outside
the audited paths. The Rust client only needs the *values*, which arrive inside
the config response (`base_config`).

---

## 2. Route map

Routes are registered in `app/Providers/RouteServiceProvider.php`:

- prefix `/api/v1`, middleware `api` → loads every `app/Http/Routes/V1/*.php`
- prefix `/api/v2`, middleware `api` → loads every `app/Http/Routes/V2/*.php`

### V1 — `app/Http/Routes/V1/ServerRoute.php` (dynamic dispatch, any method)

```php
$router->group(['prefix' => 'server'], function ($router) {
    $router->any('/{class}/{action}', function($class, $action) {
        $ctrl = \App::make("\\App\\Http\\Controllers\\V1\\Server\\" . ucfirst($class) . "Controller");
        return \App::call([$ctrl, $action]);
    });
});
```

So `POST /api/v1/server/UniProxy/push` → `UniProxyController@push`, etc.
**Any HTTP method is accepted** (`$router->any`); the Go client uses GET for
`user`/`alivelist` and POST for `push`/`alive`.

### V2 — `app/Http/Routes/V2/ServerRoute.php` (single route, any method)

```php
$router->group(['prefix' => 'server'], function ($router) {
    $router->any('/config', function() {
        $ctrl = \App::make("\\App\\Http\\Controllers\\V2\\Server\\ServerController");
        return \App::call([$ctrl, 'config']);
    });
});
```

Only `GET|POST /api/v2/server/config` exists in V2. There is **no** V2
user/traffic endpoint — users and traffic go through V1 UniProxy.

### Controllers present

| Controller | Used by |
|---|---|
| `V1/Server/UniProxyController.php` | All modern backends incl. `v2node` (user/push/alive/alivelist/config) |
| `V2/Server/ServerController.php` | `v2node` only (config) |
| `V1/Server/DeepbworkController.php` | Legacy "V2Ray Aurora" VMess backend (own `user`/`config`, `v2ray_user` shape) |
| `V1/Server/TrojanTidalabController.php` | Legacy "Tidal Lab Trojan" backend |
| `V1/Server/ShadowsocksTidalabController.php` | Legacy Tidal Lab Shadowsocks backend |

The three legacy controllers are not used by v2node and are not detailed here.

---

## 3. `GET /api/v2/server/config` — the v2node node config

Controller: `app/Http/Controllers/V2/Server/ServerController.php`.
Constructor: auth (§1), then
`$this->nodeInfo = $this->serverService->getServer($node_id, "v2node")`
— node type is hard-coded to `v2node`, so `node_type` is still required by
auth but the lookup ignores it.

Response — JSON object, all fields copied verbatim from the controller
(`v2board` version; plus-only additions marked):

```jsonc
{
  "listen_ip":            "<string, e.g. 0.0.0.0>",
  "server_port":          "<int>",
  "network":              "<string, e.g. tcp|ws|grpc|...>",
  "network_settings":     "<object, JSON decoded from DB text column>",
  // v2board-plus ONLY:
  "trusted_x_forwarded_for": "<array of strings | null>",
  "protocol":             "<string: vmess|vless|trojan|shadowsocks|hysteria2|tuic|anytls>",
  "tls":                  "<int: 0 = none, 1 = TLS, 2 = Reality (Go constants)>",
  "tls_settings":         "<object>",
  "encryption":           "<string | null, vless encryption>",
  "encryption_settings":  "<object | null>",
  "flow":                 "<string | null, vless flow>",
  "cipher":               "<string | null, shadowsocks cipher>",
  "congestion_control":   "<string | null, tuic>",
  "zero_rtt_handshake":   "<bool, tuic>",
  "up_mbps":              "<int, hysteria>",
  "down_mbps":            "<int, hysteria>",
  "obfs":                 "<string | null, hysteria>",
  "obfs_password":        "<string | null, hysteria>",
  "padding_scheme":       "<array of strings | null, anytls>",
  // conditional, only when cipher is a 2022-blake3 cipher:
  "server_key":           "<string>",
  // always present:
  "ignore_client_bandwidth": "<bool, true iff up_mbps == 0 && down_mbps == 0>",
  "base_config": {
    "push_interval": 60,               // (int) config v2board.server_push_interval, default 60
    "pull_interval": 60,               // (int) config v2board.server_pull_interval, default 60
    "node_report_min_traffic": 0,      // (int) config v2board.server_node_report_min_traffic, default 0
    "device_online_min_traffic": 0     // (int) config v2board.server_device_online_min_traffic, default 0
  },
  // only when the node row has route_id set:
  "routes": [
    {"id": 1, "match": ["..."], "action": "...", "action_value": "..."}
  ]
}
```

Notes:

- `server_key` rule (both repos; `App\Utils\Helper::getServerKey`):
  `cipher === '2022-blake3-aes-128-gcm'` → `base64_encode(substr(md5(created_at), 0, 16))`;
  `cipher === '2022-blake3-aes-256-gcm'` → same with length 32.
  `created_at` here is the node's Unix-timestamp `created_at` (the models use
  `protected $dateFormat = 'U'`).
- `routes` comes from `ServerService::getRoutes($route_id)`:
  `SELECT id, match, action, action_value FROM v2_server_route WHERE id IN (...)`,
  with `match` JSON-decoded from its text column into an array.
- ETag / 304: the panel sends `ETag: "<sha1(json_encode($response))>"`
  (quoted). `v2board` treats a request as unchanged when
  `strpos(If-None-Match, $eTag) !== false` and then `abort(304)`.
  `v2board-plus` instead requires an **exact** match
  (`$request->header('If-None-Match') === $eTag`, unquoted sha1) and returns
  `response('', 304)`. See §8 for why this matters.
- Field names in V2 are **snake_case** (`network_settings`, `tls_settings`,
  `encryption_settings`, `zero_rtt_handshake`, …). This differs from the V1
  UniProxy config, which uses camelCase `networkSettings` for vmess/vless/trojan
  (§6).

---

## 4. `GET /api/v1/server/UniProxy/user` — user list

Controller: `UniProxyController@user`. Auth as §1 with `node_type=v2node`;
node resolved via `ServerService::getServer($node_id, 'v2node')` →
`ServerV2node::find($node_id)`. Also writes cache key
`SERVER_V2NODE_LAST_CHECK_AT:<node_id>` = now (TTL 3600) — this is how the
panel knows the node is alive.

Users returned: `ServerService::getAvailableUsers($node->group_id)`:

```sql
SELECT id, uuid, speed_limit, device_limit
FROM v2_user
WHERE group_id IN (<node group_id>)
  AND u + d < transfer_enable
  AND (expired_at >= NOW() OR expired_at IS NULL)
  AND banned = 0
```

Response body (JSON by default):

```json
{ "users": [
    {"id": 1, "uuid": "550e8400-...", "speed_limit": 0, "device_limit": 2}
] }
```

- Only those four fields are selected. `speed_limit` / `device_limit` are
  `NULL` in the DB when unset; the controller strips null values
  (`array_filter(..., !is_null)`), so a user with no limits appears as
  `{"id": 1, "uuid": "..."}`. The Go client's `UserInfo` struct expects
  `id`, `uuid`, `speed_limit`, `device_limit` — all optional on decode.
- **No `email` field** (unlike the legacy Deepbwork/Trojan controllers, which
  synthesize `email`/`password` from the uuid).
- MessagePack: if the request header `X-Response-Format` contains `msgpack`,
  the same `{"users": [...]}` structure is MessagePack-encoded
  (`Content-Type: application/x-msgpack`). The Go client always asks for
  msgpack and falls back to streaming JSON decode.
- ETag / 304: same scheme as §3 (quoted sha1 of the body; `v2board` uses
  substring match, so a quoted ETag round-trips; msgpack ETag is sha1 of the
  packed bytes).
- The Go client polls this on the **pull interval** (`node.PullInterval` from
  `base_config`), together with the config check and the alive list.

---

## 5. `POST /api/v1/server/UniProxy/push` — traffic report

Controller: `UniProxyController@push`. Body is JSON (falls back to `$_POST`
when the JSON body is empty). On JSON decode error: HTTP 400
`{"error": "Invalid traffic data"}`.

Request body — **object keyed by user id, each value a 2-element array
`[upload_bytes, download_bytes]`** (NOT an object with named fields):

```json
{
  "12": [12345, 67890],
  "27": [0, 4096]
}
```

Server side (`UserService::trafficFetch` → three queued jobs):

1. `TrafficFetchJob` (queue `traffic_fetch`): for each user id,
   `Redis::hincrby('v2board_upload_traffic', $userId, $data[$userId][0] * $server['rate'])`
   and the same for `v2board_download_traffic` with `[1]`.
   **`rate` is the node's `rate` column (varchar in the DB) applied
   server-side** — the node sends raw bytes.
2. `StatUserJob` (queue `stat`): per-user daily aggregates into `v2_stat_user`
   (raw `[0]`/`[1]` values, keyed by `user_id` + `server_rate` + `record_at`).
3. `StatServerJob` (queue `stat`): per-node daily totals into `v2_stat_server`
   (`server_id`, `server_type` = the `node_type` string, e.g. `v2node`).

Also writes cache keys `SERVER_V2NODE_ONLINE_USER:<node_id>` = number of users
in the report and `SERVER_V2NODE_LAST_PUSH_AT:<node_id>` = now (TTL 3600).

Success response:

```json
{ "data": true }
```

The Go client posts this on the **push interval** (`node.PushInterval`).
It sends `map[int][]int64{uid: {upload, download}}` — the JSON keys are the
decimal user ids as strings, exactly as the panel expects. The Go client does
not check the response body/status.

---

## 6. Online / device-limit endpoints (V1 UniProxy)

### `GET /api/v1/server/UniProxy/alivelist`

Returns the panel's cached per-user online-IP count (only for users with
`device_limit > 0`):

```json
{ "alive": { "12": 3, "27": 1 } }
```

The value is an object (PHP casts the array with `(object)`), so an empty
result is `{}` rather than `[]`. The Go client decodes it into
`map[int]int` and uses it to enforce `device_limit`.

### `POST /api/v1/server/UniProxy/alive` — report online IPs

Body — object keyed by user id, each value an array of IP strings
(Go sends `map[int][]string`):

```json
{ "12": ["1.2.3.4", "5.6.7.8"], "27": ["9.9.9.9"] }
```

Semantics (per user id, in Redis/cache key `ALIVE_IP_USER_<uid>`, TTL 120 s):

- Stores under key `<node_type><node_id>` (e.g. `v2node7`) the entry
  `{aliveips: [...], lastupdateAt: <unix>}`.
- Entries older than **100 s** are pruned on each report.
- The derived `alive_ip` count is: if
  `config('v2board.device_limit_mode', 0) == 1`, the number of **distinct**
  IPs across all nodes (IP part before `_` in each entry); otherwise the
  **sum** of IP counts across nodes.
- Success response: `{ "data": true }`. Invalid JSON → HTTP 400
  `{"error": "Invalid online data"}`.
- `v2board-plus` additionally: empty body → early `{ "data": true }`;
  non-numeric user ids and non-array IP lists are skipped; cache reads/writes
  are batched. Behaviour is compatible with the Go client.

---

## 7. `GET /api/v1/server/UniProxy/config` — per-protocol node config (V1)

Same auth; node resolved by `node_type`. The `v2node` node type has **no
case** here (only `config` in V2 serves it), so the Go v2node client never
calls this. Documented because the Rust rewrite may reuse it for other
protocols, and because its field naming differs from V2:

| `node_type` | Response fields (in addition to `base_config`) |
|---|---|
| `shadowsocks` | `server_port`, `cipher`, `obfs`, `obfs_settings`; plus `server_key` when cipher is `2022-blake3-aes-128/256-gcm` (same rule as §3) |
| `vmess` | `server_port`, `network`, **`networkSettings`** (camelCase), `tls` |
| `vless` | `server_port`, `network`, **`networkSettings`** (camelCase), `tls`, `flow`, `tls_settings`, `encryption`, `encryption_settings` |
| `trojan` | `host`, `network`, **`networkSettings`**, `server_port`, `server_name` |
| `tuic` | `server_port`, `server_name`, `congestion_control`, `zero_rtt_handshake` (bool) |
| `hysteria` | `version`, `host`, `server_port`, `server_name`, `up_mbps`, `down_mbps`; v1 adds `obfs` (= `obfs_password`); v2 adds `ignore_client_bandwidth` (bool), `obfs`, `obfs-password` (note the **hyphen**) |
| `anytls` | `server_port`, `server_name`, `padding_scheme` |

Every response also carries:

```json
"base_config": {"push_interval": 60, "pull_interval": 60}
```

Note: the V1 `base_config` does **not** include `node_report_min_traffic` /
`device_online_min_traffic` (V2 only), and `routes` is included when the node
has `route_id` set (same `getRoutes` as §3). ETag/304 as in §3.

---

## 8. Node types and how their config differs

Panel node types (one table + model + `ServerService::getServer` case each):

| Type | Table | Protocol value(s) the Go client accepts for `v2node` nodes |
|---|---|---|
| `vmess` (`v2ray` alias) | `v2_server_vmess` | `vmess` |
| `vless` | `v2_server_vless` | `vless` |
| `trojan` | `v2_server_trojan` | `trojan` |
| `shadowsocks` | `v2_server_shadowsocks` | `shadowsocks` |
| `hysteria` (`hysteria2` alias) | `v2_server_hysteria` | `hysteria2` |
| `tuic` | `v2_server_tuic` | `tuic` |
| `anytls` | `v2_server_anytls` | `anytls` |
| **`v2node`** | **`v2_server_v2node`** | any of the above, via the node's `protocol` column |

For `v2node` nodes the panel does **not** validate `protocol`: the single
`v2_server_v2node` row carries the union of all protocol fields (§10) and the
V2 config endpoint returns all of them at once. The Go client switches on
`protocol` (`vmess|trojan|hysteria2|tuic|anytls|vless` → `Security = tls`;
`shadowsocks` → `Security = 0`; anything else → error `unsupport protocol: %s`).
TLS settings (`tls_settings`) carry cert-mode fields the Go client reads:
`server_name`, `server_names`, `dest`, `server_port`, `short_id`, `short_ids`,
`private_key`, `mldsa65Seed`, `xver` (string-encoded uint64), `cert_mode`,
`cert_file`, `key_file`, `tls_cert`, `tls_key`, `provider`, `dns_env`,
`reject_unknown_sni`. Encryption settings carry `mode`, `ticket`,
`server_padding`, `private_key`.

Common node columns (all server tables): `id`, `group_id` (JSON array in
`v2node`/`vless`, varchar elsewhere), `route_id` (JSON array / varchar),
`name`, `parent_id` (nullable, for port-sharing child nodes), `host`, `port`
(display port, may be a range like `10000-20000`), `server_port`, `tags`,
`rate`, `show`, `sort`, `created_at`, `updated_at` (Unix timestamps).

---

## 9. v2board vs v2board-plus node-API differences

`routes/` tree is byte-identical between the repos (same tree SHA), so the
**paths and methods are identical**. Differences are inside the controllers
and the schema:

| Area | `v2board` (1.7.5.2685.2222-en1) | `v2board-plus` (1.7.5.2685.2333) |
|---|---|---|
| V2 config field | no `trusted_x_forwarded_for` | adds `trusted_x_forwarded_for` (and the DB column exists in its `install.sql`, line 446) |
| V2 auth/node errors | `abort(500)` with plain-text message | HTTP 200 JSON `{"status":"fail","message":"..."}` |
| V2 304 handling | `strpos(If-None-Match, $eTag) !== false` → `abort(304)` | exact match `If-None-Match === $eTag` (unquoted sha1) → `response('', 304)` |
| V1 `alive()` | per-user cache get/put in a loop | batch `Cache::many`/`put`, skips non-numeric uids / non-array IP lists, early-returns `{data:true}` on empty body |
| V1 `user()`/`push()`/`config()` | — | identical (no diff) |

---

## 10. Data model (from `database/install.sql` + `app/Models/*`)

All tables use Unix-timestamp `created_at`/`updated_at` (`$dateFormat = 'U'`).

### `v2_server_v2node` (model `ServerV2node`)

```
id int PK AI
group_id varchar(255) NOT NULL        -- JSON array of group ids (cast 'array')
route_id varchar(255) NULL            -- JSON array of route ids (cast 'array')
name varchar(255) NOT NULL
parent_id int NULL
host varchar(255) NOT NULL
listen_ip varchar(255) NOT NULL DEFAULT '0.0.0.0'
port varchar(11) NOT NULL             -- display port (may be a range)
server_port int NOT NULL
tags varchar(255) NULL                -- cast 'array'
rate varchar(11) NOT NULL             -- traffic multiplier, applied server-side (§5)
show tinyint(1) NOT NULL DEFAULT 0
sort int NULL
protocol varchar(24) NOT NULL         -- vmess|vless|trojan|shadowsocks|hysteria2|tuic|anytls
tls tinyint(1) NOT NULL               -- 0 none, 1 TLS, 2 Reality
tls_settings text NULL                -- JSON (cast 'array')
flow varchar(64) NULL                 -- vless flow
network varchar(11) NOT NULL          -- transport: tcp|ws|grpc|...
network_settings text NULL            -- JSON (cast 'array')
encryption varchar(64) NULL           -- vless encryption
encryption_settings text NULL         -- JSON (cast 'array')
disable_sni tinyint(1) NOT NULL DEFAULT 0   -- tuic (NOT returned by V2 config)
udp_relay_mode varchar(64) NULL           -- tuic (NOT returned by V2 config)
zero_rtt_handshake tinyint(1) NOT NULL DEFAULT 0  -- tuic
congestion_control varchar(64) NULL         -- tuic
cipher varchar(64) NULL               -- shadowsocks cipher
up_mbps int NOT NULL                  -- hysteria
down_mbps int NOT NULL                -- hysteria
obfs varchar(64) NULL                 -- hysteria1 obfs password / hysteria2 obfs type
obfs_password varchar(255) NULL       -- hysteria2 obfs password
padding_scheme text NULL              -- anytls, JSON (cast 'array')
created_at / updated_at int NOT NULL
-- v2board-plus ONLY: trusted_x_forwarded_for varchar(255) NULL
```

### `v2_user` (model `User`) — fields relevant to nodes

```
id int PK AI, email varchar(64) UNIQUE NOT NULL, password varchar(64) NOT NULL,
uuid varchar(36) NOT NULL,
u bigint DEFAULT 0, d bigint DEFAULT 0,            -- used upload / download (bytes)
transfer_enable bigint DEFAULT 0,                  -- total quota (bytes)
expired_at bigint DEFAULT 0,                       -- unix ts; 0/NULL = never expires
group_id int NULL, plan_id int NULL,
speed_limit int NULL,                              -- bytes/s? (0/NULL = unlimited)
device_limit int NULL,                             -- max online IPs (NULL = unlimited)
banned tinyint(1) DEFAULT 0,
token char(32) UNIQUE NOT NULL,                    -- user subscription token (not the node token)
balance int DEFAULT 0, ...
created_at / updated_at int NOT NULL
```

### `v2_server_route` (model `ServerRoute`)

```
id int PK AI, remarks varchar(255) NOT NULL,
match text NOT NULL,            -- JSON array of match strings, decoded to array by getRoutes()
action varchar(11) NOT NULL,    -- e.g. block/proxy (exact value set not enumerated in audited code)
action_value text NULL,
created_at / updated_at int NOT NULL
```

### `v2_stat_server` (model `StatServer`)

```
id int PK AI, server_id int NOT NULL, server_type char(11) NOT NULL,  -- e.g. 'v2node'
u bigint NOT NULL, d bigint NOT NULL,
record_type char(1) NOT NULL,   -- 'd' day ('m' month is a stub, never written)
record_at int NOT NULL,         -- unix ts of 00:00 of the day
created_at / updated_at int NOT NULL
UNIQUE (server_id, server_type, record_at)
```

### `v2_stat_user` (model `StatUser`)

```
id int PK AI, user_id int NOT NULL, server_rate decimal(10,2) NOT NULL,
u bigint NOT NULL, d bigint NOT NULL,
record_type char(2) NOT NULL,   -- 'd'
record_at int NOT NULL,         -- unix ts of 00:00 of the day
created_at / updated_at int NOT NULL
UNIQUE (server_rate, user_id, record_at)
```

### `v2_server_log` (model `ServerLog`) — anomaly

`ServerService::log()` writes per-user/per-server hourly rows
(`user_id, server_id, u, d, rate, method, log_at`, skipping totals < 10240
bytes) into table `v2_server_log`, but **no `CREATE TABLE v2_server_log`
exists in `database/install.sql`** (and `database/migrations/` contains only
the stock `failed_jobs` migration). It may be created by a migration/update
script not present in the repo, or the `log()` path may be dead/broken.
The v2node push path does **not** use `log()` — it uses the three jobs in §5 —
so this does not affect the Rust rewrite.

### Other node tables (summary)

`v2_server_vmess` (columns include camelCase `networkSettings`, `tlsSettings`,
`rules`, `ruleSettings`, `dnsSettings` as text), `v2_server_vless`,
`v2_server_trojan`, `v2_server_shadowsocks` (`cipher`, `obfs`, `obfs_settings`),
`v2_server_hysteria` (`version`, `up_mbps`, `down_mbps`, `obfs`,
`obfs_password`, `server_name`, `insecure`), `v2_server_tuic`
(`server_name`, `insecure`, `disable_sni`, `udp_relay_mode`,
`zero_rtt_handshake`, `congestion_control`), `v2_server_anytls`
(`server_name`, `insecure`, `padding_scheme`). All share the common columns
listed in §8.

---

## 11. What the Go client does with all of this (for the Rust rewrite)

Client config (`conf.NodeConfig`): `ApiHost`, `NodeID`, `ApiKey`
(= `token`), `Timeout` (default 15 s), `RetryCount` (default 1).
Base URL = `ApiHost`; `User-Agent: v2node go-resty/<ver> (...)`.

Loop (from `node/task.go`, `node/controller.go`):

- Every `pull_interval`: `GET /api/v2/server/config` (with stored ETag);
  on change → reload node. Then `GET /api/v1/server/UniProxy/user`
  (msgpack, ETag) and `GET /api/v1/server/UniProxy/alivelist`.
- Every `push_interval`: `POST /api/v1/server/UniProxy/push` with the
  accumulated per-user `[upload, download]` deltas, and
  `POST /api/v1/server/UniProxy/alive` with per-user online IPs
  (only users with `device_limit > 0` are tracked for alive reporting;
  the alive payload is gated by `device_online_min_traffic` /
  `node_report_min_traffic` thresholds from `base_config` in the node core,
  not by the panel).

---

## 12. Mismatches / traps for the Rust rewrite (panel vs Go client)

1. **V2 config has no `server_name` / `host`.** The Go `CommonNode` struct
   declares `server_name` (`json:"server_name"`), but the V2 config response
   never includes it (only `tls_settings.server_name` exists). It silently
   decodes as `""`. If the Rust core needs an SNI/host, take it from
   `tls_settings`, not from a top-level field. (The V1 trojan/hysteria/anytls
   configs *do* return top-level `server_name`/`host`.)
2. **`trusted_x_forwarded_for` exists only on v2board-plus.** The Go struct
   declares it; on plain `v2board` it decodes as nil. Rust must treat it as
   optional.
3. **V1 vs V2 key casing.** V2 uses `network_settings` (snake_case); V1
   UniProxy vmess/vless/trojan use `networkSettings` (camelCase). Do not
   share one struct for both.
4. **Hysteria v2 obfs key has a hyphen in V1** (`obfs-password`) vs
   underscore in V2 (`obfs_password`). V2 is the one v2node uses.
5. **ETag round-trip breaks on v2board-plus.** The panel sends
   `ETag: "<sha1>"` (quoted). `v2board` matches by substring, so re-sending
   the quoted value yields 304. `v2board-plus` compares the raw header to the
   **unquoted** sha1 (`===`), so a client that echoes the quoted ETag never
   gets a 304 from plus (it just re-downloads the full config every poll).
   The Go client echoes the header verbatim and is affected. The Rust client
   should strip quotes before comparing/sending, or send the raw sha1.
   (The Go client also keeps a SHA-256 hash of the config body as a second
   change detector, which masks this.)
6. **Error signalling differs by panel version** (§1): 500 aborts on
   `v2board`, 200 + `{"status":"fail",...}` on `v2board-plus`. The Go client
   checks neither — a bad token surfaces as a confusing JSON-decode or
   `unsupport protocol: ` error. Rust should check the status code and the
   `status` field explicitly before decoding.
7. **Go's `node_type` is hard-coded to `v2node` for every call**, and the V2
   config endpoint ignores it (type hard-coded server-side). The Rust client
   must still send it — the V1 UniProxy constructor requires it to resolve
   the node row.
8. **`user()` strips nulls.** A user with no `speed_limit`/`device_limit`
   has those keys *absent*, not null. Deserializers must treat them as
   `Option`.
9. **`rate` is a string column, applied server-side.** The node sends raw
   bytes; the panel multiplies by `rate` in Redis and stores raw values in
   the stat tables. Do not pre-multiply on the node.
10. **Push payload shape is positional** (`{uid: [up, down]}`), not
    `{"uid":…, "upload":…, "download":…}`. Same for `alive`
    (`{uid: [ip, …]}`).
11. **`v2_server_log` table missing from `install.sql`** (§10) — only
    relevant if the Rust rewrite ever calls `ServerService::log()`-style
    reporting; the push path does not.
12. **`device_limit_mode` changes the alive count** (distinct IPs vs summed
    IPs across nodes, §6) — panel-side only, but it determines what
    `alivelist` returns, so the Rust limiter must not second-guess the
    number.
13. **`tls` is an int, not a bool**: 0 = none, 1 = TLS, 2 = Reality
    (Go constants `None/Tls/Reality`). `zero_rtt_handshake` is returned as
    a real JSON bool by the panel (`? true : false`).
14. **No `v2node` case in V1 `UniProxyController@config`.** If the Rust
    client ever calls V1 config with `node_type=v2node`, the panel returns
    only `base_config` (+ `routes`) — the `$response` array is otherwise
    empty. Use V2 `/api/v2/server/config` for v2node nodes.

## 13. Open items (could not be established from the repo via MCP)

- Runtime source of the `v2board.*` config values (`server_token`,
  `server_push_interval`, `server_pull_interval`,
  `server_node_report_min_traffic`, `server_device_online_min_traffic`,
  `device_limit_mode`): no `config/v2board.php`, no `v2_config` table in
  `install.sql`, no matching `.env` keys. Values are only observable in the
  live config response.
- The allowed values of `v2_server_route.action` are not enumerated anywhere
  in the audited code.
- `getAvailableUsers` uses `whereIn('group_id', $groupId)` where `$groupId`
  is the node's `group_id` JSON array; a node with an empty group list
  returns no users (no fallback).
