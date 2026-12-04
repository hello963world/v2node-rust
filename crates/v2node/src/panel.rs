//! V2Board panel API client.
//!
//! Contract (Go audit, `api/v2board/`): auth is query-string only on
//! every request — `?node_type=v2node&node_id=<id>&token=<ApiKey>`.
//!
//! | Method | Path | Purpose |
//! |--------|------|---------|
//! | GET  | `/api/v2/server/config` | Node config (ETag + SHA-256 body-hash dedup; 304 or same hash = no change) |
//! | GET  | `/api/v1/server/UniProxy/user` | User list (`X-Response-Format: msgpack`; msgpack first, JSON fallback) |
//! | GET  | `/api/v1/server/UniProxy/alivelist` | Per-user alive-IP counts (forgiving: errors → empty map) |
//! | POST | `/api/v1/server/UniProxy/push` | Traffic: JSON body `{uid: [upload, download]}` (bytes) |
//! | POST | `/api/v1/server/UniProxy/alive` | Online users: JSON body `{uid: ["ip", ...]}` |

use crate::config::NodeConfig;
use crate::error::Error;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::time::Duration;

// ---------------------------------------------------------------------------
// Panel models (field names are the panel's JSON names, verbatim)
// ---------------------------------------------------------------------------

// Null tolerance: the real panel sends explicit JSON `null` for unset
// fields, and Go's `encoding/json` silently maps null (like a missing
// field) to the zero value. Serde's `default` only covers *missing*
// fields, so every field the panel may null out goes through one of
// these helpers instead. They deserialize an `Option<T>`, so they work
// for the msgpack user list as well as JSON.

/// `null` → `""`.
pub(crate) fn de_null_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(|o| o.unwrap_or_default())
}

/// `null` → empty vec.
pub(crate) fn de_null_vec<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<Vec<T>>::deserialize(deserializer).map(|o| o.unwrap_or_default())
}

/// `null` → `T::default()` (zero for numbers/bools, default struct).
pub(crate) fn de_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Option::<T>::deserialize(deserializer).map(|o| o.unwrap_or_default())
}

/// Node configuration as returned by `GET /api/v2/server/config`.
/// The body is the node object itself, not wrapped in a `data` envelope.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct CommonNode {
    /// "vmess" | "vless" | "trojan" | "shadowsocks" | "hysteria2" | "tuic" | "anytls"
    #[serde(deserialize_with = "de_null_string")]
    pub protocol: String,
    #[serde(deserialize_with = "de_null_string")]
    pub listen_ip: String,
    #[serde(deserialize_with = "de_null_default")]
    pub server_port: u16,
    #[serde(deserialize_with = "de_null_vec")]
    pub routes: Vec<Route>,
    pub base_config: Option<BaseConfig>,
    /// 0 = None, 1 = Tls, 2 = Reality.
    #[serde(deserialize_with = "de_null_default")]
    pub tls: i64,
    #[serde(deserialize_with = "de_null_default")]
    pub tls_settings: TlsSettings,
    /// "tcp" | "ws" | "grpc" | "httpupgrade" | "splithttp" | "xhttp" | "hysteria" | "tuic"
    #[serde(deserialize_with = "de_null_string")]
    pub network: String,
    /// Raw JSON network settings (transport-specific).
    pub network_settings: Option<serde_json::Value>,
    #[serde(deserialize_with = "de_null_vec")]
    pub trusted_x_forwarded_for: Vec<String>,
    /// VLESS: "" or "mlkem768x25519plus".
    #[serde(deserialize_with = "de_null_string")]
    pub encryption: String,
    /// xray `fallbacks` for TLS inbounds (SNI/ALPN/path → dest).
    /// The Go v2node never configured this, so the panel does not
    /// send it today; when present it is honoured (see
    /// `fallback.rs`). Absent → `tls_settings.dest` is used as the
    /// catch-all fallback dest for TLS nodes.
    #[serde(default, deserialize_with = "de_null_vec")]
    pub fallbacks: Vec<crate::fallback::FallbackConfig>,
    #[serde(deserialize_with = "de_null_default")]
    pub encryption_settings: EncSettings,
    #[serde(deserialize_with = "de_null_string")]
    pub server_name: String,
    /// VLESS flow, e.g. "xtls-rprx-vision".
    #[serde(deserialize_with = "de_null_string")]
    pub flow: String,
    /// Shadowsocks cipher.
    #[serde(deserialize_with = "de_null_string")]
    pub cipher: String,
    /// Shadowsocks server key (2022 mode).
    #[serde(deserialize_with = "de_null_string")]
    pub server_key: String,
    #[serde(deserialize_with = "de_null_string")]
    pub congestion_control: String,
    #[serde(deserialize_with = "de_null_default")]
    pub zero_rtt_handshake: bool,
    #[serde(deserialize_with = "de_null_vec")]
    pub padding_scheme: Vec<String>,
    #[serde(deserialize_with = "de_null_default")]
    pub up_mbps: i64,
    #[serde(deserialize_with = "de_null_default")]
    pub down_mbps: i64,
    #[serde(deserialize_with = "de_null_string")]
    pub obfs: String,
    #[serde(deserialize_with = "de_null_string")]
    pub obfs_password: String,
    #[serde(deserialize_with = "de_null_default")]
    pub ignore_client_bandwidth: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Route {
    #[serde(default, deserialize_with = "de_null_default")]
    pub id: i64,
    #[serde(default, deserialize_with = "de_null_vec")]
    pub r#match: Vec<String>,
    /// "dns" | "block" | "block_ip" | "block_port" | "protocol" |
    /// "route" | "route_ip" | "default_out"
    #[serde(default, deserialize_with = "de_null_string")]
    pub action: String,
    /// DNS server address, or a JSON-encoded outbound detour config.
    pub action_value: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct BaseConfig {
    /// Seconds; panel may send int, string or float.
    pub push_interval: serde_json::Value,
    pub pull_interval: serde_json::Value,
    #[serde(deserialize_with = "de_null_default")]
    pub device_online_min_traffic: i64,
    #[serde(deserialize_with = "de_null_default")]
    pub node_report_min_traffic: i64,
}

/// Parse a panel interval (int | string | float seconds) like Go's
/// `intervalToTime`, but without its nil panic: missing/invalid = 0.
pub fn interval_to_secs(v: &serde_json::Value) -> u64 {
    match v {
        serde_json::Value::Number(n) => n
            .as_u64()
            .unwrap_or_else(|| n.as_f64().unwrap_or(0.0) as u64),
        serde_json::Value::String(s) => s.parse::<u64>().unwrap_or(0),
        _ => 0,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct TlsSettings {
    #[serde(deserialize_with = "de_null_string")]
    pub server_name: String,
    #[serde(deserialize_with = "de_null_vec")]
    pub server_names: Vec<String>,
    #[serde(deserialize_with = "de_null_string")]
    pub dest: String,
    #[serde(deserialize_with = "de_null_string")]
    pub server_port: String,
    #[serde(deserialize_with = "de_null_string")]
    pub short_id: String,
    #[serde(deserialize_with = "de_null_vec")]
    pub short_ids: Vec<String>,
    #[serde(deserialize_with = "de_null_string")]
    pub private_key: String,
    #[serde(rename = "mldsa65Seed", deserialize_with = "de_null_string")]
    pub mldsa65_seed: String,
    /// JSON string-encoded number.
    #[serde(deserialize_with = "de_string_u64", default)]
    pub xver: u64,
    /// "none" | "file" | "dns" | "http" | "self" | "remote"
    #[serde(deserialize_with = "de_null_string")]
    pub cert_mode: String,
    #[serde(deserialize_with = "de_null_string")]
    pub cert_file: String,
    #[serde(deserialize_with = "de_null_string")]
    pub key_file: String,
    #[serde(deserialize_with = "de_null_string")]
    pub tls_cert: String,
    #[serde(deserialize_with = "de_null_string")]
    pub tls_key: String,
    /// lego DNS provider name.
    #[serde(deserialize_with = "de_null_string")]
    pub provider: String,
    /// Comma-separated "K=V,K=V".
    #[serde(deserialize_with = "de_null_string")]
    pub dns_env: String,
    /// "1" => true.
    #[serde(deserialize_with = "de_null_string")]
    pub reject_unknown_sni: String,
}

fn de_string_u64<'de, D>(d: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = serde_json::Value::deserialize(d)?;
    Ok(match v {
        serde_json::Value::String(s) => s.parse().unwrap_or(0),
        serde_json::Value::Number(n) => n.as_u64().unwrap_or(0),
        _ => 0,
    })
}

impl TlsSettings {
    pub fn effective_server_names(&self) -> Vec<String> {
        if !self.server_names.is_empty() {
            self.server_names.clone()
        } else if !self.server_name.is_empty() {
            vec![self.server_name.clone()]
        } else {
            Vec::new()
        }
    }

    pub fn primary_server_name(&self) -> String {
        self.effective_server_names()
            .into_iter()
            .next()
            .unwrap_or_default()
    }

    pub fn effective_short_ids(&self) -> Vec<String> {
        if !self.short_ids.is_empty() {
            self.short_ids.clone()
        } else if !self.short_id.is_empty() {
            vec![self.short_id.clone()]
        } else {
            Vec::new()
        }
    }

    pub fn reject_unknown_sni(&self) -> bool {
        self.reject_unknown_sni == "1"
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct EncSettings {
    #[serde(deserialize_with = "de_null_string")]
    pub mode: String,
    #[serde(deserialize_with = "de_null_string")]
    pub ticket: String,
    #[serde(deserialize_with = "de_null_string")]
    pub server_padding: String,
    #[serde(deserialize_with = "de_null_string")]
    pub private_key: String,
}

/// Derived certificate info (built by the client, not from JSON).
#[derive(Debug, Clone, Default)]
pub struct CertInfo {
    pub cert_mode: String,
    pub cert_file: String,
    pub key_file: String,
    pub tls_cert: String,
    pub tls_key: String,
    pub email: String,
    pub cert_domain: String,
    pub dns_env: HashMap<String, String>,
    pub provider: String,
    pub reject_unknown_sni: bool,
}

impl CertInfo {
    pub fn from(node: &CommonNode, node_id: i64) -> Self {
        let ts = &node.tls_settings;
        let cert_file = if ts.cert_file.is_empty() {
            format!("/etc/v2node/{}{}.cer", node.protocol, node_id)
        } else {
            ts.cert_file.clone()
        };
        let key_file = if ts.key_file.is_empty() {
            format!("/etc/v2node/{}{}.key", node.protocol, node_id)
        } else {
            ts.key_file.clone()
        };
        let mut dns_env = HashMap::new();
        for pair in ts.dns_env.split(',') {
            if let Some((k, v)) = pair.split_once('=') {
                dns_env.insert(k.to_string(), v.to_string());
            }
        }
        Self {
            cert_mode: ts.cert_mode.clone(),
            cert_file,
            key_file,
            tls_cert: ts.tls_cert.clone(),
            tls_key: ts.tls_key.clone(),
            email: "node@v2board.com".to_string(),
            cert_domain: ts.primary_server_name(),
            dns_env,
            provider: ts.provider.clone(),
            reject_unknown_sni: ts.reject_unknown_sni(),
        }
    }
}

/// Check a panel response body for the v2board-plus error envelope
/// (`200 + {"status": "fail", "message": ...}`). The Go client
/// checks neither the status nor this field; we do, so a bad token
/// surfaces as a clear error instead of a confusing decode error.
fn check_panel_status(body: &[u8]) -> Result<(), Error> {
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) {
        if v.get("status").and_then(|s| s.as_str()) == Some("fail") {
            let msg = v
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("panel reported failure");
            return Err(Error::Panel(format!("panel: {msg}")));
        }
    }
    Ok(())
}

/// v2board-plus compares the ETag header to the *unquoted* sha1, so
/// echoing a quoted ETag (`ETag: "<sha1>"`) never yields a 304.
/// Strip surrounding quotes when storing (V2BOARD_AUDIT.md §12.5).
fn unquote_etag(v: &str) -> &str {
    v.trim_matches('"')
}

/// A panel user. Speed limit in Mbps (0 = unlimited); device limit
/// is a count of concurrent IPs (0 = unlimited).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserInfo {
    #[serde(default, deserialize_with = "de_null_default")]
    pub id: i64,
    #[serde(default, deserialize_with = "de_null_string")]
    pub uuid: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub speed_limit: i64,
    #[serde(default, deserialize_with = "de_null_default")]
    pub device_limit: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct UserListBody {
    #[serde(deserialize_with = "de_null_vec")]
    pub users: Vec<UserInfo>,
}

/// Node info after parsing: the panel node plus derived values.
#[derive(Debug, Clone)]
pub struct NodeInfo {
    pub id: i64,
    /// Protocol string, e.g. "vless".
    pub node_type: String,
    /// 0 = None, 1 = Tls, 2 = Reality.
    pub security: i64,
    pub push_interval: Duration,
    pub pull_interval: Duration,
    /// Tag: `[<ApiHost>]-<type>:<id>`, e.g. `[https://example.com/]-vless:1`.
    pub tag: String,
    pub common: CommonNode,
    pub cert: CertInfo,
}

// ---------------------------------------------------------------------------
// Panel API trait + client
// ---------------------------------------------------------------------------

/// The panel operations the node needs. A trait (not a concrete
/// type) so the sync logic can be tested against a fake panel, and
/// so a future panel flavour (e.g. a different V2Board fork) can be
/// swapped in without touching `node`.
pub trait PanelApi: Send + Sync {
    fn get_node_info(
        &self,
    ) -> impl std::future::Future<Output = Result<Option<NodeInfo>, Error>> + Send;
    fn get_user_list(
        &self,
    ) -> impl std::future::Future<Output = Result<Option<Vec<UserInfo>>, Error>> + Send;
    fn get_user_alive(&self) -> impl std::future::Future<Output = HashMap<i64, i64>> + Send;
    fn report_user_traffic(
        &self,
        traffic: &[(i64, i64, i64)],
    ) -> impl std::future::Future<Output = Result<(), Error>> + Send;
    fn report_node_online_users(
        &self,
        online: &HashMap<i64, Vec<String>>,
    ) -> impl std::future::Future<Output = Result<(), Error>> + Send;
}

/// Builder for `PanelClient` (builder pattern: every field has a
/// default except the three the panel requires).
#[derive(Debug, Default)]
pub struct PanelClientBuilder {
    api_host: String,
    api_key: String,
    node_id: i64,
    timeout_secs: u64,
}

impl PanelClientBuilder {
    pub fn new() -> Self {
        Self {
            timeout_secs: 15,
            ..Default::default()
        }
    }

    pub fn api_host(mut self, host: impl Into<String>) -> Self {
        self.api_host = host.into();
        self
    }

    pub fn api_key(mut self, key: impl Into<String>) -> Self {
        self.api_key = key.into();
        self
    }

    pub fn node_id(mut self, id: i64) -> Self {
        self.node_id = id;
        self
    }

    pub fn timeout_secs(mut self, secs: u64) -> Self {
        self.timeout_secs = secs;
        self
    }

    pub fn build(self) -> Result<PanelClient, Error> {
        let http = reqwest::Client::builder()
            .user_agent(format!("v2node-rust/{}", crate::version()))
            .timeout(Duration::from_secs(self.timeout_secs))
            .build()?;
        Ok(PanelClient {
            http,
            api_host: self.api_host.trim_end_matches('/').to_string(),
            api_key: self.api_key,
            node_id: self.node_id,
            node_etag: tokio::sync::Mutex::new(None),
            user_etag: tokio::sync::Mutex::new(None),
            response_body_hash: tokio::sync::Mutex::new(None),
        })
    }
}

/// Client for the V2Board panel API.
#[derive(Debug)]
pub struct PanelClient {
    http: reqwest::Client,
    api_host: String,
    api_key: String,
    node_id: i64,
    node_etag: tokio::sync::Mutex<Option<String>>,
    user_etag: tokio::sync::Mutex<Option<String>>,
    response_body_hash: tokio::sync::Mutex<Option<String>>,
}

impl PanelClient {
    pub fn builder() -> PanelClientBuilder {
        PanelClientBuilder::new()
    }

    pub fn new(config: &NodeConfig) -> Result<Self, Error> {
        PanelClientBuilder::new()
            .api_host(&config.api_host)
            .api_key(&config.api_key)
            .node_id(config.node_id)
            .timeout_secs(config.timeout_secs())
            .build()
    }

    fn query(&self) -> Vec<(String, String)> {
        vec![
            ("node_id".to_string(), self.node_id.to_string()),
            ("node_type".to_string(), "v2node".to_string()),
            ("token".to_string(), self.api_key.clone()),
        ]
    }

    /// GET /api/v2/server/config. Returns `Ok(None)` on 304 or on a
    /// body identical to the last one (SHA-256 dedup) — "no change".
    pub async fn get_node_info(&self) -> Result<Option<NodeInfo>, Error> {
        let mut req = self
            .http
            .get(format!("{}/api/v2/server/config", self.api_host))
            .query(&self.query());
        if let Some(etag) = self.node_etag.lock().await.clone() {
            req = req.header("If-None-Match", etag);
        }
        let resp = req.send().await?;
        if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
            return Ok(None);
        }
        let resp = resp.error_for_status()?;
        if let Some(etag) = resp.headers().get("ETag") {
            if let Ok(v) = etag.to_str() {
                *self.node_etag.lock().await = Some(unquote_etag(v).to_string());
            }
        }
        let body = resp.bytes().await?;
        check_panel_status(&body)?;
        let hash = format!("{:x}", Sha256::digest(&body));
        if *self.response_body_hash.lock().await == Some(hash.clone()) {
            return Ok(None);
        }
        *self.response_body_hash.lock().await = Some(hash);
        let common: CommonNode = serde_json::from_slice(&body)?;
        Ok(Some(self.to_node_info(common)))
    }
}
impl PanelApi for PanelClient {
    async fn get_node_info(&self) -> Result<Option<NodeInfo>, Error> {
        self.get_node_info().await
    }

    async fn get_user_list(&self) -> Result<Option<Vec<UserInfo>>, Error> {
        self.get_user_list().await
    }

    async fn get_user_alive(&self) -> HashMap<i64, i64> {
        self.get_user_alive().await
    }

    async fn report_user_traffic(&self, traffic: &[(i64, i64, i64)]) -> Result<(), Error> {
        self.report_user_traffic(traffic).await
    }

    async fn report_node_online_users(
        &self,
        online: &HashMap<i64, Vec<String>>,
    ) -> Result<(), Error> {
        self.report_node_online_users(online).await
    }
}

impl PanelClient {
    fn to_node_info(&self, common: CommonNode) -> NodeInfo {
        let (push, pull) = match &common.base_config {
            Some(bc) => (
                interval_to_secs(&bc.push_interval),
                interval_to_secs(&bc.pull_interval),
            ),
            None => (0, 0),
        };
        let cert = CertInfo::from(&common, self.node_id);
        NodeInfo {
            id: self.node_id,
            node_type: common.protocol.clone(),
            security: common.tls,
            push_interval: Duration::from_secs(push),
            pull_interval: Duration::from_secs(pull),
            tag: format!("[{}]-{}:{}", self.api_host, common.protocol, self.node_id),
            common,
            cert,
        }
    }

    /// GET /api/v1/server/UniProxy/user. Returns `Ok(None)` on 304.
    /// Tries msgpack first (panel sends `application/x-msgpack` when
    /// it honours `X-Response-Format: msgpack`), JSON otherwise.
    pub async fn get_user_list(&self) -> Result<Option<Vec<UserInfo>>, Error> {
        let mut req = self
            .http
            .get(format!("{}/api/v1/server/UniProxy/user", self.api_host))
            .query(&self.query())
            .header("X-Response-Format", "msgpack");
        if let Some(etag) = self.user_etag.lock().await.clone() {
            req = req.header("If-None-Match", etag);
        }
        let resp = req.send().await?;
        if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
            return Ok(None);
        }
        let resp = resp.error_for_status()?;
        if let Some(etag) = resp.headers().get("ETag") {
            if let Ok(v) = etag.to_str() {
                *self.user_etag.lock().await = Some(unquote_etag(v).to_string());
            }
        }
        let is_msgpack = resp
            .headers()
            .get("Content-Type")
            .and_then(|v| v.to_str().ok())
            .map(|ct| ct.contains("application/x-msgpack"))
            .unwrap_or(false);
        let body = resp.bytes().await?;
        if !is_msgpack {
            check_panel_status(&body)?;
        }
        if is_msgpack {
            let list: UserListBody = rmp_serde::from_slice(&body)
                .map_err(|e| Error::Panel(format!("decode user list (msgpack): {e}")))?;
            Ok(Some(list.users))
        } else {
            let list: UserListBody = serde_json::from_slice(&body)
                .map_err(|e| Error::Panel(format!("decode user list (json): {e}")))?;
            Ok(Some(list.users))
        }
    }

    /// GET /api/v1/server/UniProxy/alivelist. Forgiving like Go:
    /// any error / bad status / bad body returns an empty map.
    pub async fn get_user_alive(&self) -> HashMap<i64, i64> {
        #[derive(Deserialize)]
        struct AliveMap {
            #[serde(default)]
            alive: HashMap<i64, i64>,
        }
        let Ok(resp) = self
            .http
            .get(format!(
                "{}/api/v1/server/UniProxy/alivelist",
                self.api_host
            ))
            .query(&self.query())
            .send()
            .await
        else {
            return HashMap::new();
        };
        if !resp.status().is_success() {
            return HashMap::new();
        }
        let Ok(body) = resp.bytes().await else {
            return HashMap::new();
        };
        serde_json::from_slice::<AliveMap>(&body)
            .map(|m| m.alive)
            .unwrap_or_default()
    }

    /// POST /api/v1/server/UniProxy/push — body `{uid: [upload, download]}`.
    /// Go does not check the HTTP status; only transport errors fail.
    pub async fn report_user_traffic(&self, traffic: &[(i64, i64, i64)]) -> Result<(), Error> {
        let body: HashMap<i64, [i64; 2]> = traffic
            .iter()
            .map(|&(uid, up, down)| (uid, [up, down]))
            .collect();
        self.http
            .post(format!("{}/api/v1/server/UniProxy/push", self.api_host))
            .query(&self.query())
            .json(&body)
            .send()
            .await?;
        Ok(())
    }

    /// POST /api/v1/server/UniProxy/alive — body `{uid: ["ip", ...]}`.
    pub async fn report_node_online_users(
        &self,
        online: &HashMap<i64, Vec<String>>,
    ) -> Result<(), Error> {
        self.http
            .post(format!("{}/api/v1/server/UniProxy/alive", self.api_host))
            .query(&self.query())
            .json(online)
            .send()
            .await?;
        Ok(())
    }
}

/// Diff two user lists by UUID, like Go's `compareUserList`:
/// added = UUID not in old; deleted = UUID in old but not new;
/// modified = UUID in both but SpeedLimit or DeviceLimit differs.
/// (An Id change alone is NOT detected — matching Go behaviour.)
pub fn compare_user_lists(
    old: &[UserInfo],
    new: &[UserInfo],
) -> (Vec<UserInfo>, Vec<UserInfo>, Vec<UserInfo>) {
    let old_by_uuid: HashMap<&str, &UserInfo> = old.iter().map(|u| (u.uuid.as_str(), u)).collect();
    let new_by_uuid: HashMap<&str, &UserInfo> = new.iter().map(|u| (u.uuid.as_str(), u)).collect();
    let mut added = Vec::new();
    let mut modified = Vec::new();
    for u in new {
        match old_by_uuid.get(u.uuid.as_str()) {
            None => added.push(u.clone()),
            Some(o) if o.speed_limit != u.speed_limit || o.device_limit != u.device_limit => {
                modified.push(u.clone())
            }
            _ => {}
        }
    }
    let mut deleted = Vec::new();
    for u in old {
        if !new_by_uuid.contains_key(u.uuid.as_str()) {
            deleted.push(u.clone());
        }
    }
    (added, deleted, modified)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interval_parses_int_string_float() {
        assert_eq!(interval_to_secs(&serde_json::json!(60)), 60);
        assert_eq!(interval_to_secs(&serde_json::json!("90")), 90);
        assert_eq!(interval_to_secs(&serde_json::json!(45.0)), 45);
        assert_eq!(interval_to_secs(&serde_json::json!(null)), 0);
    }

    #[test]
    fn user_diff_detects_add_delete_modify() {
        let old = vec![
            UserInfo {
                id: 1,
                uuid: "a".into(),
                speed_limit: 0,
                device_limit: 0,
            },
            UserInfo {
                id: 2,
                uuid: "b".into(),
                speed_limit: 10,
                device_limit: 0,
            },
            UserInfo {
                id: 3,
                uuid: "c".into(),
                speed_limit: 0,
                device_limit: 0,
            },
        ];
        let new = vec![
            UserInfo {
                id: 1,
                uuid: "a".into(),
                speed_limit: 0,
                device_limit: 0,
            },
            UserInfo {
                id: 2,
                uuid: "b".into(),
                speed_limit: 20,
                device_limit: 0,
            },
            UserInfo {
                id: 4,
                uuid: "d".into(),
                speed_limit: 0,
                device_limit: 0,
            },
        ];
        let (added, deleted, modified) = compare_user_lists(&old, &new);
        assert_eq!(
            added.iter().map(|u| u.uuid.as_str()).collect::<Vec<_>>(),
            vec!["d"]
        );
        assert_eq!(
            deleted.iter().map(|u| u.uuid.as_str()).collect::<Vec<_>>(),
            vec!["c"]
        );
        assert_eq!(
            modified.iter().map(|u| u.uuid.as_str()).collect::<Vec<_>>(),
            vec!["b"]
        );
    }

    #[test]
    fn etag_quotes_are_stripped() {
        assert_eq!(unquote_etag("\"abc123\""), "abc123");
        assert_eq!(unquote_etag("abc123"), "abc123");
    }

    #[test]
    fn panel_fail_envelope_is_an_error() {
        assert!(check_panel_status(br#"{"status":"fail","message":"bad token"}"#).is_err());
        assert!(check_panel_status(br#"{"status":"success","data":{}}"#).is_ok());
        assert!(check_panel_status(br#"{"protocol":"vless"}"#).is_ok());
    }

    #[test]
    fn node_config_parses() {
        let json = r#"{"protocol":"vless","listen_ip":"0.0.0.0","server_port":443,
            "routes":[],"tls":1,"network":"tcp","flow":"xtls-rprx-vision",
            "base_config":{"push_interval":60,"pull_interval":60,
            "device_online_min_traffic":0,"node_report_min_traffic":0},
            "tls_settings":{"server_name":"example.com","cert_mode":"self","xver":"2"}}"#;
        let n: CommonNode = serde_json::from_str(json).unwrap();
        assert_eq!(n.protocol, "vless");
        assert_eq!(n.tls_settings.xver, 2);
        assert_eq!(n.base_config.as_ref().unwrap().node_report_min_traffic, 0);
    }

    #[test]
    fn node_config_real_panel_body_with_nulls_parses() {
        // Verbatim body returned by a real V2Board panel for a
        // VLESS/WS node (2026-12-04): unset fields are explicit JSON
        // nulls, which Go's encoding/json silently mapped to zero
        // values. Serde's `default` only covers *missing* fields, so
        // every nullable field needs null tolerance.
        let json = r#"{"listen_ip":"0.0.0.0","server_port":2052,"network":"ws","network_settings":{"security":"none","path":"/","headers":{"Host":"13.62.45.102"}},"protocol":"vless","tls":0,"tls_settings":{"server_name":"ftp-hetzner.flutterappstore.ir","cert_mode":"none","provider":null,"dns_env":null,"reject_unknown_sni":"0","allow_insecure":"0","fingerprint":"ios"},"encryption":null,"encryption_settings":null,"flow":null,"cipher":null,"congestion_control":null,"zero_rtt_handshake":false,"up_mbps":0,"down_mbps":0,"obfs":null,"obfs_password":null,"padding_scheme":null,"ignore_client_bandwidth":true,"base_config":{"push_interval":60,"pull_interval":60,"node_report_min_traffic":0,"device_online_min_traffic":0}}"#;
        let n: CommonNode = serde_json::from_str(json).unwrap();
        assert_eq!(n.protocol, "vless");
        assert_eq!(n.server_port, 2052);
        assert_eq!(n.network, "ws");
        assert_eq!(n.tls, 0);
        let ws = n.network_settings.as_ref().unwrap();
        assert_eq!(ws["path"], serde_json::json!("/"));
        let bc = n.base_config.as_ref().unwrap();
        assert_eq!(interval_to_secs(&bc.push_interval), 60);
        assert_eq!(interval_to_secs(&bc.pull_interval), 60);
        // Nulls land on Go-compatible zero values.
        assert_eq!(n.encryption, "");
        assert_eq!(n.encryption_settings, EncSettings::default());
        assert_eq!(n.flow, "");
        assert_eq!(n.cipher, "");
        assert_eq!(n.congestion_control, "");
        assert_eq!(n.obfs, "");
        assert_eq!(n.obfs_password, "");
        assert!(n.padding_scheme.is_empty());
        assert!(n.routes.is_empty());
        assert!(n.trusted_x_forwarded_for.is_empty());
        assert_eq!(n.tls_settings.provider, "");
        assert_eq!(n.tls_settings.dns_env, "");
        assert_eq!(n.tls_settings.server_name, "ftp-hetzner.flutterappstore.ir");
    }

    #[test]
    fn user_list_real_panel_shape_parses() {
        // Real panel user shape: only id + uuid; limits absent, and
        // when present they may be explicit nulls.
        let json = r#"{"users":[{"id":1,"uuid":"00000000-0000-4000-8000-000000000000"},{"id":2,"uuid":"00000000-0000-4000-8000-000000000001","speed_limit":null,"device_limit":null}]}"#;
        let body: UserListBody = serde_json::from_str(json).unwrap();
        assert_eq!(body.users.len(), 2);
        assert_eq!(body.users[0].speed_limit, 0);
        assert_eq!(body.users[0].device_limit, 0);
        assert_eq!(body.users[1].speed_limit, 0);
        assert_eq!(body.users[1].device_limit, 0);
    }
}
