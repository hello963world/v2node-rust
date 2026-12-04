//! Node runtime: one `Controller` per node config.
//!
//! Go model (`node/`): fetch node info + users up front, create the
//! limiter, request the certificate, then start periodic tasks:
//!   * node-info monitor — every `pull_interval` (panel, default 60 s)
//!   * traffic report — every `push_interval` (panel, default 60 s)
//!   * cert renewal — every 24 h (only for dns/http cert modes)
//!
//! A node-config change triggers a full reload (in the Go daemon the
//! whole process reloads); here the controller returns
//! `Err(Reload)` so the caller can rebuild it.

use crate::config::NodeConfig;
use crate::error::Error;
use crate::limiter::UserLimiter;
use crate::panel::{compare_user_lists, NodeInfo, PanelClient, UserInfo};
use crate::traffic::TrafficCounter;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;

/// Canonical per-user key, Go `common/format/user.go`:
/// `"<tag>|<uuid>"`.
pub fn user_tag(tag: &str, uuid: &str) -> String {
    format!("{tag}|{uuid}")
}

#[derive(Debug, Default)]
pub struct NodeState {
    /// Node tag: `[<ApiHost>]-<type>:<id>`.
    pub tag: String,
    pub users: Vec<UserInfo>,
    /// `<tag>|<uuid>` -> panel UID.
    pub uid_map: HashMap<String, i64>,
    /// `<tag>|<uuid>` -> limiter.
    pub limiters: HashMap<String, Arc<UserLimiter>>,
    /// UID -> alive IP count (from `/alivelist`, refreshed each pull).
    pub alive_list: HashMap<i64, i64>,
}

/// The node controller: owns its node config, panel client and state.
pub struct NodeController {
    config: NodeConfig,
    client: PanelClient,
    state: Arc<RwLock<NodeState>>,
    traffic: Arc<TrafficCounter>,
    /// uuid -> UID, shared with the proxy inbound (updated on sync).
    proxy_users: crate::proxy::Users,
    /// `<tag>|<uuid>` -> limiter, shared with the proxy inbound.
    proxy_limiters: Arc<RwLock<HashMap<String, Arc<UserLimiter>>>>,
}

impl NodeController {
    pub fn new(config: NodeConfig) -> Result<Self, Error> {
        let client = PanelClient::new(&config)?;
        Ok(Self {
            config,
            client,
            state: Arc::new(RwLock::new(NodeState::default())),
            traffic: Arc::new(TrafficCounter::new()),
            proxy_users: Arc::new(RwLock::new(HashMap::new())),
            proxy_limiters: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    pub fn traffic(&self) -> Arc<TrafficCounter> {
        Arc::clone(&self.traffic)
    }

    /// Run the node until it must reload (node config changed) or
    /// fails. The caller restarts the controller on reload.
    pub async fn run(self) -> crate::Result<()> {
        // First fetch is fatal in Go (`node.New` fails the process).
        let info = self
            .client
            .get_node_info()
            .await?
            .ok_or_else(|| Error::Panel("panel returned no node info".into()))?;
        tracing::info!(
            node_id = self.config.node_id,
            protocol = %info.node_type,
            port = info.common.server_port,
            tag = %info.tag,
            "got nodes info from server"
        );
        self.state.write().await.tag = info.tag.clone();
        self.request_cert(&info).await;
        self.sync_users().await?;
        self.start_inbound(&info).await;

        let pull = interval_or_default(info.pull_interval, 60);
        let push = interval_or_default(info.push_interval, 60);
        let mut pull_tick = tokio::time::interval(pull);
        let mut push_tick = tokio::time::interval(push);
        // First tick fires immediately; Go's tasks are delayed, so skip it.
        pull_tick.tick().await;
        push_tick.tick().await;

        loop {
            tokio::select! {
                _ = pull_tick.tick() => {
                    if self.monitor(&info).await? {
                        // Node config changed: full reload, like Go.
                        tracing::error!("got new node info, reload");
                        return Err(Error::Panel("node config changed, reload required".into()));
                    }
                }
                _ = push_tick.tick() => {
                    self.report_traffic(&info).await;
                }
            }
        }
    }

    /// Certificate handling (Go `node/cert.go`).
    /// Modes: none/file are handled here; dns/http (ACME) and self
    /// are Phase 2 cert work and currently log a warning instead of
    /// failing startup; remote writes panel-provided cert/key files.
    async fn request_cert(&self, info: &NodeInfo) {
        if info.security != 1 {
            return; // Reality (2) and None (0) never request certs.
        }
        let cert = &info.cert;
        match cert.cert_mode.as_str() {
            "" | "none" => {}
            "file" => {
                if cert.cert_file.is_empty() || cert.key_file.is_empty() {
                    tracing::error!("cert file path or key file path not exist");
                }
            }
            "remote" => {
                if cert.tls_cert.is_empty() || cert.tls_key.is_empty() {
                    tracing::error!("tls cert or tls key not exist");
                } else {
                    let _ = tokio::fs::write(&cert.cert_file, &cert.tls_cert).await;
                    let _ = tokio::fs::write(&cert.key_file, &cert.tls_key).await;
                }
            }
            mode => {
                // TODO(phase2-cert): dns/http via ACME, self via rcgen.
                tracing::warn!(mode, "cert mode not yet implemented in Rust rewrite");
            }
        }
    }

    /// Start the proxy inbound for this node (Phase 3 + TLS Phase 1).
    /// `vless`/`trojan`/`vmess` are served over plain TCP when the node has
    /// no TLS (`security == 0`) and over rustls-terminated TLS when
    /// `security == 1` (cert/key from `info.cert`, written by
    /// `request_cert` for `remote` mode). If the TLS config cannot
    /// be loaded the node syncs/reports but does **not** serve —
    /// falling back to plain TCP would expose user traffic in the
    /// clear. `security == 2` (REALITY) still warns and does not
    /// serve; that is a later phase, not half-implemented here.
    async fn start_inbound(&self, info: &NodeInfo) {
        match info.node_type.as_str() {
            "vless" | "trojan" | "vmess" => {}
            other => {
                tracing::warn!(protocol = %other, "protocol not yet implemented; node will sync but not serve");
                return;
            }
        }
        // TLS config is loaded once, before binding, so a bad cert
        // fails loudly at startup instead of per connection.
        let tls_config = if info.security == 1 {
            match crate::tls::load_server_config(&info.cert.cert_file, &info.cert.key_file) {
                Ok(c) => Some(c),
                Err(e) => {
                    tracing::error!(error = %e, protocol = %info.node_type, "failed to load TLS certificate; node will sync but not serve");
                    return;
                }
            }
        } else if info.security == 2 {
            tracing::warn!(
                protocol = %info.node_type,
                security = info.security,
                "REALITY inbound not yet implemented; node will sync but not serve"
            );
            return;
        } else if info.security != 0 {
            tracing::warn!(
                protocol = %info.node_type,
                security = info.security,
                "unknown security mode; node will sync but not serve"
            );
            return;
        } else {
            None
        };
        let listen = format!(
            "{}:{}",
            if info.common.listen_ip.is_empty() {
                "0.0.0.0"
            } else {
                &info.common.listen_ip
            },
            info.common.server_port
        );
        let Ok(listener) = tokio::net::TcpListener::bind(&listen).await else {
            tracing::error!(listen = %listen, "failed to bind inbound");
            return;
        };
        let ctx = Arc::new(crate::proxy::InboundCtx {
            users: Arc::clone(&self.proxy_users),
            traffic: Arc::clone(&self.traffic),
            limiters: Arc::clone(&self.proxy_limiters),
            tag: info.tag.clone(),
            vmess_replay: Arc::new(std::sync::Mutex::new(crate::vmess::VmessReplay::default())),
        });
        let protocol = info.node_type.clone();
        match tls_config {
            Some(config) => {
                let acceptor = tokio_rustls::TlsAcceptor::from(config);
                tracing::info!(listen = %listen, protocol = %protocol, security = "tls", "inbound listening");
                tokio::spawn(async move {
                    if let Err(e) =
                        crate::proxy::serve_tls_inbound(&protocol, listener, acceptor, ctx).await
                    {
                        tracing::error!(error = %e, "inbound stopped");
                    }
                });
            }
            None => {
                tracing::info!(listen = %listen, protocol = %protocol, "inbound listening");
                tokio::spawn(async move {
                    if let Err(e) = crate::proxy::serve_inbound(&protocol, listener, ctx).await {
                        tracing::error!(error = %e, "inbound stopped");
                    }
                });
            }
        }
    }

    /// Initial user fetch + limiter creation.
    async fn sync_users(&self) -> crate::Result<()> {
        if let Some(users) = self.client.get_user_list().await? {
            self.apply_users(users).await;
        }
        let alive = self.client.get_user_alive().await;
        self.state.write().await.alive_list = alive;
        Ok(())
    }

    /// Apply a fresh user list: diff by UUID, update limiter + state.
    async fn apply_users(&self, new_users: Vec<UserInfo>) {
        let tag = self.current_tag().await;
        let (added, deleted, modified) = {
            let state = self.state.read().await;
            compare_user_lists(&state.users, &new_users)
        };
        if added.is_empty() && deleted.is_empty() && modified.is_empty() {
            return;
        }
        tracing::info!(
            deleted = deleted.len(),
            added = added.len(),
            modified = modified.len(),
            "{} user deleted, {} user added, {} user modified",
            deleted.len(),
            added.len(),
            modified.len()
        );
        let mut state = self.state.write().await;
        for u in &deleted {
            let key = user_tag(&tag, &u.uuid);
            state.limiters.remove(&key);
            state.uid_map.remove(&key);
            self.traffic.delete(&key);
            // Go also kills live links for deleted users (LinkManager).
        }
        for u in added.iter().chain(modified.iter()) {
            let key = user_tag(&tag, &u.uuid);
            state.uid_map.insert(key.clone(), u.id);
            state.limiters.insert(
                key,
                Arc::new(UserLimiter::new(u.id, u.speed_limit, u.device_limit)),
            );
        }
        state.users = new_users;
        // Keep the proxy's user set and limiters in sync.
        let proxy_users: HashMap<String, i64> = state
            .users
            .iter()
            .map(|u| (u.uuid.clone(), u.id))
            .collect();
        *self.proxy_users.write().await = proxy_users;
        *self.proxy_limiters.write().await = state.limiters.clone();
    }

    async fn current_tag(&self) -> String {
        self.state.read().await.tag.clone()
    }

    /// One pull-interval monitor pass. Returns `true` if the node
    /// config changed and a full reload is required.
    async fn monitor(&self, info: &NodeInfo) -> crate::Result<bool> {
        match self.client.get_node_info().await {
            Ok(Some(_)) => return Ok(true),
            Ok(None) => tracing::debug!("node info no change"),
            Err(e) => {
                tracing::error!(tag = %info.tag, error = %e, "get node info failed");
                return Ok(false);
            }
        }
        match self.client.get_user_list().await {
            Ok(Some(users)) => self.apply_users(users).await,
            Ok(None) => tracing::debug!("user list no change"),
            Err(e) => tracing::error!(tag = %info.tag, error = %e, "get user list failed"),
        }
        let alive = self.client.get_user_alive().await;
        self.state.write().await.alive_list = alive;
        Ok(false)
    }

    /// One push-interval traffic + online-device report.
    async fn report_traffic(&self, info: &NodeInfo) {
        let (report_min, device_min) = match &info.common.base_config {
            Some(bc) => (bc.node_report_min_traffic, bc.device_online_min_traffic),
            None => (0, 0),
        };
        let uid_map = self.state.read().await.uid_map.clone();
        let traffic = self
            .traffic
            .take_reportable(report_min, |key| uid_map.get(key).copied().unwrap_or(0));
        if !traffic.is_empty() {
            match self.client.report_user_traffic(&traffic).await {
                Ok(()) => tracing::info!("report {} users traffic", traffic.len()),
                Err(e) => tracing::info!(error = %e, "report user traffic failed"),
            }
        }
        // Online devices: drain per-user IPs, filter out users whose
        // traffic in this window was below device_min KB.
        let low_traffic: std::collections::HashSet<i64> = traffic
            .iter()
            .filter(|&&(_, up, down)| up + down < device_min * 1000)
            .map(|&(uid, _, _)| uid)
            .collect();
        let mut online: HashMap<i64, Vec<String>> = HashMap::new();
        {
            let state = self.state.read().await;
            for (key, limiter) in &state.limiters {
                let uid = match state.uid_map.get(key) {
                    Some(&u) if !low_traffic.contains(&u) => u,
                    _ => continue,
                };
                let ips = limiter.drain_online_ips();
                if !ips.is_empty() {
                    online.entry(uid).or_default().extend(ips);
                }
            }
        }
        if !online.is_empty() {
            let total: usize = online.values().map(|v| v.len()).sum();
            match self.client.report_node_online_users(&online).await {
                Ok(()) => tracing::info!(
                    "total {} online users, {} reported",
                    total,
                    online.len()
                ),
                Err(e) => tracing::info!(error = %e, "report online users failed"),
            }
        }
    }
}

fn interval_or_default(d: Duration, default_secs: u64) -> Duration {
    if d.is_zero() {
        Duration::from_secs(default_secs)
    } else {
        d
    }
}
