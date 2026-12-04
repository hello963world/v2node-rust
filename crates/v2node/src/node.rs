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
        // Cert renewal (Go `renewCertTask`): every 24 h, only for
        // dns/http modes; renewal never reloads the node (Go's
        // lifecycle gap, kept deliberately — the new cert is picked
        // up on the next full reload).
        let renews = matches!(info.cert.cert_mode.as_str(), "dns" | "http");
        let mut renew_tick = tokio::time::interval(Duration::from_secs(24 * 3600));
        renew_tick.tick().await;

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
                _ = renew_tick.tick(), if renews => {
                    match crate::acme::renew_if_needed(&info.cert).await {
                        Ok(true) => tracing::info!("renewed ACME certificate"),
                        Ok(false) => {}
                        Err(e) => tracing::info!(error = %e, "renew cert error"),
                    }
                }
            }
        }
    }

    /// Certificate handling (Go `node/cert.go`).
    /// Modes `none`/`file`/`remote` are handled here; `dns`/`http`
    /// go through ACME (`crate::acme::obtain`) and `self` through
    /// rcgen (`crate::acme::generate_self_signed`). ACME/self
    /// failures are logged, not fatal: the node keeps syncing and
    /// reporting, but the inbound will not serve TLS without a
    /// usable cert (see `start_inbound`).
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
            "self" => {
                if let Err(e) = crate::acme::generate_self_signed(cert, &info.tag) {
                    tracing::error!(error = %e, "failed to generate self-signed certificate");
                }
            }
            "dns" | "http" => {
                if cert.cert_file.is_empty() || cert.key_file.is_empty() {
                    tracing::error!("cert file path or key file path not exist");
                    return;
                }
                if let Err(e) = crate::acme::obtain(cert, &cert.cert_mode).await {
                    tracing::error!(error = %e, mode = %cert.cert_mode, "ACME certificate issuance failed");
                }
            }
            mode => {
                tracing::error!(mode, "unsupported certmode");
            }
        }
    }

    /// Start the proxy inbound for this node (Phase 3, TLS Phase 1,
    /// and transports/REALITY Phase 3c). VLESS, Trojan, VMess and
    /// AnyTLS are served over plain TCP when the node has no TLS
    /// (`security == 0`) and over rustls-terminated TLS when
    /// `security == 1` (cert/key from `info.cert`, written by
    /// `request_cert` for `remote` mode); `security == 2` is REALITY
    /// (see `reality.rs`). The transport (`info.common.network`:
    /// tcp/ws/grpc/httpupgrade/splithttp/xhttp) wraps the stream
    /// before the protocol handler sees it. `shadowsocks` is always
    /// plain TCP — SS has its own encryption and Go forces
    /// `Security == 0` for it (AUDIT.md §5.2) — plus a UDP relay on
    /// the same port (Go `NetworkList: ["tcp", "udp"]`); `vless`
    /// also gets a UDP relay (project framing, see `udp.rs`). If the
    /// security config cannot be loaded the node syncs/reports but
    /// does **not** serve — falling back to plain TCP would expose
    /// user traffic in the clear.
    async fn start_inbound(&self, info: &NodeInfo) {
        match info.node_type.as_str() {
            "vless" | "trojan" | "vmess" | "shadowsocks" | "anytls" => {}
            "hysteria2" | "tuic" => {
                // QUIC path: a UDP socket via quinn, not the TCP
                // listener below.
                self.start_quic_inbound(info).await;
                return;
            }
            other => {
                tracing::warn!(protocol = %other, "protocol not yet implemented; node will sync but not serve");
                return;
            }
        }
        let network = info.common.network.as_str();
        let transport = Arc::new(crate::transport::Transport::from_node(
            network,
            info.common.network_settings.as_ref(),
        ));
        // Vision only works over raw TCP under TLS/REALITY; a panel
        // that configures it with another transport gets a warning
        // and a plain (non-Vision) node instead of a broken one.
        let mut flow = info.common.flow.clone();
        if crate::vision::is_vision_flow(&flow) && network != "tcp" {
            tracing::warn!(
                flow = %flow, network = %network,
                "xtls-rprx-vision requires raw TCP; ignoring the flow for this node"
            );
            flow.clear();
        }
        let is_tls = info.security != 0;
        // Shadowsocks crypto config, validated once at startup:
        // a bad cipher / server_key fails loudly here instead of
        // per connection.
        let ss_config = if info.node_type == "shadowsocks" {
            match crate::shadowsocks::ShadowsocksConfig::from_panel(
                &info.common.cipher,
                &info.common.server_key,
            ) {
                Ok(c) => Some(Arc::new(c)),
                Err(e) => {
                    tracing::error!(error = %e, protocol = %info.node_type, "invalid shadowsocks config; node will sync but not serve");
                    return;
                }
            }
        } else {
            None
        };
        // Security config is loaded once, before binding, so a bad
        // cert or REALITY key fails loudly at startup instead of
        // per connection. Shadowsocks never uses TLS (Go forces
        // Security=0 for it).
        let security = if info.node_type == "shadowsocks" {
            crate::proxy::Security::Plain
        } else {
            match info.security {
                0 => crate::proxy::Security::Plain,
                1 => {
                    // gRPC needs ALPN `h2` so the client picks HTTP/2.
                    let alpn: &[&str] = if network == "grpc" { &["h2"] } else { &[] };
                    match crate::tls::load_server_config_alpn(
                        &info.cert.cert_file,
                        &info.cert.key_file,
                        alpn,
                    ) {
                        Ok(config) => {
                            crate::proxy::Security::Tls(tokio_rustls::TlsAcceptor::from(config))
                        }
                        Err(e) => {
                            tracing::error!(error = %e, protocol = %info.node_type, "failed to load TLS certificate; node will sync but not serve");
                            return;
                        }
                    }
                }
                2 => match crate::reality::RealityConfig::from_settings(
                    &info.common.tls_settings,
                    network == "grpc",
                ) {
                    Ok(config) => crate::proxy::Security::Reality(Arc::new(config)),
                    Err(e) => {
                        tracing::error!(error = %e, protocol = %info.node_type, "invalid REALITY config; node will sync but not serve");
                        return;
                    }
                },
                other => {
                    tracing::warn!(
                        protocol = %info.node_type,
                        security = other,
                        "unknown security mode; node will sync but not serve"
                    );
                    return;
                }
            }
        };
        // AnyTLS runs over TLS (like Trojan): a plain-TCP node must
        // not serve it.
        if info.node_type == "anytls" && matches!(security, crate::proxy::Security::Plain) {
            tracing::warn!(
                protocol = "anytls",
                "AnyTLS requires TLS (security=1); node will sync but not serve"
            );
            return;
        }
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
        // SNI fallback table (xray `fallbacks`, see `fallback.rs`):
        // the panel's `fallbacks` array when present, else the
        // TLS node's `tls_settings.dest` as a single catch-all
        // (for `security == 1` that field is otherwise unused).
        // REALITY nodes get their panel fallbacks if any; their
        // dest fallback already happens inside `reality::accept`.
        let fallbacks = if !info.common.fallbacks.is_empty() {
            crate::fallback::FallbackRouter::from_config(&info.common.fallbacks)
        } else if info.security == 1 {
            crate::fallback::FallbackRouter::catch_all(&info.common.tls_settings.dest)
        } else {
            None
        };
        let ctx = Arc::new(crate::proxy::InboundCtx {
            users: Arc::clone(&self.proxy_users),
            traffic: Arc::clone(&self.traffic),
            limiters: Arc::clone(&self.proxy_limiters),
            tag: info.tag.clone(),
            vmess_replay: Arc::new(std::sync::Mutex::new(crate::vmess::VmessReplay::default())),
            shadowsocks: ss_config,
            flow,
            is_tls,
            network: network.to_string(),
            fallbacks,
        });
        let protocol = info.node_type.clone();
        // UDP relay on the same port (Phase 3a): Shadowsocks serves
        // UDP natively (Go NetworkList ["tcp","udp"]); VLESS UDP
        // uses the project's first-datagram-header framing (see
        // `udp.rs`). A failed UDP bind only logs — the TCP inbound
        // still serves.
        if matches!(protocol.as_str(), "shadowsocks" | "vless") {
            match tokio::net::UdpSocket::bind(&listen).await {
                Ok(sock) => {
                    let ctx2 = Arc::clone(&ctx);
                    let protocol2 = protocol.clone();
                    tokio::spawn(async move {
                        if let Err(e) = crate::udp::serve_udp_inbound(&protocol2, sock, ctx2).await
                        {
                            tracing::error!(error = %e, "udp inbound stopped");
                        }
                    });
                }
                Err(e) => {
                    tracing::error!(listen = %listen, error = %e, "failed to bind UDP inbound");
                }
            }
        }
        let security_name = match info.security {
            0 => "plain",
            1 => "tls",
            _ => "reality",
        };
        tracing::info!(listen = %listen, protocol = %protocol, security = security_name, network = %network, "inbound listening");
        tokio::spawn(async move {
            if let Err(e) = crate::proxy::serve(&protocol, listener, ctx, transport, security).await
            {
                tracing::error!(error = %e, "inbound stopped");
            }
        });
    }

    /// Start a Hysteria2/TUIC inbound on a QUIC (UDP) endpoint.
    /// Unlike the TCP/TLS path, QUIC binds its own UDP socket and
    /// runs `quic::serve_quic_inbound`. Refusals are loud: a node
    /// that cannot serve still syncs users/traffic, but never serves
    /// without its configured TLS or obfuscation.
    async fn start_quic_inbound(&self, info: &NodeInfo) {
        let protocol = info.node_type.as_str();
        // QUIC inbounds are TLS-only: the QUIC handshake needs the cert.
        if info.security != 1 {
            tracing::warn!(
                protocol = %protocol,
                security = info.security,
                "Hysteria2/TUIC require TLS (security=1); node will sync but not serve"
            );
            return;
        }
        // Salamander obfuscation cannot be layered under quinn's
        // public API (the Endpoint takes a plain UdpSocket; there is
        // no packet hook), so a node configured with `obfs` must be
        // refused rather than served without its obfuscation.
        if !info.common.obfs.is_empty() {
            tracing::error!(
                protocol = %protocol,
                "Salamander obfuscation (obfs) is not supported by the Rust QUIC stack; node will sync but not serve"
            );
            return;
        }
        let (alpn, congestion, quic_config) = match protocol {
            "hysteria2" => (
                vec![&b"h3"[..]],
                crate::quic::Congestion::Bbr,
                crate::quic::QuicProtocolConfig::Hysteria2(crate::hysteria2::Hysteria2Config {
                    up_mbps: info.common.up_mbps,
                    down_mbps: info.common.down_mbps,
                    ignore_client_bandwidth: info.common.ignore_client_bandwidth,
                }),
            ),
            _ => (
                vec![&b"h3"[..], &b"tuic"[..]],
                crate::quic::Congestion::parse(&info.common.congestion_control),
                crate::quic::QuicProtocolConfig::Tuic(crate::tuic::TuicConfig {
                    congestion_control: info.common.congestion_control.clone(),
                    zero_rtt_handshake: info.common.zero_rtt_handshake,
                }),
            ),
        };
        let server_config = match crate::quic::server_config_for_node(
            &info.cert.cert_file,
            &info.cert.key_file,
            &alpn,
            congestion,
        ) {
            Ok(c) => c,
            Err(e) => {
                tracing::error!(error = %e, protocol = %protocol, "failed to load TLS certificate for QUIC; node will sync but not serve");
                return;
            }
        };
        let listen_ip = if info.common.listen_ip.is_empty() {
            "0.0.0.0"
        } else {
            &info.common.listen_ip
        };
        let addr: std::net::SocketAddr = match format!("{listen_ip}:{}", info.common.server_port)
            .parse()
        {
            Ok(a) => a,
            Err(e) => {
                tracing::error!(error = %e, protocol = %protocol, "invalid QUIC listen address; node will sync but not serve");
                return;
            }
        };
        let endpoint = match quinn::Endpoint::server(server_config, addr) {
            Ok(e) => e,
            Err(e) => {
                tracing::error!(error = %e, protocol = %protocol, listen = %addr, "failed to bind QUIC endpoint");
                return;
            }
        };
        let ctx = Arc::new(crate::proxy::InboundCtx {
            users: Arc::clone(&self.proxy_users),
            traffic: Arc::clone(&self.traffic),
            limiters: Arc::clone(&self.proxy_limiters),
            tag: info.tag.clone(),
            vmess_replay: Arc::new(std::sync::Mutex::new(crate::vmess::VmessReplay::default())),
            shadowsocks: None,
            flow: String::new(),
            is_tls: true,
            network: protocol.to_string(),
            fallbacks: None,
        });
        let proto = protocol.to_string();
        tracing::info!(listen = %addr, protocol = %proto, security = "tls", "QUIC inbound listening");
        tokio::spawn(async move {
            if let Err(e) =
                crate::quic::serve_quic_inbound(&proto, endpoint, ctx, quic_config).await
            {
                tracing::error!(error = %e, "QUIC inbound stopped");
            }
        });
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
        let proxy_users: HashMap<String, i64> =
            state.users.iter().map(|u| (u.uuid.clone(), u.id)).collect();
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
                Ok(()) => tracing::info!("total {} online users, {} reported", total, online.len()),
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
