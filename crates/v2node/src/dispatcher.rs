//! Dispatcher / routing — Phase 3.
//!
//! Rules come from the panel (`CommonNode.routes`, Go
//! `core/custom.go`). Actions (Go `RouterConfig`):
//!   * `dns` — send the domain to a custom DNS server (handled by
//!     the DNS config, not the dispatcher)
//!   * `block` — domain match -> Block
//!   * `block_ip` — IP match -> Block
//!   * `block_port` — port match -> Block
//!   * `protocol` — protocol match -> Block
//!   * `route` — domain match -> outbound named by `action_value`
//!   * `route_ip` — IP match -> outbound named by `action_value`
//!   * `default_out` — catch-all -> outbound named by `action_value`
//!
//! Plus the always-first rule: UDP port 53 -> `dns_out`.
//!
//! First matching rule wins; default is the `Default` (freedom) outbound.

/// Routing decision for a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// Send through the default (freedom) outbound.
    Default,
    /// Send through a named outbound (from a `route`/`route_ip`/
    /// `default_out` action value).
    Outbound(String),
    /// DNS outbound (`dns_out`).
    Dns,
    /// Drop the connection.
    Block,
}

/// What a rule matches on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Match {
    Domain(Vec<String>),
    Ip(Vec<String>),
    Port(Vec<u16>),
    Protocol(Vec<String>),
    /// Catch-all (default_out).
    Any,
}

/// A single routing rule (panel `Route`).
#[derive(Debug, Clone)]
pub struct Rule {
    pub inbound_tag: String,
    pub r#match: Match,
    pub route: Route,
}

/// The dispatcher: ordered rules, first match wins.
#[derive(Debug, Default)]
pub struct Dispatcher {
    pub rules: Vec<Rule>,
}

impl Dispatcher {
    pub fn new() -> Self {
        Self::default()
    }

    /// Decide the route for a connection to `domain` (if known),
    /// `ip`, `port`, using `protocol` name. `inbound_tag` scopes
    /// rules to the inbound they came from (Go sets `inboundTag` on
    /// every panel rule).
    pub fn route(
        &self,
        inbound_tag: &str,
        domain: Option<&str>,
        ip: Option<&str>,
        port: u16,
        protocol: Option<&str>,
    ) -> Route {
        // Always-first Go rule: UDP/53 -> dns_out.
        if port == 53 {
            return Route::Dns;
        }
        for rule in &self.rules {
            if rule.inbound_tag != inbound_tag {
                continue;
            }
            let matched = match &rule.r#match {
                Match::Domain(domains) => domain
                    .map(|d| {
                        domains.iter().any(|m| {
                            d == m
                                || (d.len() > m.len() + 1
                                    && d.ends_with(m.as_str())
                                    && d.as_bytes()[d.len() - m.len() - 1] == b'.')
                        })
                    })
                    .unwrap_or(false),
                Match::Ip(ips) => ip.map(|i| ips.iter().any(|m| i == m)).unwrap_or(false),
                Match::Port(ports) => ports.contains(&port),
                Match::Protocol(protos) => protocol
                    .map(|p| protos.iter().any(|m| p == m))
                    .unwrap_or(false),
                Match::Any => true,
            };
            if matched {
                return rule.route.clone();
            }
        }
        Route::Default
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dispatcher() -> Dispatcher {
        Dispatcher {
            rules: vec![
                Rule {
                    inbound_tag: "t1".into(),
                    r#match: Match::Domain(vec!["blocked.example.com".into()]),
                    route: Route::Block,
                },
                Rule {
                    inbound_tag: "t1".into(),
                    r#match: Match::Ip(vec!["10.0.0.1".into()]),
                    route: Route::Block,
                },
                Rule {
                    inbound_tag: "t1".into(),
                    r#match: Match::Any,
                    route: Route::Outbound("custom".into()),
                },
            ],
        }
    }

    #[test]
    fn default_route_is_default_outbound() {
        assert_eq!(
            Dispatcher::new().route("t", Some("example.com"), None, 443, None),
            Route::Default
        );
    }

    #[test]
    fn dns_port_53_goes_to_dns_out() {
        assert_eq!(
            Dispatcher::new().route("t", None, None, 53, None),
            Route::Dns
        );
    }

    #[test]
    fn blocked_domain_and_ip() {
        let d = dispatcher();
        assert_eq!(
            d.route("t1", Some("blocked.example.com"), None, 443, None),
            Route::Block
        );
        assert_eq!(
            d.route("t1", None, Some("10.0.0.1"), 443, None),
            Route::Block
        );
    }

    #[test]
    fn catch_all_outbound_and_tag_scoping() {
        let d = dispatcher();
        assert_eq!(
            d.route("t1", Some("other.com"), None, 443, None),
            Route::Outbound("custom".into())
        );
        // Rules from another inbound do not apply.
        assert_eq!(
            d.route("t2", Some("other.com"), None, 443, None),
            Route::Default
        );
    }
}
