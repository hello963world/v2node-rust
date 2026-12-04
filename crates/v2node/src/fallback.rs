//! SNI-based fallback routing (xray `fallbacks`) — Phase 3d.
//!
//! When a VLESS/Trojan inbound runs over TLS (TCP+TLS only, like
//! xray), a connection that fails protocol authentication after the
//! TLS handshake is not dropped: its decrypted bytes are forwarded
//! verbatim to a configured fallback destination (typically the
//! site's real web server on another port), so the port looks like
//! an ordinary HTTPS site to anyone who is not a proxy client.
//!
//! ## Semantics (verified against xray-core, `proxy/trojan/server.go`)
//!
//! A fallback rule is `{name, alpn, path, dest, xver}`:
//!
//! * `name` — TLS SNI to match (empty = any). Matching is
//!   case-insensitive; if no rule's `name` equals the SNI exactly,
//!   the longest configured `name` that is a *substring* of the SNI
//!   wins (`"www.example.com"` matches a rule for `"example.com"`).
//!   If nothing matches, the `""` (default) rule is used; if there
//!   is no default rule, the connection is dropped, not forwarded.
//! * `alpn` — negotiated ALPN to match (empty = any; exact match,
//!   else the `""` rule for that name).
//! * `path` — HTTP request path of the first packet (empty = any).
//!   The path is extracted with xray's fast peek, not a full HTTP
//!   parse: if the first packet is at least 18 bytes and its 5th
//!   byte is not `'*'` (not h2c), scan bytes 4..=8 for a `'/'`
//!   preceded by a space, then read up to the next `'?'`, space,
//!   CR or LF (at most 64 bytes in). Only when a rule with a
//!   non-empty `path` exists for the matched (name, alpn) is the
//!   path extracted at all.
//! * `dest` — `"host:port"`, a bare port (`80` / `"80"` → the
//!   panel's web server on `localhost:80`, per xray ≥ v25.7.26),
//!   or a hostname (port defaults to 443). Unix-socket dests are
//!   not supported here (see `FallbackRouter::from_config`).
//! * `xver` — PROXY protocol version to prepend (0 = none, 1 = v1
//!   text, 2 = v2 binary). When the peer/local addresses cannot be
//!   determined, v1 sends `PROXY UNKNOWN` and v2 sends the
//!   v2-LOCAL header, exactly like xray.
//!
//! The match is a 3-level cascade (name → alpn → path) with `""`
//! as the wildcard at each level — the same outcome as xray's
//! nested-map build, which copies the `""` entries into the named
//! levels at startup.
//!
//! ## What triggers a fallback
//!
//! Only *post-TLS* failures in the VLESS/Trojan handlers: a first
//! packet too short to parse, an invalid protocol version, or an
//! unknown user (bad UUID / bad Trojan password). A valid user with
//! an unsupported command (VLESS UDP/Mux, Trojan UDP ASSOCIATE)
//! does *not* fall back — authentication succeeded, the protocol
//! just isn't implemented. A failed TLS handshake never falls back
//! either: there are no decrypted bytes to forward (xray behaves
//! the same). VMess, Shadowsocks and AnyTLS have no fallback in
//! xray and none here.
//!
//! ## Configuration source
//!
//! The panel may send an xray-shaped `fallbacks` array on the node
//! (`CommonNode.fallbacks`); the Go v2node never configured xray
//! fallbacks, so the panel does not send this today — the field is
//! forward-compatible. When it is absent, a TLS node's
//! `tls_settings.dest` is used as a single catch-all fallback dest
//! (for `security == 1` that field is otherwise unused; for
//! REALITY nodes the dest already serves as the REALITY fallback).
//! With neither configured, behaviour is unchanged: failed
//! connections are dropped.

use crate::error::Error;
use crate::transport::PrefixedStream;
use serde::Deserialize;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// How long to wait for the fallback `dest` to connect (one
/// attempt); xray retries the dial 5 times with exponential
/// backoff, which `relay_fallback` mirrors.
const DEST_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

// ---------------------------------------------------------------------------
// Panel configuration (xray `FallbackObject` shape)
// ---------------------------------------------------------------------------

/// One fallback rule as the panel sends it (`fallbacks` array on
/// the node config). `dest` accepts a string (`"host:port"`,
/// `"80"`) or a bare JSON number (`80`), like xray; `xver`
/// accepts a number or a string-encoded number, like the panel's
/// other numeric-as-string fields.
#[derive(Debug, Clone, serde::Serialize, Deserialize, Default)]
#[serde(default)]
pub struct FallbackConfig {
    /// SNI to match (empty = any).
    #[serde(deserialize_with = "crate::panel::de_null_string")]
    pub name: String,
    /// Negotiated ALPN to match (empty = any).
    #[serde(deserialize_with = "crate::panel::de_null_string")]
    pub alpn: String,
    /// HTTP path to match (empty = any, must start with `/`).
    #[serde(deserialize_with = "crate::panel::de_null_string")]
    pub path: String,
    /// Destination: `"host:port"`, `"80"`, or `80`.
    pub dest: serde_json::Value,
    /// PROXY protocol version (0/1/2).
    #[serde(deserialize_with = "de_xver", default)]
    pub xver: u64,
}

fn de_xver<'de, D>(d: D) -> Result<u64, D::Error>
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

impl FallbackConfig {
    /// Normalise `dest` to a dialable `"host:port"` string.
    /// Returns `None` for an empty dest, a unix-socket path
    /// (unsupported here), or an unparseable value.
    pub fn dest_string(&self) -> Option<String> {
        match &self.dest {
            serde_json::Value::Number(n) => n.as_u64().map(|p| format!("localhost:{p}")),
            serde_json::Value::String(s) => {
                let s = s.trim();
                if s.is_empty() {
                    return None;
                }
                if s.starts_with('/') || s.starts_with('@') {
                    // Unix-socket dest: not supported by this
                    // implementation (xray supports it; see the
                    // module docs). The rule is skipped, not fatal.
                    tracing::warn!(dest = %s, "fallback: unix-socket dest is not supported; rule skipped");
                    return None;
                }
                if s.parse::<u64>().is_ok() {
                    // Bare port, string form.
                    Some(format!("localhost:{s}"))
                } else {
                    Some(s.to_string())
                }
            }
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

/// A validated fallback rule: the `dest` is already normalised
/// to `"host:port"` (or a bare hostname, port 443).
#[derive(Debug, Clone)]
pub struct FallbackRule {
    /// Lower-cased SNI match ("" = any).
    pub name: String,
    /// Lower-cased ALPN match ("" = any).
    pub alpn: String,
    /// HTTP path match ("" = any).
    pub path: String,
    /// Dialable destination (`"host:port"` or bare hostname).
    pub dest: String,
    /// PROXY protocol version (0/1/2).
    pub xver: u64,
}

/// The fallback table for one inbound: an ordered rule list, plus
/// a lookup that implements xray's 3-level (name → alpn → path)
/// cascade with `""` as the wildcard at each level.
#[derive(Debug, Clone, Default)]
pub struct FallbackRouter {
    rules: Vec<FallbackRule>,
}

impl FallbackRouter {
    /// Build from panel rules. Rules with an empty or unsupported
    /// dest are skipped with a warning (they must not take the
    /// whole node down); `None` is returned when no usable rule
    /// remains. A rule whose `path` is non-empty but does not start
    /// with `/` is also skipped (xray requires the leading slash).
    pub fn from_config(configs: &[FallbackConfig]) -> Option<Arc<Self>> {
        let mut rules = Vec::new();
        for c in configs {
            if !c.path.is_empty() && !c.path.starts_with('/') {
                tracing::warn!(path = %c.path, "fallback: path must start with '/'; rule skipped");
                continue;
            }
            let Some(dest) = c.dest_string() else {
                tracing::warn!("fallback: rule has no usable dest; rule skipped");
                continue;
            };
            rules.push(FallbackRule {
                name: c.name.to_lowercase(),
                alpn: c.alpn.to_lowercase(),
                path: c.path.clone(),
                dest,
                xver: c.xver,
            });
        }
        if rules.is_empty() {
            None
        } else {
            Some(Arc::new(Self { rules }))
        }
    }

    /// A single catch-all rule for `dest` (the
    /// `tls_settings.dest` default). Returns `None` for an empty
    /// dest.
    pub fn catch_all(dest: &str) -> Option<Arc<Self>> {
        let dest = dest.trim();
        if dest.is_empty() || dest.starts_with('/') || dest.starts_with('@') {
            return None;
        }
        Some(Arc::new(Self {
            rules: vec![FallbackRule {
                name: String::new(),
                alpn: String::new(),
                path: String::new(),
                dest: dest.to_string(),
                xver: 0,
            }],
        }))
    }

    /// Is there any rule at all (used to skip the path peek when
    /// no fallback is configured)?
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Find the rule for a failed connection, or `None` (drop it).
    ///
    /// `sni` / `alpn` are the TLS connection's SNI and negotiated
    /// ALPN (both `None` when unknown); `first_bytes` is the
    /// decrypted first packet, used only for the path peek.
    pub fn lookup(
        &self,
        sni: Option<&str>,
        alpn: Option<&str>,
        first_bytes: &[u8],
    ) -> Option<&FallbackRule> {
        // --- Level 1: name (SNI) ---
        let mut name = sni.unwrap_or("").to_lowercase();
        let has_name = |n: &str| self.rules.iter().any(|r| r.name == n);
        if !name.is_empty() && !has_name(&name) {
            // Longest configured name that is a substring of the
            // SNI (xray: `strings.Contains(name, n)`).
            let mut best = "";
            for r in &self.rules {
                if !r.name.is_empty() && name.contains(r.name.as_str()) && r.name.len() > best.len()
                {
                    best = r.name.as_str();
                }
            }
            name = best.to_string();
        }
        if !has_name(&name) {
            name = String::new();
        }
        if !has_name(&name) {
            return None; // no default name rule: drop
        }
        // --- Level 2: alpn ---
        let mut alpn = alpn.unwrap_or("").to_lowercase();
        let has_alpn = |a: &str| self.rules.iter().any(|r| r.name == name && r.alpn == a);
        if !has_alpn(&alpn) {
            alpn = String::new();
        }
        if !has_alpn(&alpn) {
            return None;
        }
        // --- Level 3: path ---
        let mut path = String::new();
        let paths_for: Vec<&str> = self
            .rules
            .iter()
            .filter(|r| r.name == name && r.alpn == alpn)
            .map(|r| r.path.as_str())
            .collect();
        let has_path = |p: &str| paths_for.contains(&p);
        // xray only peeks at the path when the (name, alpn) level
        // has more than one path or no "" path.
        if paths_for.len() > 1 || !has_path("") {
            if let Some(p) = extract_http_path(first_bytes) {
                path = if has_path(&p) { p } else { String::new() };
            }
        }
        self.rules
            .iter()
            .find(|r| r.name == name && r.alpn == alpn && r.path == path)
    }
}

/// Extract the HTTP request path from a decrypted first packet,
/// with xray's fast peek (see the module docs): only when the
/// packet is at least 18 bytes and byte 4 is not `'*'`; scan
/// bytes 4..=8 for a `'/'` preceded by a space, then read up to
/// the next `'?'`, space, CR or LF (at most 64 bytes in).
/// Returns `None` when the bytes do not look like an HTTP
/// request line.
pub fn extract_http_path(first: &[u8]) -> Option<String> {
    if first.len() < 18 || first[4] == b'*' {
        return None;
    }
    for i in 4..=8 {
        if i >= first.len() {
            return None;
        }
        if first[i] == b'/' && first[i - 1] == b' ' {
            let search = first.len().min(64);
            for j in i + 1..search {
                match first[j] {
                    b'\r' | b'\n' => return None,
                    b'?' | b' ' => return Some(String::from_utf8_lossy(&first[i..j]).into_owned()),
                    _ => {}
                }
            }
            return None;
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Relay
// ---------------------------------------------------------------------------

/// Forward a failed connection to `rule.dest`: optionally prepend
/// a PROXY protocol header, replay the already-read decrypted
/// `prefix` bytes verbatim, then copy bidirectionally until close.
/// The dial is retried up to 5 times with exponential backoff
/// (100/200/400/800 ms), like xray's `retry.ExponentialBackoff`.
pub async fn relay_fallback<S>(
    stream: S,
    prefix: Vec<u8>,
    rule: &FallbackRule,
    peer: Option<SocketAddr>,
    local: Option<SocketAddr>,
) -> Result<(), Error>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    if prefix.is_empty() {
        return Err(Error::Proxy("fallback: no bytes to fall back with".into()));
    }
    let dest_addr = resolve_dest(&rule.dest).await?;
    let mut dest = connect_with_retry(dest_addr, &rule.dest).await?;
    if rule.xver == 1 {
        if let Some(header) = proxy_protocol_v1(peer, local) {
            dest.write_all(&header).await?;
        } else {
            // xray sends PROXY UNKNOWN when the addresses cannot
            // be parsed; ours are always parseable `SocketAddr`s
            // when present, so this only happens when either is
            // missing (e.g. a test stream).
            dest.write_all(b"PROXY UNKNOWN\r\n").await?;
        }
    } else if rule.xver == 2 {
        if let Some(header) = proxy_protocol_v2(peer, local) {
            dest.write_all(&header).await?;
        } else {
            dest.write_all(&[
                0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a, 0x20, 0x00,
                0x00, 0x00,
            ])
            .await?;
        }
    }
    let mut client = PrefixedStream::new(prefix, stream);
    let _ = tokio::io::copy_bidirectional(&mut client, &mut dest).await;
    Ok(())
}

async fn connect_with_retry(dest_addr: SocketAddr, dest: &str) -> Result<TcpStream, Error> {
    let mut delay = std::time::Duration::from_millis(100);
    let mut last_err = String::new();
    for attempt in 0..5 {
        match tokio::time::timeout(DEST_CONNECT_TIMEOUT, TcpStream::connect(dest_addr)).await {
            Ok(Ok(s)) => return Ok(s),
            Ok(Err(e)) => last_err = e.to_string(),
            Err(_) => last_err = "connect timed out".to_string(),
        }
        if attempt < 4 {
            tokio::time::sleep(delay).await;
            delay *= 2;
        }
    }
    Err(Error::Proxy(format!(
        "fallback: cannot connect to dest {dest} after 5 attempts: {last_err}"
    )))
}

/// Resolve a fallback `dest` (`"host:port"`, bare hostname →
/// port 443, bare port → `localhost:port`) to a socket address
/// (first DNS result).
pub async fn resolve_dest(dest: &str) -> Result<SocketAddr, Error> {
    let host_port = if dest.parse::<u64>().is_ok() {
        format!("localhost:{dest}")
    } else if dest.contains(':') {
        dest.to_string()
    } else {
        format!("{dest}:443")
    };
    let mut addrs = tokio::net::lookup_host(host_port.as_str())
        .await
        .map_err(|e| Error::Proxy(format!("fallback: cannot resolve dest {dest}: {e}")))?;
    addrs
        .next()
        .ok_or_else(|| Error::Proxy(format!("fallback: dest {dest} has no address")))
}

/// PROXY protocol v1 header: `PROXY TCP4 <src> <dst> <sport>
/// <dport>\r\n` (TCP6 for IPv6). `None` when either address is
/// missing or the families are mixed (xray sends
/// `PROXY UNKNOWN` in that case; the caller handles it).
pub(crate) fn proxy_protocol_v1(
    peer: Option<SocketAddr>,
    local: Option<SocketAddr>,
) -> Option<Vec<u8>> {
    let (peer, local) = (peer?, local?);
    let (family, src, dst) = match (peer.ip(), local.ip()) {
        (std::net::IpAddr::V4(s), std::net::IpAddr::V4(d)) => {
            ("TCP4", s.to_string(), d.to_string())
        }
        (std::net::IpAddr::V6(s), std::net::IpAddr::V6(d)) => {
            ("TCP6", s.to_string(), d.to_string())
        }
        _ => return None,
    };
    Some(
        format!(
            "PROXY {family} {src} {dst} {} {}\r\n",
            peer.port(),
            local.port()
        )
        .into_bytes(),
    )
}

/// PROXY protocol v2 header (binary): 12-byte signature, ver/cmd
/// `0x21`, family/protocol byte, length, address block. `None`
/// when either address is missing or the families are mixed
/// (xray sends the v2-LOCAL header in that case; the caller
/// handles it).
pub(crate) fn proxy_protocol_v2(
    peer: Option<SocketAddr>,
    local: Option<SocketAddr>,
) -> Option<Vec<u8>> {
    let (peer, local) = (peer?, local?);
    const SIG: &[u8; 12] = b"\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A";
    let mut out = Vec::with_capacity(28);
    out.extend_from_slice(SIG);
    out.push(0x21); // version 2, PROXY command
    match (peer.ip(), local.ip()) {
        (std::net::IpAddr::V4(s), std::net::IpAddr::V4(d)) => {
            out.push(0x11); // AF_INET + STREAM
            out.extend_from_slice(&12u16.to_be_bytes());
            out.extend_from_slice(&s.octets());
            out.extend_from_slice(&d.octets());
            out.extend_from_slice(&peer.port().to_be_bytes());
            out.extend_from_slice(&local.port().to_be_bytes());
        }
        (std::net::IpAddr::V6(s), std::net::IpAddr::V6(d)) => {
            out.push(0x21); // AF_INET6 + STREAM
            out.extend_from_slice(&36u16.to_be_bytes());
            out.extend_from_slice(&s.octets());
            out.extend_from_slice(&d.octets());
            out.extend_from_slice(&peer.port().to_be_bytes());
            out.extend_from_slice(&local.port().to_be_bytes());
        }
        _ => return None,
    }
    Some(out)
}

/// The per-connection TLS metadata the fallback match needs.
/// Carried from the security layer (`proxy::serve`) through the
/// transport to the protocol handler. `sni`/`alpn` are `None` for
/// plain-TCP connections (which never fall back) and for TLS
/// connections without SNI / without a negotiated ALPN.
#[derive(Debug, Clone, Default)]
pub struct ConnMeta {
    pub sni: Option<String>,
    pub alpn: Option<String>,
    pub peer: Option<SocketAddr>,
    pub local: Option<SocketAddr>,
    /// Per-connection correlation id minted by the accept loop
    /// (see `logging::next_conn_id`); empty for connections that
    /// did not come through `proxy::serve` (tests, QUIC path).
    /// Carried into the access log record for the connection.
    pub conn_id: String,
}

impl ConnMeta {
    pub fn empty() -> Self {
        Self::default()
    }
}

/// A first-packet read budget for the fallback-aware handlers:
/// xray reads the first packet into a 16 KiB buffer and decides
/// from that alone.
pub const FIRST_PACKET_CAP: usize = 16 * 1024;

/// Read the decrypted first bytes of `stream` until `parse`
/// succeeds on the accumulated prefix, the stream ends, the
/// 5 s deadline passes, or the cap is reached.
///
/// `parse` is tried after every chunk: `Ok(header_len)` ends the
/// read with the full prefix; an error whose message says the
/// input is truncated / too short means "read more"; any other
/// error ends the read immediately (the prefix is still returned,
/// so the caller can fall back with it). Returns the prefix and
/// the parse outcome.
pub async fn read_first_packet<S, F>(
    stream: &mut S,
    mut parse: F,
) -> (Vec<u8>, Result<usize, Error>)
where
    S: AsyncRead + Unpin,
    F: FnMut(&[u8]) -> Result<usize, Error>,
{
    use tokio::io::AsyncReadExt;
    let mut prefix: Vec<u8> = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match parse(&prefix) {
            Ok(header_len) => return (prefix, Ok(header_len)),
            Err(e) if !is_truncated(&e) => return (prefix, Err(e)),
            _ => {}
        }
        if prefix.len() >= FIRST_PACKET_CAP {
            let result = parse(&prefix);
            return (prefix, result);
        }
        match tokio::time::timeout_at(deadline, stream.read(&mut tmp)).await {
            Ok(Ok(0)) => {
                let result = parse(&prefix);
                return (prefix, result);
            } // EOF
            Ok(Ok(n)) => prefix.extend_from_slice(&tmp[..n]),
            Ok(Err(e)) => {
                return (
                    prefix,
                    Err(Error::Proxy(format!(
                        "fallback: first-packet read failed: {e}"
                    ))),
                )
            }
            Err(_) => {
                let result = parse(&prefix);
                return (prefix, result);
            } // deadline
        }
    }
}

/// Is this parse error "the header is incomplete, read more"
/// (as opposed to "the header is invalid, decide now")? The
/// header parsers in `proxy.rs` phrase incompleteness as
/// "truncated …" / "… too short".
pub fn is_truncated(e: &Error) -> bool {
    let m = e.to_string();
    m.contains("truncated") || m.contains("too short")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn router(configs: &[FallbackConfig]) -> Arc<FallbackRouter> {
        FallbackRouter::from_config(configs).expect("rules must build")
    }

    fn cfg(name: &str, alpn: &str, path: &str, dest: &str) -> FallbackConfig {
        FallbackConfig {
            name: name.to_string(),
            alpn: alpn.to_string(),
            path: path.to_string(),
            dest: serde_json::Value::String(dest.to_string()),
            xver: 0,
        }
    }

    #[test]
    fn dest_normalisation() {
        // Bare number / numeric string → localhost:port.
        let n = FallbackConfig {
            dest: serde_json::json!(80),
            ..Default::default()
        };
        assert_eq!(n.dest_string().as_deref(), Some("localhost:80"));
        let s = FallbackConfig {
            dest: serde_json::Value::String("8080".to_string()),
            ..Default::default()
        };
        assert_eq!(s.dest_string().as_deref(), Some("localhost:8080"));
        // host:port passes through; empty → None; unix → None.
        let h = FallbackConfig {
            dest: serde_json::Value::String("127.0.0.1:8080".to_string()),
            ..Default::default()
        };
        assert_eq!(h.dest_string().as_deref(), Some("127.0.0.1:8080"));
        assert_eq!(FallbackConfig::default().dest_string(), None);
        let u = FallbackConfig {
            dest: serde_json::Value::String("/dev/shm/x.sock".to_string()),
            ..Default::default()
        };
        assert_eq!(u.dest_string(), None);
    }

    #[test]
    fn lookup_default_rule_matches_anything() {
        let r = router(&[cfg("", "", "", "127.0.0.1:8080")]);
        let rule = r
            .lookup(
                Some("whatever.example.com"),
                Some("h2"),
                b"GET / HTTP/1.1\r\n\r\n",
            )
            .unwrap();
        assert_eq!(rule.dest, "127.0.0.1:8080");
        // No SNI / no ALPN either.
        assert!(r.lookup(None, None, b"").is_some());
    }

    #[test]
    fn lookup_sni_exact_beats_default_and_substring() {
        let r = router(&[
            cfg("", "", "", "127.0.0.1:80"),
            cfg("example.com", "", "", "127.0.0.1:81"),
            cfg("api.example.com", "", "", "127.0.0.1:82"),
        ]);
        // Exact match wins.
        assert_eq!(
            r.lookup(Some("api.example.com"), None, b"").unwrap().dest,
            "127.0.0.1:82"
        );
        // Substring: www.example.com contains example.com, not api.example.com.
        assert_eq!(
            r.lookup(Some("www.example.com"), None, b"").unwrap().dest,
            "127.0.0.1:81"
        );
        // No match at all → default.
        assert_eq!(
            r.lookup(Some("other.org"), None, b"").unwrap().dest,
            "127.0.0.1:80"
        );
        // Case-insensitive SNI.
        assert_eq!(
            r.lookup(Some("WWW.EXAMPLE.COM"), None, b"").unwrap().dest,
            "127.0.0.1:81"
        );
    }

    #[test]
    fn lookup_without_default_drops_unknown_sni() {
        let r = router(&[cfg("example.com", "", "", "127.0.0.1:81")]);
        assert!(r.lookup(Some("other.org"), None, b"").is_none());
        assert!(r.lookup(Some("example.com"), None, b"").is_some());
    }

    #[test]
    fn lookup_alpn_level() {
        let r = router(&[
            cfg("", "", "", "127.0.0.1:80"),
            cfg("", "h2", "", "127.0.0.1:82"),
        ]);
        assert_eq!(
            r.lookup(None, Some("h2"), b"").unwrap().dest,
            "127.0.0.1:82"
        );
        // Unknown ALPN falls back to the "" ALPN rule.
        assert_eq!(
            r.lookup(None, Some("http/1.1"), b"").unwrap().dest,
            "127.0.0.1:80"
        );
    }

    #[test]
    fn lookup_path_level() {
        let r = router(&[
            cfg("", "", "", "127.0.0.1:80"),
            cfg("", "", "/ws", "127.0.0.1:81"),
        ]);
        let ws = b"GET /ws HTTP/1.1\r\nHost: x\r\n\r\n";
        assert_eq!(r.lookup(None, None, ws).unwrap().dest, "127.0.0.1:81");
        // Query string is stripped by the peek (path is "/ws").
        let ws_q = b"GET /ws?token=abc HTTP/1.1\r\n\r\n";
        assert_eq!(r.lookup(None, None, ws_q).unwrap().dest, "127.0.0.1:81");
        // Another path → default rule.
        let other = b"GET /other HTTP/1.1\r\n\r\n";
        assert_eq!(r.lookup(None, None, other).unwrap().dest, "127.0.0.1:80");
        // h2c (byte 4 == '*') never yields a path.
        let h2c = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        assert_eq!(r.lookup(None, None, h2c).unwrap().dest, "127.0.0.1:80");
        // Short first packet (< 18 bytes) never yields a path.
        assert_eq!(
            r.lookup(None, None, b"GET /ws").unwrap().dest,
            "127.0.0.1:80"
        );
    }

    #[test]
    fn extract_http_path_cases() {
        assert_eq!(
            extract_http_path(b"GET /hello HTTP/1.1\r\nHost: x\r\n\r\n").as_deref(),
            Some("/hello")
        );
        // POST with a 4-letter method: '/' is at index 5.
        assert_eq!(
            extract_http_path(b"POST /api/v1 HTTP/1.1\r\n\r\n").as_deref(),
            Some("/api/v1")
        );
        // OPTIONS: '/' at index 8 (the last scanned position).
        assert_eq!(
            extract_http_path(b"OPTIONS /opt HTTP/1.1\r\n\r\n").as_deref(),
            Some("/opt")
        );
        // No '/' preceded by a space → None (e.g. a VLESS header).
        assert_eq!(extract_http_path(&[0u8; 32]), None);
        // '/' not preceded by a space → None.
        assert_eq!(extract_http_path(b"GETX/hello HTTP/1.1\r\n\r\n"), None);
    }

    #[test]
    fn invalid_rules_are_skipped_not_fatal() {
        // Bad path + empty dest: both skipped → no router.
        let bad = vec![cfg("", "", "no-slash", "127.0.0.1:80"), cfg("", "", "", "")];
        assert!(FallbackRouter::from_config(&bad).is_none());
        // One good rule among bad ones still builds.
        let mixed = vec![
            cfg("", "", "no-slash", "127.0.0.1:80"),
            cfg("", "", "", "127.0.0.1:81"),
        ];
        let r = FallbackRouter::from_config(&mixed).unwrap();
        assert_eq!(r.lookup(None, None, b"").unwrap().dest, "127.0.0.1:81");
    }

    #[test]
    fn catch_all_and_empty() {
        assert!(FallbackRouter::catch_all("").is_none());
        assert!(FallbackRouter::catch_all("/dev/shm/x.sock").is_none());
        let r = FallbackRouter::catch_all("127.0.0.1:8080").unwrap();
        assert_eq!(
            r.lookup(Some("x"), Some("h2"), b"").unwrap().dest,
            "127.0.0.1:8080"
        );
        assert!(FallbackRouter::default().is_empty());
    }

    #[test]
    fn proxy_protocol_headers() {
        let peer: SocketAddr = "192.0.2.1:1234".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:443".parse().unwrap();
        assert_eq!(
            proxy_protocol_v1(Some(peer), Some(local)).unwrap(),
            b"PROXY TCP4 192.0.2.1 127.0.0.1 1234 443\r\n".to_vec()
        );
        let v2 = proxy_protocol_v2(Some(peer), Some(local)).unwrap();
        assert_eq!(
            &v2[..12],
            b"\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A"
        );
        assert_eq!(v2[12], 0x21);
        assert_eq!(v2[13], 0x11);
        assert_eq!(&v2[14..16], &12u16.to_be_bytes());
        assert!(proxy_protocol_v1(None, Some(local)).is_none());
        assert!(proxy_protocol_v2(Some(peer), None).is_none());
    }

    /// A failed connection is relayed to the dest verbatim, with
    /// the prefix bytes first.
    #[tokio::test]
    async fn relay_forwards_prefix_verbatim() {
        let dest_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_port = dest_listener.local_addr().unwrap().port();
        let r = router(&[cfg("", "", "", &format!("127.0.0.1:{dest_port}"))]);
        let rule = r.lookup(None, None, b"hello").unwrap().clone();
        let inbound = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inbound_port = inbound.local_addr().unwrap().port();
        let relay_task = tokio::spawn(async move {
            let (tcp, _) = inbound.accept().await.unwrap();
            relay_fallback(tcp, b"prefix-bytes".to_vec(), &rule, None, None).await
        });
        let dest_task = tokio::spawn(async move {
            let (mut stream, _) = dest_listener.accept().await.unwrap();
            let mut got = Vec::new();
            use tokio::io::AsyncReadExt;
            stream.read_to_end(&mut got).await.unwrap();
            got
        });
        let mut client = TcpStream::connect(("127.0.0.1", inbound_port))
            .await
            .unwrap();
        use tokio::io::AsyncWriteExt;
        client.write_all(b"-and-more").await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        drop(client);
        relay_task.await.unwrap().unwrap();
        assert_eq!(dest_task.await.unwrap(), b"prefix-bytes-and-more");
    }

    /// xver=1 prepends the PROXY header (with UNKNOWN when the
    /// addresses are missing).
    #[tokio::test]
    async fn relay_with_xver1_unknown_addrs() {
        let dest_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_port = dest_listener.local_addr().unwrap().port();
        let mut c = cfg("", "", "", &format!("127.0.0.1:{dest_port}"));
        c.xver = 1;
        let r = router(&[c]);
        let rule = r.lookup(None, None, b"x").unwrap().clone();
        let inbound = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inbound_port = inbound.local_addr().unwrap().port();
        let relay_task = tokio::spawn(async move {
            let (tcp, _) = inbound.accept().await.unwrap();
            relay_fallback(tcp, b"data".to_vec(), &rule, None, None).await
        });
        let dest_task = tokio::spawn(async move {
            let (mut stream, _) = dest_listener.accept().await.unwrap();
            let mut got = Vec::new();
            use tokio::io::AsyncReadExt;
            stream.read_to_end(&mut got).await.unwrap();
            got
        });
        let client = TcpStream::connect(("127.0.0.1", inbound_port))
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        drop(client);
        relay_task.await.unwrap().unwrap();
        assert_eq!(dest_task.await.unwrap(), b"PROXY UNKNOWN\r\ndata");
    }
}
