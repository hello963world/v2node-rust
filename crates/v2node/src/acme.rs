//! Certificates: ACME (dns/http) + self-signed — Phase 4/5 ops.
//!
//! Go model (`node/cert.go`, `node/lego.go`):
//! * `requestCert()` runs before the inbound starts, only when the
//!   node uses TLS (`security == 1`). Modes `none`/`file`/`remote`
//!   are handled in `node.rs`; this module owns `dns`, `http` and
//!   `self`.
//! * `dns` / `http`: if **both** cert and key files already exist
//!   the Go code returns without doing anything; otherwise it
//!   creates an ACME account (ECDSA P-256 key, email always
//!   `node@v2board.com`, account file at
//!   `<dir(cert_file)>/user/user-<email>.json`) and obtains a
//!   certificate from Let's Encrypt. The issued cert key is RSA-2048
//!   in Go (lego); here `instant-acme`'s `Order::finalize()` issues
//!   an ECDSA P-384 key instead — same trust, smaller key.
//! * `self`: RSA-2048 self-signed, CN = domain, 30-year validity.
//! * Renewal: Go runs a 24 h task that renews only when the cert
//!   expires within 30 days; renewal failure is logged and
//!   swallowed, and a renewed cert is **not** hot-reloaded into the
//!   inbound — it is picked up on the next full reload. This module
//!   keeps both behaviours.
//!
//! ACME flow (RFC 8555, via the `instant-acme` crate):
//! account -> order -> authorizations -> challenge -> `set_ready`
//! -> poll ready -> finalize (CSR) -> poll certificate.
//!
//! * HTTP-01: a tiny tokio TCP responder serves
//!   `/.well-known/acme-challenge/<token>` on port 80 while the
//!   order completes, then stops. No wildcard domains (RFC 8555
//!   §7.1.3 restricts wildcards to DNS-01).
//! * DNS-01: a [`DnsProvider`] publishes `_acme-challenge.<domain>`
//!   TXT records. Only Cloudflare is implemented (API token from
//!   `tls_settings.dns_env`: `CLOUDFLARE_DNS_API_TOKEN` or
//!   `CF_API_TOKEN`); any other `provider` is an explicit error.
//!   Wildcards are supported by DNS-01 only.
//!
//! Nothing here ever contacts a real CA in tests: `obtain()` is
//! only called from `NodeController::request_cert`, and the unit
//! tests below cover the offline parts (self-signed generation,
//! expiry checks, file writes, DNS-provider parsing).

use crate::error::Error;
use crate::panel::CertInfo;
use instant_acme::{
    Account, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt, NewAccount, NewOrder,
    OrderStatus, RetryPolicy,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

/// Email used for every ACME account (Go hardcodes it in
/// `CertInfo::from`).
pub const ACME_EMAIL: &str = "node@v2board.com";

/// Renew when the cert expires within this many days (Go
/// `CheckCert`: `notAfterDays <= 30`).
pub const RENEW_WITHIN_DAYS: i64 = 30;

/// How long to wait after publishing a DNS-01 TXT record before
/// telling the CA it is ready (DNS propagation; lego waits up to
/// 60 s polling, we wait a fixed short window — see PHASE_OPS.md).
pub const DNS_PROPAGATION_WAIT: Duration = Duration::from_secs(10);

/// Let's Encrypt production directory (Go lego default).
fn directory_url() -> String {
    LetsEncrypt::Production.url().to_owned()
}

/// `parseParams` (Go `node/cert.go`): `{domain}` -> cert domain,
/// `{email}` -> account email, in cert/key paths.
pub fn parse_params(path: &str, domain: &str) -> String {
    path.replace("{domain}", domain)
        .replace("{email}", ACME_EMAIL)
}

/// Resolve the cert/key file paths for a node (after
/// `parse_params` substitution).
pub fn cert_paths(cert: &CertInfo) -> (PathBuf, PathBuf) {
    (
        PathBuf::from(parse_params(&cert.cert_file, &cert.cert_domain)),
        PathBuf::from(parse_params(&cert.key_file, &cert.cert_domain)),
    )
}

/// Account-credentials file: `<dir(cert_file)>/user/user-<email>.json`
/// (Go `node/lego.go`).
pub fn account_file(cert: &CertInfo) -> PathBuf {
    let (cert_file, _) = cert_paths(cert);
    let dir = cert_file
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    dir.join("user").join(format!("user-{ACME_EMAIL}.json"))
}

/// Days until the PEM certificate at `path` expires, or `None`
/// when the file cannot be read/parsed. Negative = already expired.
pub fn cert_days_until_expiry(path: &Path) -> Option<i64> {
    let bytes = std::fs::read(path).ok()?;
    let (_, pem) = x509_parser::pem::parse_x509_pem(&bytes).ok()?;
    let cert = pem.parse_x509().ok()?;
    let not_after = cert.validity().not_after.timestamp();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
    Some((not_after - now) / 86_400)
}

/// `true` when the cert at `path` is missing, unparsable, expired,
/// or expires within [`RENEW_WITHIN_DAYS`] (Go `CheckCert`).
pub fn cert_needs_renewal(path: &Path) -> bool {
    cert_days_until_expiry(path)
        .map(|days| days <= RENEW_WITHIN_DAYS)
        .unwrap_or(true)
}

/// Write cert (0644) and key (0600) PEM files, creating parent
/// directories as needed. Go's `writeCert` uses 0644 for both;
/// the key is 0600 here (Go's `remote` mode already writes the key
/// 0600, and a world-readable private key is never correct).
pub fn write_cert_files(
    cert_file: &Path,
    key_file: &Path,
    cert_pem: &str,
    key_pem: &str,
) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;
    for path in [cert_file, key_file] {
        if let Some(dir) = path.parent() {
            if !dir.as_os_str().is_empty() {
                std::fs::create_dir_all(dir)?;
            }
        }
    }
    std::fs::write(cert_file, cert_pem)?;
    std::fs::set_permissions(cert_file, std::fs::Permissions::from_mode(0o644))?;
    std::fs::write(key_file, key_pem)?;
    std::fs::set_permissions(key_file, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Self-signed
// ---------------------------------------------------------------------------

/// Generate a self-signed certificate (Go
/// `generateSelfSslCertificate`): RSA-2048, serial = unix time,
/// `CN = domain`, `DNSNames = [domain]`,
/// `KeyUsage: DigitalSignature | KeyEncipherment`,
/// `ExtKeyUsage: ServerAuth`, 30-year validity. The Go code writes
/// the RSA key into a PEM block labelled `"EC PRIVATE KEY"` — a
/// mislabel the TLS parser tolerates; we do **not** reproduce it
/// (rcgen emits a correct `"PRIVATE KEY"` PKCS#8 block).
/// `domain` falls back to the node tag when the panel sent no
/// server name.
pub fn generate_self_signed(cert: &CertInfo, tag: &str) -> Result<(), Error> {
    let domain = if cert.cert_domain.is_empty() {
        tag.to_string()
    } else {
        cert.cert_domain.clone()
    };
    let (cert_file, key_file) = cert_paths(cert);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| Error::Acme(format!("system clock before epoch: {e}")))?;
    let now_secs = now.as_secs();

    let key_pair = {
        // ring (rcgen's default backend) cannot *generate* RSA
        // keys — only aws-lc-rs can — so the RSA-2048 key is
        // generated with the pure-Rust `rsa` crate and loaded into
        // rcgen from PKCS#8 DER (ring can *use* RSA keys for
        // signing; only generation is missing).
        use rsa::pkcs8::EncodePrivateKey;
        // rsa 0.10 needs a rand_core 0.10 RNG; the workspace
        // `rand` is 0.9 (rand_core 0.9), so the OS RNG comes from
        // `getrandom::SysRng` (rand_core 0.10, `TryCryptoRng`).
        let rsa_key = rsa::PrivateKey::new(&mut getrandom::SysRng, 2048)
            .map_err(|e| Error::Acme(format!("RSA-2048 key generation failed: {e}")))?;
        let pkcs8_der = rsa_key
            .to_pkcs8_der()
            .map_err(|e| Error::Acme(format!("RSA PKCS#8 encoding failed: {e}")))?;
        rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
            &rustls::pki_types::PrivatePkcs8KeyDer::from(pkcs8_der.as_bytes()),
            &rcgen::PKCS_RSA_SHA256,
        )
        .map_err(|e| Error::Acme(format!("rcgen RSA key load failed: {e}")))?
    };
    let mut params = rcgen::CertificateParams::new(vec![domain.clone()])
        .map_err(|e| Error::Acme(format!("rcgen params failed: {e}")))?;
    // NotBefore = today, NotAfter = today + 30 years, like Go's
    // `NotBefore: now, NotAfter: now.AddDate(30, 0, 0)`.
    let (y, m, d) = days_to_ymd((now_secs / 86_400) as i64);
    params.not_before = rcgen::date_time_ymd(y, m as u8, d as u8);
    let (ey, em, ed) = if m == 2 && d == 29 && !is_leap_year(y + 30) {
        (y + 30, 2, 28) // Feb 29 has no 30-years-later date in a non-leap year
    } else {
        (y + 30, m, d)
    };
    params.not_after = rcgen::date_time_ymd(ey, em as u8, ed as u8);
    params.serial_number = Some(rcgen::SerialNumber::from(now_secs));
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, domain.as_str());
    params.distinguished_name = dn;
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    params.is_ca = rcgen::IsCa::NoCa;

    let cert_der = params
        .self_signed(&key_pair)
        .map_err(|e| Error::Acme(format!("rcgen self-sign failed: {e}")))?;
    write_cert_files(
        &cert_file,
        &key_file,
        &cert_der.pem(),
        &key_pair.serialize_pem(),
    )?;
    tracing::info!(domain = %domain, cert = %cert_file.display(), "generated self-signed certificate");
    Ok(())
}

/// "Now + 30 years" helper: leap-year test for the Feb-29 edge.
fn is_leap_year(y: i32) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

/// Days since 1970-01-01 -> (year, month, day), Howard Hinnant's
/// civil-from-days algorithm.
fn days_to_ymd(days: i64) -> (i32, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y } as i32, m, d)
}

// ---------------------------------------------------------------------------
// DNS-01 providers
// ---------------------------------------------------------------------------

/// A DNS provider that can publish/remove `_acme-challenge` TXT
/// records. `present` returns an opaque record id for `cleanup`.
#[async_trait::async_trait]
pub trait DnsProvider: Send + Sync {
    async fn present(&self, domain: &str, value: &str) -> Result<String, Error>;
    async fn cleanup(&self, domain: &str, record_id: &str) -> Result<(), Error>;
}

/// Build the DNS provider named by `cert.provider`
/// (`tls_settings.provider`; empty means "no provider configured").
/// Only Cloudflare is implemented; anything else is an explicit
/// error naming the unsupported provider.
pub fn dns_provider(cert: &CertInfo) -> Result<Arc<dyn DnsProvider>, Error> {
    match cert.provider.as_str() {
        "" | "cloudflare" => {
            let token = cert
                .dns_env
                .get("CLOUDFLARE_DNS_API_TOKEN")
                .or_else(|| cert.dns_env.get("CF_API_TOKEN"))
                .cloned()
                .ok_or_else(|| {
                    Error::Acme(
                        "cloudflare DNS provider needs CLOUDFLARE_DNS_API_TOKEN (or CF_API_TOKEN) in tls_settings.dns_env".to_string(),
                    )
                })?;
            Ok(Arc::new(CloudflareDns::new(token)))
        }
        other => Err(Error::Acme(format!(
            "unsupported DNS provider '{other}' (only 'cloudflare' is implemented)"
        ))),
    }
}

/// Cloudflare DNS-01 via API v4
/// (`POST /zones/{id}/dns_records`, `DELETE
/// /zones/{id}/dns_records/{record_id}`), Bearer token auth.
/// Zone lookup walks parent domains (`GET /zones?name=<zone>`)
/// until a zone matches. Token needs Zone:DNS:Edit on the zone.
pub struct CloudflareDns {
    http: reqwest::Client,
    token: String,
}

impl CloudflareDns {
    pub fn new(token: String) -> Self {
        Self {
            http: reqwest::Client::new(),
            token,
        }
    }

    fn api(&self, path: &str) -> reqwest::RequestBuilder {
        self.http
            .get(format!("https://api.cloudflare.com/client/v4{path}"))
            .bearer_auth(&self.token)
    }

    async fn find_zone_id(&self, domain: &str) -> Result<String, Error> {
        // Try the domain itself, then each parent: example.com,
        // then com is never a zone, so this terminates quickly.
        let mut candidate = domain.to_string();
        loop {
            let resp = self
                .api("/zones")
                .query(&[("name", candidate.as_str()), ("per_page", "1")])
                .send()
                .await
                .map_err(|e| Error::Acme(format!("cloudflare zone lookup failed: {e}")))?;
            let body: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| Error::Acme(format!("cloudflare zone lookup: bad response: {e}")))?;
            if body.get("success").and_then(|v| v.as_bool()) == Some(true) {
                if let Some(id) = body
                    .get("result")
                    .and_then(|r| r.as_array())
                    .and_then(|a| a.first())
                    .and_then(|z| z.get("id"))
                    .and_then(|i| i.as_str())
                {
                    return Ok(id.to_string());
                }
            }
            match candidate.split_once('.') {
                Some((_, rest)) => candidate = rest.to_string(),
                None => {
                    return Err(Error::Acme(format!(
                        "cloudflare: no zone found for domain {domain}"
                    )))
                }
            }
        }
    }
}

#[async_trait::async_trait]
impl DnsProvider for CloudflareDns {
    async fn present(&self, domain: &str, value: &str) -> Result<String, Error> {
        let zone_id = self.find_zone_id(domain).await?;
        let name = format!("_acme-challenge.{domain}");
        let resp = self
            .http
            .post(format!(
                "https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records"
            ))
            .bearer_auth(&self.token)
            .json(&serde_json::json!({
                "type": "TXT",
                "name": name,
                "content": value,
                "ttl": 120,
                "comment": "v2node ACME dns-01",
            }))
            .send()
            .await
            .map_err(|e| Error::Acme(format!("cloudflare create TXT record failed: {e}")))?;
        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| Error::Acme(format!("cloudflare create TXT: bad response: {e}")))?;
        if body.get("success").and_then(|v| v.as_bool()) != Some(true) {
            return Err(Error::Acme(format!(
                "cloudflare create TXT record failed: {}",
                body.get("errors")
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "unknown error".to_string())
            )));
        }
        body.get("result")
            .and_then(|r| r.get("id"))
            .and_then(|i| i.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| Error::Acme("cloudflare create TXT: no record id in response".into()))
    }

    async fn cleanup(&self, domain: &str, record_id: &str) -> Result<(), Error> {
        let zone_id = self.find_zone_id(domain).await?;
        let resp = self
            .http
            .delete(format!(
                "https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records/{record_id}"
            ))
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|e| Error::Acme(format!("cloudflare delete TXT record failed: {e}")))?;
        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| Error::Acme(format!("cloudflare delete TXT: bad response: {e}")))?;
        if body.get("success").and_then(|v| v.as_bool()) != Some(true) {
            return Err(Error::Acme(format!(
                "cloudflare delete TXT record failed: {}",
                body.get("errors")
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "unknown error".to_string())
            )));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// ACME issuance
// ---------------------------------------------------------------------------

/// Load the persisted ACME account, or register a new one and
/// persist its credentials (0600). The account key is ECDSA P-256
/// (instant-acme only supports P-256 account keys).
async fn load_or_create_account(cert: &CertInfo) -> Result<Account, Error> {
    let file = account_file(cert);
    if let Ok(text) = tokio::fs::read_to_string(&file).await {
        if let Ok(creds) = serde_json::from_str(&text) {
            match Account::builder()
                .map_err(|e| Error::Acme(format!("acme account builder failed: {e}")))?
                .from_credentials(creds)
                .await
            {
                Ok(account) => return Ok(account),
                Err(e) => {
                    tracing::warn!(error = %e, "stored ACME account unusable, registering a new one");
                }
            }
        }
    }
    let contact = format!("mailto:{ACME_EMAIL}");
    let (account, creds) = Account::builder()
        .map_err(|e| Error::Acme(format!("acme account builder failed: {e}")))?
        .create(
            &NewAccount {
                contact: &[contact.as_str()],
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            directory_url(),
            None,
        )
        .await
        .map_err(|e| Error::Acme(format!("acme account registration failed: {e}")))?;
    if let Some(dir) = file.parent() {
        tokio::fs::create_dir_all(dir).await?;
    }
    let text = serde_json::to_string(&creds)
        .map_err(|e| Error::Acme(format!("acme credentials serialize failed: {e}")))?;
    tokio::fs::write(&file, text).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = tokio::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).await;
    }
    Ok(account)
}

/// Obtain (or skip, when valid certs already exist) a certificate
/// for `cert.cert_domain` via ACME. `mode` is `"http"` or `"dns"`.
/// On success the cert chain + private key are written to the
/// configured cert/key files.
pub async fn obtain(cert: &CertInfo, mode: &str) -> Result<(), Error> {
    let domain = cert.cert_domain.clone();
    if domain.is_empty() {
        return Err(Error::Acme(
            "acme: no server name (cert_domain) configured for this node".into(),
        ));
    }
    let (cert_file, key_file) = cert_paths(cert);
    if cert_file.exists() && key_file.exists() && !cert_needs_renewal(&cert_file) {
        tracing::info!(domain = %domain, "ACME certificate still valid, skipping issuance");
        return Ok(());
    }
    let account = load_or_create_account(cert).await?;
    let mut order = account
        .new_order(&NewOrder::new(&[Identifier::Dns(domain.clone())]))
        .await
        .map_err(|e| Error::Acme(format!("acme new order failed: {e}")))?;

    // Challenge setup depends on the mode; the HTTP-01 responder
    // (if any) must stay alive until the order is ready.
    let http_responder = if mode == "http" {
        Some(Http01Responder::start().await?)
    } else {
        None
    };
    let dns_provider = if mode == "dns" {
        Some(dns_provider(cert)?)
    } else {
        None
    };

    let result = complete_challenges(&mut order, &http_responder, dns_provider.as_deref()).await;
    if let Some(r) = http_responder {
        r.stop().await;
    }
    result?;

    let status = order
        .poll_ready(&RetryPolicy::default())
        .await
        .map_err(|e| Error::Acme(format!("acme order not ready: {e}")))?;
    if status != OrderStatus::Ready {
        return Err(Error::Acme(format!(
            "acme order ended in unexpected state: {status:?}"
        )));
    }
    // finalize() generates the CSR + an ECDSA P-384 cert key and
    // returns the private key PEM.
    let key_pem = order
        .finalize()
        .await
        .map_err(|e| Error::Acme(format!("acme finalize failed: {e}")))?;
    let chain_pem = order
        .poll_certificate(&RetryPolicy::default())
        .await
        .map_err(|e| Error::Acme(format!("acme certificate fetch failed: {e}")))?;
    write_cert_files(&cert_file, &key_file, &chain_pem, &key_pem)?;
    tracing::info!(domain = %domain, cert = %cert_file.display(), "ACME certificate issued");
    Ok(())
}

/// Drive every authorization of `order` through its challenge.
/// HTTP-01 tokens are registered in `responder` before
/// `set_ready`; DNS-01 TXT records are published via `provider`
/// and removed afterwards (even on failure).
async fn complete_challenges(
    order: &mut instant_acme::Order,
    responder: &Option<Http01Responder>,
    provider: Option<&dyn DnsProvider>,
) -> Result<(), Error> {
    let mut dns_records: Vec<(String, String)> = Vec::new(); // (domain, record id)
    let result = async {
        let mut auths = order.authorizations();
        while let Some(result) = auths.next().await {
            let mut authz =
                result.map_err(|e| Error::Acme(format!("acme authorization failed: {e}")))?;
            if authz.status != AuthorizationStatus::Pending {
                continue;
            }
            if let Some(r) = responder {
                let mut challenge = authz
                    .challenge(ChallengeType::Http01)
                    .ok_or_else(|| Error::Acme("acme: no http-01 challenge offered".into()))?;
                let key_auth = challenge.key_authorization();
                // Token is the middle part of "<token>.<thumbprint>".
                let token = key_auth
                    .as_str()
                    .split_once('.')
                    .map(|(t, _)| t.to_string())
                    .unwrap_or_else(|| key_auth.as_str().to_string());
                r.register(token, key_auth.as_str().to_string()).await;
                challenge
                    .set_ready()
                    .await
                    .map_err(|e| Error::Acme(format!("acme http-01 set_ready failed: {e}")))?;
            } else if let Some(p) = provider {
                let mut challenge = authz
                    .challenge(ChallengeType::Dns01)
                    .ok_or_else(|| Error::Acme("acme: no dns-01 challenge offered".into()))?;
                let domain = challenge.identifier().to_string();
                let value = challenge.key_authorization().dns_value();
                let id = p.present(&domain, &value).await?;
                dns_records.push((domain.clone(), id));
                tokio::time::sleep(DNS_PROPAGATION_WAIT).await;
                challenge
                    .set_ready()
                    .await
                    .map_err(|e| Error::Acme(format!("acme dns-01 set_ready failed: {e}")))?;
            } else {
                return Err(Error::Acme("acme: no challenge method configured".into()));
            }
        }
        Ok(())
    }
    .await;
    // Always clean up DNS records, even when a challenge failed.
    if let Some(p) = provider {
        for (domain, id) in &dns_records {
            if let Err(e) = p.cleanup(domain, id).await {
                tracing::warn!(domain = %domain, error = %e, "failed to clean up ACME DNS-01 TXT record");
            }
        }
    }
    result
}

/// Renew the certificate when it expires within 30 days (Go
/// `renewCertTask`). Returns `true` when a renewal happened.
/// Errors are returned to the caller, which logs and swallows them
/// — renewal failure never reloads or stops the node (Go parity).
pub async fn renew_if_needed(cert: &CertInfo) -> Result<bool, Error> {
    let (cert_file, _) = cert_paths(cert);
    if !cert_file.exists() || !cert_needs_renewal(&cert_file) {
        return Ok(false);
    }
    obtain(cert, &cert.cert_mode).await?;
    Ok(true)
}

// ---------------------------------------------------------------------------
// HTTP-01 challenge responder (port 80)
// ---------------------------------------------------------------------------

/// Serves `/.well-known/acme-challenge/<token>` -> key
/// authorization on port 80 while an ACME order completes.
/// Plain `tokio::net::TcpListener` + hand-rolled HTTP: the only
/// route is the challenge path, everything else gets 404.
pub struct Http01Responder {
    tokens: Arc<Mutex<HashMap<String, String>>>,
    shutdown: Arc<tokio::sync::Notify>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Http01Responder {
    pub async fn start() -> Result<Self, Error> {
        let listener = tokio::net::TcpListener::bind("0.0.0.0:80")
            .await
            .map_err(|e| {
                Error::Acme(format!(
                    "acme http-01: cannot bind port 80 (root / CAP_NET_BIND_SERVICE required): {e}"
                ))
            })?;
        let tokens: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(HashMap::new()));
        let shutdown = Arc::new(tokio::sync::Notify::new());
        let task_tokens = Arc::clone(&tokens);
        let task_shutdown = Arc::clone(&shutdown);
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = task_shutdown.notified() => break,
                    accepted = listener.accept() => {
                        let Ok((mut stream, _)) = accepted else { continue };
                        let tokens = Arc::clone(&task_tokens);
                        tokio::spawn(async move {
                            let mut buf = [0u8; 2048];
                            use tokio::io::AsyncReadExt;
                            use tokio::io::AsyncWriteExt;
                            let Ok(n) = stream.read(&mut buf).await else { return };
                            let req = String::from_utf8_lossy(&buf[..n]);
                            let mut lines = req.lines();
                            let Some(request_line) = lines.next() else { return };
                            let mut parts = request_line.split_whitespace();
                            let (method, path) = (parts.next(), parts.next());
                            let body = match (method, path) {
                                (Some("GET"), Some(p)) => {
                                    let token = p.strip_prefix("/.well-known/acme-challenge/");
                                    match token.map(|t| {
                                        let t = t.split(['?', '#']).next().unwrap_or(t);
                                        t.to_string()
                                    }) {
                                        Some(t) => tokens.lock().await.get(&t).cloned(),
                                        None => None,
                                    }
                                }
                                _ => None,
                            };
                            let response = match body {
                                Some(value) => format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    value.len(),
                                    value
                                ),
                                None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                            };
                            let _ = stream.write_all(response.as_bytes()).await;
                            let _ = stream.flush().await;
                        });
                    }
                }
            }
        });
        Ok(Self {
            tokens,
            shutdown,
            task: Some(task),
        })
    }

    pub async fn register(&self, token: String, key_authorization: String) {
        self.tokens.lock().await.insert(token, key_authorization);
    }

    pub async fn stop(mut self) {
        self.shutdown.notify_waiters();
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn cert_info(domain: &str, cert_file: &str, key_file: &str) -> CertInfo {
        CertInfo {
            cert_mode: "self".to_string(),
            cert_file: cert_file.to_string(),
            key_file: key_file.to_string(),
            email: ACME_EMAIL.to_string(),
            cert_domain: domain.to_string(),
            dns_env: HashMap::new(),
            provider: String::new(),
            ..Default::default()
        }
    }

    struct TempDir {
        path: std::path::PathBuf,
    }

    impl TempDir {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("v2node-acme-test-{}-{name}", std::process::id()));
            std::fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn parse_params_substitutes_domain_and_email() {
        assert_eq!(
            parse_params("/etc/v2node/{domain}.cer", "example.com"),
            "/etc/v2node/example.com.cer"
        );
        assert_eq!(
            parse_params("/etc/v2node/user-{email}.json", "example.com"),
            "/etc/v2node/user-node@v2board.com.json"
        );
    }

    #[test]
    fn account_file_is_next_to_cert_file() {
        let cert = cert_info(
            "example.com",
            "/etc/v2node/vless1.cer",
            "/etc/v2node/vless1.key",
        );
        assert_eq!(
            account_file(&cert),
            PathBuf::from("/etc/v2node/user/user-node@v2board.com.json")
        );
    }

    #[test]
    fn dns_provider_requires_token() {
        let cert = cert_info("example.com", "/tmp/x.cer", "/tmp/x.key");
        assert!(dns_provider(&cert).is_err());
        let mut cert = cert;
        cert.dns_env.insert(
            "CLOUDFLARE_DNS_API_TOKEN".to_string(),
            "fake-token".to_string(),
        );
        assert!(dns_provider(&cert).is_ok());
    }

    #[test]
    fn dns_provider_rejects_unknown_providers() {
        let mut cert = cert_info("example.com", "/tmp/x.cer", "/tmp/x.key");
        cert.provider = "route53".to_string();
        let err = match dns_provider(&cert) {
            Ok(_) => panic!("route53 must not be accepted"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("route53"));
    }

    #[test]
    fn self_signed_generates_loadable_rsa_cert() {
        let dir = TempDir::new("self-signed");
        let cert_path = dir.path.join("vless1.cer");
        let key_path = dir.path.join("vless1.key");
        let cert = cert_info(
            "example.com",
            cert_path.to_str().unwrap(),
            key_path.to_str().unwrap(),
        );
        generate_self_signed(&cert, "tag").unwrap();
        // Files exist with the right permissions (key 0600).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                std::fs::metadata(&cert_path).unwrap().permissions().mode() & 0o777,
                0o644
            );
        }
        // The cert loads as a TLS server cert and is valid ~30y.
        let cfg =
            crate::tls::load_server_config(cert_path.to_str().unwrap(), key_path.to_str().unwrap())
                .expect("self-signed cert must load");
        assert!(cfg.alpn_protocols.is_empty());
        let days = cert_days_until_expiry(&cert_path).expect("expiry must parse");
        // 30 calendar years from today: 30*365 + leap days (7 or 8).
        assert!(days > 30 * 365 && days < 30 * 366, "days={days}");
        assert!(!cert_needs_renewal(&cert_path));
    }

    #[test]
    fn self_signed_falls_back_to_tag_without_domain() {
        let dir = TempDir::new("self-signed-tag");
        let cert_path = dir.path.join("node.cer");
        let key_path = dir.path.join("node.key");
        let mut cert = cert_info("", cert_path.to_str().unwrap(), key_path.to_str().unwrap());
        cert.cert_domain = String::new();
        generate_self_signed(&cert, "my-node-tag").unwrap();
        let days = cert_days_until_expiry(&cert_path).unwrap();
        assert!(days > 10_000);
    }

    #[test]
    fn missing_cert_needs_renewal() {
        assert!(cert_needs_renewal(Path::new("/nonexistent/cert.pem")));
        assert_eq!(
            cert_days_until_expiry(Path::new("/nonexistent/cert.pem")),
            None
        );
    }

    #[test]
    fn write_cert_files_creates_parent_dirs() {
        let dir = TempDir::new("write-cert");
        let cert_path = dir.path.join("sub").join("a.cer");
        let key_path = dir.path.join("sub").join("a.key");
        let mut f = std::fs::File::create(dir.path.join("src.txt")).unwrap();
        f.write_all(b"x").unwrap();
        write_cert_files(&cert_path, &key_path, "CERT", "KEY").unwrap();
        assert_eq!(std::fs::read_to_string(&cert_path).unwrap(), "CERT");
        assert_eq!(std::fs::read_to_string(&key_path).unwrap(), "KEY");
    }
}
