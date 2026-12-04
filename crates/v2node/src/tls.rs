//! TLS inbound support — Phase 1 (TLS; REALITY is a later phase).
//!
//! Loads a PEM certificate chain + private key from disk and builds
//! a `rustls::ServerConfig` for a VLESS/Trojan inbound:
//!
//! * No client authentication (proxy clients never present a
//!   certificate; xray's TLS inbound behaves the same).
//! * TLS 1.2 + TLS 1.3 — the defaults of
//!   `ServerConfig::builder()` with the `ring` provider (rustls
//!   0.23 implements nothing older).
//! * No ALPN: VLESS/Trojan carry no ALPN protocol. xray only sets
//!   ALPN for HTTP/2-style transports (`h3` for Hysteria2/TUIC);
//!   inventing one here would break clients that negotiate none.
//!   The single cert configured for the node is presented for
//!   every ClientHello. SNI *is* inspected after the handshake,
//!   in `proxy::serve` (via the connection's `server_name`), and
//!   a failed VLESS/Trojan authentication is forwarded to the
//!   SNI fallback destination when one is configured — see
//!   `fallback.rs` (xray `fallbacks`).
//!
//! The cert/key files come from `NodeInfo.cert` (`cert_file` /
//! `key_file`): `request_cert` in `node.rs` runs first, so for
//! `cert_mode = "remote"` the panel-provided cert/key have already
//! been written to those paths, and for `"file"` they are the
//! operator-provided paths. Loading happens once at inbound start,
//! not per connection.

use crate::error::Error;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;

/// Build a TLS server config from PEM `cert_file` (chain, leaf
/// first) and `key_file` (PKCS#8, PKCS#1 RSA, or SEC1 EC private
/// key — `rustls-pemfile::private_key` accepts any of them), with
/// no ALPN. See `load_server_config_alpn` for the ALPN variant.
///
/// Returns `Error::Config` on empty paths, missing/unreadable
/// files, unparseable PEM, an empty chain, a missing key, or a
/// key that does not match the certificate. The caller must not
/// fall back to plain TCP on failure — that would expose proxy
/// traffic in the clear.
pub fn load_server_config(cert_file: &str, key_file: &str) -> Result<Arc<ServerConfig>, Error> {
    load_server_config_alpn(cert_file, key_file, &[])
}

/// Like `load_server_config`, but negotiates the given ALPN
/// protocols. Used for HTTP/2-style transports: a gRPC node
/// passes `["h2"]` so the client picks HTTP/2 (xray only sets
/// ALPN for such transports; VLESS/Trojan over plain TLS
/// negotiate none).
pub fn load_server_config_alpn(
    cert_file: &str,
    key_file: &str,
    alpn: &[&str],
) -> Result<Arc<ServerConfig>, Error> {
    if cert_file.is_empty() || key_file.is_empty() {
        return Err(Error::Config(
            "tls: cert file path or key file path is empty".into(),
        ));
    }
    let certs = load_certs(cert_file)?;
    let key = load_key(key_file)?;
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| Error::Config(format!("tls: invalid certificate/key: {e}")))?;
    config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    Ok(Arc::new(config))
}

fn load_certs(path: &str) -> Result<Vec<CertificateDer<'static>>, Error> {
    let file = File::open(Path::new(path))
        .map_err(|e| Error::Config(format!("tls: cannot open cert file {path}: {e}")))?;
    let certs = rustls_pemfile::certs(&mut BufReader::new(file))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| Error::Config(format!("tls: cannot parse cert file {path}: {e}")))?;
    if certs.is_empty() {
        return Err(Error::Config(format!(
            "tls: no certificates found in {path}"
        )));
    }
    Ok(certs)
}

fn load_key(path: &str) -> Result<PrivateKeyDer<'static>, Error> {
    let file = File::open(Path::new(path))
        .map_err(|e| Error::Config(format!("tls: cannot open key file {path}: {e}")))?;
    rustls_pemfile::private_key(&mut BufReader::new(file))
        .map_err(|e| Error::Config(format!("tls: cannot parse key file {path}: {e}")))?
        .ok_or_else(|| Error::Config(format!("tls: no private key found in {path}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// A scratch dir unique to this test process; removed on drop.
    struct TempDir {
        path: std::path::PathBuf,
    }

    impl TempDir {
        fn new(name: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("v2node-tls-test-{}-{name}", std::process::id()));
            std::fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn write(&self, name: &str, contents: &str) -> std::path::PathBuf {
            let path = self.path.join(name);
            let mut f = File::create(&path).unwrap();
            f.write_all(contents.as_bytes()).unwrap();
            path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn load_fails_cleanly_on_missing_files() {
        let err = load_server_config("/nonexistent/cert.pem", "/nonexistent/key.pem").unwrap_err();
        assert!(matches!(err, Error::Config(_)));
        assert!(err.to_string().contains("cert.pem"));
    }

    #[test]
    fn load_fails_cleanly_on_empty_paths() {
        assert!(matches!(
            load_server_config("", "/nonexistent/key.pem").unwrap_err(),
            Error::Config(_)
        ));
        assert!(matches!(
            load_server_config("/nonexistent/cert.pem", "").unwrap_err(),
            Error::Config(_)
        ));
    }

    #[test]
    fn load_fails_cleanly_on_unparseable_pem() {
        let dir = TempDir::new("bad-pem");
        let cert = dir.write("cert.pem", "this is not a PEM file\n");
        let key = dir.write("key.pem", "neither is this\n");
        let err = load_server_config(cert.to_str().unwrap(), key.to_str().unwrap()).unwrap_err();
        assert!(matches!(err, Error::Config(_)));
    }

    #[test]
    fn load_fails_cleanly_when_key_is_missing() {
        let dir = TempDir::new("no-key");
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("rcgen self-signed cert");
        let cert = dir.write("cert.pem", &certified.cert.pem());
        // Key file exists but holds a certificate, not a key.
        let key = dir.write("key.pem", &certified.cert.pem());
        let err = load_server_config(cert.to_str().unwrap(), key.to_str().unwrap()).unwrap_err();
        assert!(matches!(err, Error::Config(_)));
        assert!(err.to_string().contains("no private key"));
    }

    #[test]
    fn load_succeeds_on_generated_self_signed_cert() {
        let dir = TempDir::new("good");
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("rcgen self-signed cert");
        let cert = dir.write("cert.pem", &certified.cert.pem());
        let key = dir.write("key.pem", &certified.signing_key.serialize_pem());
        let config = load_server_config(cert.to_str().unwrap(), key.to_str().unwrap())
            .expect("generated cert/key must load");
        // No client auth, no ALPN: the proxy protocols negotiate none.
        assert!(config.alpn_protocols.is_empty());
    }
}
