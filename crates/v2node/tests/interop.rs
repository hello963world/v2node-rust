//! Integration tests: the real `NodeController` against a mock
//! panel, and real protocol clients (VLESS / VMess / Trojan)
//! against the real inbound.
//!
//! Coverage (see PHASE_OPS.md for what is NOT covered):
//! * mock panel serves `/api/v2/server/config` (VLESS node),
//!   `/api/v1/server/UniProxy/user` (msgpack AND JSON variants),
//!   `/alivelist`, and accepts push/alive POSTs;
//! * the controller syncs users, serves VLESS/VMess/Trojan, and
//!   reports traffic on the push interval;
//! * ETag 304 handling: the second monitor pass gets 304s and the
//!   controller keeps running instead of reloading;
//! * TLS node (`cert_mode: "self"`): the node generates a
//!   self-signed cert and serves VLESS over TLS.
//!
//! No real panel, no real xray clients, no real credentials: the
//! mock panel uses the fake token `fake-test-token` only.

#[path = "common/mod.rs"]
mod common;

use common::{free_port, start_echo_server, test_users, MockPanel, TEST_UUID};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use v2node::config::NodeConfig;
use v2node::node::NodeController;
use v2node::proxy::Address;
use v2node::vmess;

const FAKE_TOKEN: &str = "fake-test-token";

fn node_config(api_host: &str) -> NodeConfig {
    NodeConfig {
        api_host: api_host.to_string(),
        node_id: 1,
        api_key: FAKE_TOKEN.to_string(),
        timeout: 5,
        retry_count: Some(0),
    }
}

/// Mock-panel node config with extra top-level fields merged in
/// (e.g. `cipher` for Shadowsocks, `network_settings` for WS).
fn node_config_with(protocol: &str, inbound_port: u16, extra: serde_json::Value) -> String {
    let mut v: serde_json::Value =
        serde_json::from_str(&MockPanel::node_config_json(protocol, inbound_port)).unwrap();
    if let (Some(obj), serde_json::Value::Object(extra)) = (v.as_object_mut(), extra) {
        obj.extend(extra);
    }
    v.to_string()
}

fn uuid_bytes() -> [u8; 16] {
    *uuid::Uuid::parse_str(TEST_UUID).unwrap().as_bytes()
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// VLESS client: header + `payload` to `127.0.0.1:echo_port` via
/// the inbound at `inbound_port`; returns what the echo server
/// sent back.
async fn vless_echo(inbound_port: u16, echo_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", inbound_port))
        .await
        .unwrap();
    let mut req = Vec::new();
    req.push(0u8); // version
    req.extend_from_slice(&uuid_bytes());
    req.push(0u8); // addons length
    req.push(1u8); // TCP
    req.extend_from_slice(&echo_port.to_be_bytes());
    req.push(1u8); // IPv4
    req.extend_from_slice(&[127, 0, 0, 1]);
    stream.write_all(&req).await.unwrap();
    // 2-byte VLESS response header.
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [0, 0], "unexpected VLESS response header");
    stream.write_all(payload).await.unwrap();
    stream.flush().await.unwrap();
    let mut out = vec![0u8; payload.len()];
    stream.read_exact(&mut out).await.unwrap();
    out
}

/// VMess client (AEAD, chunk-stream): header + one chunk to the
/// echo server; returns the echoed chunk. `security` selects the
/// AEAD cipher (AES-128-GCM or ChaCha20-Poly1305).
async fn vmess_echo(
    inbound_port: u16,
    echo_port: u16,
    payload: &[u8],
    security: vmess::VmessSecurity,
) -> Vec<u8> {
    let uuid = uuid_bytes();
    let ck = vmess::cmd_key(&uuid);
    let auth_id = vmess::create_auth_id(&ck, now_secs(), [1, 2, 3, 4]);
    let body_key = [0x42u8; 16];
    let body_iv = [0x24u8; 16];
    let plain = vmess::build_plain_header(
        &body_iv,
        &body_key,
        0,    // response header
        0x01, // OPT_CHUNK_STREAM
        security,
        1, // CMD_TCP
        echo_port,
        &Address::Ipv4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
        &[],
    );
    let sealed = vmess::seal_request_header(&ck, &plain, &auth_id, &[0x77u8; 8]);
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", inbound_port))
        .await
        .unwrap();
    let (mut rd, mut wr) = tokio::io::split(stream);
    wr.write_all(&sealed).await.unwrap();
    wr.flush().await.unwrap();
    // 38-byte sealed response header.
    let mut resp = [0u8; 38];
    rd.read_exact(&mut resp).await.unwrap();
    let resp_header = vmess::open_response_header(&body_key, &body_iv, &resp).unwrap();
    assert_eq!(resp_header, 0);
    // Client -> server chunks use (body_key, body_iv, len key
    // source = body_key); server -> client chunks use the
    // response body key/IV (see vmess_relay).
    let mut writer =
        vmess::ChunkWriter::new(&mut wr, security, &body_key, &body_iv, &body_key, 0x01).unwrap();
    writer.write_chunk(payload).await.unwrap();
    writer.flush().await.unwrap();
    let (resp_key, resp_iv) = vmess::response_body_key_iv(&body_key, &body_iv);
    let mut reader =
        vmess::ChunkReader::new(&mut rd, security, &resp_key, &resp_iv, &body_key, 0x01).unwrap();
    let chunk = reader.next_chunk().await.unwrap().expect("echo chunk");
    assert_eq!(chunk, payload);
    chunk
}

/// Trojan client: SHA-224 hex of the UUID + CRLF + CONNECT +
/// address; returns the echo.
async fn trojan_echo(inbound_port: u16, echo_port: u16, payload: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    let digest = sha2::Sha224::digest(TEST_UUID.as_bytes());
    let password_hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", inbound_port))
        .await
        .unwrap();
    let mut req = Vec::new();
    req.extend_from_slice(password_hex.as_bytes());
    req.extend_from_slice(b"\r\n");
    req.push(1u8); // CONNECT
    req.push(1u8); // IPv4
    req.extend_from_slice(&[127, 0, 0, 1]);
    req.extend_from_slice(&echo_port.to_be_bytes());
    req.extend_from_slice(b"\r\n");
    stream.write_all(&req).await.unwrap();
    stream.write_all(payload).await.unwrap();
    stream.flush().await.unwrap();
    let mut out = vec![0u8; payload.len()];
    stream.read_exact(&mut out).await.unwrap();
    out
}

async fn start_node(panel: &MockPanel) -> tokio::task::JoinHandle<v2node::Result<()>> {
    let controller = NodeController::new(node_config(&panel.base_url)).unwrap();
    tokio::spawn(async move { controller.run().await })
}

#[tokio::test]
async fn node_syncs_and_reports_traffic_vless() {
    let echo_port = start_echo_server().await;
    let inbound_port = free_port().await;
    let panel = MockPanel::start(
        MockPanel::node_config_json("vless", inbound_port),
        test_users(),
    )
    .await;
    let handle = start_node(&panel).await;

    // Sync: config + user list fetched (msgpack), alivelist fetched.
    assert!(
        panel
            .wait_for("GET", "/api/v2/server/config", Duration::from_secs(10))
            .await,
        "node never fetched config"
    );
    assert!(
        panel
            .wait_for(
                "GET",
                "/api/v1/server/UniProxy/user",
                Duration::from_secs(10)
            )
            .await,
        "node never fetched users"
    );
    assert!(
        panel
            .wait_for(
                "GET",
                "/api/v1/server/UniProxy/alivelist",
                Duration::from_secs(10)
            )
            .await,
        "node never fetched alivelist"
    );
    // Auth is query-string only; the fake token must be sent.
    let cfg_reqs = panel.requests_matching("GET", "/api/v2/server/config");
    assert!(
        cfg_reqs[0].query.contains("node_type=v2node")
            && cfg_reqs[0].query.contains("node_id=1")
            && cfg_reqs[0].query.contains(&format!("token={FAKE_TOKEN}")),
        "auth query missing: {}",
        cfg_reqs[0].query
    );
    // The user request asked for msgpack.
    let user_reqs = panel.requests_matching("GET", "/api/v1/server/UniProxy/user");
    assert_eq!(
        user_reqs[0]
            .headers
            .get("x-response-format")
            .map(|s| s.as_str()),
        Some("msgpack")
    );

    // Give the inbound a moment to bind, then speak VLESS.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let echoed = vless_echo(inbound_port, echo_port, b"hello-vless").await;
    assert_eq!(echoed, b"hello-vless");

    // Traffic report: the next push tick (2 s interval) must POST
    // uid 1 with upload+download bytes for the 11-byte echo.
    let reported = panel
        .wait_until(Duration::from_secs(15), |reqs| {
            reqs.iter()
                .filter(|r| r.method == "POST" && r.path == "/api/v1/server/UniProxy/push")
                .any(|r| {
                    let v = r.body_json();
                    let entry = v.get("1").and_then(|e| e.as_array());
                    match entry {
                        Some(a) => a.iter().filter_map(|n| n.as_i64()).sum::<i64>() >= 22,
                        None => false,
                    }
                })
        })
        .await;
    assert!(reported, "no traffic push for uid 1 within 15 s");

    // ETag 304s: after two pull intervals the config was fetched
    // again, but the controller did NOT reload (still running).
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(
        panel.count("GET", "/api/v2/server/config") >= 2,
        "monitor never re-fetched config"
    );
    assert!(
        !handle.is_finished(),
        "controller reloaded on 304 (must not)"
    );
    handle.abort();
}

#[tokio::test]
async fn node_syncs_with_json_user_list() {
    let inbound_port = free_port().await;
    let panel = MockPanel::start_with_format(
        MockPanel::node_config_json("vless", inbound_port),
        test_users(),
        false, // JSON, not msgpack
    )
    .await;
    let handle = start_node(&panel).await;
    assert!(
        panel
            .wait_for(
                "GET",
                "/api/v1/server/UniProxy/user",
                Duration::from_secs(10)
            )
            .await,
        "node never fetched users (JSON)"
    );
    // Inbound is up: a VLESS connection with an unknown UUID must
    // fail (proves the user list was applied, not just fetched).
    tokio::time::sleep(Duration::from_millis(500)).await;
    let echo_port = start_echo_server().await;
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", inbound_port))
        .await
        .unwrap();
    let mut req = Vec::new();
    req.push(0u8);
    req.extend_from_slice(&[0u8; 16]); // unknown UUID
    req.push(0u8);
    req.push(1u8);
    req.extend_from_slice(&echo_port.to_be_bytes());
    req.push(1u8);
    req.extend_from_slice(&[127, 0, 0, 1]);
    stream.write_all(&req).await.unwrap();
    // The server drops the connection without a response header.
    let mut buf = [0u8; 2];
    assert_eq!(stream.read(&mut buf).await.unwrap(), 0);
    handle.abort();
}

#[tokio::test]
async fn vmess_and_trojan_echo_through_node() {
    let echo_port = start_echo_server().await;
    let inbound_port = free_port().await;
    // One node serves one protocol; run two nodes (two mock
    // panels) on different inbound ports.
    let vmess_panel = MockPanel::start(
        MockPanel::node_config_json("vmess", inbound_port),
        test_users(),
    )
    .await;
    let trojan_port = free_port().await;
    let trojan_panel = MockPanel::start(
        MockPanel::node_config_json("trojan", trojan_port),
        test_users(),
    )
    .await;
    let vmess_handle = start_node(&vmess_panel).await;
    let trojan_handle = start_node(&trojan_panel).await;
    tokio::time::sleep(Duration::from_millis(800)).await;

    let echoed = vmess_echo(
        inbound_port,
        echo_port,
        b"hello-vmess",
        vmess::VmessSecurity::Aes128Gcm,
    )
    .await;
    assert_eq!(echoed, b"hello-vmess");
    let echoed = trojan_echo(trojan_port, echo_port, b"hello-trojan").await;
    assert_eq!(echoed, b"hello-trojan");

    vmess_handle.abort();
    trojan_handle.abort();
}

// ---------------------------------------------------------------------------
// TLS node with a self-signed cert (cert_mode: "self")
// ---------------------------------------------------------------------------

/// Test-only TLS client verifier: accepts any server certificate.
/// The cert is self-signed and freshly generated by the node, so
/// there is nothing to chain to — the point of the test is the
/// handshake + VLESS exchange, not trust.
#[derive(Debug)]
struct AcceptAnyCert;

impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::RSA_PSS_SHA256,
        ]
    }
}

#[tokio::test]
async fn tls_node_self_signed_vless() {
    let echo_port = start_echo_server().await;
    let inbound_port = free_port().await;
    let dir = std::env::temp_dir().join(format!("v2node-interop-tls-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_file = dir.join("vless1.cer");
    let key_file = dir.join("vless1.key");
    let config = serde_json::json!({
        "protocol": "vless",
        "listen_ip": "127.0.0.1",
        "server_port": inbound_port,
        "routes": [],
        "base_config": {
            "push_interval": 60,
            "pull_interval": 60,
            "device_online_min_traffic": 0,
            "node_report_min_traffic": 0
        },
        "tls": 1,
        "tls_settings": {
            "server_name": "test.local",
            "cert_mode": "self",
            "cert_file": cert_file.to_str().unwrap(),
            "key_file": key_file.to_str().unwrap()
        },
        "network": "tcp"
    })
    .to_string();
    let panel = MockPanel::start(config, test_users()).await;
    let handle = start_node(&panel).await;
    assert!(
        panel
            .wait_for(
                "GET",
                "/api/v1/server/UniProxy/user",
                Duration::from_secs(10)
            )
            .await,
        "TLS node never synced users"
    );
    assert!(cert_file.exists(), "self-signed cert was not generated");
    assert!(key_file.exists(), "self-signed key was not generated");

    // TLS VLESS client with the accept-any verifier.
    let tls_config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config));
    let server_name = rustls::pki_types::ServerName::try_from("test.local").unwrap();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", inbound_port))
        .await
        .unwrap();
    let mut stream = connector.connect(server_name, tcp).await.unwrap();
    let mut req = Vec::new();
    req.push(0u8);
    req.extend_from_slice(&uuid_bytes());
    req.push(0u8);
    req.push(1u8);
    req.extend_from_slice(&echo_port.to_be_bytes());
    req.push(1u8);
    req.extend_from_slice(&[127, 0, 0, 1]);
    stream.write_all(&req).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [0, 0]);
    stream.write_all(b"hello-tls").await.unwrap();
    stream.flush().await.unwrap();
    let mut out = vec![0u8; 9];
    stream.read_exact(&mut out).await.unwrap();
    assert_eq!(out, b"hello-tls");

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// VMess ChaCha20-Poly1305 through the node (the AES-128-GCM path is
// covered by `vmess_and_trojan_echo_through_node` above)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vmess_chacha20_echo_through_node() {
    let echo_port = start_echo_server().await;
    let inbound_port = free_port().await;
    let panel = MockPanel::start(
        MockPanel::node_config_json("vmess", inbound_port),
        test_users(),
    )
    .await;
    let handle = start_node(&panel).await;
    tokio::time::sleep(Duration::from_millis(800)).await;

    let echoed = vmess_echo(
        inbound_port,
        echo_port,
        b"hello-vmess-chacha",
        vmess::VmessSecurity::ChaCha20Poly1305,
    )
    .await;
    assert_eq!(echoed, b"hello-vmess-chacha");

    handle.abort();
}

// ---------------------------------------------------------------------------
// Shadowsocks (classic AEAD, aes-128-gcm) through the node
// ---------------------------------------------------------------------------

/// Classic Shadowsocks AEAD client (salt + `[len][payload]` chunks),
/// built on the same `shadowsocks-crypto` v1 API the server uses —
/// so this test covers the panel→node wiring and the framing, not
/// an independent crypto implementation (see the plan's caveat).
async fn ss_classic_echo(inbound_port: u16, echo_port: u16, payload: &[u8]) -> Vec<u8> {
    use shadowsocks_crypto::{v1 as ss_v1, CipherKind};
    use v2node::shadowsocks::{encode_ss_address, TAG_LEN};
    let kind = CipherKind::AES_128_GCM;
    let mut key = vec![0u8; kind.key_len()];
    ss_v1::openssl_bytes_to_key(TEST_UUID.as_bytes(), &mut key);
    let salt = [42u8; 16];
    let mut enc = ss_v1::Cipher::new(kind, &key, &salt);
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", inbound_port))
        .await
        .unwrap();
    stream.write_all(&salt).await.unwrap();
    // First chunk plaintext: SS address + payload.
    let mut first = Vec::new();
    encode_ss_address(
        &Address::Ipv4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
        echo_port,
        &mut first,
    );
    first.extend_from_slice(payload);
    // Length chunk, then payload chunk.
    let mut len_buf = vec![0u8; 2 + TAG_LEN];
    len_buf[..2].copy_from_slice(&(first.len() as u16).to_be_bytes());
    enc.encrypt_packet(&mut len_buf);
    stream.write_all(&len_buf).await.unwrap();
    let mut chunk = first.clone();
    chunk.resize(first.len() + TAG_LEN, 0);
    enc.encrypt_packet(&mut chunk);
    stream.write_all(&chunk).await.unwrap();
    // Response: the server's own salt, then length + payload chunks.
    let mut resp_salt = vec![0u8; 16];
    stream.read_exact(&mut resp_salt).await.unwrap();
    let mut dec = ss_v1::Cipher::new(kind, &key, &resp_salt);
    let mut len_chunk = vec![0u8; 2 + TAG_LEN];
    stream.read_exact(&mut len_chunk).await.unwrap();
    assert!(dec.decrypt_packet(&mut len_chunk));
    let len = u16::from_be_bytes([len_chunk[0], len_chunk[1]]) as usize;
    assert_eq!(len, payload.len());
    let mut out = vec![0u8; len + TAG_LEN];
    stream.read_exact(&mut out).await.unwrap();
    assert!(dec.decrypt_packet(&mut out));
    out.truncate(len);
    out
}

#[tokio::test]
async fn shadowsocks_echo_through_node() {
    let echo_port = start_echo_server().await;
    let inbound_port = free_port().await;
    // Classic AEAD needs a cipher and an (empty) server key.
    let config = node_config_with(
        "shadowsocks",
        inbound_port,
        serde_json::json!({"cipher": "aes-128-gcm", "server_key": ""}),
    );
    let panel = MockPanel::start(config, test_users()).await;
    let handle = start_node(&panel).await;
    tokio::time::sleep(Duration::from_millis(800)).await;

    let echoed = ss_classic_echo(inbound_port, echo_port, b"hello-ss").await;
    assert_eq!(echoed, b"hello-ss");

    handle.abort();
}

// ---------------------------------------------------------------------------
// VLESS over WebSocket through the node
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vless_over_ws_echo_through_node() {
    use futures_util::{SinkExt, StreamExt};
    let echo_port = start_echo_server().await;
    let inbound_port = free_port().await;
    let config = node_config_with(
        "vless",
        inbound_port,
        serde_json::json!({
            "network": "ws",
            "network_settings": {"path": "/ws", "host": ""}
        }),
    );
    let panel = MockPanel::start(config, test_users()).await;
    let handle = start_node(&panel).await;
    tokio::time::sleep(Duration::from_millis(800)).await;

    let (ws, _) = tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{inbound_port}/ws"))
        .await
        .unwrap();
    let (mut write, mut read) = ws.split();
    // VLESS header, then the payload, as binary messages.
    let mut req = Vec::new();
    req.push(0u8);
    req.extend_from_slice(&uuid_bytes());
    req.push(0u8);
    req.push(1u8);
    req.extend_from_slice(&echo_port.to_be_bytes());
    req.push(1u8);
    req.extend_from_slice(&[127, 0, 0, 1]);
    write
        .send(tokio_tungstenite::tungstenite::Message::Binary(req.into()))
        .await
        .unwrap();
    write
        .send(tokio_tungstenite::tungstenite::Message::Binary(
            b"hello-ws".to_vec().into(),
        ))
        .await
        .unwrap();
    // Accumulate binary messages until the 2-byte VLESS response
    // header + the echo arrive (message boundaries are not fixed).
    let mut got = Vec::new();
    while got.len() < 2 + 8 {
        let msg = tokio::time::timeout(Duration::from_secs(5), read.next())
            .await
            .expect("no WS reply")
            .expect("WS stream ended")
            .unwrap();
        if let tokio_tungstenite::tungstenite::Message::Binary(data) = msg {
            got.extend_from_slice(&data);
        }
    }
    assert_eq!(&got[..2], &[0, 0]);
    assert_eq!(&got[2..10], b"hello-ws");

    handle.abort();
}

// ---------------------------------------------------------------------------
// VLESS Mux (command 3) over WS through the whole node — regression
// for the production "address: unknown type 0" failure: mux clients
// (xray/sing-box with multiplexing on) send no port/address after
// the command byte, and every connection died in the header parser.
// The client below speaks raw mux.cool frames, and sends the VLESS
// header in 3 separate WS messages (fragmented delivery).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vless_mux_over_ws_echo_through_node() {
    use futures_util::{SinkExt, StreamExt};
    let echo_port = start_echo_server().await;
    let inbound_port = free_port().await;
    let config = node_config_with(
        "vless",
        inbound_port,
        serde_json::json!({
            "network": "ws",
            "network_settings": {"path": "/ws", "host": ""}
        }),
    );
    let panel = MockPanel::start(config, test_users()).await;
    let handle = start_node(&panel).await;
    tokio::time::sleep(Duration::from_millis(800)).await;

    let (ws, _) = tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{inbound_port}/ws"))
        .await
        .unwrap();
    let (mut write, mut read) = ws.split();

    // VLESS header with command 3 (Mux), split across 3 messages.
    let mut header = Vec::new();
    header.push(0u8);
    header.extend_from_slice(&uuid_bytes());
    header.push(0u8); // addons len
    header.push(3u8); // Mux
    for chunk in header.chunks(7) {
        write
            .send(tokio_tungstenite::tungstenite::Message::Binary(
                chunk.to_vec().into(),
            ))
            .await
            .unwrap();
    }
    // Mux New frame in the REAL xray grammar (metadata length
    // covers the metadata only; the first data chunk is its own
    // length-prefixed unit): session 1 -> TCP 127.0.0.1:echo_port,
    // first data "mux-".
    let target = Address::Ipv4(std::net::Ipv4Addr::new(127, 0, 0, 1));
    let frame = v2node::mux::encode_frame(
        1,
        v2node::mux::STATUS_NEW,
        0,
        Some((false, &target, echo_port)),
        Some(b"mux-"),
    );
    write
        .send(tokio_tungstenite::tungstenite::Message::Binary(
            frame.into(),
        ))
        .await
        .unwrap();
    // Keep frame with the rest.
    let keep = v2node::mux::encode_frame(1, v2node::mux::STATUS_KEEP, 0, None, Some(b"echo"));
    write
        .send(tokio_tungstenite::tungstenite::Message::Binary(keep.into()))
        .await
        .unwrap();

    // Accumulate messages: [0,0] response header, then frames in
    // the same grammar whose reassembled data payloads must equal
    // "mux-echo".
    let mut raw: Vec<u8> = Vec::new();
    let mut data = Vec::new();
    while data.len() < 8 {
        let msg = tokio::time::timeout(Duration::from_secs(5), read.next())
            .await
            .expect("no WS reply")
            .expect("WS stream ended")
            .unwrap();
        if let tokio_tungstenite::tungstenite::Message::Binary(bytes) = msg {
            raw.extend_from_slice(&bytes);
        }
        // Parse complete frames out of `raw` (after the 2-byte
        // VLESS response header): [metaLen][meta] then, iff the
        // OptionData bit is set, [dataLen][data].
        let mut pos = 2;
        data.clear();
        loop {
            if raw.len() < pos + 2 {
                break;
            }
            let meta_len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
            if raw.len() < pos + 2 + meta_len {
                break;
            }
            let meta = &raw[pos + 2..pos + 2 + meta_len];
            let (session, status, has_data) = (
                u16::from_be_bytes([meta[0], meta[1]]),
                meta[2],
                meta[3] & v2node::mux::OPTION_DATA != 0,
            );
            let mut next = pos + 2 + meta_len;
            if has_data {
                if raw.len() < next + 2 {
                    break;
                }
                let data_len = u16::from_be_bytes([raw[next], raw[next + 1]]) as usize;
                if raw.len() < next + 2 + data_len {
                    break;
                }
                if session == 1 && status == v2node::mux::STATUS_KEEP {
                    data.extend_from_slice(&raw[next + 2..next + 2 + data_len]);
                }
                next += 2 + data_len;
            }
            pos = next;
        }
    }
    assert_eq!(&raw[..2], &[0, 0]);
    assert_eq!(data, b"mux-echo");

    handle.abort();
}

// ---------------------------------------------------------------------------
// Differential interop: a REAL xray-core client with mux enabled
// against the whole node. This is the test whose absence let the
// combined-length framing bug ship: the hand-rolled client above
// used to speak the same wrong grammar as the server, so both
// sides agreed and real clients still failed. Skipped when no
// xray binary is available (env V2NODE_XRAY_BIN, else `xray` on
// PATH) so the suite stays self-contained.
// ---------------------------------------------------------------------------

fn xray_binary() -> Option<std::path::PathBuf> {
    if let Ok(p) = std::env::var("V2NODE_XRAY_BIN") {
        let p = std::path::PathBuf::from(p);
        if p.exists() {
            return Some(p);
        }
    }
    let out = std::process::Command::new("which")
        .arg("xray")
        .output()
        .ok()?;
    if out.status.success() {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !s.is_empty() {
            return Some(std::path::PathBuf::from(s));
        }
    }
    None
}

struct ChildGuard(std::process::Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Spawn an xray client: SOCKS5 on `socks_port`, VLESS+WS with
/// mux enabled to the node on `node_port`. Returns the guard.
async fn start_xray_mux_client(
    xray: &std::path::Path,
    socks_port: u16,
    node_port: u16,
) -> ChildGuard {
    let config = serde_json::json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1", "port": socks_port, "protocol": "socks",
            "settings": {"udp": true}
        }],
        "outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{
                "address": "127.0.0.1", "port": node_port,
                "users": [{"id": TEST_UUID, "encryption": "none"}]
            }]},
            "streamSettings": {
                "network": "ws", "security": "none",
                "wsSettings": {"path": "/ws"}
            },
            "mux": {"enabled": true, "concurrency": 8}
        }]
    });
    let path = std::env::temp_dir().join(format!(
        "v2node-xray-client-{}-{socks_port}.json",
        std::process::id()
    ));
    std::fs::write(&path, config.to_string()).unwrap();
    let child = std::process::Command::new(xray)
        .args(["run", "-c", path.to_str().unwrap()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("failed to spawn xray client");
    let guard = ChildGuard(child);
    // Wait for the SOCKS listener.
    for _ in 0..50 {
        if tokio::net::TcpStream::connect(("127.0.0.1", socks_port))
            .await
            .is_ok()
        {
            return guard;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("xray client socks port {socks_port} never came up");
}

/// Minimal SOCKS5 CONNECT (IPv4) — returns the relayed stream.
async fn socks5_connect(socks_port: u16, ip: [u8; 4], port: u16) -> tokio::net::TcpStream {
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", socks_port))
        .await
        .unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut h = [0u8; 2];
    s.read_exact(&mut h).await.unwrap();
    assert_eq!(h, [5, 0]);
    let mut req = vec![5, 1, 0, 1];
    req.extend_from_slice(&ip);
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut rh = [0u8; 4];
    s.read_exact(&mut rh).await.unwrap();
    assert_eq!(rh[1], 0, "socks connect rejected: {rh:?}");
    let mut rest = [0u8; 6];
    s.read_exact(&mut rest).await.unwrap();
    s
}

/// One echo round-trip of `payload` through the socks port (and
/// therefore through a mux session) to the echo server.
async fn mux_echo_roundtrip(socks_port: u16, echo_port: u16, payload: &[u8]) {
    let mut s = socks5_connect(socks_port, [127, 0, 0, 1], echo_port).await;
    s.write_all(payload).await.unwrap();
    let mut out = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(20), s.read_exact(&mut out))
        .await
        .expect("mux echo round-trip timed out")
        .unwrap();
    assert_eq!(out, payload, "mux echo payload mismatch");
}

#[tokio::test]
async fn xray_client_mux_tcp_through_node() {
    let Some(xray) = xray_binary() else {
        eprintln!("skipping: no xray binary (set V2NODE_XRAY_BIN)");
        return;
    };
    let echo_port = start_echo_server().await;
    let inbound_port = free_port().await;
    let socks_port = free_port().await;
    let config = node_config_with(
        "vless",
        inbound_port,
        serde_json::json!({
            "network": "ws",
            "network_settings": {"path": "/ws", "host": ""}
        }),
    );
    let panel = MockPanel::start(config, test_users()).await;
    let handle = start_node(&panel).await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    let _client = start_xray_mux_client(&xray, socks_port, inbound_port).await;

    // Sequential sessions over the one mux connection.
    for i in 0..3u8 {
        mux_echo_roundtrip(socks_port, echo_port, &[b'a' + i; 64]).await;
    }
    // A 1 MiB payload: many 8 KiB mux chunks in both directions.
    let big: Vec<u8> = (0..1_048_576u32).map(|i| (i % 251) as u8).collect();
    mux_echo_roundtrip(socks_port, echo_port, &big).await;
    // Concurrent sessions.
    let mut tasks = Vec::new();
    for i in 0..8u8 {
        tasks.push(tokio::spawn(async move {
            mux_echo_roundtrip(socks_port, echo_port, &[0x40 + i; 512]).await;
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }

    handle.abort();
}

/// Same differential path for UDP through mux (XUDP): a SOCKS5
/// UDP-ASSOCIATE datagram to a UDP echo server, carried as mux
/// packet frames. Ignored in the sandbox, which blocks UDP
/// send_to (EPERM) at every hop; run where UDP is permitted.
#[tokio::test]
#[ignore = "sandbox blocks UDP send_to (EPERM); run where UDP is permitted"]
async fn xray_client_mux_udp_through_node() {
    let Some(xray) = xray_binary() else {
        eprintln!("skipping: no xray binary (set V2NODE_XRAY_BIN)");
        return;
    };
    // UDP echo server.
    let udp = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let udp_port = udp.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 65535];
        while let Ok((n, peer)) = udp.recv_from(&mut buf).await {
            let _ = udp.send_to(&buf[..n], peer).await;
        }
    });
    let inbound_port = free_port().await;
    let socks_port = free_port().await;
    let config = node_config_with(
        "vless",
        inbound_port,
        serde_json::json!({
            "network": "ws",
            "network_settings": {"path": "/ws", "host": ""}
        }),
    );
    let panel = MockPanel::start(config, test_users()).await;
    let handle = start_node(&panel).await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    let _client = start_xray_mux_client(&xray, socks_port, inbound_port).await;

    // SOCKS5 UDP ASSOCIATE.
    let mut ctrl = tokio::net::TcpStream::connect(("127.0.0.1", socks_port))
        .await
        .unwrap();
    ctrl.write_all(&[5, 1, 0]).await.unwrap();
    let mut h = [0u8; 2];
    ctrl.read_exact(&mut h).await.unwrap();
    ctrl.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut rh = [0u8; 4];
    ctrl.read_exact(&mut rh).await.unwrap();
    assert_eq!(rh[1], 0);
    let mut ab = [0u8; 4];
    ctrl.read_exact(&mut ab).await.unwrap();
    let mut pb = [0u8; 2];
    ctrl.read_exact(&mut pb).await.unwrap();
    let relay_port = u16::from_be_bytes(pb);

    let sock = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    sock.connect(("127.0.0.1", relay_port)).await.unwrap();
    let payload = b"mux-udp-echo-payload";
    let mut pkt = vec![0, 0, 0, 1, 127, 0, 0, 1];
    pkt.extend_from_slice(&udp_port.to_be_bytes());
    pkt.extend_from_slice(payload);
    sock.send(&pkt).await.unwrap();
    let mut buf = [0u8; 65535];
    let n = tokio::time::timeout(Duration::from_secs(10), sock.recv(&mut buf))
        .await
        .expect("udp mux echo timed out")
        .unwrap();
    // Strip the socks UDP header (10 bytes for IPv4).
    assert_eq!(&buf[10..n], payload);

    handle.abort();
}

// ---------------------------------------------------------------------------
// VLESS UDP (command 2) over WS through the whole node: framed
// records to a UDP echo server and back. Ignored in the sandbox,
// which blocks UDP send_to (EPERM); run where UDP is permitted.
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "sandbox blocks UDP send_to (EPERM); run where UDP is permitted"]
async fn vless_udp_over_ws_echo_through_node() {
    use futures_util::{SinkExt, StreamExt};
    // UDP echo server.
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_port = udp.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 65535];
        loop {
            let (n, src) = udp.recv_from(&mut buf).await.unwrap();
            udp.send_to(&buf[..n], src).await.unwrap();
        }
    });

    let inbound_port = free_port().await;
    let config = node_config_with(
        "vless",
        inbound_port,
        serde_json::json!({
            "network": "ws",
            "network_settings": {"path": "/ws", "host": ""}
        }),
    );
    let panel = MockPanel::start(config, test_users()).await;
    let handle = start_node(&panel).await;
    tokio::time::sleep(Duration::from_millis(800)).await;

    let (ws, _) = tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{inbound_port}/ws"))
        .await
        .unwrap();
    let (mut write, mut read) = ws.split();
    // VLESS header, command 2 (UDP), target = the UDP echo server;
    // then one framed record, itself split across two messages.
    let mut req = Vec::new();
    req.push(0u8);
    req.extend_from_slice(&uuid_bytes());
    req.push(0u8);
    req.push(2u8);
    req.extend_from_slice(&udp_port.to_be_bytes());
    req.push(1u8);
    req.extend_from_slice(&[127, 0, 0, 1]);
    req.extend_from_slice(&8u16.to_be_bytes());
    req.extend_from_slice(b"udp-echo");
    let (a, b) = req.split_at(req.len() - 3);
    write
        .send(tokio_tungstenite::tungstenite::Message::Binary(
            a.to_vec().into(),
        ))
        .await
        .unwrap();
    write
        .send(tokio_tungstenite::tungstenite::Message::Binary(
            b.to_vec().into(),
        ))
        .await
        .unwrap();

    let mut got = Vec::new();
    while got.len() < 2 + 2 + 8 {
        let msg = tokio::time::timeout(Duration::from_secs(5), read.next())
            .await
            .expect("no WS reply")
            .expect("WS stream ended")
            .unwrap();
        if let tokio_tungstenite::tungstenite::Message::Binary(data) = msg {
            got.extend_from_slice(&data);
        }
    }
    assert_eq!(&got[..2], &[0, 0]); // VLESS response header
    assert_eq!(&got[2..4], &8u16.to_be_bytes()); // record length
    assert_eq!(&got[4..12], b"udp-echo");

    handle.abort();
}
