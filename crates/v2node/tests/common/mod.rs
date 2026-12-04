//! A fake V2Board panel for integration tests.
//!
//! A tiny hand-rolled HTTP/1.1 server (tokio `TcpListener`, no web
//! framework) that speaks the exact panel contract the real client
//! uses (`panel.rs` doc table):
//!
//! * `GET /api/v2/server/config` — node config JSON, ETag
//!   (`If-None-Match` match -> 304, like the real panel).
//! * `GET /api/v1/server/UniProxy/user` — user list, msgpack when
//!   the request asks for it (`X-Response-Format: msgpack`), JSON
//!   otherwise; ETag -> 304.
//! * `GET /api/v1/server/UniProxy/alivelist` — `{"alive": {...}}`.
//! * `POST /api/v1/server/UniProxy/push` / `alive` — records the
//!   body, answers `{"status": "success"}`.
//!
//! Every request is recorded (method, path, query, headers, body)
//! so tests can assert sync + reporting behaviour. Auth is **not**
//! enforced — the token is fake by design, and the tests assert it
//! is *sent* (`?node_type=v2node&node_id=1&token=...`).
//!
//! No real panel, no real credentials: everything here uses the
//! fake token `fake-test-token` and the fixed test user below.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use v2node::panel::{UserInfo, UserListBody};

/// The single test user served by the mock panel.
pub const TEST_UUID: &str = "11111111-2222-3333-4444-555555555555";
pub const TEST_UID: i64 = 1;

pub fn test_users() -> Vec<UserInfo> {
    vec![UserInfo {
        id: TEST_UID,
        uuid: TEST_UUID.to_string(),
        speed_limit: 0,
        device_limit: 0,
    }]
}

#[derive(Debug, Clone)]
pub struct RecordedRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl RecordedRequest {
    pub fn body_json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap_or(serde_json::Value::Null)
    }
}

pub struct MockPanel {
    pub base_url: String,
    pub requests: Arc<Mutex<Vec<RecordedRequest>>>,
}

impl MockPanel {
    /// Start the mock on an ephemeral loopback port.
    pub async fn start(config_json: String, users: Vec<UserInfo>) -> Self {
        Self::start_with_format(config_json, users, true).await
    }

    pub async fn start_with_format(
        config_json: String,
        users: Vec<UserInfo>,
        user_msgpack: bool,
    ) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests: Arc<Mutex<Vec<RecordedRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let config_json = Arc::new(Mutex::new(config_json));
        let panel = Self {
            base_url: format!("http://127.0.0.1:{port}"),
            requests: Arc::clone(&requests),
        };
        let users = users.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    continue;
                };
                let requests = Arc::clone(&requests);
                let config_json = Arc::clone(&config_json);
                let users = users.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    // Read until the header terminator, then the
                    // body per Content-Length.
                    let header_end = loop {
                        match stream.read(&mut tmp).await {
                            Ok(0) => return,
                            Ok(n) => {
                                buf.extend_from_slice(&tmp[..n]);
                                if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
                                    break pos + 4;
                                }
                                if buf.len() > 65536 {
                                    return;
                                }
                            }
                            Err(_) => return,
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                    let mut lines = head.lines();
                    let Some(request_line) = lines.next() else {
                        return;
                    };
                    let mut parts = request_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let target = parts.next().unwrap_or("").to_string();
                    let mut headers = HashMap::new();
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            headers.insert(k.trim().to_lowercase(), v.trim().to_string());
                        }
                    }
                    let content_len: usize = headers
                        .get("content-length")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    while buf.len() < header_end + content_len {
                        match stream.read(&mut tmp).await {
                            Ok(0) => break,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                            Err(_) => return,
                        }
                    }
                    let body = buf[header_end..(header_end + content_len).min(buf.len())].to_vec();
                    let (path, query) = match target.split_once('?') {
                        Some((p, q)) => (p.to_string(), q.to_string()),
                        None => (target.clone(), String::new()),
                    };
                    requests.lock().unwrap().push(RecordedRequest {
                        method: method.clone(),
                        path: path.clone(),
                        query,
                        headers: headers.clone(),
                        body: body.clone(),
                    });
                    let response = route(
                        &method,
                        &path,
                        &headers,
                        &body,
                        &config_json,
                        &users,
                        user_msgpack,
                    );
                    let _ = stream.write_all(&response).await;
                    let _ = stream.flush().await;
                    // `Connection: close` is set on every response;
                    // dropping the stream ends this connection.
                });
            }
        });
        panel
    }

    /// Node config for `protocol` on `inbound_port` (plain TCP
    /// unless `tls`/`tls_settings` are overridden afterwards).
    pub fn node_config_json(protocol: &str, inbound_port: u16) -> String {
        serde_json::json!({
            "protocol": protocol,
            "listen_ip": "127.0.0.1",
            "server_port": inbound_port,
            "routes": [],
            "base_config": {
                "push_interval": 2,
                "pull_interval": 2,
                "device_online_min_traffic": 0,
                "node_report_min_traffic": 0
            },
            "tls": 0,
            "tls_settings": {"server_name": "", "cert_mode": "none"},
            "network": "tcp"
        })
        .to_string()
    }

    pub fn requests_matching(&self, method: &str, path: &str) -> Vec<RecordedRequest> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.method == method && r.path == path)
            .cloned()
            .collect()
    }

    pub fn count(&self, method: &str, path: &str) -> usize {
        self.requests_matching(method, path).len()
    }

    /// Poll until a request matching `method` + `path` arrives, or
    /// `timeout` elapses.
    pub async fn wait_for(&self, method: &str, path: &str, timeout: Duration) -> bool {
        let start = std::time::Instant::now();
        while start.elapsed() < timeout {
            if self.count(method, path) > 0 {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
    }

    /// Poll until `predicate` holds for the recorded requests.
    pub async fn wait_until<F: Fn(&[RecordedRequest]) -> bool>(
        &self,
        timeout: Duration,
        predicate: F,
    ) -> bool {
        let start = std::time::Instant::now();
        while start.elapsed() < timeout {
            {
                let reqs = self.requests.lock().unwrap();
                if predicate(&reqs) {
                    return true;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn http_response(status: &str, content_type: &str, etag: Option<&str>, body: &[u8]) -> Vec<u8> {
    let mut head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(e) = etag {
        head.push_str(&format!("ETag: \"{e}\"\r\n"));
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    out
}

fn route(
    method: &str,
    path: &str,
    headers: &HashMap<String, String>,
    body: &[u8],
    config_json: &Arc<Mutex<String>>,
    users: &[UserInfo],
    user_msgpack: bool,
) -> Vec<u8> {
    match (method, path) {
        ("GET", "/api/v2/server/config") => {
            if headers.get("if-none-match").map(|s| s.as_str()) == Some("cfg-etag-1") {
                return http_response("304 Not Modified", "application/json", None, &[]);
            }
            let json = config_json.lock().unwrap().clone();
            http_response(
                "200 OK",
                "application/json",
                Some("cfg-etag-1"),
                json.as_bytes(),
            )
        }
        ("GET", "/api/v1/server/UniProxy/user") => {
            if headers.get("if-none-match").map(|s| s.as_str()) == Some("usr-etag-1") {
                return http_response("304 Not Modified", "application/json", None, &[]);
            }
            let list = UserListBody {
                users: users.to_vec(),
            };
            if user_msgpack {
                let bytes = rmp_serde::to_vec(&list).unwrap();
                http_response(
                    "200 OK",
                    "application/x-msgpack",
                    Some("usr-etag-1"),
                    &bytes,
                )
            } else {
                let bytes = serde_json::to_vec(&list).unwrap();
                http_response("200 OK", "application/json", Some("usr-etag-1"), &bytes)
            }
        }
        ("GET", "/api/v1/server/UniProxy/alivelist") => {
            let _ = body;
            http_response("200 OK", "application/json", None, br#"{"alive":{"1":2}}"#)
        }
        ("POST", "/api/v1/server/UniProxy/push") | ("POST", "/api/v1/server/UniProxy/alive") => {
            http_response(
                "200 OK",
                "application/json",
                None,
                br#"{"status":"success"}"#,
            )
        }
        _ => http_response("404 Not Found", "text/plain", None, b"not found"),
    }
}

/// Pick a free loopback port by binding port 0 and dropping the
/// listener (small race, standard for tests).
pub async fn free_port() -> u16 {
    tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Plain-TCP echo server on an ephemeral port; returns the port.
pub async fn start_echo_server() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let (mut rd, mut wr) = stream.split();
                let _ = tokio::io::copy(&mut rd, &mut wr).await;
                let _ = wr.shutdown().await;
            });
        }
    });
    port
}
