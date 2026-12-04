//! pprof HTTP endpoint — Phase 4/5 ops.
//!
//! Go model (`cmd/server.go`): `PprofPort != 0` starts
//! `http.ListenAndServe("127.0.0.1:<port>", nil)` with
//! `_ "net/http/pprof"` imported — loopback only, standard Go
//! pprof paths. This module is the Rust equivalent, built on the
//! `pprof` crate (tikv/pprof-rs):
//!
//! * `GET /debug/pprof/` — HTML index of the available endpoints.
//! * `GET /debug/pprof/profile?seconds=N` — pprof protobuf
//!   (`profile.proto`, the format `go tool pprof` reads), sampled
//!   over the last N seconds (default 30, like Go's
//!   `/debug/pprof/profile`).
//! * `GET /debug/pprof/flamegraph` — SVG flamegraph of the profile
//!   collected since the server started.
//! * `GET /debug/pprof/text` — human-readable stack counters.
//!
//! The profiler guard runs for the whole process lifetime; the
//! protobuf/flamegraph reports are cumulative since start (Go's
//! `profile` endpoint samples a fresh window instead — the
//! `?seconds=` parameter is accepted for API compatibility and
//! sleeps that long before snapshotting, but the sample is still
//! cumulative; see PHASE_OPS.md).
//!
//! The endpoint binds **loopback only** (Go parity) and is off by
//! default (`PprofPort == 0`).

use crate::error::Error;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Start the pprof server on `127.0.0.1:port` (pass 0 to pick an
/// ephemeral port, e.g. in tests). Returns the bound address. The
/// server runs in a spawned task until the process exits.
pub async fn start_pprof(port: u16) -> Result<std::net::SocketAddr, Error> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    let addr = listener.local_addr()?;
    let guard = pprof::ProfilerGuardBuilder::default()
        .frequency(100)
        .blocklist(&["libc", "libgcc", "pthread", "vdso"])
        .build()
        .map_err(|e| Error::Config(format!("pprof failed to start: {e}")))?;
    let guard = Arc::new(guard);
    tracing::info!(port = addr.port(), "Starting pprof server");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            let guard = Arc::clone(&guard);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let mut lines = req.lines();
                let Some(request_line) = lines.next() else {
                    return;
                };
                let mut parts = request_line.split_whitespace();
                let (method, target) = (parts.next(), parts.next());
                let (status, content_type, body) = match (method, target) {
                    (Some("GET"), Some(t)) => handle_request(&guard, t).await,
                    _ => (
                        "405 Method Not Allowed",
                        "text/plain",
                        b"method not allowed".to_vec(),
                    ),
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.write_all(&body).await;
                let _ = stream.flush().await;
            });
        }
    });
    Ok(addr)
}

async fn handle_request(
    guard: &Arc<pprof::ProfilerGuard<'static>>,
    target: &str,
) -> (&'static str, &'static str, Vec<u8>) {
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    match path {
        "/debug/pprof/" | "/debug/pprof" => ("200 OK", "text/html", INDEX_HTML.as_bytes().to_vec()),
        "/debug/pprof/profile" => {
            let seconds = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("seconds="))
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(30)
                .clamp(1, 300);
            // Go samples a fresh window; we snapshot the cumulative
            // profile after the requested wait (see module docs).
            tokio::time::sleep(std::time::Duration::from_secs(seconds)).await;
            match report_pprof(guard) {
                Ok(bytes) => ("200 OK", "application/octet-stream", bytes),
                Err(e) => (
                    "500 Internal Server Error",
                    "text/plain",
                    e.to_string().into_bytes(),
                ),
            }
        }
        "/debug/pprof/flamegraph" => match report_flamegraph(guard) {
            Ok(svg) => ("200 OK", "image/svg+xml", svg),
            Err(e) => (
                "500 Internal Server Error",
                "text/plain",
                e.to_string().into_bytes(),
            ),
        },
        "/debug/pprof/text" => match guard.report().build() {
            Ok(report) => ("200 OK", "text/plain", format!("{report:?}").into_bytes()),
            Err(e) => (
                "500 Internal Server Error",
                "text/plain",
                e.to_string().into_bytes(),
            ),
        },
        _ => (
            "404 Not Found",
            "text/plain",
            b"404 page not found\n".to_vec(),
        ),
    }
}

fn report_pprof(guard: &Arc<pprof::ProfilerGuard<'static>>) -> Result<Vec<u8>, Error> {
    use pprof::protos::Message;
    let report = guard
        .report()
        .build()
        .map_err(|e| Error::Config(format!("pprof report failed: {e}")))?;
    let profile = report
        .pprof()
        .map_err(|e| Error::Config(format!("pprof protobuf failed: {e}")))?;
    Ok(profile.encode_to_vec())
}

fn report_flamegraph(guard: &Arc<pprof::ProfilerGuard<'static>>) -> Result<Vec<u8>, Error> {
    let report = guard
        .report()
        .build()
        .map_err(|e| Error::Config(format!("pprof report failed: {e}")))?;
    let mut svg = Vec::new();
    report
        .flamegraph(&mut svg)
        .map_err(|e| Error::Config(format!("pprof flamegraph failed: {e}")))?;
    Ok(svg)
}

const INDEX_HTML: &str = r#"<!DOCTYPE html>
<html><head><title>/debug/pprof/</title></head>
<body>
<h1>/debug/pprof/</h1>
<p>CPU profiler (pprof-rs). Profiles are cumulative since process start.</p>
<ul>
<li><a href="/debug/pprof/profile?seconds=30">profile</a> (protobuf, 30 s wait)</li>
<li><a href="/debug/pprof/flamegraph">flamegraph</a> (SVG)</li>
<li><a href="/debug/pprof/text">text</a> (stack counters)</li>
</ul>
</body></html>
"#;

#[cfg(test)]
mod tests {
    use super::*;

    async fn get(addr: std::net::SocketAddr, path: &str) -> (String, Vec<u8>) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(
                format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        (head.to_string(), body.as_bytes().to_vec())
    }

    // One test for all endpoints: pprof's profiler is a process
    // global, so two concurrent `start_pprof` calls would race
    // (`Error::Running` on the second guard).
    #[tokio::test]
    async fn pprof_endpoints() {
        let addr = start_pprof(0).await.unwrap();
        let (head, body) = get(addr, "/debug/pprof/").await;
        assert!(head.contains("200 OK"), "{head}");
        assert!(String::from_utf8_lossy(&body).contains("flamegraph"));
        let (head, _) = get(addr, "/debug/pprof/text").await;
        assert!(head.contains("200 OK"), "{head}");
        // Give the 100 Hz sampler time to collect frames: a
        // flamegraph over zero samples is an empty SVG.
        let start = std::time::Instant::now();
        let mut spin = 0u64;
        while start.elapsed() < std::time::Duration::from_millis(500) {
            spin = spin.wrapping_add(1);
            std::hint::black_box(spin);
        }
        let (head, body) = get(addr, "/debug/pprof/flamegraph").await;
        assert!(head.contains("200 OK"), "{head}");
        let body_text = String::from_utf8_lossy(&body);
        assert!(
            body_text.contains("<svg"),
            "flamegraph response is not SVG (first 500 bytes): {}",
            &body_text[..body_text.len().min(500)]
        );
        let (head, _) = get(addr, "/debug/pprof/nope").await;
        assert!(head.contains("404"), "{head}");
    }
}
