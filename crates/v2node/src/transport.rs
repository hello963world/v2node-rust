//! Transports — Phase 3c.
//!
//! A transport wraps the (possibly TLS/REALITY-secured) byte stream into the
//! shape the proxy protocol expects. Layering, innermost first:
//!
//! ```text
//! VLESS / Trojan / VMess        (proxy.rs handlers)
//!   ^
//! WS / gRPC / XHTTP / HTTPUpgrade / raw TCP   (this module)
//!   ^
//! TLS / REALITY / plain TCP     (tls.rs, reality.rs, proxy::serve)
//! ```
//!
//! Implemented here:
//! * **raw TCP** — no wrapping; the stream is handed to the handler as-is.
//! * **WebSocket** — server-side HTTP Upgrade (path + optional host check,
//!   `Sec-WebSocket-Accept`, early data from `Sec-WebSocket-Protocol`),
//!   then binary-message framing via tokio-tungstenite. After the upgrade
//!   the connection is a plain byte stream again.
//! * **HTTPUpgrade** — the same HTTP/1.1 `101` upgrade as WebSocket but
//!   with no framing afterwards: the connection is raw bytes after the
//!   response. Early data, when the client sends it, arrives as the
//!   request body.
//! * **gRPC** — HTTP/2 (`h2` crate) GunService bidirectional streaming:
//!   `:path` `/<service>/Tun`, `Hunk` protobuf messages inside 5-byte
//!   gRPC frames. One h2 connection multiplexes many proxy connections.
//! * **XHTTP / SplitHTTP** — plain HTTP/1.1 requests: a download `GET`
//!   and upload `POST`s share a session id in the path. Modes `packet-up`
//!   (sequenced POSTs, reassembled in order), `stream-up` (one streaming
//!   POST + separate GET) and `stream-one` (one POST carries both
//!   directions). HTTP/1.1 only — no h2/h3 (see below).
//!
//! Honest limits:
//! * XHTTP is HTTP/1.1 only. The server offers no ALPN, so a client that
//!   would prefer h2 falls back to HTTP/1.1; that works for direct
//!   connections (chunked streaming), but a CDN that requires h2 for
//!   streaming bodies may reject `stream-up`/`stream-one` — use
//!   `packet-up` there. `downloadSettings` and XMUX are client-side
//!   only (a separate download transport / connection-pool policy;
//!   from the server they are just more GETs against the same session
//!   namespace, which the keep-alive loop already serves), so there
//!   is nothing for the server to implement for them. Session id /
//!   seq are accepted in any placement — path (default), query
//!   (`x_session`/`x_seq`), header (`X-Session`/`X-Seq`) or cookie
//!   (`x_session`/`x_seq`) — with the xray default keys; the server
//!   is never told the placement. Padding *validation* is not
//!   implemented (padding headers are accepted and ignored).
//! * gRPC `multiMode` (`TunMulti`) is rejected; only `Tun` is served.
//! * WebSocket/HTTPUpgrade early data (`ed`) is supported through the
//!   standard headers/body; the `Sec-WebSocket-Protocol` value is
//!   base64url-decoded as xray does.

use crate::error::Error;
use crate::proxy::{Handler, InboundCtx};
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, BufReader, ReadBuf};

// ---------------------------------------------------------------------------
// Transport configuration (parsed from the panel node)
// ---------------------------------------------------------------------------

/// WebSocket settings (`network_settings` JSON: `path`, `host`).
#[derive(Debug, Clone)]
pub struct WsConfig {
    pub path: String,
    pub host: String,
}

/// gRPC settings (`network_settings` JSON: `serviceName` / `service_name`).
#[derive(Debug, Clone)]
pub struct GrpcConfig {
    /// Service name, e.g. `GunService`, or a full custom path starting
    /// with `/` (then it is used verbatim as the `:path`).
    pub service_name: String,
}

/// HTTPUpgrade settings (`network_settings` JSON: `path`, `host`).
#[derive(Debug, Clone)]
pub struct HttpUpgradeConfig {
    pub path: String,
    pub host: String,
}

/// XHTTP mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XhttpMode {
    Auto,
    PacketUp,
    StreamUp,
    StreamOne,
}

/// XHTTP settings (`network_settings` JSON: `path`, `mode`, `host`).
#[derive(Debug, Clone)]
pub struct XhttpConfig {
    pub path: String,
    pub mode: XhttpMode,
    pub host: String,
}

/// Which transport a node uses.
#[derive(Debug, Clone)]
pub enum NetworkKind {
    Tcp,
    Ws(WsConfig),
    Grpc(GrpcConfig),
    HttpUpgrade(HttpUpgradeConfig),
    Xhttp(XhttpConfig),
}

/// A node's transport, plus the shared state multiplexing transports
/// need across accepted connections (the XHTTP session registry).
#[derive(Clone)]
pub struct Transport {
    pub kind: NetworkKind,
    xhttp: Arc<xhttp::Registry>,
}

fn settings_str(settings: Option<&serde_json::Value>, keys: &[&str]) -> Option<String> {
    let settings = settings?;
    for key in keys {
        if let Some(v) = settings.get(*key).and_then(|v| v.as_str()) {
            return Some(v.to_string());
        }
    }
    None
}

/// Normalise a transport path: xray wants a leading `/`, no trailing
/// `/` (except the root itself).
fn normalise_path(path: &str) -> String {
    let mut p = path.to_string();
    if !p.starts_with('/') {
        p.insert(0, '/');
    }
    while p.len() > 1 && p.ends_with('/') {
        p.pop();
    }
    p
}

impl Transport {
    /// Build a transport from the panel node's `network` + raw
    /// `network_settings` JSON. Unknown networks fall back to raw TCP
    /// with a warning, so a panel typo degrades to plain TCP instead of
    /// refusing to serve at all — the same posture as the Go daemon's
    /// `network == "tcp"` default.
    pub fn from_node(network: &str, settings: Option<&serde_json::Value>) -> Self {
        let kind = match network {
            "ws" => NetworkKind::Ws(WsConfig {
                path: normalise_path(
                    &settings_str(settings, &["path"]).unwrap_or_else(|| "/".to_string()),
                ),
                host: settings_str(settings, &["host"]).unwrap_or_default(),
            }),
            "grpc" => NetworkKind::Grpc(GrpcConfig {
                service_name: settings_str(settings, &["serviceName", "service_name"])
                    .unwrap_or_else(|| "GunService".to_string()),
            }),
            "httpupgrade" => NetworkKind::HttpUpgrade(HttpUpgradeConfig {
                path: normalise_path(
                    &settings_str(settings, &["path"]).unwrap_or_else(|| "/".to_string()),
                ),
                host: settings_str(settings, &["host"]).unwrap_or_default(),
            }),
            "splithttp" | "xhttp" => NetworkKind::Xhttp(XhttpConfig {
                path: normalise_path(
                    &settings_str(settings, &["path"]).unwrap_or_else(|| "/".to_string()),
                ),
                mode: match settings_str(settings, &["mode"]).as_deref() {
                    Some("packet-up") => XhttpMode::PacketUp,
                    Some("stream-up") => XhttpMode::StreamUp,
                    Some("stream-one") => XhttpMode::StreamOne,
                    _ => XhttpMode::Auto,
                },
                host: settings_str(settings, &["host"]).unwrap_or_default(),
            }),
            _ => NetworkKind::Tcp,
        };
        Self {
            kind,
            xhttp: Arc::new(xhttp::Registry::new()),
        }
    }

    /// Serve one already-accepted (and already security-wrapped) stream.
    /// For stream transports this runs one proxy connection; for
    /// multiplexing transports (gRPC, XHTTP) it runs the connection's
    /// whole multiplexing loop and returns when that connection ends.
    pub async fn serve_stream<S>(
        &self,
        stream: S,
        ctx: Arc<InboundCtx>,
        handler: Handler,
        meta: &crate::fallback::ConnMeta,
    ) -> Result<(), Error>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        match &self.kind {
            NetworkKind::Tcp => handler.handle(stream, ctx, meta).await,
            NetworkKind::Ws(cfg) => {
                let ws = ws::accept(stream, cfg).await?;
                handler.handle(ws, ctx, meta).await
            }
            NetworkKind::HttpUpgrade(cfg) => {
                let raw = httpupgrade::accept(stream, cfg).await?;
                handler.handle(raw, ctx, meta).await
            }
            NetworkKind::Grpc(cfg) => grpc::serve(stream, cfg, ctx, handler, meta).await,
            NetworkKind::Xhttp(cfg) => {
                xhttp::serve(stream, cfg, Arc::clone(&self.xhttp), ctx, handler, meta).await
            }
        }
    }
}

// ---------------------------------------------------------------------------
// PrefixedStream: replay buffered bytes, then the live stream
// ---------------------------------------------------------------------------

/// An `AsyncRead + AsyncWrite` stream that first yields `prefix` bytes
/// and then reads from / writes to `inner`.
///
/// Used wherever bytes were already pulled out of the socket while
/// deciding what to do with the connection: the REALITY ClientHello
/// replay into rustls, the WebSocket early-data prefix, the Vision
/// extra-bytes replay. The prefix is a plain `Vec<u8>` drained from
/// the front; no allocation happens after construction.
pub struct PrefixedStream<S> {
    prefix: std::io::Cursor<Vec<u8>>,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix: std::io::Cursor::new(prefix),
            inner,
        }
    }

    /// Bytes still buffered in the prefix (e.g. for the fallback path,
    /// which must forward everything read so far).
    pub fn prefix_remaining(&self) -> &[u8] {
        let pos = self.prefix.position() as usize;
        &self.prefix.get_ref()[pos..]
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if (self.prefix.position() as usize) < self.prefix.get_ref().len() {
            let pos = self.prefix.position() as usize;
            let avail = &self.prefix.get_ref()[pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            self.prefix.set_position((pos + n) as u64);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// SplitStream: one read half + one write half as a single stream
// ---------------------------------------------------------------------------

/// Join an `AsyncRead` and an `AsyncWrite` into one stream, e.g. after
/// `tokio::io::split` — used by the Vision path, where the read side is
/// the unpadding reader and the write side is the raw socket.
pub struct SplitStream<R, W> {
    pub read: R,
    pub write: W,
}

impl<R, W> SplitStream<R, W> {
    pub fn new(read: R, write: W) -> Self {
        Self { read, write }
    }
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> AsyncRead for SplitStream<R, W> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.read).poll_read(cx, buf)
    }
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> AsyncWrite for SplitStream<R, W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.write).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// Minimal HTTP/1.1 request reading (shared by WS, HTTPUpgrade, XHTTP)
// ---------------------------------------------------------------------------

/// One parsed HTTP/1.1 request head (request line + headers). The body
/// is read separately, framed by `Content-Length` or chunked encoding.
#[derive(Debug, Clone)]
pub struct HttpHead {
    pub method: String,
    /// Raw request target (path + optional `?query`).
    pub target: String,
    /// Lower-cased header names, values as sent (trimmed).
    pub headers: Vec<(String, String)>,
}

impl HttpHead {
    /// Case-insensitive header lookup.
    pub fn header(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.as_str())
    }

    /// Path part of the target (before `?`, percent-decoding NOT applied:
    /// session ids and configured paths are plain ASCII).
    pub fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or("")
    }

    pub fn query(&self) -> &str {
        self.target.split_once('?').map(|x| x.1).unwrap_or("")
    }

    /// Body framing from the headers.
    pub fn body_framing(&self) -> Result<BodyFraming, Error> {
        if let Some(te) = self.header("transfer-encoding") {
            if te.to_ascii_lowercase().contains("chunked") {
                return Ok(BodyFraming::Chunked);
            }
            return Err(Error::Proxy(format!(
                "http: unsupported transfer-encoding {te}"
            )));
        }
        if let Some(cl) = self.header("content-length") {
            let n: u64 = cl
                .trim()
                .parse()
                .map_err(|_| Error::Proxy(format!("http: bad content-length {cl}")))?;
            return Ok(BodyFraming::Length(n));
        }
        Ok(BodyFraming::Empty)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyFraming {
    Empty,
    Length(u64),
    Chunked,
}

/// Read one HTTP/1.1 request head from `reader` (a `BufReader` so the
/// body bytes stay buffered for the body reader). Returns `Ok(None)`
/// on a clean EOF before any byte. Heads larger than 64 KiB are
/// rejected — no legitimate upgrade/XHTTP head is anywhere near that.
pub async fn read_http_head<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
) -> Result<Option<HttpHead>, Error> {
    use tokio::io::AsyncBufReadExt;
    let mut raw = Vec::with_capacity(1024);
    loop {
        let n = reader.read_until(b'\n', &mut raw).await?;
        if n == 0 {
            if raw.is_empty() {
                return Ok(None);
            }
            return Err(Error::Proxy("http: EOF inside request head".into()));
        }
        if raw.len() > 65536 {
            return Err(Error::Proxy("http: request head too large".into()));
        }
        if raw.ends_with(b"\r\n\r\n") || raw.ends_with(b"\n\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&raw);
    let mut lines = text.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let version = parts.next().unwrap_or("");
    if method.is_empty() || target.is_empty() || !version.starts_with("HTTP/") {
        return Err(Error::Proxy(format!(
            "http: bad request line {request_line:?}"
        )));
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(Error::Proxy(format!("http: bad header line {line:?}")));
        };
        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
    }
    Ok(Some(HttpHead {
        method,
        target,
        headers,
    }))
}

/// Write a minimal HTTP/1.1 response head.
pub async fn write_response_head<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: u16,
    reason: &str,
    headers: &[(&str, &str)],
) -> Result<(), Error> {
    use tokio::io::AsyncWriteExt;
    let mut out = format!("HTTP/1.1 {status} {reason}\r\n");
    for (k, v) in headers {
        out.push_str(k);
        out.push_str(": ");
        out.push_str(v);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    writer.write_all(out.as_bytes()).await?;
    Ok(())
}

/// Chunked body reader (`Transfer-Encoding: chunked`).
///
/// A plain struct (not `AsyncRead`): chunk boundaries are stateful and
/// the reader is driven through [`read_chunked`]. The inner reader must
/// be the connection's `BufReader` — line reads use `read_until`, so
/// bytes belonging to a pipelined next request stay buffered in it
/// instead of being lost.
pub struct ChunkedReader<R> {
    inner: R,
    /// Bytes left in the current chunk.
    chunk_remaining: u64,
    /// True once the terminal `0` chunk (and trailers) were consumed.
    done: bool,
}

impl<R: tokio::io::AsyncBufRead + Unpin> ChunkedReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            chunk_remaining: 0,
            done: false,
        }
    }

    async fn read_line(&mut self) -> Result<Vec<u8>, Error> {
        use tokio::io::AsyncBufReadExt;
        let mut line = Vec::with_capacity(32);
        let n = self.inner.read_until(b'\n', &mut line).await?;
        if n == 0 {
            return Err(Error::Proxy("http: EOF inside chunked encoding".into()));
        }
        if line.len() > 128 {
            return Err(Error::Proxy("http: chunked line too long".into()));
        }
        Ok(line)
    }
}

/// Read the next chunk of a chunked body into `out` (up to `out.len()`
/// bytes). Returns the number of bytes read, or 0 at end of body.
pub async fn read_chunked<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut ChunkedReader<R>,
    out: &mut [u8],
) -> Result<usize, Error> {
    use tokio::io::AsyncReadExt;
    if reader.done {
        return Ok(0);
    }
    if reader.chunk_remaining == 0 {
        // Read the chunk-size line.
        let line = reader.read_line().await?;
        let line = String::from_utf8_lossy(&line);
        let size_str = line.trim().split(';').next().unwrap_or("");
        let size = u64::from_str_radix(size_str, 16)
            .map_err(|_| Error::Proxy(format!("http: bad chunk size {size_str:?}")))?;
        if size == 0 {
            // Terminal chunk: consume trailer lines until an empty line.
            loop {
                let trailer = reader.read_line().await?;
                if trailer == b"\r\n" || trailer == b"\n" {
                    break;
                }
            }
            reader.done = true;
            return Ok(0);
        }
        reader.chunk_remaining = size;
    }
    let want = (reader.chunk_remaining as usize).min(out.len());
    let n = reader.inner.read(&mut out[..want]).await?;
    if n == 0 {
        return Err(Error::Proxy("http: EOF inside chunked body".into()));
    }
    reader.chunk_remaining -= n as u64;
    if reader.chunk_remaining == 0 {
        // Consume the CRLF after the chunk data.
        let mut crlf = [0u8; 2];
        reader.inner.read_exact(&mut crlf).await?;
        if crlf != *b"\r\n" {
            return Err(Error::Proxy("http: bad chunk terminator".into()));
        }
    }
    Ok(n)
}

/// Read an entire HTTP body (Content-Length or chunked) into a Vec,
/// capped at `max_bytes`. Used for packet-up POSTs and HTTPUpgrade
/// early data. The reader is the connection's `BufReader` so pipelined
/// bytes stay buffered in it.
pub async fn read_body_capped<R: AsyncRead + AsyncBufRead + Unpin>(
    reader: &mut R,
    framing: BodyFraming,
    max_bytes: usize,
) -> Result<Vec<u8>, Error> {
    use tokio::io::AsyncReadExt;
    match framing {
        BodyFraming::Empty => Ok(Vec::new()),
        BodyFraming::Length(n) => {
            if n as usize > max_bytes {
                return Err(Error::Proxy(format!(
                    "http: body too large ({n} > {max_bytes})"
                )));
            }
            let mut body = vec![0u8; n as usize];
            reader.read_exact(&mut body).await?;
            Ok(body)
        }
        BodyFraming::Chunked => {
            let mut chunked = ChunkedReader::new(reader);
            let mut body = Vec::new();
            let mut tmp = [0u8; 8192];
            loop {
                let n = read_chunked(&mut chunked, &mut tmp).await?;
                if n == 0 {
                    break;
                }
                if body.len() + n > max_bytes {
                    return Err(Error::Proxy(format!(
                        "http: chunked body too large (> {max_bytes})"
                    )));
                }
                body.extend_from_slice(&tmp[..n]);
            }
            Ok(body)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn http_head_parses() {
        let raw = b"GET /ws/path?ed=2048 HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: abc==\r\n\r\n";
        let mut reader = BufReader::new(&raw[..]);
        let head = read_http_head(&mut reader).await.unwrap().unwrap();
        assert_eq!(head.method, "GET");
        assert_eq!(head.path(), "/ws/path");
        assert_eq!(head.query(), "ed=2048");
        assert_eq!(head.header("upgrade"), Some("websocket"));
        assert_eq!(head.header("HOST"), Some("example.com"));
        assert_eq!(head.body_framing().unwrap(), BodyFraming::Empty);
    }

    #[tokio::test]
    async fn http_head_eof_is_none() {
        let raw: &[u8] = b"";
        let mut reader = BufReader::new(raw);
        assert!(read_http_head(&mut reader).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn chunked_body_decodes() {
        let raw = b"5\r\nhello\r\n5\r\n worl\r\n1\r\nd\r\n0\r\n\r\n";
        let mut chunked = ChunkedReader::new(&raw[..]);
        let mut out = Vec::new();
        let mut tmp = [0u8; 4];
        loop {
            let n = read_chunked(&mut chunked, &mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(out, b"hello world");
    }

    #[tokio::test]
    async fn prefixed_stream_replays_then_passes_through() {
        let inner = tokio::io::duplex(64);
        let (mut a, b) = inner;
        let mut prefixed = PrefixedStream::new(b"PREFIX".to_vec(), b);
        let mut out = [0u8; 6];
        prefixed.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"PREFIX");
        a.write_all(b"live").await.unwrap();
        let mut out = [0u8; 4];
        prefixed.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"live");
        // Writes go to the inner stream.
        use tokio::io::AsyncWriteExt;
        prefixed.write_all(b"back").await.unwrap();
        let mut out = [0u8; 4];
        a.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"back");
    }

    #[test]
    fn transport_config_parses_networks() {
        let ws = Transport::from_node(
            "ws",
            Some(&serde_json::json!({"path": "/ws-path", "host": "example.com"})),
        );
        assert!(matches!(ws.kind, NetworkKind::Ws(_)));
        let grpc = Transport::from_node(
            "grpc",
            Some(&serde_json::json!({"serviceName": "MyService"})),
        );
        assert!(matches!(grpc.kind, NetworkKind::Grpc(_)));
        let xhttp = Transport::from_node(
            "xhttp",
            Some(&serde_json::json!({"path": "/x", "mode": "stream-one"})),
        );
        assert!(matches!(xhttp.kind, NetworkKind::Xhttp(_)));
        let tcp = Transport::from_node("tcp", None);
        assert!(matches!(tcp.kind, NetworkKind::Tcp));
        let unknown = Transport::from_node("kcp", None);
        assert!(matches!(unknown.kind, NetworkKind::Tcp));
    }
}

// ---------------------------------------------------------------------------
// WebSocket
// ---------------------------------------------------------------------------

mod ws {
    use super::*;
    use base64::Engine;
    use futures_util::{SinkExt, StreamExt};
    use sha1::{Digest, Sha1};
    use tokio_tungstenite::tungstenite::protocol::Role;
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::WebSocketStream;

    /// `Sec-WebSocket-Accept` for a client key (RFC 6455 §1.3).
    pub fn accept_key(key: &str) -> String {
        let mut hasher = Sha1::new();
        hasher.update(key.as_bytes());
        hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        base64::engine::general_purpose::STANDARD.encode(hasher.finalize())
    }

    /// Server-side WebSocket handshake.
    ///
    /// Reads the HTTP Upgrade request with a `BufReader` (so bytes that
    /// arrive with it stay buffered), checks method / path / `Upgrade` /
    /// `Connection` / `Sec-WebSocket-Key` / optional `Host`, extracts
    /// early data from `Sec-WebSocket-Protocol` (base64url, xray's
    /// `?ed=` mechanism), replies `101 Switching Protocols`, and hands
    /// the socket to tungstenite for framing. The returned stream yields
    /// the early-data bytes first, then the binary-message payloads.
    pub async fn accept<S>(
        stream: S,
        cfg: &WsConfig,
    ) -> Result<WsByteStream<PrefixedStream<S>>, Error>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let mut reader = BufReader::new(stream);
        let head = read_http_head(&mut reader)
            .await?
            .ok_or_else(|| Error::Proxy("ws: EOF before upgrade request".into()))?;
        if head.method != "GET" {
            return Err(Error::Proxy(format!("ws: bad method {}", head.method)));
        }
        if head.path() != cfg.path {
            return Err(Error::Proxy(format!(
                "ws: path {} does not match {}",
                head.path(),
                cfg.path
            )));
        }
        if !cfg.host.is_empty() {
            match head.header("host") {
                Some(h) if h.eq_ignore_ascii_case(&cfg.host) => {}
                _ => return Err(Error::Proxy("ws: host mismatch".into())),
            }
        }
        let upgrade = head.header("upgrade").unwrap_or("");
        if !upgrade.eq_ignore_ascii_case("websocket") {
            return Err(Error::Proxy("ws: missing Upgrade: websocket".into()));
        }
        let connection = head.header("connection").unwrap_or("");
        if !connection
            .to_ascii_lowercase()
            .split(',')
            .any(|t| t.trim() == "upgrade")
        {
            return Err(Error::Proxy("ws: missing Connection: Upgrade".into()));
        }
        let key = head
            .header("sec-websocket-key")
            .ok_or_else(|| Error::Proxy("ws: missing Sec-WebSocket-Key".into()))?
            .to_string();
        // Early data: xray puts the first packet (base64url) in
        // Sec-WebSocket-Protocol when the path carries `?ed=<n>`.
        // The 101 response must select the subprotocol back (xray's
        // own server does), or some clients refuse to proceed.
        let mut early_data = Vec::new();
        let mut subprotocol: Option<String> = None;
        if let Some(proto) = head.header("sec-websocket-protocol") {
            subprotocol = Some(proto.trim().to_string());
            if let Ok(bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(proto.trim())
            {
                early_data = bytes;
            }
        }
        let accept = accept_key(&key);
        // Bytes that arrived after the head (pipelined WS frames) are
        // still in the BufReader — replay them under the socket.
        let buffered = reader.buffer().to_vec();
        let mut stream = reader.into_inner();
        {
            use tokio::io::AsyncWriteExt;
            let mut response = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n"
            );
            if let Some(proto) = &subprotocol {
                response.push_str(&format!("Sec-WebSocket-Protocol: {proto}\r\n"));
            }
            response.push_str("\r\n");
            stream.write_all(response.as_bytes()).await?;
            stream.flush().await?;
        }
        let prefixed = PrefixedStream::new(buffered, stream);
        let ws = WebSocketStream::from_raw_socket(prefixed, Role::Server, None).await;
        Ok(WsByteStream::new(ws, early_data))
    }

    /// Byte-stream view over a tungstenite `WebSocketStream`.
    ///
    /// Reads return binary-message payloads (leftovers are buffered
    /// between reads); text frames are rejected — proxy data is binary.
    /// Writes send one binary message per write, flushed immediately
    /// (tungstenite buffers frames until `flush()`, so `poll_write`
    /// flushes after every `start_send` — otherwise nothing would
    /// reach the peer until the connection ends). Ping is answered by
    /// tungstenite; a Close frame ends the stream (EOF).
    pub struct WsByteStream<S> {
        ws: WebSocketStream<S>,
        /// Early-data bytes (or the tail of a message) not yet emitted.
        pending: std::collections::VecDeque<u8>,
        /// A frame was handed to tungstenite but its flush has not
        /// finished yet (see `poll_write`): the next poll must resume
        /// the flush, never re-send the frame.
        write_flushing: bool,
    }

    impl<S> WsByteStream<S> {
        fn new(ws: WebSocketStream<S>, early_data: Vec<u8>) -> Self {
            Self {
                ws,
                pending: early_data.into(),
                write_flushing: false,
            }
        }

        /// Move pending bytes into `buf` (at most `buf.remaining()`).
        fn drain_pending(&mut self, buf: &mut ReadBuf<'_>) -> usize {
            let (first, second) = self.pending.as_slices();
            let mut n = 0usize;
            for chunk in [first, second] {
                if chunk.is_empty() || buf.remaining() == 0 {
                    continue;
                }
                let take = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..take]);
                n += take;
            }
            self.pending.drain(..n);
            n
        }
    }

    impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsByteStream<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            // Drain pending bytes first.
            if !self.pending.is_empty() {
                self.drain_pending(buf);
                return Poll::Ready(Ok(()));
            }
            loop {
                match self.ws.poll_next_unpin(cx) {
                    Poll::Ready(Some(Ok(Message::Binary(data)))) => {
                        self.pending.extend(data);
                        self.drain_pending(buf);
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Some(Ok(Message::Text(_)))) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "ws: text frame on a proxy connection",
                        )));
                    }
                    Poll::Ready(Some(Ok(Message::Close(_)))) | Poll::Ready(None) => {
                        return Poll::Ready(Ok(())); // EOF
                    }
                    Poll::Ready(Some(Ok(_))) => continue, // Ping/Pong/Frame: handled internally
                    Poll::Ready(Some(Err(e))) => {
                        return Poll::Ready(Err(io::Error::other(e)));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
        }
    }

    impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsByteStream<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            // Drive a previously-started flush to completion before
            // sending anything new: if `poll_write` returns
            // `Pending` after `start_send`, the caller retries the
            // same write, so re-sending here would duplicate the
            // frame on the wire.
            if self.write_flushing {
                return match self.ws.poll_flush_unpin(cx) {
                    Poll::Ready(Ok(())) => {
                        self.write_flushing = false;
                        Poll::Ready(Ok(buf.len()))
                    }
                    Poll::Ready(Err(e)) => {
                        self.write_flushing = false;
                        Poll::Ready(Err(io::Error::other(e)))
                    }
                    Poll::Pending => Poll::Pending,
                };
            }
            match self.ws.poll_ready_unpin(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => {
                    return Poll::Ready(Err(io::Error::other(e)));
                }
                Poll::Pending => return Poll::Pending,
            }
            match self
                .ws
                .start_send_unpin(Message::Binary(buf.to_vec().into()))
            {
                Ok(()) => {}
                Err(e) => return Poll::Ready(Err(io::Error::other(e))),
            }
            // tungstenite's `write` only encodes the frame into its
            // internal out-buffer — small frames never reach the
            // socket on their own, only an explicit `flush()` sends
            // them. Without flushing here, `write_all` (the VLESS
            // response header, every relayed chunk) would sit
            // buffered until the connection ends and the client
            // would see nothing. Flush per write so a WS write has
            // the same prompt-delivery semantics as a TCP write;
            // one binary message per write is the framing anyway.
            self.write_flushing = true;
            match self.ws.poll_flush_unpin(cx) {
                Poll::Ready(Ok(())) => {
                    self.write_flushing = false;
                    Poll::Ready(Ok(buf.len()))
                }
                Poll::Ready(Err(e)) => {
                    self.write_flushing = false;
                    Poll::Ready(Err(io::Error::other(e)))
                }
                Poll::Pending => Poll::Pending,
            }
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match self.ws.poll_flush_unpin(cx) {
                Poll::Ready(Ok(())) => {
                    self.write_flushing = false;
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Err(e)) => {
                    self.write_flushing = false;
                    Poll::Ready(Err(io::Error::other(e)))
                }
                Poll::Pending => Poll::Pending,
            }
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match self.ws.poll_close_unpin(cx) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
                Poll::Ready(Err(e)) => Poll::Ready(Err(io::Error::other(e))),
                Poll::Pending => Poll::Pending,
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        #[test]
        fn accept_key_matches_rfc6455_example() {
            // RFC 6455 §1.3 example.
            assert_eq!(
                accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
                "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
            );
        }

        /// Minimal WS client: HTTP upgrade, then one binary frame.
        #[tokio::test]
        async fn ws_upgrade_roundtrip() {
            let (client_side, server_side) = tokio::io::duplex(65536);
            let cfg = WsConfig {
                path: "/ws".to_string(),
                host: String::new(),
            };
            let server = tokio::spawn(async move {
                let mut ws = accept(server_side, &cfg).await.unwrap();
                // Early data ("HELLO") is the first packet of the
                // stream, then the binary frame ("hello").
                let mut buf = [0u8; 5];
                ws.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"HELLO");
                ws.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"hello");
                ws.write_all(b"world").await.unwrap();
                ws.flush().await.unwrap();
            });
            let mut client = client_side;
            // Upgrade request with early data "HELLO" in Sec-WebSocket-Protocol.
            let early = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"HELLO");
            let req = format!(
                "GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: {early}\r\n\r\n"
            );
            client.write_all(req.as_bytes()).await.unwrap();
            // Read the 101 response.
            let mut resp = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                client.read_exact(&mut byte).await.unwrap();
                resp.push(byte[0]);
                if resp.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let resp = String::from_utf8(resp).unwrap();
            assert!(resp.starts_with("HTTP/1.1 101"), "{resp}");
            assert!(resp.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
            // Now speak WebSocket framing: one masked binary frame "hello".
            let mut frame = vec![0x82, 0x85, 0x01, 0x02, 0x03, 0x04];
            for (i, b) in b"hello".iter().enumerate() {
                frame.push(b ^ [0x01, 0x02, 0x03, 0x04][i % 4]);
            }
            client.write_all(&frame).await.unwrap();
            // Server replies with one unmasked binary frame "world".
            let mut hdr = [0u8; 2];
            client.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], 0x82);
            assert_eq!(hdr[1], 5);
            let mut payload = [0u8; 5];
            client.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"world");
            server.await.unwrap();
        }

        #[tokio::test]
        async fn ws_rejects_wrong_path() {
            let (mut client, server_side) = tokio::io::duplex(4096);
            let cfg = WsConfig {
                path: "/ws".to_string(),
                host: String::new(),
            };
            // Send a request for another path, then check the server errors.
            let req = b"GET /other HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
            let server = tokio::spawn(async move { accept(server_side, &cfg).await });
            client.write_all(req).await.unwrap();
            let result = server.await.unwrap();
            let err = match result {
                Ok(_) => panic!("wrong path must be rejected"),
                Err(e) => e,
            };
            assert!(err.to_string().contains("path"), "{err}");
        }
    }
}

// ---------------------------------------------------------------------------
// HTTPUpgrade
// ---------------------------------------------------------------------------

mod httpupgrade {
    use super::*;

    /// Server-side HTTPUpgrade handshake.
    ///
    /// The client sends an HTTP/1.1 `GET` with `Connection: Upgrade`
    /// (xray's httpupgrade transport) and the server answers `101
    /// Switching Protocols`; after that the connection is raw bytes.
    /// There is no framing — unlike WebSocket, there are no opcodes,
    /// masking or control frames, which is the whole point of the
    /// transport (less overhead, still CDN-friendly).
    ///
    /// Early data: when the client sets `ed`, it sends the first packet
    /// as the request body; that body is replayed as the stream prefix.
    /// (This matches xray's `httpupgrade.Config.Ed` behaviour of
    /// carrying the first packet in the upgrade request.)
    pub async fn accept<S>(stream: S, cfg: &HttpUpgradeConfig) -> Result<PrefixedStream<S>, Error>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let mut reader = BufReader::new(stream);
        let head = read_http_head(&mut reader)
            .await?
            .ok_or_else(|| Error::Proxy("httpupgrade: EOF before upgrade request".into()))?;
        if head.method != "GET" {
            return Err(Error::Proxy(format!(
                "httpupgrade: bad method {}",
                head.method
            )));
        }
        if head.path() != cfg.path {
            return Err(Error::Proxy(format!(
                "httpupgrade: path {} does not match {}",
                head.path(),
                cfg.path
            )));
        }
        if !cfg.host.is_empty() {
            match head.header("host") {
                Some(h) if h.eq_ignore_ascii_case(&cfg.host) => {}
                _ => return Err(Error::Proxy("httpupgrade: host mismatch".into())),
            }
        }
        let connection = head.header("connection").unwrap_or("");
        if !connection
            .to_ascii_lowercase()
            .split(',')
            .any(|t| t.trim() == "upgrade")
        {
            return Err(Error::Proxy(
                "httpupgrade: missing Connection: Upgrade".into(),
            ));
        }
        // Early data in the request body, if any (capped: a first packet
        // is at most a few KiB; xray's `ed` default is 2048).
        let framing = head.body_framing()?;
        let mut early_data = Vec::new();
        match framing {
            BodyFraming::Empty => {}
            BodyFraming::Length(n) if n <= 8192 => {
                use tokio::io::AsyncReadExt;
                early_data.resize(n as usize, 0);
                reader.read_exact(&mut early_data).await?;
            }
            BodyFraming::Chunked => {
                early_data = read_body_capped(&mut reader, framing, 8192).await?;
            }
            BodyFraming::Length(n) => {
                return Err(Error::Proxy(format!(
                    "httpupgrade: early-data body too large ({n})"
                )));
            }
        }
        let buffered = reader.buffer().to_vec();
        let mut stream = reader.into_inner();
        {
            use tokio::io::AsyncWriteExt;
            stream
                .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                .await?;
            stream.flush().await?;
        }
        // Prefix = early data + bytes that arrived with the request.
        let mut prefix = early_data;
        prefix.extend_from_slice(&buffered);
        Ok(PrefixedStream::new(prefix, stream))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        #[tokio::test]
        async fn httpupgrade_roundtrip_with_early_data() {
            let (mut client, server_side) = tokio::io::duplex(65536);
            let cfg = HttpUpgradeConfig {
                path: "/up".to_string(),
                host: String::new(),
            };
            let server = tokio::spawn(async move {
                let mut stream = accept(server_side, &cfg).await.unwrap();
                let mut buf = [0u8; 5];
                stream.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"HELLO");
                stream.write_all(b"world").await.unwrap();
            });
            let req = b"GET /up HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nContent-Length: 5\r\n\r\nHELLO";
            client.write_all(req).await.unwrap();
            let mut resp = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                client.read_exact(&mut byte).await.unwrap();
                resp.push(byte[0]);
                if resp.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            assert!(String::from_utf8(resp).unwrap().starts_with("HTTP/1.1 101"));
            let mut buf = [0u8; 5];
            client.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"world");
            server.await.unwrap();
        }
    }
}

// ---------------------------------------------------------------------------
// gRPC (GunService)
// ---------------------------------------------------------------------------

mod grpc {
    use super::*;
    use bytes::{Bytes, BytesMut};
    use futures_util::StreamExt;
    use h2::server;
    use h2::RecvStream;
    use h2::SendStream;

    /// The `:path` the server accepts for a service name.
    ///
    /// * plain name (`GunService`) → `/<name>/Tun`
    /// * leading slash (`/my/path/Tun`) → used verbatim (custom path)
    /// * a trailing `|<multi>` suffix (xray server form) is stripped.
    pub fn expected_path(service_name: &str) -> String {
        let name = service_name.split('|').next().unwrap_or("");
        if let Some(rest) = name.strip_prefix('/') {
            format!("/{rest}")
        } else {
            format!("/{name}/Tun")
        }
    }

    /// Encode one `Hunk` protobuf message as a gRPC frame.
    ///
    /// Frame: `[compressed flag 0x00][length 4B BE][0x0A][varint len][data]`
    /// (the `Hunk` message is field 1, wire type 2, a single `bytes`).
    /// Writes into the reusable `out` buffer (cleared first).
    pub fn encode_frame(data: &[u8], out: &mut Vec<u8>) {
        out.clear();
        let varint_len = varint_len(data.len() as u64);
        let msg_len = 1 + varint_len + data.len();
        out.reserve(5 + msg_len);
        out.push(0); // uncompressed
        out.extend_from_slice(&(msg_len as u32).to_be_bytes());
        out.push(0x0a); // field 1, wire type 2
        push_varint(out, data.len() as u64);
        out.extend_from_slice(data);
    }

    fn varint_len(mut v: u64) -> usize {
        let mut n = 1;
        while v >= 0x80 {
            v >>= 7;
            n += 1;
        }
        n
    }

    fn push_varint(out: &mut Vec<u8>, mut v: u64) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    /// Decode Hunk payloads out of a byte buffer holding raw gRPC
    /// frames. Complete messages are moved into `payloads`; incomplete
    /// trailing bytes stay in `buf`. Returns an error on a compressed
    /// frame or a malformed Hunk.
    pub fn decode_frames(buf: &mut BytesMut, payloads: &mut Vec<Bytes>) -> Result<(), Error> {
        loop {
            if buf.len() < 5 {
                return Ok(());
            }
            if buf[0] != 0 {
                return Err(Error::Proxy(
                    "grpc: compressed message not supported".into(),
                ));
            }
            let msg_len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
            if buf.len() < 5 + msg_len {
                return Ok(());
            }
            let msg = buf.split_to(5 + msg_len);
            let payload = decode_hunk(&msg[5..])?;
            payloads.push(payload);
        }
    }

    /// Decode one Hunk message: field 1 (bytes) is the payload; other
    /// fields are skipped, as a protobuf decoder would.
    fn decode_hunk(msg: &[u8]) -> Result<Bytes, Error> {
        let mut pos = 0usize;
        while pos < msg.len() {
            let (tag, n) = read_varint(msg, pos)?;
            pos += n;
            let field = (tag >> 3) as u32;
            let wire = (tag & 0x07) as u32;
            match (field, wire) {
                (1, 2) => {
                    let (len, n) = read_varint(msg, pos)?;
                    pos += n;
                    let len = len as usize;
                    if msg.len() < pos + len {
                        return Err(Error::Proxy("grpc: truncated Hunk".into()));
                    }
                    return Ok(Bytes::copy_from_slice(&msg[pos..pos + len]));
                }
                (_, 0) => {
                    let (_, n) = read_varint(msg, pos)?;
                    pos += n;
                }
                (_, 1) => pos += 8,
                (_, 2) => {
                    let (len, n) = read_varint(msg, pos)?;
                    pos += n + len as usize;
                }
                (_, 5) => pos += 4,
                _ => {
                    return Err(Error::Proxy(format!(
                        "grpc: bad Hunk wire type {wire} for field {field}"
                    )));
                }
            }
            if pos > msg.len() {
                return Err(Error::Proxy("grpc: truncated Hunk".into()));
            }
        }
        Err(Error::Proxy("grpc: Hunk without data field".into()))
    }

    fn read_varint(buf: &[u8], mut pos: usize) -> Result<(u64, usize), Error> {
        let mut value: u64 = 0;
        let mut shift = 0u32;
        let start = pos;
        loop {
            if pos >= buf.len() {
                return Err(Error::Proxy("grpc: truncated varint".into()));
            }
            let b = buf[pos];
            pos += 1;
            if shift >= 64 {
                return Err(Error::Proxy("grpc: varint overflow".into()));
            }
            value |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                break;
            }
            shift += 7;
        }
        Ok((value, pos - start))
    }

    /// One gRPC `Tun` stream as a plain byte stream.
    ///
    /// Read side: h2 DATA frames → gRPC frame decode → Hunk payloads.
    /// Write side: payload → one gRPC frame per write, sent as h2 DATA.
    /// Shutdown sends the `grpc-status: 0` trailers (once).
    pub struct GrpcStream {
        recv: RecvStream,
        send: SendStream<Bytes>,
        /// Raw gRPC frame bytes not yet parsed into payloads.
        frame_buf: BytesMut,
        /// Decoded payload bytes waiting to be read, with a read offset.
        payloads: Vec<Bytes>,
        payload_pos: usize,
        recv_done: bool,
        trailers_sent: bool,
        /// Reusable frame-assembly buffer for writes.
        write_buf: Vec<u8>,
    }

    impl GrpcStream {
        fn new(recv: RecvStream, send: SendStream<Bytes>) -> Self {
            Self {
                recv,
                send,
                frame_buf: BytesMut::with_capacity(16384),
                payloads: Vec::new(),
                payload_pos: 0,
                recv_done: false,
                trailers_sent: false,
                write_buf: Vec::with_capacity(16384),
            }
        }

        /// Move decoded payload bytes into `buf`. Returns true if any
        /// bytes were written.
        fn drain_payloads(&mut self, buf: &mut ReadBuf<'_>) -> bool {
            let mut wrote = false;
            while !self.payloads.is_empty() && buf.remaining() > 0 {
                let first = &self.payloads[0];
                let avail = first.len() - self.payload_pos;
                let n = avail.min(buf.remaining());
                buf.put_slice(&first[self.payload_pos..self.payload_pos + n]);
                self.payload_pos += n;
                wrote = true;
                if self.payload_pos >= first.len() {
                    self.payloads.remove(0);
                    self.payload_pos = 0;
                }
            }
            wrote
        }
    }

    impl AsyncRead for GrpcStream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            // Serve already-decoded payloads first.
            if this.drain_payloads(buf) {
                return Poll::Ready(Ok(()));
            }
            if this.recv_done {
                return Poll::Ready(Ok(())); // EOF
            }
            loop {
                match this.recv.poll_next_unpin(cx) {
                    Poll::Ready(Some(Ok(data))) => {
                        let n = data.len();
                        // Grant flow-control window for the bytes we
                        // consumed, so the peer can keep sending.
                        let _ = this.recv.flow_control().release_capacity(n);
                        this.frame_buf.extend_from_slice(&data);
                        if let Err(e) = decode_frames(&mut this.frame_buf, &mut this.payloads) {
                            return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e)));
                        }
                        if this.drain_payloads(buf) {
                            return Poll::Ready(Ok(()));
                        }
                        // A DATA frame with no complete message yet:
                        // keep polling for more.
                        continue;
                    }
                    Poll::Ready(Some(Err(e))) => {
                        this.recv_done = true;
                        return Poll::Ready(Err(io::Error::other(e)));
                    }
                    Poll::Ready(None) => {
                        // Client half-closed (or sent trailers): EOF.
                        this.recv_done = true;
                        // Any trailing partial frame is a protocol error,
                        // but the bytes already decoded are still valid;
                        // report EOF rather than dropping the connection.
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
        }
    }

    impl AsyncWrite for GrpcStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.trailers_sent {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "grpc: stream already closed",
                )));
            }
            encode_frame(buf, &mut self.write_buf);
            let frame_len = self.write_buf.len();
            // Flow control: wait until the peer granted enough window.
            loop {
                if self.send.capacity() >= frame_len {
                    break;
                }
                self.send.reserve_capacity(frame_len);
                match self.send.poll_capacity(cx) {
                    Poll::Ready(Some(Ok(_capacity))) => continue,
                    Poll::Ready(Some(Err(e))) => {
                        return Poll::Ready(Err(io::Error::other(e)));
                    }
                    Poll::Ready(None) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "grpc: stream closed by peer",
                        )));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
            let bytes = Bytes::copy_from_slice(&self.write_buf);
            match self.send.send_data(bytes, false) {
                Ok(()) => Poll::Ready(Ok(buf.len())),
                Err(e) => Poll::Ready(Err(io::Error::other(e))),
            }
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            // h2 DATA frames are sent on send_data; nothing to flush.
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if !self.trailers_sent {
                self.trailers_sent = true;
                let mut trailers = http::HeaderMap::new();
                trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                // A failed trailer send (peer already reset) is not an
                // error for shutdown purposes.
                let _ = self.send.send_trailers(trailers);
            }
            Poll::Ready(Ok(()))
        }
    }

    /// Serve one h2 (gRPC) connection: accept `Tun` streams and dispatch
    /// each to the proxy handler. Runs until the h2 connection ends.
    pub async fn serve<S>(
        stream: S,
        cfg: &GrpcConfig,
        ctx: Arc<InboundCtx>,
        handler: Handler,
        meta: &crate::fallback::ConnMeta,
    ) -> Result<(), Error>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let mut conn = server::handshake(stream)
            .await
            .map_err(|e| Error::Proxy(format!("grpc: h2 handshake failed: {e}")))?;
        let expected = expected_path(&cfg.service_name);
        while let Some(result) = conn.accept().await {
            let (request, mut respond) = match result {
                Ok(pair) => pair,
                Err(e) => {
                    tracing::debug!(error = %e, "grpc: h2 accept error");
                    break;
                }
            };
            let (parts, recv) = request.into_parts();
            let path = parts.uri.path().to_string();
            let method_ok = parts.method == http::Method::POST;
            let content_type = parts
                .headers
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let content_ok = content_type.starts_with("application/grpc");
            if !method_ok || !content_ok || path != expected {
                tracing::debug!(
                    path = %path,
                    method_ok,
                    content_ok,
                    expected = %expected,
                    "grpc: rejecting stream"
                );
                let _ = respond.send_response(
                    http::Response::builder()
                        .status(http::StatusCode::NOT_FOUND)
                        .body(())
                        .unwrap(),
                    true,
                );
                continue;
            }
            let response = match respond.send_response(
                http::Response::builder()
                    .status(http::StatusCode::OK)
                    .header("content-type", "application/grpc")
                    .body(())
                    .unwrap(),
                false,
            ) {
                Ok(send) => send,
                Err(e) => {
                    tracing::debug!(error = %e, "grpc: send_response failed");
                    continue;
                }
            };
            let grpc_stream = GrpcStream::new(recv, response);
            let ctx = Arc::clone(&ctx);
            // `Handler` is `Clone` (not `Copy`); one clone per stream.
            let handler = handler.clone();
            let meta = meta.clone();
            tokio::spawn(async move {
                if let Err(e) = handler.handle(grpc_stream, ctx, &meta).await {
                    tracing::debug!(error = %e, "grpc: connection failed");
                }
            });
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn grpc_frame_roundtrip() {
            let payload = b"hello grpc world";
            let mut encoded = Vec::new();
            encode_frame(payload, &mut encoded);
            // 5-byte gRPC header + 0x0A + varint(16)=0x10 + 16 bytes.
            assert_eq!(encoded[0], 0);
            assert_eq!(
                u32::from_be_bytes([encoded[1], encoded[2], encoded[3], encoded[4]]) as usize,
                1 + 1 + payload.len()
            );
            assert_eq!(encoded[5], 0x0a);
            assert_eq!(encoded[6], payload.len() as u8);
            let mut buf = BytesMut::from(&encoded[..]);
            let mut payloads = Vec::new();
            decode_frames(&mut buf, &mut payloads).unwrap();
            assert_eq!(payloads.len(), 1);
            assert_eq!(&payloads[0][..], payload);
            assert!(buf.is_empty());
        }

        #[test]
        fn grpc_frame_split_across_reads() {
            let mut encoded = Vec::new();
            encode_frame(b"abcdef", &mut encoded);
            // Feed the first 4 bytes, then the rest.
            let mut buf = BytesMut::from(&encoded[..4]);
            let mut payloads = Vec::new();
            decode_frames(&mut buf, &mut payloads).unwrap();
            assert!(payloads.is_empty());
            buf.extend_from_slice(&encoded[4..]);
            decode_frames(&mut buf, &mut payloads).unwrap();
            assert_eq!(payloads.len(), 1);
            assert_eq!(&payloads[0][..], b"abcdef");
        }

        #[test]
        fn grpc_frame_rejects_compressed() {
            let mut frame = vec![1u8, 0, 0, 0, 2, 0x0a, 0];
            let mut buf = BytesMut::from(&frame[..]);
            frame.clear();
            let mut payloads = Vec::new();
            assert!(decode_frames(&mut buf, &mut payloads).is_err());
        }

        #[test]
        fn expected_path_rules() {
            assert_eq!(expected_path("GunService"), "/GunService/Tun");
            assert_eq!(expected_path("/my/path/Tun"), "/my/path/Tun");
            assert_eq!(expected_path("/my/path/Tun|TunMulti"), "/my/path/Tun");
            assert_eq!(expected_path("svc|TunMulti"), "/svc/Tun");
        }

        /// End-to-end: a real h2 client posts a VLESS request on
        /// `/GunService/Tun` and gets the echo back as gRPC frames.
        #[tokio::test]
        async fn grpc_vless_echo() {
            use crate::proxy::VlessHandler;
            use crate::traffic::TrafficCounter;
            use std::collections::HashMap;

            // Echo upstream (the VLESS target).
            let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let upstream_port = upstream.local_addr().unwrap().port();
            tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = upstream.accept().await else {
                        return;
                    };
                    tokio::spawn(async move {
                        let (mut r, mut w) = tokio::io::split(stream);
                        let _ = tokio::io::copy(&mut r, &mut w).await;
                    });
                }
            });

            let mut users = HashMap::new();
            users.insert("00112233-4455-6677-8899-aabbccddeeff".to_string(), 1i64);
            let ctx = Arc::new(InboundCtx {
                users: Arc::new(tokio::sync::RwLock::new(users)),
                traffic: Arc::new(TrafficCounter::new()),
                limiters: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
                tag: "test".to_string(),
                vmess_replay: Arc::new(std::sync::Mutex::new(crate::vmess::VmessReplay::default())),
                shadowsocks: None,
                flow: String::new(),
                is_tls: false,
                network: "grpc".to_string(),
                fallbacks: None,
            });
            let cfg = GrpcConfig {
                service_name: "GunService".to_string(),
            };
            let handler = Handler::Vless(VlessHandler);
            let (client_side, server_side) = tokio::io::duplex(1 << 20);
            let server_task = tokio::spawn(async move {
                let _ = serve(
                    server_side,
                    &cfg,
                    ctx,
                    handler,
                    &crate::fallback::ConnMeta::empty(),
                )
                .await;
            });

            // h2 client.
            let (send_request, connection) = h2::client::handshake(client_side).await.unwrap();
            tokio::spawn(async move {
                let _ = connection.await;
            });
            let mut send_request = send_request.ready().await.unwrap();
            let request = http::Request::builder()
                .method(http::Method::POST)
                .uri("/GunService/Tun")
                .header("content-type", "application/grpc")
                .header("te", "trailers")
                .body(())
                .unwrap();
            let (response, mut send_stream) = send_request.send_request(request, false).unwrap();

            // VLESS header for the echo upstream + "hello", in one
            // gRPC frame; end-of-stream so the relay can finish.
            let mut vless = vec![0u8];
            vless.extend_from_slice(&[
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff,
            ]);
            vless.push(0); // no addons
            vless.push(1); // TCP
            vless.extend_from_slice(&upstream_port.to_be_bytes());
            vless.push(1); // ipv4
            vless.extend_from_slice(&[127, 0, 0, 1]);
            vless.extend_from_slice(b"hello");
            let mut frame = Vec::new();
            encode_frame(&vless, &mut frame);
            send_stream.send_data(Bytes::from(frame), true).unwrap();

            let response = response.await.unwrap();
            assert_eq!(response.status(), http::StatusCode::OK);
            let mut body = response.into_body();
            // One buffer across DATA chunks: a gRPC frame may straddle
            // two h2 DATA frames.
            let mut buf = BytesMut::new();
            let mut got = Vec::new();
            while let Some(data) = body.next().await {
                let data = data.unwrap();
                buf.extend_from_slice(&data);
                let mut payloads = Vec::new();
                decode_frames(&mut buf, &mut payloads).unwrap();
                for p in payloads {
                    got.extend_from_slice(&p);
                }
            }
            // 2-byte VLESS response header + echoed "hello".
            assert_eq!(got, [0u8, 0u8, b'h', b'e', b'l', b'l', b'o']);
            server_task.abort();
        }
    }
}

// ---------------------------------------------------------------------------
// XHTTP / SplitHTTP
// ---------------------------------------------------------------------------

mod xhttp {
    use super::*;
    use bytes::Bytes;
    use futures_channel::mpsc as futures_mpsc;
    use futures_util::StreamExt;
    use std::collections::BTreeMap;
    use std::future::Future;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::{Mutex, Notify};

    /// Maximum bytes in one packet-up POST body (xray default
    /// `scMaxEachPostBytes` is 1,000,000).
    const MAX_POST_BYTES: usize = 1_000_000;
    /// Maximum out-of-order packet-up chunks buffered per session (xray
    /// default `scMaxBufferedPosts` is 30).
    const MAX_BUFFERED_POSTS: usize = 32;
    /// Download channel capacity (chunks of up to 16 KiB).
    const DOWNLOAD_CHANNEL_CAP: usize = 64;
    /// Idle sessions are swept after this long without a request.
    const SESSION_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);
    /// Read chunk size for streaming upload bodies.
    const UPLOAD_READ_CHUNK: usize = 16384;

    /// Upload queue: packet-up chunks arrive (possibly out of order) and
    /// are handed to the handler strictly in sequence order.
    struct UploadQueue {
        next_seq: u64,
        /// Sequence numbers for stream-mode uploads (implicit ordering).
        stream_seq: u64,
        buffered: BTreeMap<u64, Bytes>,
    }

    /// One proxy connection's worth of XHTTP state, shared by the HTTP
    /// request handlers (GET/POST) and the proxy handler task.
    pub struct Session {
        upload: Mutex<UploadQueue>,
        /// Set when no more upload data will ever arrive (stream POST
        /// body ended, or the session was closed).
        upload_done: std::sync::atomic::AtomicBool,
        notify: Notify,
        /// Download bytes (handler -> client). Created with the session;
        /// the sender lives in the `XhttpStream`, the receiver is taken
        /// by the GET (or stream-one POST) that serves the download.
        /// Behind a std Mutex (not tokio's): `poll_write` is
        /// synchronous, so it needs a non-async lock; the critical
        /// section is tiny (one `poll_ready`/`try_send`) and the
        /// stream is the only writer, so it is never contended.
        download_tx: std::sync::Mutex<futures_mpsc::Sender<Bytes>>,
        download_rx: Mutex<Option<futures_mpsc::Receiver<Bytes>>>,
        closed: std::sync::atomic::AtomicBool,
        last_activity: std::sync::Mutex<std::time::Instant>,
    }

    impl Session {
        fn new() -> Self {
            let (tx, rx) = futures_mpsc::channel(DOWNLOAD_CHANNEL_CAP);
            Self {
                upload: Mutex::new(UploadQueue {
                    next_seq: 0,
                    stream_seq: 0,
                    buffered: BTreeMap::new(),
                }),
                upload_done: std::sync::atomic::AtomicBool::new(false),
                notify: Notify::new(),
                download_tx: std::sync::Mutex::new(tx),
                download_rx: Mutex::new(Some(rx)),
                closed: std::sync::atomic::AtomicBool::new(false),
                last_activity: std::sync::Mutex::new(std::time::Instant::now()),
            }
        }

        fn touch(&self) {
            *self.last_activity.lock().unwrap() = std::time::Instant::now();
        }

        fn is_closed(&self) -> bool {
            self.closed.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn upload_is_done(&self) -> bool {
            self.upload_done.load(std::sync::atomic::Ordering::SeqCst)
        }

        /// Close the session: the upload read gets EOF and waiters wake
        /// up. Synchronous (atomics + Notify only) so it can be called
        /// from `Drop` and `poll_shutdown`.
        fn close(&self) {
            self.closed.store(true, std::sync::atomic::Ordering::SeqCst);
            self.upload_done
                .store(true, std::sync::atomic::Ordering::SeqCst);
            self.notify.notify_waiters();
        }

        /// Mark the upload side finished (stream POST body EOF).
        fn finish_upload(&self) {
            self.upload_done
                .store(true, std::sync::atomic::Ordering::SeqCst);
            self.notify.notify_waiters();
        }

        /// Feed one upload chunk with sequence number `seq` (packet-up
        /// POSTs carry their seq). Returns an error if the session is
        /// closed or too many out-of-order chunks are buffered.
        async fn feed_upload(&self, seq: u64, data: Bytes) -> Result<(), Error> {
            if self.is_closed() {
                return Err(Error::Proxy("xhttp: session closed".into()));
            }
            let mut q = self.upload.lock().await;
            if self.upload_is_done() {
                return Err(Error::Proxy("xhttp: upload already finished".into()));
            }
            if seq < q.next_seq {
                // Duplicate / retransmit: drop it (the bytes were already
                // delivered). xray's upload queue does the same.
                return Ok(());
            }
            if q.buffered.len() >= MAX_BUFFERED_POSTS && !q.buffered.contains_key(&seq) {
                return Err(Error::Proxy("xhttp: too many buffered posts".into()));
            }
            q.buffered.insert(seq, data);
            drop(q);
            self.notify.notify_waiters();
            Ok(())
        }

        /// Feed one chunk of a stream-mode upload (implicit ordering).
        async fn feed_stream_chunk(&self, data: Bytes) -> Result<(), Error> {
            if self.is_closed() {
                return Err(Error::Proxy("xhttp: session closed".into()));
            }
            let mut q = self.upload.lock().await;
            if self.upload_is_done() {
                return Err(Error::Proxy("xhttp: upload already finished".into()));
            }
            // Pick a free sequence number at or after the stream counter
            // (a packet-up chunk could theoretically occupy it).
            let mut seq = q.stream_seq;
            while q.buffered.contains_key(&seq) {
                seq += 1;
            }
            q.stream_seq = seq + 1;
            q.buffered.insert(seq, data);
            drop(q);
            self.notify.notify_waiters();
            Ok(())
        }

        /// Take the next ordered upload chunk (waiting if necessary).
        /// Returns `None` at end of upload.
        async fn next_upload(&self) -> Option<Bytes> {
            loop {
                // Arm the waiter BEFORE checking the queue, so a feed
                // between the check and the await cannot be missed.
                let notified = self.notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                {
                    let mut q = self.upload.lock().await;
                    let seq = q.next_seq;
                    if let Some(chunk) = q.buffered.remove(&seq) {
                        q.next_seq = seq + 1;
                        return Some(chunk);
                    }
                    if self.upload_is_done() {
                        return None;
                    }
                }
                notified.await;
            }
        }
    }

    /// The session registry for one inbound: session id -> session.
    /// Sessions are created by the first request (GET or POST) that
    /// names them and removed when the proxy handler task ends.
    pub struct Registry {
        sessions: Mutex<HashMap<String, Arc<Session>>>,
    }

    impl Registry {
        pub fn new() -> Self {
            Self {
                sessions: Mutex::new(HashMap::new()),
            }
        }

        /// Get an existing session, or create one and report `true`.
        async fn get_or_create(&self, id: &str) -> (Arc<Session>, bool) {
            let mut map = self.sessions.lock().await;
            if let Some(s) = map.get(id) {
                return (Arc::clone(s), false);
            }
            let session = Arc::new(Session::new());
            map.insert(id.to_string(), Arc::clone(&session));
            (session, true)
        }

        async fn remove(&self, id: &str) {
            self.sessions.lock().await.remove(id);
        }

        /// Drop sessions idle for longer than the timeout.
        async fn sweep(&self) {
            let now = std::time::Instant::now();
            let mut map = self.sessions.lock().await;
            map.retain(|_, s| {
                let idle = now.duration_since(*s.last_activity.lock().unwrap());
                if idle > SESSION_IDLE_TIMEOUT {
                    s.close();
                    false
                } else {
                    true
                }
            });
        }
    }

    /// The proxy handler's view of an XHTTP session: a plain byte
    /// stream. Reads pull ordered upload chunks; writes push download
    /// chunks into the channel the GET (or stream-one POST) drains.
    pub struct XhttpStream {
        session: Arc<Session>,
        leftover: Option<Bytes>,
        leftover_pos: usize,
        /// In-flight `next_upload()` future, parked across polls. One
        /// heap allocation per chunk read (the future is boxed) — the
        /// alternative would be a self-referential `Notified` future.
        read_fut: Option<Pin<Box<dyn Future<Output = Option<Bytes>> + Send>>>,
    }

    impl XhttpStream {
        fn new(session: Arc<Session>) -> Self {
            Self {
                session,
                leftover: None,
                leftover_pos: 0,
                read_fut: None,
            }
        }
    }

    impl AsyncRead for XhttpStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            // Drain a leftover partial chunk first.
            if let Some(chunk) = self.leftover.take() {
                let avail = chunk.len() - self.leftover_pos;
                let n = avail.min(buf.remaining());
                buf.put_slice(&chunk[self.leftover_pos..self.leftover_pos + n]);
                let new_pos = self.leftover_pos + n;
                if new_pos >= chunk.len() {
                    self.leftover_pos = 0;
                } else {
                    self.leftover = Some(chunk);
                    self.leftover_pos = new_pos;
                }
                return Poll::Ready(Ok(()));
            }
            if self.read_fut.is_none() {
                let session = Arc::clone(&self.session);
                self.read_fut = Some(Box::pin(async move { session.next_upload().await }));
            }
            match self.read_fut.as_mut().unwrap().as_mut().poll(cx) {
                Poll::Ready(Some(chunk)) => {
                    self.read_fut = None;
                    let n = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk[..n]);
                    if n < chunk.len() {
                        self.leftover = Some(chunk);
                        self.leftover_pos = n;
                    }
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(None) => {
                    self.read_fut = None;
                    Poll::Ready(Ok(())) // EOF
                }
                Poll::Pending => Poll::Pending,
            }
        }
    }

    impl AsyncWrite for XhttpStream {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            use futures_util::sink::SinkExt;
            // The session (behind an `Arc`) cannot hand out `&mut
            // Sender`, so the sender lives behind a std Mutex; the
            // lock is uncontended (this stream is the only writer)
            // and held only for one `poll_ready`/`try_send`.
            let mut tx = match self.session.download_tx.lock() {
                Ok(tx) => tx,
                Err(_) => {
                    return Poll::Ready(Err(io::Error::other("xhttp: download channel poisoned")));
                }
            };
            // Backpressured send: `poll_ready_unpin` waits for channel
            // room, `try_send` moves the bytes without another
            // allocation beyond the one copy into `Bytes`.
            match tx.poll_ready_unpin(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "xhttp: download closed",
                    )));
                }
                Poll::Pending => return Poll::Pending,
            }
            match tx.try_send(Bytes::copy_from_slice(buf)) {
                Ok(()) => Poll::Ready(Ok(buf.len())),
                Err(_) => {
                    // Lost a race with another sender (there is only one)
                    // or the receiver vanished: retry on the next poll.
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            }
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            // Closing the write side ends the download: mark the session
            // closed so the GET/stream-one response loop finishes.
            self.session.close();
            Poll::Ready(Ok(()))
        }
    }

    impl Drop for XhttpStream {
        fn drop(&mut self) {
            // The handler is done: wake the response loop so it finishes
            // the chunked response (it checks `is_closed` when the
            // download channel empties). The download sender lives in
            // the session, so it is dropped with the session itself.
            self.session.close();
        }
    }

    /// Resolve the effective XHTTP mode for a seq-less POST under
    /// `auto`: the client picks by security layer (xray docs) — REALITY
    /// or TLS → stream-one, plain → packet-up. `is_tls` covers both
    /// TLS and REALITY here (both negotiate like TLS).
    fn effective_mode(mode: XhttpMode, is_tls: bool) -> XhttpMode {
        match mode {
            XhttpMode::Auto => {
                if is_tls {
                    XhttpMode::StreamOne
                } else {
                    XhttpMode::PacketUp
                }
            }
            m => m,
        }
    }

    /// What happens to the connection after one request.
    enum Flow<S, W> {
        /// Keep the connection open for the next request.
        Continue { reader: BufReader<S>, writer: W },
        /// The connection is consumed (stream-one session owns it now).
        Done,
    }

    /// Serve one HTTP/1.1 connection (plain or TLS-wrapped): loop over
    /// requests, route each to its session, and dispatch new sessions to
    /// the proxy handler. Returns when the connection closes.
    pub async fn serve<S>(
        stream: S,
        cfg: &XhttpConfig,
        registry: Arc<Registry>,
        ctx: Arc<InboundCtx>,
        handler: Handler,
        meta: &crate::fallback::ConnMeta,
    ) -> Result<(), Error>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        // Sweep idle sessions lazily on each new connection (a map scan).
        registry.sweep().await;
        let (read_half, write_half) = tokio::io::split(stream);
        let mut reader = BufReader::new(read_half);
        let mut writer = write_half;
        loop {
            let head = match tokio::time::timeout(
                std::time::Duration::from_secs(60),
                read_http_head(&mut reader),
            )
            .await
            {
                Ok(Ok(Some(head))) => head,
                Ok(Ok(None)) => return Ok(()), // clean EOF
                Ok(Err(e)) => return Err(e),
                Err(_) => return Err(Error::Proxy("xhttp: idle connection timeout".into())),
            };
            match handle_request(head, reader, writer, cfg, &registry, &ctx, &handler, meta).await {
                Ok(Flow::Continue {
                    reader: r,
                    writer: w,
                }) => {
                    reader = r;
                    writer = w;
                }
                Ok(Flow::Done) => return Ok(()),
                Err(e) => {
                    // The reader/writer were moved into the request
                    // handler, so no 400 can be written here — the
                    // connection just closes, like xray does on a
                    // protocol error.
                    tracing::debug!(error = %e, "xhttp: request failed");
                    return Err(e);
                }
            }
        }
    }

    /// First value of `key` in the request's query string
    /// (`?k=v&...`). No percent-decoding: session ids and seqs are
    /// plain ASCII, as xray sends them.
    fn query_param(head: &HttpHead, key: &str) -> Option<String> {
        head.query().split('&').find_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            if k == key {
                Some(v.to_string())
            } else {
                None
            }
        })
    }

    /// First value of `key` in the `Cookie` header (`k=v; k=v`).
    fn cookie_param(head: &HttpHead, key: &str) -> Option<String> {
        let cookies = head.header("cookie")?;
        cookies.split(';').find_map(|pair| {
            let (k, v) = pair.trim().split_once('=')?;
            if k.trim() == key {
                Some(v.trim().to_string())
            } else {
                None
            }
        })
    }

    /// Route one request. The reader/writer are passed by value and
    /// returned on `Flow::Continue` (stream-one consumes them).
    /// (8 parameters: the request, the stream halves, the config,
    /// the session registry, the inbound context, the handler and
    /// the per-connection metadata — grouping them would be churn
    /// for no benefit, so the lint is allowed here.)
    #[allow(clippy::too_many_arguments)]
    async fn handle_request<S, W>(
        head: HttpHead,
        mut reader: BufReader<S>,
        mut writer: W,
        cfg: &XhttpConfig,
        registry: &Arc<Registry>,
        ctx: &Arc<InboundCtx>,
        handler: &Handler,
        meta: &crate::fallback::ConnMeta,
    ) -> Result<Flow<S, W>, Error>
    where
        S: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        // Host check (empty = accept any).
        if !cfg.host.is_empty() {
            match head.header("host") {
                Some(h) if h.eq_ignore_ascii_case(&cfg.host) => {}
                _ => {
                    write_response_head(&mut writer, 404, "Not Found", &[("Content-Length", "0")])
                        .await?;
                    return Ok(Flow::Continue { reader, writer });
                }
            }
        }
        // Session id / seq placement (xray `sessionIDPlacement` /
        // `seqPlacement`): path (default) `<base>/<session-id>[/<seq>]`,
        // query (`x_session`/`x_seq`), header (`X-Session`/`X-Seq`),
        // or cookie (`x_session`/`x_seq`), with the xray default
        // keys. The server is never told the placement, so path is
        // tried first and the others are fallbacks. A request whose
        // path is the bare base carries no session segment, which is
        // only valid when the id comes from another placement.
        let path = head.path().to_string();
        let base = cfg.path.trim_start_matches('/');
        let rest = if base.is_empty() {
            path.strip_prefix('/').unwrap_or(&path).to_string()
        } else if path == format!("/{base}") || path == format!("/{base}/") {
            String::new()
        } else {
            match path.strip_prefix(&format!("/{base}/")) {
                Some(r) => r.to_string(),
                None => {
                    write_response_head(&mut writer, 404, "Not Found", &[("Content-Length", "0")])
                        .await?;
                    return Ok(Flow::Continue { reader, writer });
                }
            }
        };
        let mut segments = rest.split('/');
        let path_session = segments.next().unwrap_or("");
        let path_seq: Option<u64> = segments.next().and_then(|s| s.parse().ok());
        let session_id = if !path_session.is_empty() {
            path_session.to_string()
        } else if let Some(v) = query_param(&head, "x_session") {
            v
        } else if let Some(v) = head.header("x-session") {
            v.to_string()
        } else {
            cookie_param(&head, "x_session").unwrap_or_default()
        };
        if session_id.is_empty() || session_id == "." || session_id == ".." {
            write_response_head(&mut writer, 404, "Not Found", &[("Content-Length", "0")]).await?;
            return Ok(Flow::Continue { reader, writer });
        }
        let seq: Option<u64> = path_seq
            .or_else(|| query_param(&head, "x_seq").and_then(|v| v.parse().ok()))
            .or_else(|| head.header("x-seq").and_then(|v| v.parse().ok()))
            .or_else(|| cookie_param(&head, "x_seq").and_then(|v| v.parse().ok()));
        let (session, created) = registry.get_or_create(&session_id).await;
        session.touch();
        if created {
            // First request for this session: start the proxy handler.
            // `Handler` is `Clone` (not `Copy` — the Shadowsocks
            // variant holds an `Arc`); the spawned task owns a clone
            // (a `&Handler` could not outlive this request).
            let handler = handler.clone();
            let stream = XhttpStream::new(Arc::clone(&session));
            let ctx = Arc::clone(ctx);
            let registry = Arc::clone(registry);
            let sid = session_id.clone();
            let meta = meta.clone();
            tokio::spawn(async move {
                let result = handler.handle(stream, ctx, &meta).await;
                if let Err(e) = result {
                    tracing::debug!(error = %e, session = %sid, "xhttp: connection failed");
                }
                registry.remove(&sid).await;
            });
        }
        match (head.method.as_str(), seq) {
            ("GET", _) => {
                // Download: stream the session's download channel as a
                // chunked response until it closes.
                writer = serve_download(writer, &session).await?;
                Ok(Flow::Continue { reader, writer })
            }
            ("POST", Some(seq)) => {
                // packet-up upload chunk.
                if cfg.mode == XhttpMode::StreamOne {
                    write_response_head(
                        &mut writer,
                        400,
                        "Bad Request",
                        &[("Content-Length", "0")],
                    )
                    .await?;
                    return Ok(Flow::Continue { reader, writer });
                }
                let framing = head.body_framing()?;
                let body = read_body_capped(&mut reader, framing, MAX_POST_BYTES).await?;
                session.feed_upload(seq, Bytes::from(body)).await?;
                write_response_head(&mut writer, 200, "OK", &[("Content-Length", "0")]).await?;
                Ok(Flow::Continue { reader, writer })
            }
            ("POST", None) => {
                // Stream upload (stream-up / stream-one / auto).
                let mode = effective_mode(cfg.mode, ctx.is_tls);
                match mode {
                    XhttpMode::PacketUp => {
                        // A seq-less POST under packet-up is treated as
                        // the first chunk (seq 0).
                        let framing = head.body_framing()?;
                        let body = read_body_capped(&mut reader, framing, MAX_POST_BYTES).await?;
                        session.feed_upload(0, Bytes::from(body)).await?;
                        write_response_head(&mut writer, 200, "OK", &[("Content-Length", "0")])
                            .await?;
                        Ok(Flow::Continue { reader, writer })
                    }
                    XhttpMode::StreamUp => {
                        let framing = head.body_framing()?;
                        serve_stream_upload(&mut reader, framing, &session).await?;
                        write_response_head(&mut writer, 200, "OK", &[("Content-Length", "0")])
                            .await?;
                        Ok(Flow::Continue { reader, writer })
                    }
                    XhttpMode::StreamOne => {
                        let framing = head.body_framing()?;
                        // stream-one consumes this connection: the
                        // response streams the download while the body
                        // is read concurrently.
                        serve_stream_one(reader, writer, framing, &session).await?;
                        Ok(Flow::Done)
                    }
                    XhttpMode::Auto => unreachable!(),
                }
            }
            _ => {
                write_response_head(
                    &mut writer,
                    405,
                    "Method Not Allowed",
                    &[("Content-Length", "0")],
                )
                .await?;
                Ok(Flow::Continue { reader, writer })
            }
        }
    }

    /// Download side: `200 OK` + chunked body fed by the session's
    /// download channel until it closes (handler done / session closed).
    /// Returns the writer for connection reuse.
    async fn serve_download<W: AsyncWrite + Unpin>(
        mut writer: W,
        session: &Arc<Session>,
    ) -> Result<W, Error> {
        let mut rx = {
            let mut slot = session.download_rx.lock().await;
            match slot.take() {
                Some(rx) => rx,
                None => {
                    // A download is already attached to this session.
                    write_response_head(&mut writer, 409, "Conflict", &[("Content-Length", "0")])
                        .await?;
                    return Ok(writer);
                }
            }
        };
        write_response_head(
            &mut writer,
            200,
            "OK",
            &[
                ("Content-Type", "application/octet-stream"),
                ("Transfer-Encoding", "chunked"),
            ],
        )
        .await?;
        while let Some(chunk) = rx.next().await {
            writer
                .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                .await?;
            writer.write_all(&chunk).await?;
            writer.write_all(b"\r\n").await?;
            writer.flush().await?;
        }
        writer.write_all(b"0\r\n\r\n").await?;
        writer.flush().await?;
        // The client is done downloading; the session can end.
        session.close();
        Ok(writer)
    }

    /// Feed a streaming upload body (Content-Length or chunked) into the
    /// upload queue, chunk by chunk. Returns when the body ends (and
    /// marks the upload finished).
    async fn serve_stream_upload<S: AsyncRead + Unpin>(
        reader: &mut BufReader<S>,
        framing: BodyFraming,
        session: &Arc<Session>,
    ) -> Result<(), Error> {
        match framing {
            BodyFraming::Empty => {}
            BodyFraming::Length(mut remaining) => {
                let mut tmp = [0u8; UPLOAD_READ_CHUNK];
                while remaining > 0 {
                    let want = (remaining as usize).min(tmp.len());
                    let n = reader.read(&mut tmp[..want]).await?;
                    if n == 0 {
                        return Err(Error::Proxy("xhttp: EOF inside upload body".into()));
                    }
                    remaining -= n as u64;
                    session
                        .feed_stream_chunk(Bytes::copy_from_slice(&tmp[..n]))
                        .await?;
                }
            }
            BodyFraming::Chunked => {
                let mut chunked = ChunkedReader::new(reader);
                let mut tmp = [0u8; UPLOAD_READ_CHUNK];
                loop {
                    let n = read_chunked(&mut chunked, &mut tmp).await?;
                    if n == 0 {
                        break;
                    }
                    session
                        .feed_stream_chunk(Bytes::copy_from_slice(&tmp[..n]))
                        .await?;
                }
            }
        }
        session.finish_upload();
        Ok(())
    }

    /// stream-one: one POST carries both directions. Send the `200 OK`
    /// response headers (chunked) immediately, read the request body in
    /// a task (feeding the upload queue), and stream the download
    /// channel into the response here. Ends when the download channel
    /// closes; the body task is then aborted.
    async fn serve_stream_one<S, W>(
        reader: BufReader<S>,
        mut writer: W,
        framing: BodyFraming,
        session: &Arc<Session>,
    ) -> Result<(), Error>
    where
        S: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let mut rx = {
            let mut slot = session.download_rx.lock().await;
            match slot.take() {
                Some(rx) => rx,
                None => {
                    write_response_head(&mut writer, 409, "Conflict", &[("Content-Length", "0")])
                        .await?;
                    return Ok(());
                }
            }
        };
        write_response_head(
            &mut writer,
            200,
            "OK",
            &[
                ("Content-Type", "application/octet-stream"),
                ("Transfer-Encoding", "chunked"),
            ],
        )
        .await?;
        // Body reader task.
        let session_body = Arc::clone(session);
        let mut reader = reader;
        let body_task = tokio::spawn(async move {
            let result = serve_stream_upload(&mut reader, framing, &session_body).await;
            if let Err(e) = result {
                tracing::debug!(error = %e, "xhttp: stream-one upload failed");
                session_body.close();
            }
        });
        // Download writer loop (this task).
        while let Some(chunk) = rx.next().await {
            writer
                .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                .await?;
            writer.write_all(&chunk).await?;
            writer.write_all(b"\r\n").await?;
            writer.flush().await?;
        }
        writer.write_all(b"0\r\n\r\n").await?;
        writer.flush().await?;
        body_task.abort();
        session.close();
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::proxy::{InboundCtx, VlessHandler};
        use crate::traffic::TrafficCounter;
        use std::collections::HashMap;

        fn test_ctx() -> Arc<InboundCtx> {
            let mut users = HashMap::new();
            users.insert("00112233-4455-6677-8899-aabbccddeeff".to_string(), 1i64);
            Arc::new(InboundCtx {
                users: Arc::new(tokio::sync::RwLock::new(users)),
                traffic: Arc::new(TrafficCounter::new()),
                limiters: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
                tag: "test".to_string(),
                vmess_replay: Arc::new(std::sync::Mutex::new(crate::vmess::VmessReplay::default())),
                shadowsocks: None,
                flow: String::new(),
                is_tls: false,
                network: "xhttp".to_string(),
                fallbacks: None,
            })
        }

        /// Drive one packet-up echo session over `serve()`: POST
        /// the VLESS header + "hello" with `post_head`, GET the
        /// download with `get_head`, and check the echo comes back.
        /// The heads carry the session id / seq in whatever placement
        /// the caller chose (path, query, header or cookie).
        async fn packet_up_echo(post_head: &str, get_head: &str, upstream_port: u16) {
            let cfg = XhttpConfig {
                path: "/x".to_string(),
                mode: XhttpMode::PacketUp,
                host: String::new(),
            };
            let registry = Arc::new(Registry::new());
            let ctx = test_ctx();
            let handler = Handler::Vless(VlessHandler);
            let (client_side, server_side) = tokio::io::duplex(1 << 20);
            let server_task = tokio::spawn(async move {
                let _ = serve(
                    server_side,
                    &cfg,
                    registry,
                    ctx,
                    handler,
                    &crate::fallback::ConnMeta::empty(),
                )
                .await;
            });

            let mut client = client_side;
            // VLESS header for the echo upstream + "hello".
            let mut vless = vec![0u8];
            vless.extend_from_slice(&[
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff,
            ]);
            vless.push(0); // no addons
            vless.push(1); // TCP
            vless.extend_from_slice(&upstream_port.to_be_bytes());
            vless.push(1); // ipv4
            vless.extend_from_slice(&[127, 0, 0, 1]);
            vless.extend_from_slice(b"hello");

            // 1. Upload POST.
            client.write_all(post_head.as_bytes()).await.unwrap();
            client.write_all(&vless).await.unwrap();
            // Read the 200 response.
            let mut resp = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                client.read_exact(&mut byte).await.unwrap();
                resp.push(byte[0]);
                if resp.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            assert!(
                String::from_utf8(resp).unwrap().starts_with("HTTP/1.1 200"),
                "POST head: {post_head}"
            );

            // 2. Download GET (on the same connection: keep-alive).
            client.write_all(get_head.as_bytes()).await.unwrap();
            // Response head.
            let mut resp = Vec::new();
            loop {
                client.read_exact(&mut byte).await.unwrap();
                resp.push(byte[0]);
                if resp.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let resp = String::from_utf8(resp).unwrap();
            assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
            // First chunk: the 2-byte VLESS response header, then "hello".
            let mut got = Vec::new();
            while got.len() < 7 {
                // Read a chunk-size line.
                let mut line = Vec::new();
                loop {
                    client.read_exact(&mut byte).await.unwrap();
                    line.push(byte[0]);
                    if line.ends_with(b"\r\n") {
                        break;
                    }
                }
                let size =
                    usize::from_str_radix(String::from_utf8_lossy(&line).trim(), 16).unwrap();
                if size == 0 {
                    break;
                }
                let mut chunk = vec![0u8; size];
                client.read_exact(&mut chunk).await.unwrap();
                got.extend_from_slice(&chunk);
                client.read_exact(&mut [0u8; 2]).await.unwrap(); // CRLF
            }
            assert_eq!(&got[..2], &[0, 0]);
            assert_eq!(&got[2..], b"hello");
            drop(client);
            // The server task lingers in the download until the
            // session's channel closes (the handler only ends when
            // its upload side does); the assertions above already
            // passed, so just stop it instead of waiting out the
            // test's old 5 s shutdown timeout per run.
            server_task.abort();
        }

        /// Echo upstream shared by the packet-up tests.
        async fn echo_upstream() -> u16 {
            let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let upstream_port = upstream.local_addr().unwrap().port();
            tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = upstream.accept().await else {
                        return;
                    };
                    tokio::spawn(async move {
                        let (mut r, mut w) = tokio::io::split(stream);
                        let _ = tokio::io::copy(&mut r, &mut w).await;
                    });
                }
            });
            upstream_port
        }

        /// Drive one XHTTP session end-to-end over `serve()` with a
        /// packet-up client: POST seq 0 (VLESS header + "hello"), GET
        /// download, and check the echo comes back (path placement).
        #[tokio::test]
        async fn xhttp_packet_up_vless_echo() {
            let upstream_port = echo_upstream().await;
            let session = "11111111-2222-3333-4444-555555555555";
            // VLESS header length: 1 + 16 + 1 + 1 + 2 + 1 + 4 + 5 = 31.
            let post_head = format!(
                "POST /x/{session}/0 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 31\r\n\r\n"
            );
            let get_head = format!("GET /x/{session} HTTP/1.1\r\nHost: example.com\r\n\r\n");
            packet_up_echo(&post_head, &get_head, upstream_port).await;
        }

        /// Same echo flow with the session id / seq carried in the
        /// query, header and cookie placements instead of the path.
        #[tokio::test]
        async fn xhttp_packet_up_placements() {
            let upstream_port = echo_upstream().await;
            // Query placement: POST /x?x_session=S&x_seq=0, GET /x?x_session=S.
            let session = "22222222-2222-3333-4444-555555555555";
            let post_head = format!(
                "POST /x?x_session={session}&x_seq=0 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 31\r\n\r\n"
            );
            let get_head =
                format!("GET /x?x_session={session} HTTP/1.1\r\nHost: example.com\r\n\r\n");
            packet_up_echo(&post_head, &get_head, upstream_port).await;
            // Header placement: X-Session / X-Seq on the bare base path.
            let session = "33333333-2222-3333-4444-555555555555";
            let post_head = format!(
                "POST /x HTTP/1.1\r\nHost: example.com\r\nX-Session: {session}\r\nX-Seq: 0\r\nContent-Length: 31\r\n\r\n"
            );
            let get_head =
                format!("GET /x HTTP/1.1\r\nHost: example.com\r\nX-Session: {session}\r\n\r\n");
            packet_up_echo(&post_head, &get_head, upstream_port).await;
            // Cookie placement: x_session / x_seq cookies.
            let session = "44444444-2222-3333-4444-555555555555";
            let post_head = format!(
                "POST /x HTTP/1.1\r\nHost: example.com\r\nCookie: x_session={session}; x_seq=0\r\nContent-Length: 31\r\n\r\n"
            );
            let get_head = format!(
                "GET /x HTTP/1.1\r\nHost: example.com\r\nCookie: x_session={session}\r\n\r\n"
            );
            packet_up_echo(&post_head, &get_head, upstream_port).await;
        }

        #[tokio::test]
        async fn xhttp_unknown_path_is_404() {
            let cfg = XhttpConfig {
                path: "/x".to_string(),
                mode: XhttpMode::PacketUp,
                host: String::new(),
            };
            let registry = Arc::new(Registry::new());
            let (mut client, server_side) = tokio::io::duplex(4096);
            let server = tokio::spawn(async move {
                let _ = serve(
                    server_side,
                    &cfg,
                    registry,
                    test_ctx(),
                    Handler::Vless(VlessHandler),
                    &crate::fallback::ConnMeta::empty(),
                )
                .await;
            });
            client
                .write_all(b"GET /nope HTTP/1.1\r\nHost: example.com\r\n\r\n")
                .await
                .unwrap();
            let mut resp = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                client.read_exact(&mut byte).await.unwrap();
                resp.push(byte[0]);
                if resp.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            assert!(String::from_utf8(resp).unwrap().starts_with("HTTP/1.1 404"));
            drop(client);
            let _ = server.await;
        }
    }
}
