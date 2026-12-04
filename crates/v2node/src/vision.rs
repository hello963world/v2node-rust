//! XTLS Vision (`xtls-rprx-vision`) — Phase 3c.
//!
//! What Vision is (Xray-core `proxy/proxy.go`, `proxy/vless/encoding/addons.go`):
//! a VLESS *flow*, negotiated in the request-header addons, that runs only on
//! the RAW (TCP) transport under TLS 1.3 or REALITY. It does two things:
//!
//! 1. **Padding.** While the inner TLS handshake is in flight, both sides
//!    wrap their writes in padding blocks so the handshake's record sizes no
//!    longer match the well-known TLS pattern. A padded block is:
//!
//!    ```text
//!    [16-byte user UUID, first block of the connection only]
//!    [command: 1B][content length: 2B BE][padding length: 2B BE]
//!    [content bytes][padding bytes (random, discarded)]
//!    ```
//!
//!    Commands: `0x00` = continue padding in the next block, `0x01` = end
//!    padding (switch to normal transfer), `0x02` = direct (switch to raw
//!    copy mode). This module implements the *reader* side
//!    (`XtlsUnpadding`): it strips the UUID prefix and the padding blocks
//!    from the upload stream and then passes bytes through untouched.
//!    Downstream padding is NOT applied by this server — the xray client
//!    reader passes unpadded data through unchanged, so omitting it is
//!    interop-safe and only forgoes obfuscation, not correctness.
//!
//! 2. **Direct copy.** Once the inner TLS 1.3 connection reaches
//!    application data, the data is already encrypted, so it is copied
//!    without any further processing. In this codebase the relay
//!    (`proxy::relay`) already is a direct byte copy, so "Vision mode"
//!    means: validate the flow, strip upload padding, then relay.
//!
//! NOT implemented (honest limits):
//! * `XtlsFilterTls` inner-TLS detection / splice switching: the relay is
//!   already a direct copy, so there is nothing to switch to; the only
//!   behavioural difference would be kernel `splice(2)`, which tokio
//!   does not expose.
//! * The `xtls-rprx-vision-udp443` variant's QUIC/UDP-443 passthrough:
//!   UDP relay is not implemented at all in this codebase yet, so UDP/443
//!   is still rejected like any other UDP request.
//! * Vision over any transport other than raw TCP, or without TLS/REALITY:
//!   rejected, matching xray ("XTLS only supports TLS and REALITY
//!   directly for now").

use crate::error::Error;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, ReadBuf};

/// The two Vision flow strings xray accepts.
pub const FLOW_VISION: &str = "xtls-rprx-vision";
pub const FLOW_VISION_UDP443: &str = "xtls-rprx-vision-udp443";

pub fn is_vision_flow(flow: &str) -> bool {
    flow == FLOW_VISION || flow == FLOW_VISION_UDP443
}

// ---------------------------------------------------------------------------
// VLESS addons: the flow string
// ---------------------------------------------------------------------------

/// Parse the VLESS request-header addons.
///
/// Wire format (xray-core `proxy/vless/encoding/addons.go`): the addons
/// field is one length byte followed by that many bytes of a protobuf
/// `Addons` message. The message has a single field, `flow` (field 1,
/// length-delimited string); a non-Vision flow is never marshalled at all,
/// so a zero length means "no flow". Unknown protobuf fields are skipped,
/// like `proto.Unmarshal` would.
pub fn parse_addons_flow(addons: &[u8]) -> Result<String, Error> {
    if addons.is_empty() {
        return Ok(String::new());
    }
    let mut pos = 0usize;
    while pos < addons.len() {
        let (tag, n) = read_varint(addons, pos)?;
        pos += n;
        if tag == 0 {
            // A zero tag is the protobuf end-of-message marker in
            // practice (a single 0x00 byte is what a client sends
            // for "no flow"); there is nothing more to parse.
            return Ok(String::new());
        }
        let field_no = tag >> 3;
        let wire_type = (tag & 7) as u8;
        match (field_no, wire_type) {
            (1, 2) => {
                let (len, n) = read_varint(addons, pos)?;
                pos += n;
                let len = len as usize;
                if addons.len() < pos + len {
                    return Err(Error::Proxy("vless: truncated addons flow".into()));
                }
                let flow = String::from_utf8_lossy(&addons[pos..pos + len]).into_owned();
                return Ok(flow);
            }
            (_, 0) => {
                let (_, n) = read_varint(addons, pos)?;
                pos += n;
            }
            (_, 1) => {
                pos += 8;
            }
            (_, 2) => {
                let (len, n) = read_varint(addons, pos)?;
                pos += n + len as usize;
            }
            (_, 5) => {
                pos += 4;
            }
            (f, w) => {
                return Err(Error::Proxy(format!(
                    "vless: unsupported addons protobuf field {f} wire type {w}"
                )));
            }
        }
        if pos > addons.len() {
            return Err(Error::Proxy("vless: truncated addons".into()));
        }
    }
    Ok(String::new())
}

fn read_varint(buf: &[u8], mut pos: usize) -> Result<(u64, usize), Error> {
    let mut value: u64 = 0;
    let mut shift = 0u32;
    let start = pos;
    loop {
        if pos >= buf.len() {
            return Err(Error::Proxy("vless: truncated addons varint".into()));
        }
        let b = buf[pos];
        pos += 1;
        if shift >= 64 {
            return Err(Error::Proxy("vless: addons varint overflow".into()));
        }
        value |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            break;
        }
        shift += 7;
    }
    Ok((value, pos - start))
}

// ---------------------------------------------------------------------------
// Vision unpadding reader (upload direction)
// ---------------------------------------------------------------------------

/// Padding-block commands (xray-core `proxy/proxy.go`).
const CMD_CONTINUE: u8 = 0x00;
const CMD_END: u8 = 0x01;
const CMD_DIRECT: u8 = 0x02;

/// Reader state machine, a faithful port of `XtlsUnpadding`.
///
/// States:
/// * `Initial` — no padding block seen yet. Each chunk is checked for the
///   16-byte user-UUID prefix (requires >= 21 bytes in the chunk, like
///   xray: 16 UUID + 5 header). If it matches, the UUID is stripped and
///   the 5-byte block header is parsed; otherwise the chunk passes through
///   unchanged (the connection is not padded).
/// * `Header` — a block header follows (5 bytes): command, content
///   length, padding length. Used right after the UUID strip and after
///   every `continue` block — later blocks carry no UUID prefix.
/// * `Content(n)` / `Padding(n)` — inside a block: copy `n` content bytes
///   to the caller, discard `n` padding bytes.
/// * `Raw` — a block ended with command `0x01`/`0x02`, or the stream was
///   never padded: everything from now on passes through untouched.
///   (xray resets to `Initial` here, so a *later* UUID-prefixed block
///   would be stripped again; no real Vision client sends one — the
///   padding covers the first packet only — so `Raw` is permanent.)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnpadState {
    Initial,
    Header,
    Content(u32),
    Padding(u32),
    Raw,
}

/// AsyncRead adapter that strips Vision padding from the upload stream.
///
/// The adapter owns a fixed 16 KiB staging buffer (one allocation per
/// connection, reused for every read — no per-packet allocation). Reads
/// from the inner stream are consumed into the staging buffer and the
/// state machine emits only unpadded bytes.
pub struct VisionUnpadReader<R> {
    inner: R,
    uuid: [u8; 16],
    state: UnpadState,
    /// Padding length of the block currently being consumed (set when
    /// its header is parsed; used when Content(0) is reached).
    pending_padding: u32,
    /// Command of the block currently being consumed.
    pending_command: u8,
    /// Staging buffer: raw bytes read from `inner`, not yet emitted.
    buf: Box<[u8; 16384]>,
    /// Valid range inside `buf`: `[start, end)`.
    start: usize,
    end: usize,
}

impl<R: AsyncRead + Unpin> VisionUnpadReader<R> {
    pub fn new(inner: R, uuid: [u8; 16]) -> Self {
        Self {
            inner,
            uuid,
            state: UnpadState::Initial,
            pending_padding: 0,
            pending_command: 0,
            buf: Box::new([0u8; 16384]),
            start: 0,
            end: 0,
        }
    }

    /// Fill the staging buffer from the inner stream. Returns `Ok(true)`
    /// if new bytes arrived, `Ok(false)` on EOF.
    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        if self.start > 0 {
            // Compact: move the unprocessed tail to the front.
            self.buf.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
        }
        if self.end == self.buf.len() {
            // Staging buffer full of unprocessed data (a single huge
            // padding block); the caller drains it via poll_read first.
            return Poll::Ready(Ok(true));
        }
        let mut read_buf = ReadBuf::new(&mut self.buf[self.end..]);
        match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
            Poll::Ready(Ok(())) => {
                let n = read_buf.filled().len();
                self.end += n;
                Poll::Ready(Ok(n > 0))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    /// Try to emit unpadded bytes from the staging buffer into `out`.
    /// Returns the number of bytes written, or `None` if more input is
    /// needed first (staging buffer empty / header incomplete).
    fn drain_staged(&mut self, out: &mut ReadBuf<'_>) -> Option<usize> {
        let mut written = 0usize;
        loop {
            match self.state {
                UnpadState::Raw => {
                    let avail = self.end - self.start;
                    if avail == 0 {
                        break;
                    }
                    let n = avail.min(out.remaining());
                    out.put_slice(&self.buf[self.start..self.start + n]);
                    self.start += n;
                    written += n;
                    break;
                }
                UnpadState::Initial => {
                    // Need >= 21 bytes to decide (xray's threshold).
                    if self.end - self.start < 21 {
                        break;
                    }
                    if self.buf[self.start..self.start + 16] == self.uuid {
                        // UUID prefix: strip it, then parse the block header.
                        self.start += 16;
                        self.state = UnpadState::Header;
                        continue;
                    } else {
                        // No UUID prefix: not padded — pass through.
                        self.state = UnpadState::Raw;
                    }
                }
                UnpadState::Header => {
                    // A 5-byte block header: [cmd][content_len BE]
                    // [padding_len BE].
                    if self.end - self.start < 5 {
                        break;
                    }
                    let cmd = self.buf[self.start];
                    let content_len =
                        u16::from_be_bytes([self.buf[self.start + 1], self.buf[self.start + 2]])
                            as u32;
                    let padding_len =
                        u16::from_be_bytes([self.buf[self.start + 3], self.buf[self.start + 4]])
                            as u32;
                    self.start += 5;
                    match cmd {
                        CMD_CONTINUE | CMD_END | CMD_DIRECT => {
                            self.state = UnpadState::Content(content_len);
                            self.pending_padding = padding_len;
                            self.pending_command = cmd;
                        }
                        _ => {
                            // Unknown command: xray logs and treats the
                            // block as done; be liberal and go raw rather
                            // than corrupting the stream.
                            self.state = UnpadState::Raw;
                        }
                    }
                }
                UnpadState::Content(remaining) => {
                    if remaining == 0 {
                        self.state = UnpadState::Padding(self.pending_padding);
                        continue;
                    }
                    let avail = self.end - self.start;
                    if avail == 0 {
                        break;
                    }
                    let n = (remaining as usize).min(avail).min(out.remaining());
                    if n == 0 {
                        break;
                    }
                    out.put_slice(&self.buf[self.start..self.start + n]);
                    self.start += n;
                    written += n;
                    let remaining = remaining - n as u32;
                    if remaining == 0 {
                        self.state = UnpadState::Padding(self.pending_padding);
                    } else {
                        self.state = UnpadState::Content(remaining);
                    }
                    if out.remaining() == 0 {
                        break;
                    }
                }
                UnpadState::Padding(remaining) => {
                    if remaining == 0 {
                        // Block done: decide what follows from the command.
                        match self.pending_command {
                            CMD_CONTINUE => self.state = UnpadState::Header,
                            _ => self.state = UnpadState::Raw,
                        }
                        continue;
                    }
                    let avail = self.end - self.start;
                    if avail == 0 {
                        break;
                    }
                    let n = (remaining as usize).min(avail);
                    self.start += n;
                    let remaining = remaining - n as u32;
                    self.state = UnpadState::Padding(remaining);
                    if remaining == 0 {
                        match self.pending_command {
                            CMD_CONTINUE => self.state = UnpadState::Header,
                            _ => self.state = UnpadState::Raw,
                        }
                    }
                }
            }
        }
        if written > 0 {
            Some(written)
        } else {
            None
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for VisionUnpadReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            // Emit whatever the state machine can produce from the
            // staging buffer.
            if self.drain_staged(buf).is_some() {
                return Poll::Ready(Ok(()));
            }
            if buf.remaining() == 0 {
                // The caller's buffer is full; nothing more can be
                // added (callers that need more room call again with
                // a bigger buffer — `read_to_end` reserves first).
                return Poll::Ready(Ok(()));
            }
            // Nothing emittable: need more input.
            match self.poll_fill(cx) {
                Poll::Ready(Ok(true)) => continue,
                Poll::Ready(Ok(false)) => {
                    // EOF on the inner stream. If the staging buffer still
                    // holds bytes the state machine could not emit (a
                    // truncated final block, or fewer than 21 bytes in
                    // `Initial`), pass them through raw rather than
                    // dropping user data — a truncated padding block at
                    // EOF is a broken peer, not a reason to lose bytes.
                    if self.start < self.end {
                        let avail = self.end - self.start;
                        let n = avail.min(buf.remaining());
                        if n > 0 {
                            let start = self.start;
                            buf.put_slice(&self.buf[start..start + n]);
                            self.start += n;
                            return Poll::Ready(Ok(()));
                        }
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    fn proto_addons(flow: &str) -> Vec<u8> {
        // protobuf Addons{ flow = 1 }: 0x0A <len> <flow bytes>
        let mut out = vec![0x0a, flow.len() as u8];
        out.extend_from_slice(flow.as_bytes());
        out
    }

    #[test]
    fn addons_flow_parses_vision() {
        assert_eq!(
            parse_addons_flow(&proto_addons("xtls-rprx-vision")).unwrap(),
            "xtls-rprx-vision"
        );
        assert_eq!(parse_addons_flow(&[]).unwrap(), "");
        // Zero length = no flow (what xray sends for a plain VLESS client).
        assert_eq!(parse_addons_flow(&[0]).unwrap(), "");
    }

    #[test]
    fn addons_flow_skips_unknown_fields() {
        // field 2, varint 7, then field 1 = "xtls-rprx-vision"
        let mut b = vec![0x10, 7];
        b.extend_from_slice(&proto_addons("xtls-rprx-vision"));
        assert_eq!(parse_addons_flow(&b).unwrap(), "xtls-rprx-vision");
    }

    #[test]
    fn addons_flow_rejects_truncation() {
        assert!(parse_addons_flow(&[0x0a, 10, 0x61]).is_err());
    }

    /// Build one padded block the way xray's `ApplyPadding` does:
    /// [uuid?][cmd][content_len BE][padding_len BE][content][padding].
    fn padded_block(
        uuid: &[u8; 16],
        cmd: u8,
        content: &[u8],
        padding: &[u8],
        first: bool,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        if first {
            out.extend_from_slice(uuid);
        }
        out.push(cmd);
        out.extend_from_slice(&(content.len() as u16).to_be_bytes());
        out.extend_from_slice(&(padding.len() as u16).to_be_bytes());
        out.extend_from_slice(content);
        out.extend_from_slice(padding);
        out
    }

    #[tokio::test]
    async fn unpadder_strips_blocks_then_goes_raw() {
        let uuid = [0xabu8; 16];
        let mut stream = Vec::new();
        stream.extend_from_slice(&padded_block(
            &uuid,
            CMD_CONTINUE,
            b"hello ",
            &[9u8; 100],
            true,
        ));
        stream.extend_from_slice(&padded_block(&uuid, CMD_END, b"world", &[7u8; 50], false));
        stream.extend_from_slice(b"RAWTAIL");
        let cursor = std::io::Cursor::new(stream);
        let mut reader = VisionUnpadReader::new(cursor, uuid);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"hello worldRAWTAIL");
    }

    #[tokio::test]
    async fn unpadder_passes_unpadded_stream_through() {
        let uuid = [0xabu8; 16];
        // Inner TLS ClientHello bytes: no UUID prefix, >= 21 bytes.
        let mut data = vec![0x16, 0x03, 0x01];
        data.extend_from_slice(&[0u8; 40]);
        let cursor = std::io::Cursor::new(data.clone());
        let mut reader = VisionUnpadReader::new(cursor, uuid);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, data);
    }

    #[tokio::test]
    async fn unpadder_handles_split_reads() {
        let uuid = [0x11u8; 16];
        let mut stream = Vec::new();
        stream.extend_from_slice(&padded_block(&uuid, CMD_DIRECT, b"abc", &[0u8; 10], true));
        stream.extend_from_slice(b"rest-of-stream");
        // Feed the reader one byte at a time via a chunked reader.
        let cursor = std::io::Cursor::new(stream);
        let chunked = ChunkedReader {
            inner: cursor,
            chunk: 3,
        };
        let mut reader = VisionUnpadReader::new(chunked, uuid);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"abcrest-of-stream");
    }

    /// An AsyncRead that returns at most `chunk` bytes per poll_read.
    struct ChunkedReader<R> {
        inner: R,
        chunk: usize,
    }

    impl<R: AsyncRead + Unpin> AsyncRead for ChunkedReader<R> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let limit = self.chunk.min(buf.remaining());
            let mut tmp = vec![0u8; limit];
            let mut tmp_buf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut tmp_buf) {
                Poll::Ready(Ok(())) => {
                    let n = tmp_buf.filled().len();
                    buf.put_slice(&tmp[..n]);
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            }
        }
    }
}
