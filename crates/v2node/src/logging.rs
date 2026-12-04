//! Advanced logging: per-module level filters, text/JSON formats,
//! size-rotated file output, a structured access log, and runtime
//! reconfiguration on config reload.
//!
//! Config surface (Go-style `Log` section, see `config::LogConfig`):
//!
//! - `Level` — a plain level (`debug`/`info`/`warn`/`warning`/
//!   `error`/`trace`/`off`) or an EnvFilter directive string with
//!   per-module levels, e.g. `"warning,v2node::mux=debug"`.
//!   `RUST_LOG` and the `-v` CLI flags override the config and
//!   *lock* the filter: a locked filter is not changed by reloads.
//! - `Format` — `""`/`"text"` (default human format) or `"json"`
//!   (one JSON object per line: timestamp, level, target, fields).
//! - `Output` — `""`/`"stdout"` for stdout, else a file path.
//!   File output is size-rotated (10 MiB, 5 files kept:
//!   `file`, `file.1` … `file.5`, `.1` newest).
//! - `Access` — `"none"` (default, fully off) disables the access
//!   log; `"stdout"` or a file path (same rotation) enables one
//!   JSON record per closed connection (see [`AccessRecord`]).
//!
//! All file/stdout writes go through a background writer thread
//! fed by a bounded channel, so the proxy hot path never blocks on
//! I/O; when the channel is full, records are dropped and counted
//! (see the `dropped` counters) instead of stalling a connection.
//!
//! Reload semantics (driven by `main`'s config-watch loop calling
//! [`reconfigure`] with the fresh config): filter (unless locked),
//! format, main-output destination and access-log destination all
//! re-apply live, without a process restart. An access-log
//! destination change applies to records emitted after the reload
//! (a connection's record is written when it closes, so in-flight
//! connections report to the *new* destination).

use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tracing::Subscriber;
use tracing_subscriber::fmt::format::{Format, FormatEvent, Full, Writer};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::fmt::{FmtContext, FormattedFields};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::reload;
use tracing_subscriber::{fmt, EnvFilter, Registry};

use crate::config::LogConfig;

/// Rotation policy for file destinations: rotate at 10 MiB,
/// keep the live file plus 5 backups (`file.1` newest).
pub const ROTATE_MAX_BYTES: u64 = 10 * 1024 * 1024;
pub const ROTATE_KEEP: usize = 5;

/// Bounded channel depth (messages) for each background writer.
/// One message is one `write` call from the fmt layer or one
/// access record; 4096 is far beyond any burst the node produces.
const CHANNEL_DEPTH: usize = 4096;

// ---------------------------------------------------------------------------
// Format + filter construction
// ---------------------------------------------------------------------------

/// Log record format, from `Log.Format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Text,
    Json,
}

impl LogFormat {
    /// `""`/`"text"` (and anything unknown) → Text; `"json"` → Json.
    /// Case-insensitive.
    pub fn parse(s: &str) -> Self {
        if s.trim().eq_ignore_ascii_case("json") {
            LogFormat::Json
        } else {
            LogFormat::Text
        }
    }
}

/// Build an [`EnvFilter`] from a `Log.Level` string.
///
/// Plain level names behave exactly as they always have
/// (`warning` is an alias for `warn`, as in the Go config). Any
/// other string is parsed as an EnvFilter directive list
/// (`"info,v2node::mux=debug,v2node::proxy=trace"`); a bare
/// `warning` token inside a directive list is normalised to
/// `warn` first, since EnvFilter does not know the Go spelling.
/// An unparseable string falls back to `info` with a stderr note
/// rather than failing startup.
pub fn build_filter(level: &str) -> EnvFilter {
    let trimmed = level.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "" | "info" => return EnvFilter::new("info"),
        "debug" => return EnvFilter::new("debug"),
        "warn" | "warning" => return EnvFilter::new("warn"),
        "error" => return EnvFilter::new("error"),
        "trace" => return EnvFilter::new("trace"),
        "off" => return EnvFilter::new("off"),
        _ => {}
    }
    let normalized = normalize_directives(trimmed);
    EnvFilter::try_new(&normalized).unwrap_or_else(|e| {
        eprintln!("v2node: invalid Log.Level {level:?} ({e}); falling back to \"info\"");
        EnvFilter::new("info")
    })
}

/// Replace a `warning` level token with `warn` in each
/// comma-separated directive (`warning`, `target=warning`).
fn normalize_directives(s: &str) -> String {
    s.split(',')
        .map(|part| {
            let part = part.trim();
            match part.rsplit_once('=') {
                Some((target, lvl)) if lvl.trim().eq_ignore_ascii_case("warning") => {
                    format!("{}=warn", target.trim())
                }
                _ if part.eq_ignore_ascii_case("warning") => "warn".to_string(),
                _ => part.to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

// ---------------------------------------------------------------------------
// Destinations + rotating file
// ---------------------------------------------------------------------------

/// Where a log stream goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Dest {
    Stdout,
    File(PathBuf),
    /// Discard everything (access log while disabled).
    Null,
}

impl Dest {
    /// `Log.Output` semantics: `""`/`"stdout"` → stdout.
    fn from_output(s: &str) -> Dest {
        let s = s.trim();
        if s.is_empty() || s.eq_ignore_ascii_case("stdout") {
            Dest::Stdout
        } else {
            Dest::File(PathBuf::from(s))
        }
    }

    /// `Log.Access` semantics: `""`/`"none"` → off (None).
    fn from_access(s: &str) -> Option<Dest> {
        let s = s.trim();
        if s.is_empty() || s.eq_ignore_ascii_case("none") {
            None
        } else if s.eq_ignore_ascii_case("stdout") {
            Some(Dest::Stdout)
        } else {
            Some(Dest::File(PathBuf::from(s)))
        }
    }
}

/// Append-only file writer with size rotation: when a write would
/// push the file past `max_bytes`, the file is renamed to
/// `path.1`, older backups shift up (`path.1` → `path.2`, …), the
/// oldest beyond `keep` is dropped, and a fresh file is opened.
/// Rotation happens *before* the crossing write, so a single write
/// larger than `max_bytes` lands whole in a fresh file.
struct RotatingFile {
    path: PathBuf,
    file: Option<std::fs::File>,
    written: u64,
    max_bytes: u64,
    keep: usize,
}

impl RotatingFile {
    fn open(path: PathBuf) -> io::Result<Self> {
        Self::with_limits(path, ROTATE_MAX_BYTES, ROTATE_KEEP)
    }

    fn with_limits(path: PathBuf, max_bytes: u64, keep: usize) -> io::Result<Self> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)?;
        let written = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Self {
            path,
            file: Some(file),
            written,
            max_bytes,
            keep,
        })
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.file = None; // close before renaming (Windows + clarity)
        if self.keep > 0 {
            let oldest = backup_path(&self.path, self.keep);
            let _ = std::fs::remove_file(&oldest);
            for i in (1..self.keep).rev() {
                let _ = std::fs::rename(backup_path(&self.path, i), backup_path(&self.path, i + 1));
            }
            let _ = std::fs::rename(&self.path, backup_path(&self.path, 1));
        } else {
            let _ = std::fs::remove_file(&self.path);
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        self.file = Some(file);
        self.written = 0;
        Ok(())
    }
}

fn backup_path(path: &std::path::Path, i: usize) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(format!(".{i}"));
    PathBuf::from(s)
}

impl Write for RotatingFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.written > 0 && self.written + buf.len() as u64 > self.max_bytes {
            self.rotate()?;
        }
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "log file closed"))?;
        let n = file.write(buf)?;
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.file.as_mut() {
            Some(f) => f.flush(),
            None => Ok(()),
        }
    }
}

/// The writer-thread side of a [`BgWriter`]: owns the actual
/// destination so rotation and destination switches never touch
/// the producing threads.
enum DestWriter {
    Stdout(io::Stdout),
    File(RotatingFile),
    Null,
}

impl DestWriter {
    fn open(dest: &Dest) -> DestWriter {
        match dest {
            Dest::Stdout => DestWriter::Stdout(io::stdout()),
            Dest::Null => DestWriter::Null,
            Dest::File(p) => match RotatingFile::open(p.clone()) {
                Ok(f) => DestWriter::File(f),
                Err(e) => {
                    eprintln!(
                        "v2node: cannot open log file {}: {e}; using stdout",
                        p.display()
                    );
                    DestWriter::Stdout(io::stdout())
                }
            },
        }
    }
}

impl Write for DestWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            DestWriter::Stdout(w) => w.write(buf),
            DestWriter::File(w) => w.write(buf),
            DestWriter::Null => Ok(buf.len()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            DestWriter::Stdout(w) => w.flush(),
            DestWriter::File(w) => w.flush(),
            DestWriter::Null => Ok(()),
        }
    }
}

// ---------------------------------------------------------------------------
// Background (non-blocking) writer
// ---------------------------------------------------------------------------

enum WriterMsg {
    Data(Vec<u8>),
    SetDest(Dest),
    Flush(mpsc::Sender<()>),
}

/// A cloneable, non-blocking [`io::Write`] front-end for a
/// dedicated writer thread. `write` never blocks: it hands the
/// bytes to the thread over a bounded channel and drops (and
/// counts) them when the channel is full or the thread is gone —
/// logging must never stall the proxy hot path.
#[derive(Clone)]
pub struct BgWriter {
    tx: mpsc::SyncSender<WriterMsg>,
    dropped: Arc<AtomicU64>,
}

impl BgWriter {
    /// Spawn the writer thread with an initial destination.
    /// The returned handle must be kept alive for as long as
    /// writes should land (the process-wide log system keeps it
    /// for the process lifetime).
    pub(crate) fn start(dest: Dest) -> (BgWriter, std::thread::JoinHandle<()>) {
        let (tx, rx) = mpsc::sync_channel::<WriterMsg>(CHANNEL_DEPTH);
        let handle = std::thread::Builder::new()
            .name("v2node-log-writer".to_string())
            .spawn(move || {
                let mut writer = DestWriter::open(&dest);
                while let Ok(msg) = rx.recv() {
                    match msg {
                        WriterMsg::Data(bytes) => {
                            let _ = writer.write_all(&bytes);
                        }
                        WriterMsg::SetDest(d) => {
                            let _ = writer.flush();
                            writer = DestWriter::open(&d);
                        }
                        WriterMsg::Flush(ack) => {
                            let _ = writer.flush();
                            let _ = ack.send(());
                        }
                    }
                }
                let _ = writer.flush();
            })
            .expect("spawn log writer thread");
        (
            BgWriter {
                tx,
                dropped: Arc::new(AtomicU64::new(0)),
            },
            handle,
        )
    }

    /// Switch the destination live (used on config reload).
    pub(crate) fn set_dest(&self, dest: Dest) {
        let _ = self.tx.try_send(WriterMsg::SetDest(dest));
    }

    /// Number of writes dropped because the channel was full.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Block until the writer thread has flushed everything
    /// queued so far (bounded wait; used by tests and shutdown).
    pub fn flush_blocking(&self) {
        let (ack_tx, ack_rx) = mpsc::channel();
        if self.tx.send(WriterMsg::Flush(ack_tx)).is_ok() {
            let _ = ack_rx.recv_timeout(Duration::from_secs(2));
        }
    }
}

impl Write for BgWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self.tx.try_send(WriterMsg::Data(buf.to_vec())) {
            Ok(()) => Ok(buf.len()),
            Err(mpsc::TrySendError::Full(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                Ok(buf.len())
            }
            Err(mpsc::TrySendError::Disconnected(_)) => Ok(buf.len()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// `MakeWriter` over a shared [`BgWriter`]: every fmt-layer
/// writer is the same non-blocking front-end.
#[derive(Clone)]
struct SharedMakeWriter(BgWriter);

impl<'a> MakeWriter<'a> for SharedMakeWriter {
    type Writer = BgWriter;

    fn make_writer(&self) -> BgWriter {
        self.0.clone()
    }
}

// ---------------------------------------------------------------------------
// Access log
// ---------------------------------------------------------------------------

/// One access-log record, emitted when a connection/session
/// closes. Serialised as one JSON object per line.
///
/// Coverage: VLESS TCP, VLESS UDP (command 2), Trojan TCP and
/// VMess TCP connections, plus one *aggregate* record per VLESS
/// mux connection (`protocol="vless-mux"`, target `"mux"`, bytes
/// summed over all of the connection's sessions — mux sessions
/// are multiplexed over one stream, so per-session records would
/// need a record per frame burst; the aggregate keeps the log at
/// one line per client connection). Connections that fail before
/// authentication/routing produce no record.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct AccessRecord {
    /// RFC 3339 UTC close time, millisecond precision.
    pub ts: String,
    /// Per-connection correlation id (also in the `conn` span of
    /// the main log).
    pub conn_id: String,
    /// Panel user id (UID); 0 when unknown.
    pub user_id: i64,
    /// User UUID string.
    pub user: String,
    /// `vless` | `trojan` | `vmess` | `vless-udp` | `vless-mux`.
    pub protocol: String,
    /// Transport network of the inbound (`ws`, `tcp`, `grpc`, …).
    pub transport: String,
    /// Client peer address (`ip:port`), when known.
    pub peer: String,
    /// Target `address:port` the session relayed to (`"mux"` for
    /// the mux aggregate record).
    pub target: String,
    /// Client → target bytes.
    pub bytes_up: u64,
    /// Target → client bytes.
    pub bytes_down: u64,
    /// Session lifetime in milliseconds.
    pub duration_ms: u64,
    /// Close reason: `"ok"` for a completed relay; otherwise the
    /// error that ended the session.
    pub reason: String,
}

/// The process-wide access logger. Emission is one atomic load
/// when disabled — zero allocation, zero locking on the hot path.
struct AccessLogger {
    enabled: AtomicBool,
    writer: BgWriter,
    _thread: std::thread::JoinHandle<()>,
}

static ACCESS: OnceLock<AccessLogger> = OnceLock::new();

fn access_logger() -> Option<&'static AccessLogger> {
    ACCESS.get()
}

/// Whether the access log is currently enabled.
pub fn access_enabled() -> bool {
    access_logger()
        .map(|a| a.enabled.load(Ordering::Relaxed))
        .unwrap_or(false)
}

/// Emit one access record. No-op (one atomic load) when the
/// access log is disabled or logging was never initialised.
pub fn emit_access(rec: AccessRecord) {
    let Some(logger) = access_logger() else {
        return;
    };
    if !logger.enabled.load(Ordering::Relaxed) {
        return;
    }
    if let Ok(mut line) = serde_json::to_string(&rec) {
        line.push('\n');
        let mut w = logger.writer.clone();
        let _ = w.write_all(line.as_bytes());
    }
}

fn configure_access(cfg: &LogConfig) {
    let Some(logger) = access_logger() else {
        return;
    };
    match Dest::from_access(&cfg.access) {
        Some(dest) => {
            logger.writer.set_dest(dest);
            logger.enabled.store(true, Ordering::Relaxed);
        }
        None => {
            logger.enabled.store(false, Ordering::Relaxed);
            logger.writer.set_dest(Dest::Null);
        }
    }
}

// ---------------------------------------------------------------------------
// Connection ids
// ---------------------------------------------------------------------------

static CONN_SEQ: AtomicU64 = AtomicU64::new(0);
static CONN_PREFIX: OnceLock<String> = OnceLock::new();

/// Mint a short per-connection correlation id, e.g. `3f9a-0001c4`.
/// Unique within the process; the prefix separates ids across
/// restarts in merged logs.
pub fn next_conn_id() -> String {
    let prefix = CONN_PREFIX.get_or_init(|| format!("{:04x}", std::process::id() % 0xFFFF));
    let seq = CONN_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{seq:06x}")
}

// ---------------------------------------------------------------------------
// Log system init / reconfigure
// ---------------------------------------------------------------------------

/// Runtime-switchable formatting state shared with the fmt
/// layer's `FormatEvent`: an atomic, so a config reload changes
/// format/ANSI for the *next* event without touching the
/// subscriber. (The fmt layer itself is never swapped — a
/// `Filtered`/boxed layer inside `reload::Layer` loses its
/// filter registration on `modify`, so only the `EnvFilter` —
/// the canonical reload example — lives in a reload layer.)
struct FormatState {
    json: AtomicBool,
    ansi: AtomicBool,
}

impl FormatState {
    fn new(format: LogFormat, ansi: bool) -> Self {
        Self {
            json: AtomicBool::new(format == LogFormat::Json),
            ansi: AtomicBool::new(ansi),
        }
    }

    fn apply(&self, format: LogFormat, ansi: bool) {
        self.json
            .store(format == LogFormat::Json, Ordering::Relaxed);
        self.ansi.store(ansi, Ordering::Relaxed);
    }
}

/// A `FormatEvent` that delegates to tracing's full text format
/// or to the JSON writer below, per the live [`FormatState`].
struct SwitchFormat {
    state: Arc<FormatState>,
    text: Format<Full>,
    text_ansi: Format<Full>,
}

impl<S, N> FormatEvent<S, N> for SwitchFormat
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'writer> tracing_subscriber::fmt::FormatFields<'writer> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        writer: Writer<'_>,
        event: &tracing::Event<'_>,
    ) -> std::fmt::Result {
        if self.state.json.load(Ordering::Relaxed) {
            write_json_event(ctx, writer, event)
        } else if self.state.ansi.load(Ordering::Relaxed) {
            self.text_ansi.format_event(ctx, writer, event)
        } else {
            self.text.format_event(ctx, writer, event)
        }
    }
}

/// Collect an event's fields into a JSON map: `message` plus
/// every recorded field (typed values keep their type; anything
/// else is debug-formatted to a string).
#[derive(Default)]
struct JsonVisitor {
    map: serde_json::Map<String, serde_json::Value>,
}

impl tracing::field::Visit for JsonVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        let v = format!("{value:?}");
        // `record_str` forwards here with the string already
        // debug-escaped; strip the surrounding quotes back off so
        // plain strings stay plain in JSON.
        if field.name() == "message" {
            self.map.insert(
                "message".to_string(),
                serde_json::Value::String(v.trim_matches('"').to_string()),
            );
        } else {
            self.map
                .insert(field.name().to_string(), serde_json::Value::String(v));
        }
    }

    fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
        self.map.insert(field.name().to_string(), value.into());
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        self.map.insert(field.name().to_string(), value.into());
    }

    fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
        self.map.insert(field.name().to_string(), value.into());
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.map.insert(
            field.name().to_string(),
            serde_json::Value::String(value.to_string()),
        );
    }
}

/// Write one event as a single JSON object:
/// `{"timestamp","level","target","fields":{…},"span","spans"}` —
/// the same shape `tracing_subscriber`'s own JSON format emits.
fn write_json_event<S, N>(
    ctx: &FmtContext<'_, S, N>,
    mut writer: Writer<'_>,
    event: &tracing::Event<'_>,
) -> std::fmt::Result
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'writer> tracing_subscriber::fmt::FormatFields<'writer> + 'static,
{
    let meta = event.metadata();
    let mut visitor = JsonVisitor::default();
    event.record(&mut visitor);
    let mut obj = serde_json::Map::new();
    obj.insert("timestamp".to_string(), rfc3339_now_micros().into());
    obj.insert("level".to_string(), meta.level().to_string().into());
    obj.insert("target".to_string(), meta.target().into());
    obj.insert("fields".to_string(), serde_json::Value::Object(visitor.map));
    if let Some(scope) = ctx.event_scope() {
        let spans: Vec<serde_json::Value> = scope
            .from_root()
            .map(|span| {
                let ext = span.extensions();
                let fields = ext
                    .get::<FormattedFields<N>>()
                    .map(|f| f.fields.as_str())
                    .unwrap_or("");
                serde_json::json!({"name": span.name(), "fields": fields})
            })
            .collect();
        if let Some(current) = spans.last() {
            obj.insert("span".to_string(), current.clone());
        }
        obj.insert("spans".to_string(), spans.into());
    }
    let line = serde_json::Value::Object(obj).to_string();
    writer.write_str(&line)?;
    writer.write_char('\n')
}

struct LogSystem {
    filter_handle: reload::Handle<EnvFilter, Registry>,
    format_state: Arc<FormatState>,
    main_writer: BgWriter,
    _main_thread: std::thread::JoinHandle<()>,
    /// The startup filter when `RUST_LOG` or `-v` pinned it:
    /// config reloads then leave the filter alone.
    locked_filter: Option<EnvFilter>,
}

static SYSTEM: OnceLock<LogSystem> = OnceLock::new();
/// Serialises init/reconfigure (reloads come from one task, but
/// init + a racing reconfigure must not interleave).
static SYSTEM_LOCK: Mutex<()> = Mutex::new(());

fn ansi_for(dest: &Dest) -> bool {
    matches!(dest, Dest::Stdout) && io::IsTerminal::is_terminal(&io::stdout())
}

/// Initialise logging from the config. `RUST_LOG` overrides the
/// config level; `-v` flags raise it above the config level
/// (1 → debug, ≥2 → trace). Either override *locks* the filter
/// against later config reloads. Calling `init` twice reconfigures
/// instead of re-initialising (the global subscriber can only be
/// installed once).
pub fn init(verbose: u8, cfg: &LogConfig) {
    let _guard = SYSTEM_LOCK.lock().unwrap();
    if SYSTEM.get().is_some() {
        drop(_guard);
        reconfigure(cfg);
        return;
    }

    let (filter, locked_filter) = if let Ok(env) = EnvFilter::try_from_default_env() {
        (env.clone(), Some(env))
    } else if verbose > 0 {
        let f = EnvFilter::new(if verbose == 1 { "debug" } else { "trace" });
        (f.clone(), Some(f))
    } else {
        (build_filter(&cfg.level), None)
    };

    let main_dest = Dest::from_output(&cfg.output);
    let (main_writer, main_thread) = BgWriter::start(main_dest.clone());
    let (access_writer, access_thread) = BgWriter::start(Dest::Null);
    let _ = ACCESS.set(AccessLogger {
        enabled: AtomicBool::new(false),
        writer: access_writer,
        _thread: access_thread,
    });

    let format_state = Arc::new(FormatState::new(cfg.log_format(), ansi_for(&main_dest)));
    let (filter_layer, filter_handle) = reload::Layer::new(filter);
    let fmt_layer = fmt::Layer::new()
        .with_writer(SharedMakeWriter(main_writer.clone()))
        .with_target(true)
        .with_ansi(false) // ANSI is decided per event by SwitchFormat.
        .event_format(SwitchFormat {
            state: Arc::clone(&format_state),
            text: Format::default().with_ansi(false),
            text_ansi: Format::default().with_ansi(true),
        });
    let subscriber = Registry::default().with(filter_layer).with(fmt_layer);
    if tracing::subscriber::set_global_default(subscriber).is_ok() {
        let _ = SYSTEM.set(LogSystem {
            filter_handle,
            format_state,
            main_writer,
            _main_thread: main_thread,
            locked_filter,
        });
        configure_access(cfg);
    }
}

/// Re-apply the log settings from a freshly loaded config (the
/// config-watch reload path). Filter (unless locked at startup),
/// format, main output destination and access destination all
/// change live; nothing restarts. No-op before [`init`].
pub fn reconfigure(cfg: &LogConfig) {
    let _guard = SYSTEM_LOCK.lock().unwrap();
    let Some(sys) = SYSTEM.get() else {
        return;
    };
    if sys.locked_filter.is_none() {
        let filter = build_filter(&cfg.level);
        let _ = sys.filter_handle.modify(|f| *f = filter);
    }
    let dest = Dest::from_output(&cfg.output);
    sys.main_writer.set_dest(dest.clone());
    sys.format_state.apply(cfg.log_format(), ansi_for(&dest));
    configure_access(cfg);
}

// ---------------------------------------------------------------------------
// Timestamps
// ---------------------------------------------------------------------------

/// Current UTC time as RFC 3339 with millisecond precision
/// (`2026-12-04T21:16:54.123Z`). Hand-rolled (no chrono dep):
/// days→civil conversion after Howard Hinnant's algorithm.
pub fn rfc3339_now() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    rfc3339(now.as_secs(), now.subsec_millis())
}

/// Same, with microsecond precision (JSON log timestamps).
fn rfc3339_now_micros() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let days = (now.as_secs() / 86_400) as i64;
    let tod = now.as_secs() % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:06}Z",
        tod / 3600,
        (tod / 60) % 60,
        tod % 60,
        now.subsec_micros()
    )
}

fn rfc3339(secs: u64, millis: u32) -> String {
    let days = (secs / 86_400) as i64;
    let tod = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        tod / 3600,
        (tod / 60) % 60,
        tod % 60
    )
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_levels_behave_as_before() {
        assert_eq!(build_filter("warning").to_string(), "warn");
        assert_eq!(build_filter("warn").to_string(), "warn");
        assert_eq!(build_filter("info").to_string(), "info");
        assert_eq!(build_filter("").to_string(), "info");
        assert_eq!(build_filter("debug").to_string(), "debug");
        assert_eq!(build_filter("error").to_string(), "error");
        assert_eq!(build_filter("trace").to_string(), "trace");
        assert_eq!(build_filter("off").to_string(), "off");
        assert_eq!(build_filter("INFO").to_string(), "info");
    }

    #[test]
    fn directive_strings_parse_with_per_module_levels() {
        let f = build_filter("warning,v2node::mux=debug");
        let s = f.to_string();
        assert!(s.contains("v2node::mux=debug"), "got {s}");
        assert!(s.contains("warn"), "global level normalised: {s}");
        let f = build_filter("v2node::proxy=trace,info");
        let s = f.to_string();
        assert!(s.contains("v2node::proxy=trace"), "got {s}");
        assert!(s.contains("info"), "got {s}");
    }

    #[test]
    fn garbage_level_falls_back_to_info() {
        assert_eq!(build_filter("!!!not a filter!!!").to_string(), "info");
    }

    #[test]
    fn normalize_directives_only_touches_warning_tokens() {
        assert_eq!(
            normalize_directives("warning,v2node::mux=debug"),
            "warn,v2node::mux=debug"
        );
        assert_eq!(
            normalize_directives("info,v2node::x=warning"),
            "info,v2node::x=warn"
        );
        assert_eq!(
            normalize_directives("v2node::warnings=debug"),
            "v2node::warnings=debug"
        );
    }

    #[test]
    fn format_parse() {
        assert_eq!(LogFormat::parse(""), LogFormat::Text);
        assert_eq!(LogFormat::parse("text"), LogFormat::Text);
        assert_eq!(LogFormat::parse("json"), LogFormat::Json);
        assert_eq!(LogFormat::parse(" JSON "), LogFormat::Json);
        assert_eq!(LogFormat::parse("yaml"), LogFormat::Text);
    }

    #[test]
    fn dest_parsing() {
        assert_eq!(Dest::from_output(""), Dest::Stdout);
        assert_eq!(Dest::from_output("stdout"), Dest::Stdout);
        assert_eq!(
            Dest::from_output("/var/log/v2node.log"),
            Dest::File(PathBuf::from("/var/log/v2node.log"))
        );
        assert_eq!(Dest::from_access("none"), None);
        assert_eq!(Dest::from_access(""), None);
        assert_eq!(Dest::from_access("stdout"), Some(Dest::Stdout));
        assert_eq!(
            Dest::from_access("access.log"),
            Some(Dest::File(PathBuf::from("access.log")))
        );
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("v2node-logging-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn rotating_file_rotates_by_size_and_keeps_backups() {
        let dir = temp_dir("rotate");
        let path = dir.join("app.log");
        let mut w = RotatingFile::with_limits(path.clone(), 100, 3).unwrap();
        // 5 writes of 40 bytes: rotations before writes 3 and 5.
        for _ in 0..5 {
            w.write_all(&[b'x'; 40]).unwrap();
        }
        w.flush().unwrap();
        drop(w);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 40);
        assert_eq!(std::fs::metadata(backup_path(&path, 1)).unwrap().len(), 80);
        assert_eq!(std::fs::metadata(backup_path(&path, 2)).unwrap().len(), 80);
        assert!(!backup_path(&path, 3).exists(), "keep=3 drops the 4th file");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bg_writer_switches_destinations() {
        let dir = temp_dir("bgwriter");
        let a = dir.join("a.log");
        let b = dir.join("b.log");
        let (mut w, _thread) = BgWriter::start(Dest::File(a.clone()));
        w.write_all(b"first\n").unwrap();
        w.flush_blocking();
        w.set_dest(Dest::File(b.clone()));
        w.write_all(b"second\n").unwrap();
        w.flush_blocking();
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "first\n");
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "second\n");
        assert_eq!(w.dropped(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn access_record_serializes_with_all_fields() {
        let rec = AccessRecord {
            ts: "2026-12-04T21:16:54.123Z".to_string(),
            conn_id: "3f9a-0001c4".to_string(),
            user_id: 42,
            user: "11111111-2222-3333-4444-555555555555".to_string(),
            protocol: "vless".to_string(),
            transport: "ws".to_string(),
            peer: "203.0.113.7:51234".to_string(),
            target: "example.com:443".to_string(),
            bytes_up: 1234,
            bytes_down: 56789,
            duration_ms: 2500,
            reason: "ok".to_string(),
        };
        let v: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&rec).unwrap()).unwrap();
        for key in [
            "ts",
            "conn_id",
            "user_id",
            "user",
            "protocol",
            "transport",
            "peer",
            "target",
            "bytes_up",
            "bytes_down",
            "duration_ms",
            "reason",
        ] {
            assert!(v.get(key).is_some(), "missing field {key}");
        }
        assert_eq!(v["user_id"], 42);
        assert_eq!(v["bytes_down"], 56789);
        assert_eq!(v["protocol"], "vless");
    }

    #[test]
    fn rfc3339_known_instants() {
        assert_eq!(rfc3339(0, 0), "1970-01-01T00:00:00.000Z");
        assert_eq!(rfc3339(1_700_000_000, 5), "2023-11-14T22:13:20.005Z");
        // Leap day.
        assert_eq!(rfc3339(1_709_164_800, 0), "2024-02-29T00:00:00.000Z");
    }

    #[test]
    fn conn_ids_are_unique_and_short() {
        let a = next_conn_id();
        let b = next_conn_id();
        assert_ne!(a, b);
        assert!(a.len() <= 12, "id too long: {a}");
    }

    /// Regression test for the production subscriber stack
    /// (reloadable EnvFilter layer + SwitchFormat fmt layer):
    /// per-module filtering must hold, a filter reload must take
    /// effect on already-registered callsites, and switching the
    /// format to JSON must produce parseable JSON lines. (An
    /// earlier design boxed a `Filtered` layer inside the reload
    /// layer; the swapped-in layer never got a `FilterId` and
    /// per-module filtering silently stopped working — this test
    /// pins the working shape.)
    #[test]
    fn production_stack_filters_reloads_and_formats() {
        use tracing_subscriber::layer::SubscriberExt;

        let dir = temp_dir("stack");
        let out = dir.join("out.log");
        let (writer, _thread) = BgWriter::start(Dest::File(out.clone()));
        let state = Arc::new(FormatState::new(LogFormat::Text, false));
        let (filter_layer, filter_handle) =
            reload::Layer::new(build_filter("warning,v2node::node=info"));
        let fmt_layer = fmt::Layer::new()
            .with_writer(SharedMakeWriter(writer.clone()))
            .with_target(true)
            .with_ansi(false)
            .event_format(SwitchFormat {
                state: Arc::clone(&state),
                text: Format::default().with_ansi(false),
                text_ansi: Format::default().with_ansi(true),
            });
        let subscriber = Registry::default().with(filter_layer).with(fmt_layer);
        let _guard = tracing::subscriber::set_default(subscriber);

        tracing::info!(target: "v2node", "marker-root-info");
        tracing::info!(target: "v2node::node", "marker-node-info");
        tracing::warn!(target: "v2node", "marker-root-warn");

        // Reload the filter tighter: node INFO must stop, ERROR pass.
        filter_handle
            .modify(|f| *f = build_filter("error"))
            .unwrap();
        tracing::info!(target: "v2node::node", "marker-node-info-after");
        tracing::error!(target: "v2node::node", "marker-node-error");

        // Switch format live: the next event is a JSON line.
        state.apply(LogFormat::Json, false);
        tracing::error!(target: "v2node::node", code = 7, "marker-json-error");

        writer.flush_blocking();
        drop(_guard);
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(
            !text.contains("marker-root-info"),
            "root INFO must be filtered:\n{text}"
        );
        assert!(
            text.contains("marker-node-info"),
            "node INFO missing:\n{text}"
        );
        assert!(
            text.contains("marker-root-warn"),
            "root WARN missing:\n{text}"
        );
        assert!(
            !text.contains("marker-node-info-after"),
            "reloaded filter not applied:\n{text}"
        );
        assert!(text.contains("marker-node-error"), "ERROR missing:\n{text}");
        let json_line = text
            .lines()
            .find(|l| l.contains("marker-json-error"))
            .expect("JSON line missing");
        let v: serde_json::Value = serde_json::from_str(json_line).unwrap();
        assert_eq!(v["level"], "ERROR");
        assert_eq!(v["target"], "v2node::node");
        assert_eq!(v["fields"]["message"], "marker-json-error");
        assert_eq!(v["fields"]["code"], 7);
        assert!(v["timestamp"].is_string());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// End-to-end access path: `init` with an access file
    /// configures the global access logger; a record emitted
    /// through it lands in the file as one JSON object. (The
    /// only test that calls `init` — it owns the process-global
    /// access logger.)
    #[test]
    fn access_log_end_to_end() {
        let dir = temp_dir("access");
        let access_path = dir.join("access.log");
        let cfg: LogConfig = serde_json::from_value(serde_json::json!({
            "Level": "error",
            "Access": access_path.to_string_lossy(),
        }))
        .unwrap();
        init(0, &cfg);
        assert!(access_enabled(), "access must be on after init");
        emit_access(AccessRecord {
            ts: rfc3339_now(),
            conn_id: "test-0001".to_string(),
            user_id: 42,
            user: "u-42".to_string(),
            protocol: "vless".to_string(),
            transport: "ws".to_string(),
            peer: "203.0.113.7:5000".to_string(),
            target: "example.com:443".to_string(),
            bytes_up: 100,
            bytes_down: 2500,
            duration_ms: 1234,
            reason: "eof".to_string(),
        });
        let logger = ACCESS.get().unwrap();
        logger.writer.flush_blocking();
        let text = std::fs::read_to_string(&access_path).unwrap();
        let line = text.lines().next().expect("one access line");
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(v["user_id"], 42);
        assert_eq!(v["protocol"], "vless");
        assert_eq!(v["bytes_down"], 2500);
        assert_eq!(v["conn_id"], "test-0001");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
