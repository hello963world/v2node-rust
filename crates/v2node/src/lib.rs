//! v2node — a V2Board backend, rewritten in Rust.
//!
//! Phase 1 skeleton: CLI parsing, config loading, logging and a clean
//! error type. The panel client, node sync, limiter and proxy core live
//! in their own modules and are filled in by later phases (see
//! `RUST_REWRITE_PLAN.md`).

pub mod acme;
pub mod anytls;
pub mod cli;
pub mod config;
pub mod dispatcher;
pub mod error;
pub mod fallback;
pub mod hysteria2;
pub mod limiter;
pub mod logging;
pub mod mldsa;
pub mod mux;
pub mod node;
pub mod panel;
pub mod pprof;
pub mod proxy;
pub mod quic;
pub mod reality;
pub mod shadowsocks;
pub mod supervisor;
pub mod tls;
pub mod traffic;
pub mod transport;
pub mod tuic;
pub mod udp;
pub mod uot;
pub mod vision;
pub mod vmess;
pub mod watch;

pub use error::Error;
pub type Result<T> = std::result::Result<T, Error>;

/// Version string. `V2NODE_VERSION` is injected **at build time**
/// by the release workflow (`option_env!`); it falls back to the
/// crate version for local builds. (A runtime env var of the same
/// name is intentionally *not* read — the old `std::env::var`
/// lookup would have let any shell environment override the
/// reported version.)
pub fn version() -> String {
    option_env!("V2NODE_VERSION")
        .unwrap_or(env!("CARGO_PKG_VERSION"))
        .to_string()
}
