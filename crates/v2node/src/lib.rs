//! v2node — a V2Board backend, rewritten in Rust.
//!
//! Phase 1 skeleton: CLI parsing, config loading, logging and a clean
//! error type. The panel client, node sync, limiter and proxy core live
//! in their own modules and are filled in by later phases (see
//! `RUST_REWRITE_PLAN.md`).

pub mod cli;
pub mod config;
pub mod dispatcher;
pub mod error;
pub mod limiter;
pub mod logging;
pub mod node;
pub mod panel;
pub mod proxy;
pub mod tls;
pub mod traffic;
pub mod vmess;

pub use error::Error;
pub type Result<T> = std::result::Result<T, Error>;

/// Version string, set at build time by the release workflow
/// (`-C link-arg` / env `V2NODE_VERSION`); falls back to the crate version.
pub fn version() -> String {
    std::env::var("V2NODE_VERSION").unwrap_or_else(|_| env!("CARGO_PKG_VERSION").to_string())
}
