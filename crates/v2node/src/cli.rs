use clap::{Parser, Subcommand};
use std::path::PathBuf;

/// v2node — a V2Board backend (Rust rewrite).
///
/// Mirrors the Go CLI (cobra, root `Use: "v2node"`):
/// `v2node server` and `v2node version`.
#[derive(Debug, Parser)]
#[command(name = "v2node", version, about = "V2Board backend node server")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run the node server.
    Server {
        /// Path to the node configuration file (JSON).
        #[arg(
            short,
            long,
            value_name = "FILE",
            default_value = "/etc/v2node/config.json"
        )]
        config: PathBuf,

        /// Watch the config file and reload on change.
        #[arg(short, long, default_value_t = true)]
        watch: bool,

        /// Increase log verbosity (-v, -vv, -vvv).
        #[arg(short, long, action = clap::ArgAction::Count)]
        verbose: u8,
    },

    /// Print version and exit.
    Version,
}
