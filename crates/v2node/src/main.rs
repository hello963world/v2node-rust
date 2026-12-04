use clap::Parser;
use v2node::cli::{Cli, Commands};
use v2node::config::Config;
use v2node::{logging, node::NodeController};

/// Go `cmd/version.go`: codename + intro printed as
/// `"%s %s (%s) \n"`.
pub const INTRO: &str = "A V2board backend based on modified xray-core";

#[tokio::main(flavor = "multi_thread")]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Version => {
            println!("v2node {} ({}) ", v2node::version(), INTRO);
            return Ok(());
        }
        Commands::Server {
            config: config_path,
            watch,
            verbose,
        } => {
            // Go startup: showVersion() prints even on server start.
            println!("v2node {} ({}) ", v2node::version(), INTRO);

            let config = Config::load(&config_path).await?;
            logging::init(verbose, config.log_level());
            tracing::info!(nodes = config.nodes.len(), "config loaded");

            if config.nodes.is_empty() {
                tracing::warn!("no nodes configured in {}", config_path.display());
            }

            // One controller per node (Go: each node gets its own panel
            // client, controller, limiter and inbound tag; one shared core).
            let mut handles = Vec::new();
            for node_cfg in config.nodes {
                match NodeController::new(node_cfg) {
                    Ok(controller) => {
                        handles.push(tokio::spawn(async move { controller.run().await }));
                    }
                    Err(e) => tracing::error!(error = %e, "failed to create node controller"),
                }
            }
            let _ = watch; // config-watch reload is Phase 2.

            // Block until SIGINT/SIGTERM, like the Go server loop.
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    tracing::info!("received an exit signal, shutting down...");
                }
                _ = async {
                    #[cfg(unix)]
                    {
                        use tokio::signal::unix::{signal, SignalKind};
                        let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
                        term.recv().await;
                    }
                    #[cfg(not(unix))]
                    std::future::pending::<()>().await
                } => {
                    tracing::info!("received an exit signal, shutting down...");
                }
            }

            for h in handles {
                h.abort();
            }
            Ok(())
        }
    }
}
