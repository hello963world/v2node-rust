use clap::Parser;
use v2node::cli::{Cli, Commands};
use v2node::config::Config;
use v2node::supervisor::ReloadBackoff;
use v2node::{logging, node::NodeController, watch::ConfigWatcher};

/// Go `cmd/version.go`: codename + intro printed as
/// `"%s %s (%s) \n"`.
pub const INTRO: &str = "A V2board backend based on modified xray-core";

/// Outcome of one server run: shut down on signal, reload the
/// config and start again, or a controller failed (reload after a
/// backoff delay; the payload is how long the run lasted).
enum RunOutcome {
    Shutdown,
    Reload,
    ControllerFailed(std::time::Duration),
}

/// How a backoff wait ended.
enum BackoffWait {
    /// The full delay elapsed: reload now.
    Elapsed,
    /// A config change arrived during the wait: reload now, and
    /// treat it as a clean reload (no further delay).
    Reload,
    /// A shutdown signal arrived during the wait.
    Shutdown,
}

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

            // The config is loaded once here for logging + pprof
            // setup; the server loop re-reads it on every reload.
            let config = Config::load(&config_path).await?;
            logging::init(verbose, &config.log);

            if config.pprof_port != 0 {
                match v2node::pprof::start_pprof(config.pprof_port).await {
                    Ok(addr) => {
                        tracing::info!("Starting pprof server on :{}", addr.port())
                    }
                    Err(e) => tracing::error!(error = %e, "pprof server failed"),
                }
            }

            let mut watcher = if watch {
                match ConfigWatcher::new(&config_path) {
                    Ok(w) => Some(w),
                    Err(e) => {
                        tracing::error!(error = %e, "start watch failed");
                        None
                    }
                }
            } else {
                None
            };

            // Reload loop (Go `cmd/server.go` reload()): on a
            // config change the controllers are stopped and the
            // config is re-read exactly once. The Go double-load
            // quirk (watcher loads in place, then reload() loads
            // again) is deliberately not reproduced.
            //
            // Controller *failures* (e.g. panel unreachable) are
            // the one deliberate divergence: Go restarted at once,
            // which spun in a ~150 ms tight loop during a
            // live-panel test. Failed runs now wait with an
            // exponential backoff (see `supervisor`); clean
            // reloads and shutdown are never delayed.
            let mut backoff = ReloadBackoff::new();
            loop {
                match run_once(&config_path, &mut watcher).await? {
                    RunOutcome::Shutdown => break,
                    RunOutcome::Reload => {
                        backoff.reset();
                        tracing::info!("Received a restart signal, reloading the configuration...");
                    }
                    RunOutcome::ControllerFailed(ran_for) => {
                        let delay = backoff.failure_delay(ran_for);
                        tracing::warn!(
                            ran_secs = ran_for.as_secs(),
                            failures = backoff.consecutive_failures(),
                            delay_secs = delay.as_secs(),
                            "node controller failed, backing off before reload"
                        );
                        match wait_backoff(delay, &mut watcher).await {
                            BackoffWait::Elapsed => {}
                            BackoffWait::Reload => {
                                backoff.reset();
                                tracing::info!(
                                    "Received a restart signal, reloading the configuration..."
                                );
                            }
                            BackoffWait::Shutdown => break,
                        }
                    }
                }
            }
            Ok(())
        }
    }
}

/// One server run: load the config, start one controller per node,
/// and block until SIGINT/SIGTERM or (when watching) a config
/// change. Controllers are aborted before returning so the next
/// loop iteration starts clean.
async fn run_once(
    config_path: &std::path::Path,
    watcher: &mut Option<ConfigWatcher>,
) -> anyhow::Result<RunOutcome> {
    let config = Config::load(config_path).await?;
    // Re-apply the Log section on every (re)load: level/filter,
    // format, output and access destinations all switch live in
    // the logging system (see `logging::reconfigure`); the first
    // call right after `logging::init` is a no-op equivalent.
    logging::reconfigure(&config.log);
    tracing::info!(nodes = config.nodes.len(), "config loaded");

    if config.nodes.is_empty() {
        tracing::warn!("no nodes configured in {}", config_path.display());
    }

    // One controller per node (Go: each node gets its own panel
    // client, controller, limiter and inbound tag; one shared core).
    // A JoinSet lets us wait for the *first* controller to exit.
    let mut controllers = tokio::task::JoinSet::new();
    for node_cfg in config.nodes {
        match NodeController::new(node_cfg) {
            Ok(controller) => {
                controllers.spawn(async move { controller.run().await });
            }
            Err(e) => tracing::error!(error = %e, "failed to create node controller"),
        }
    }

    let started = std::time::Instant::now();

    // A controller that returns `Err(Reload)` (node config changed
    // on the panel) triggers the same full reload as a config-file
    // change: Go reloads the whole process on either event. A
    // controller *error* (or a panicked task) is reported as
    // `ControllerFailed` instead, so the caller can back off before
    // reloading rather than spinning.
    let outcome = tokio::select! {
        _ = wait_signal() => RunOutcome::Shutdown,
        _ = async {
            match watcher {
                Some(w) => w.wait_change().await,
                None => std::future::pending::<()>().await,
            }
        } => RunOutcome::Reload,
        exit = async {
            if controllers.is_empty() {
                std::future::pending::<bool>().await
            } else {
                // First controller to exit (its result is logged;
                // the reload rebuilds it). `true` = it failed.
                match controllers.join_next().await {
                    Some(Ok(Ok(()))) => {
                        tracing::info!("node controller exited, reloading");
                        false
                    }
                    Some(Ok(Err(e))) => {
                        tracing::error!(error = %e, "node controller exited, reloading");
                        true
                    }
                    Some(Err(e)) => {
                        tracing::error!(error = %e, "node controller task failed, reloading");
                        true
                    }
                    None => false,
                }
            }
        } => {
            if exit {
                RunOutcome::ControllerFailed(started.elapsed())
            } else {
                RunOutcome::Reload
            }
        },
    };

    controllers.abort_all();
    if matches!(outcome, RunOutcome::Shutdown) {
        tracing::info!("received an exit signal, shutting down...");
    }
    Ok(outcome)
}

/// Wait out a controller-failure backoff delay. The wait is
/// interruptible: a shutdown signal ends the process, and a
/// config change reloads immediately — a clean reload is never
/// delayed by the backoff.
async fn wait_backoff(
    delay: std::time::Duration,
    watcher: &mut Option<ConfigWatcher>,
) -> BackoffWait {
    tokio::select! {
        _ = tokio::time::sleep(delay) => BackoffWait::Elapsed,
        _ = wait_signal() => {
            tracing::info!("received an exit signal, shutting down...");
            BackoffWait::Shutdown
        }
        _ = async {
            match watcher {
                Some(w) => w.wait_change().await,
                None => std::future::pending::<()>().await,
            }
        } => BackoffWait::Reload,
    }
}

/// SIGINT/SIGTERM, like the Go server loop.
async fn wait_signal() {
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = async {
            #[cfg(unix)]
            {
                use tokio::signal::unix::{signal, SignalKind};
                let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
                term.recv().await;
            }
            #[cfg(not(unix))]
            std::future::pending::<()>().await
        } => {}
    }
}
