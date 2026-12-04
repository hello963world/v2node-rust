use tracing_subscriber::{fmt, EnvFilter};

/// Initialise tracing. `RUST_LOG` overrides; `-v` flags raise the
/// level above the config file's level (warn -> info -> debug -> trace).
pub fn init(verbose: u8, config_level: &str) {
    let level = match verbose {
        0 => config_level,
        1 => "debug",
        _ => "trace",
    };
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level));
    let _ = fmt().with_env_filter(filter).with_target(true).try_init();
}
