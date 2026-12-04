use crate::error::Error;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Top-level configuration, loaded from JSON.
///
/// This mirrors the Go project's config file exactly (`conf/conf.go`),
/// so existing deployments can keep their config unchanged:
/// ```json
/// {
///   "Log": {"Level": "warning", "Output": "", "Access": "none"},
///   "Nodes": [{"ApiHost": "https://example.com/", "NodeID": 1,
///              "ApiKey": "<key>", "Timeout": 15}]
/// }
/// ```
/// Keys are case-insensitive in the Go loader (viper); the canonical
/// spelling is the one shown here.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Config {
    #[serde(rename = "Log")]
    pub log: LogConfig,
    #[serde(rename = "Nodes")]
    pub nodes: Vec<NodeConfig>,
    #[serde(rename = "PprofPort")]
    pub pprof_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LogConfig {
    /// Plain level (`"debug" | "info" | "warn" / "warning" |
    /// "error" | "trace" | "off"`, default `"info"`) or a
    /// `tracing` EnvFilter directive string with per-module levels,
    /// e.g. `"warning,v2node::mux=debug"`. See `logging::build_filter`.
    #[serde(rename = "Level")]
    pub level: String,
    /// Log file path (append, rotated at 10 MiB, 5 files kept);
    /// `""` or `"stdout"` = stdout (default `""`).
    #[serde(rename = "Output")]
    pub output: String,
    /// Access log: `"none"` (default) disables it; `"stdout"` or a
    /// file path (rotated like `Output`) enables one JSON record
    /// per closed connection. See `logging::AccessRecord`.
    #[serde(rename = "Access")]
    pub access: String,
    /// Log record format: `""` / `"text"` (default, human) or
    /// `"json"` (one JSON object per line). Unknown values fall
    /// back to text.
    #[serde(rename = "Format")]
    pub format: String,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
            output: String::new(),
            access: "none".to_string(),
            format: String::new(),
        }
    }
}

/// One node entry: a panel to poll for this node's config + users.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct NodeConfig {
    #[serde(rename = "ApiHost")]
    pub api_host: String,
    #[serde(rename = "NodeID")]
    pub node_id: i64,
    #[serde(rename = "ApiKey")]
    pub api_key: String,
    /// HTTP timeout in seconds; <= 0 means the panel-client default (15).
    #[serde(rename = "Timeout")]
    pub timeout: i64,
    /// Panel request retry count; absent means 1.
    #[serde(rename = "RetryCount")]
    pub retry_count: Option<i64>,
}

impl NodeConfig {
    /// Effective timeout in seconds (Go default: 15).
    pub fn timeout_secs(&self) -> u64 {
        if self.timeout > 0 {
            self.timeout as u64
        } else {
            15
        }
    }

    /// Effective retry count (Go default: 1).
    pub fn retry_count(&self) -> u64 {
        self.retry_count.unwrap_or(1).max(0) as u64
    }
}

impl Config {
    /// Load and parse the config file at `path`.
    pub async fn load(path: &Path) -> Result<Self, Error> {
        let text = tokio::fs::read_to_string(path)
            .await
            .map_err(|e| Error::Config(format!("cannot read config {}: {e}", path.display())))?;
        serde_json::from_str(&text).map_err(|e| Error::Config(format!("invalid config: {e}")))
    }

    /// Log level as a `tracing` level filter name (plain levels
    /// only; directive strings collapse to `"info"`). Kept for
    /// compatibility — the logging initialiser consumes the raw
    /// `Log.Level` string via `logging::build_filter` so directive
    /// strings survive.
    pub fn log_level(&self) -> &'static str {
        match self.log.level.as_str() {
            "debug" => "debug",
            "warn" | "warning" => "warn",
            "error" => "error",
            _ => "info",
        }
    }
}

impl LogConfig {
    /// The configured log format (`Format` field; default text).
    pub fn log_format(&self) -> crate::logging::LogFormat {
        crate::logging::LogFormat::parse(&self.format)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_config_parses() {
        let json = r#"{
            "Log": {"Level": "warning", "Output": "", "Access": "none"},
            "Nodes": [{"ApiHost": "https://example.com/", "NodeID": 1,
                       "ApiKey": "key", "Timeout": 15}]
        }"#;
        let cfg: Config = serde_json::from_str(json).unwrap();
        assert_eq!(cfg.log.level, "warning");
        assert_eq!(cfg.nodes.len(), 1);
        assert_eq!(cfg.nodes[0].node_id, 1);
        assert_eq!(cfg.nodes[0].timeout_secs(), 15);
        assert_eq!(cfg.nodes[0].retry_count(), 1);
    }

    #[test]
    fn defaults_apply() {
        let cfg: Config = serde_json::from_str("{}").unwrap();
        assert_eq!(cfg.log.level, "info");
        assert_eq!(cfg.log.access, "none");
        assert!(cfg.nodes.is_empty());
    }

    #[test]
    fn log_format_parsing() {
        use crate::logging::LogFormat;
        let mut cfg = Config::default();
        assert_eq!(cfg.log.log_format(), LogFormat::Text);
        cfg.log.format = "json".into();
        assert_eq!(cfg.log.log_format(), LogFormat::Json);
        cfg.log.format = "JSON".into();
        assert_eq!(cfg.log.log_format(), LogFormat::Json);
        cfg.log.format = "text".into();
        assert_eq!(cfg.log.log_format(), LogFormat::Text);
        cfg.log.format = "nonsense".into();
        assert_eq!(cfg.log.log_format(), LogFormat::Text);
    }

    #[test]
    fn format_field_is_optional_and_old_configs_still_parse() {
        // A pre-Format Go-style config must parse with text default.
        let json = r#"{"Log": {"Level": "debug", "Output": "/tmp/x.log",
                              "Access": "/tmp/a.log"}}"#;
        let cfg: Config = serde_json::from_str(json).unwrap();
        assert_eq!(cfg.log.format, "");
        assert_eq!(cfg.log.log_format(), crate::logging::LogFormat::Text);
        assert_eq!(cfg.log.output, "/tmp/x.log");
        assert_eq!(cfg.log.access, "/tmp/a.log");
    }
}
