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
    /// "debug" | "info" | "warn" / "warning" | "error" (default "info").
    #[serde(rename = "Level")]
    pub level: String,
    /// Log file path (append); "" = stdout (default "").
    #[serde(rename = "Output")]
    pub output: String,
    /// Passed verbatim to the core as the access-log setting
    /// (default "none").
    #[serde(rename = "Access")]
    pub access: String,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
            output: String::new(),
            access: "none".to_string(),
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

    /// Log level as a `tracing` level filter name.
    pub fn log_level(&self) -> &'static str {
        match self.log.level.as_str() {
            "debug" => "debug",
            "warn" | "warning" => "warn",
            "error" => "error",
            _ => "info",
        }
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
}
