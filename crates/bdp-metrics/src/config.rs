//! Management interface configuration.
//!
//! The `ManagementConfig` struct defines settings for the management HTTP
//! interface which exposes `/metrics` and `/health` endpoints.

use serde::{Deserialize, Serialize};

/// Configuration for the management HTTP interface.
///
/// The management interface serves:
/// - `GET /metrics` — Prometheus metrics in OpenMetrics format
/// - `GET /health` — JSON health status
///
/// # Example
/// ```hocon
/// management {
///     enabled = true
///     port = 9090
/// }
/// ```
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct ManagementConfig {
    /// Enable or disable the management interface.
    ///
    /// When disabled, no HTTP server is spawned and metrics are not collected.
    pub enabled: bool,

    /// HTTP port for the management interface (default: 9090).
    ///
    /// Must be different from the gRPC port. Can be overridden per deployment.
    pub port: u16,
}

impl ManagementConfig {
    /// Create a new ManagementConfig with defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Get the socket address for this configuration.
    pub fn socket_addr(&self) -> String {
        format!("0.0.0.0:{}", self.port)
    }
}

impl Default for ManagementConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            port: 9090,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_values() {
        let config = ManagementConfig::default();
        assert!(config.enabled);
        assert_eq!(config.port, 9090);
    }

    #[test]
    fn test_socket_addr() {
        let config = ManagementConfig {
            enabled: true,
            port: 8888,
        };
        assert_eq!(config.socket_addr(), "0.0.0.0:8888");
    }

    #[test]
    fn test_deserialize_from_json() {
        let json = r#"{"enabled": true, "port": 9091}"#;
        let config: ManagementConfig = serde_json::from_str(json).expect("valid JSON");
        assert!(config.enabled);
        assert_eq!(config.port, 9091);
    }

    #[test]
    fn test_deserialize_partial_uses_defaults() {
        let json = r#"{"port": 8080}"#;
        let config: ManagementConfig = serde_json::from_str(json).expect("valid JSON");
        assert!(config.enabled); // default
        assert_eq!(config.port, 8080);
    }

    #[test]
    fn test_deserialize_empty_uses_defaults() {
        let json = r#"{}"#;
        let config: ManagementConfig = serde_json::from_str(json).expect("valid JSON");
        assert!(config.enabled);
        assert_eq!(config.port, 9090);
    }
}
