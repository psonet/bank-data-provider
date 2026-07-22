//! gRPC server configuration.
//!
//! [`GrpcServerConfig`] maps directly to `volo_grpc::server::Server` builder
//! methods so all HTTP/2 tuning knobs can be set from a config file (HOCON,
//! YAML, JSON, etc.) via serde.
//!
//! Fields that are `None` are left at volo-grpc defaults.
//!
//! # Usage
//!
//! ```ignore
//! let config: GrpcServerConfig = load_from_file();
//! let server = config
//!     .apply(volo_grpc::server::Server::new())
//!     .add_service(my_service);
//! server.run(volo::net::Address::from(config.socket_addr())).await?;
//! ```

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{bail, Context};
use serde::Deserialize;
use url::Url;
use volo_grpc::server::Server;

/// Configuration for a `volo_grpc::server::Server`.
///
/// All HTTP/2 fields default to `None`, meaning volo-grpc's built-in defaults
/// are used. Only explicitly set fields are applied to the server builder.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct GrpcServerConfig {
    /// Listen host, e.g. `"[::1]"`, `"0.0.0.0"`, `"127.0.0.1"`.
    pub host: String,

    /// Listen port.
    pub port: u16,

    // ── HTTP/2 settings ─────────────────────────────────────────────────────
    /// Initial stream-level flow control window size in bytes.
    /// Volo default: 1 MB.
    pub http2_init_stream_window_size: Option<u32>,

    /// Initial connection-level flow control window size in bytes.
    /// Volo default: 1 MB.
    pub http2_init_connection_window_size: Option<u32>,

    /// Enable adaptive flow control (overrides window sizes when `true`).
    /// Volo default: `false`.
    pub http2_adaptive_window: Option<bool>,

    /// Maximum concurrent HTTP/2 streams per connection.
    /// Volo default: unlimited.
    pub http2_max_concurrent_streams: Option<u32>,

    /// HTTP/2 keepalive ping interval in seconds. `None` = disabled.
    /// Volo default: disabled.
    pub http2_keepalive_interval_secs: Option<u64>,

    /// Timeout for keepalive ping acknowledgement in seconds.
    /// Volo default: 20 seconds.
    pub http2_keepalive_timeout_secs: Option<u64>,

    /// Maximum HTTP/2 frame size in bytes.
    /// Volo default: transport default.
    pub http2_max_frame_size: Option<u32>,

    /// Maximum write buffer size per HTTP/2 stream in bytes.
    /// Volo default: ~400 KB.
    pub http2_max_send_buf_size: Option<usize>,

    /// Maximum received header list size in bytes.
    /// Volo default: ~16 MB.
    pub http2_max_header_list_size: Option<u32>,

    // ── HTTP/1 ──────────────────────────────────────────────────────────────
    /// Accept HTTP/1 requests (useful for gRPC-web).
    /// Volo default: `false`.
    pub accept_http1: Option<bool>,
}

impl Default for GrpcServerConfig {
    fn default() -> Self {
        Self {
            host: "[::1]".to_string(),
            port: 8080,
            http2_init_stream_window_size: None,
            http2_init_connection_window_size: None,
            http2_adaptive_window: None,
            http2_max_concurrent_streams: None,
            http2_keepalive_interval_secs: None,
            http2_keepalive_timeout_secs: None,
            http2_max_frame_size: None,
            http2_max_send_buf_size: None,
            http2_max_header_list_size: None,
            accept_http1: None,
        }
    }
}

impl GrpcServerConfig {
    /// Builds a [`SocketAddr`] from [`host`](Self::host) and [`port`](Self::port).
    ///
    /// # Panics
    ///
    /// Panics if `host:port` cannot be parsed as a socket address.
    pub fn socket_addr(&self) -> SocketAddr {
        format!("{}:{}", self.host, self.port)
            .parse()
            .expect("invalid host:port in GrpcServerConfig")
    }

    /// Applies all configured settings to a `volo_grpc::server::Server`.
    ///
    /// Fields that are `None` are skipped, leaving volo-grpc defaults in place.
    pub fn apply<IL, OL, SP>(&self, mut server: Server<IL, OL, SP>) -> Server<IL, OL, SP> {
        if let Some(v) = self.http2_init_stream_window_size {
            server = server.http2_init_stream_window_size(v);
        }
        if let Some(v) = self.http2_init_connection_window_size {
            server = server.http2_init_connection_window_size(v);
        }
        if let Some(v) = self.http2_adaptive_window {
            server = server.http2_adaptive_window(v);
        }
        if let Some(v) = self.http2_max_concurrent_streams {
            server = server.http2_max_concurrent_streams(v);
        }
        if let Some(secs) = self.http2_keepalive_interval_secs {
            server = server.http2_keepalive_interval(Duration::from_secs(secs));
        }
        if let Some(secs) = self.http2_keepalive_timeout_secs {
            server = server.http2_keepalive_timeout(Duration::from_secs(secs));
        }
        if let Some(v) = self.http2_max_frame_size {
            server = server.http2_max_frame_size(v);
        }
        if let Some(v) = self.http2_max_send_buf_size {
            server = server.http2_max_send_buf_size(v);
        }
        if let Some(v) = self.http2_max_header_list_size {
            server = server.http2_max_header_list_size(v);
        }
        if let Some(v) = self.accept_http1 {
            server = server.accept_http1(v);
        }
        server
    }
}

/// Configuration for verifying inbound service tokens against the
/// authorization server's JWKS endpoint.
///
/// Verification is always enforced: `jwks_url` and `allowed_issuers` are
/// required, and an empty configuration is a startup error, never a bypass.
///
/// `deny_unknown_fields` does not recurse from parent configs, so it is
/// declared here too: a typo'd tuning key must fail at startup instead of
/// silently falling back to its default.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthConfig {
    /// URL of the authorization server's JWKS document,
    /// e.g. `https://auth.example.com/.well-known/jwks.json`. Required.
    pub jwks_url: String,

    /// Exact-match allow-list of token issuers (`iss` claim). Required.
    pub allowed_issuers: Vec<String>,

    /// How long fetched keys are cached before a refetch, in seconds.
    pub jwks_ttl_secs: u64,

    /// Minimum interval between forced refetches triggered by an unknown
    /// key id, in seconds. Protects the authorization server from being
    /// hammered by tokens carrying garbage key ids.
    pub jwks_min_refetch_interval_secs: u64,

    /// Clock-skew leeway applied when checking token expiry, in seconds.
    pub clock_skew_secs: u64,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            jwks_url: String::new(),
            allowed_issuers: Vec::new(),
            jwks_ttl_secs: 300,
            jwks_min_refetch_interval_secs: 30,
            clock_skew_secs: 30,
        }
    }
}

impl AuthConfig {
    /// Validates the configuration at startup.
    ///
    /// `allow_http` permits a plain-`http` JWKS URL (development setups);
    /// loopback hosts are always allowed over `http`.
    pub fn validate(&self, allow_http: bool) -> anyhow::Result<()> {
        if self.jwks_url.trim().is_empty() {
            bail!("auth.jwks_url must be set");
        }
        let url = Url::parse(&self.jwks_url).context("auth.jwks_url is not a valid URL")?;
        let loopback = match url.host() {
            Some(url::Host::Domain(domain)) => domain == "localhost",
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        };
        if url.scheme() != "https" && !allow_http && !loopback {
            bail!("auth.jwks_url must use https");
        }
        if self.allowed_issuers.is_empty() {
            bail!("auth.allowed_issuers must not be empty");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_auth_config() -> AuthConfig {
        AuthConfig {
            jwks_url: "https://auth.example.com/.well-known/jwks.json".to_string(),
            allowed_issuers: vec!["https://auth.example.com".to_string()],
            ..AuthConfig::default()
        }
    }

    #[test]
    fn auth_validate_accepts_https_config() {
        assert!(valid_auth_config().validate(false).is_ok());
    }

    #[test]
    fn auth_config_rejects_unknown_fields() {
        let result = serde_json::from_value::<AuthConfig>(serde_json::json!({
            "jwks_url": "https://auth.example.com/.well-known/jwks.json",
            "allowed_issuers": ["https://auth.example.com"],
            "jwks_ttl_sec": 60,
        }));

        let err = result.unwrap_err().to_string();
        assert!(err.contains("jwks_ttl_sec"), "got: {err}");
    }

    #[test]
    fn auth_validate_rejects_empty_jwks_url() {
        let mut config = valid_auth_config();
        config.jwks_url = "   ".to_string();

        let err = config.validate(true).unwrap_err();
        assert!(err.to_string().contains("jwks_url must be set"));
    }

    #[test]
    fn auth_validate_rejects_unparseable_jwks_url() {
        let mut config = valid_auth_config();
        config.jwks_url = "not a url".to_string();

        let err = config.validate(true).unwrap_err();
        assert!(err.to_string().contains("not a valid URL"));
    }

    #[test]
    fn auth_validate_rejects_http_jwks_url_by_default() {
        let mut config = valid_auth_config();
        config.jwks_url = "http://auth.example.com/.well-known/jwks.json".to_string();

        let err = config.validate(false).unwrap_err();
        assert!(err.to_string().contains("must use https"));
    }

    #[test]
    fn auth_validate_allows_http_jwks_url_when_allow_http() {
        let mut config = valid_auth_config();
        config.jwks_url = "http://auth.example.com/.well-known/jwks.json".to_string();

        assert!(config.validate(true).is_ok());
    }

    #[test]
    fn auth_validate_allows_http_jwks_url_on_loopback_hosts() {
        for host in ["localhost", "127.0.0.1", "127.0.0.2", "[::1]"] {
            let mut config = valid_auth_config();
            config.jwks_url = format!("http://{host}:8083/.well-known/jwks.json");

            assert!(
                config.validate(false).is_ok(),
                "expected loopback host {host} to be allowed over http"
            );
        }
    }

    #[test]
    fn auth_validate_rejects_http_on_loopback_lookalike_host() {
        let mut config = valid_auth_config();
        config.jwks_url = "http://localhost.evil.com/.well-known/jwks.json".to_string();

        assert!(config.validate(false).is_err());
    }

    #[test]
    fn auth_validate_rejects_empty_allowed_issuers() {
        let mut config = valid_auth_config();
        config.allowed_issuers = Vec::new();

        let err = config.validate(false).unwrap_err();
        assert!(err
            .to_string()
            .contains("allowed_issuers must not be empty"));
    }
}
