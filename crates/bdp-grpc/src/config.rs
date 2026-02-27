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

use serde::Deserialize;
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
