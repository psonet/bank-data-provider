//! Management HTTP server exposing `/metrics` and `/health` endpoints.
//!
//! The management server runs on a dedicated port (default 9090) alongside
//! the main gRPC server. It provides two endpoints:
//!
//! - `GET /metrics` — Prometheus metrics in OpenMetrics text format
//! - `GET /health` — JSON health status for liveness/readiness probes
//!
//! It is also the provider's operator-facing HTTP surface for what other
//! crates disclose about the enclave: [`start_management_server_with_routes`]
//! merges a caller's `Router` into it (the reference check's
//! `GET /tee/reference-certs/{leaf_sha256}` from `bdp-reference-rate`, RFC-0018).
//!
//! # Usage
//!
//! ```ignore
//! use std::sync::Arc;
//! use bdp_metrics::{Metrics, ManagementConfig};
//! use bdp_metrics::server::start_management_server;
//!
//! let metrics = Arc::new(Metrics::new());
//! let config = ManagementConfig::default();
//! let handle = start_management_server(config, metrics);
//! ```

use std::sync::Arc;

use tracing::info;
use volo_http::http::StatusCode;
use volo_http::response::Response;
use volo_http::server::route::{get, Router};
use volo_http::server::IntoResponse;
use volo_http::utils::Extension;

use crate::config::ManagementConfig;
use crate::http_limits::{with_request_limits, CALLBACK_BODY_LIMIT};
use crate::metrics::Metrics;

// ── Shared state ───────────────────────────────────────────────────────

/// Shared state for the management HTTP handlers.
struct ManagementState {
    metrics: Arc<Metrics>,
    /// RFC-0012: whether the instance heartbeat quarantined this instance.
    quarantined: Box<dyn Fn() -> bool + Send + Sync>,
}

// ── Router ─────────────────────────────────────────────────────────────

/// Creates a volo-http `Router` for the management endpoints, with
/// `extra` routes merged in.
fn management_router(
    metrics: Arc<Metrics>,
    quarantined: impl Fn() -> bool + Send + Sync + 'static,
    extra: Router,
) -> Router {
    let state = Arc::new(ManagementState {
        metrics,
        quarantined: Box::new(quarantined),
    });
    let router = Router::new()
        .route("/metrics", get(handle_metrics))
        .route("/health", get(handle_health))
        .layer(Extension(state))
        .merge(extra);
    with_request_limits(router, CALLBACK_BODY_LIMIT)
}

// ── Metrics handler ────────────────────────────────────────────────────

/// Handles `GET /metrics` — encodes all registered metrics in
/// OpenMetrics text format for Prometheus scraping.
async fn handle_metrics(Extension(state): Extension<Arc<ManagementState>>) -> impl IntoResponse {
    // Update runtime metrics (memory, threads, FDs) before encoding
    state.metrics.update_runtime_metrics();

    let mut buf = String::new();
    match prometheus_client::encoding::text::encode(&mut buf, state.metrics.registry()) {
        Ok(()) => Response::builder()
            .status(StatusCode::OK)
            .header(
                "content-type",
                "application/openmetrics-text; version=1.0.0; charset=utf-8",
            )
            .body(buf)
            .unwrap_or_else(|_| {
                Response::builder()
                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                    .body("Internal error".to_string())
                    .expect("fallback response")
            }),
        Err(_) => Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body("Failed to encode metrics".to_string())
            .expect("error response"),
    }
}

// ── Health handler ─────────────────────────────────────────────────────

/// Handles `GET /health` — returns a JSON health status with uptime and
/// version information.
///
/// Returns `200 OK` with structured health information when the server
/// is running. This endpoint is intended for Kubernetes liveness/readiness
/// probes and load balancer health checks.
///
/// A quarantined instance (RFC-0012: a clone or a restored snapshot) answers
/// `503` with `"status": "quarantined"`, so a readiness probe on this
/// endpoint takes it out of rotation; an operator must restart it.
async fn handle_health(Extension(state): Extension<Arc<ManagementState>>) -> impl IntoResponse {
    let uptime = state.metrics.uptime_seconds();
    let quarantined = (state.quarantined)();
    let body = serde_json::json!({
        "status": if quarantined { "quarantined" } else { "healthy" },
        "uptime_seconds": uptime,
        "version": env!("CARGO_PKG_VERSION"),
        "components": {
            "grpc": if quarantined { "quarantined" } else { "ready" },
            "management": "ready"
        }
    });

    Response::builder()
        .status(if quarantined {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::OK
        })
        .header("content-type", "application/json")
        .body(body.to_string())
        .unwrap_or_else(|_| {
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body("Internal error".to_string())
                .expect("fallback response")
        })
}

// ── Server startup ─────────────────────────────────────────────────────

/// Starts the management HTTP server in a background Tokio task.
///
/// Returns a `JoinHandle` for the server task. The server listens on
/// `0.0.0.0:{config.port}` and serves `/metrics` and `/health` endpoints.
/// `quarantined` is consulted on every `/health` call (RFC-0012).
///
/// If `config.enabled` is false, this function returns `None` without
/// spawning any task.
pub fn start_management_server(
    config: &ManagementConfig,
    metrics: Arc<Metrics>,
    quarantined: impl Fn() -> bool + Send + Sync + 'static,
) -> Option<tokio::task::JoinHandle<()>> {
    start_management_server_with_routes(config, metrics, quarantined, Router::new())
}

/// [`start_management_server`] with `extra` routes served beside `/metrics`
/// and `/health`: the disclosure endpoints other crates contribute, built
/// as their own `Router` (each with its own `Extension` state) and merged
/// here.
pub fn start_management_server_with_routes(
    config: &ManagementConfig,
    metrics: Arc<Metrics>,
    quarantined: impl Fn() -> bool + Send + Sync + 'static,
    extra: Router,
) -> Option<tokio::task::JoinHandle<()>> {
    if !config.enabled {
        info!("Management interface disabled");
        return None;
    }

    let addr: std::net::SocketAddr = config
        .socket_addr()
        .parse()
        .expect("valid management socket address");
    let router = management_router(metrics, quarantined, extra);

    info!(%addr, "Management HTTP server starting");

    Some(tokio::spawn(async move {
        volo_http::server::Server::new(router)
            .run(volo::net::Address::from(addr))
            .await
            .expect("management HTTP server exited with error");
    }))
}

// ── Tests ──────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::metrics::Metrics;

    /// `start_management_server` must return `None` immediately when
    /// `enabled = false`, without spawning any background task.
    #[tokio::test]
    async fn test_start_management_server_disabled_returns_none() {
        let config = ManagementConfig {
            enabled: false,
            port: 19090,
        };
        let metrics = Arc::new(Metrics::new());
        let handle = start_management_server(&config, metrics, || false);
        assert!(
            handle.is_none(),
            "start_management_server must return None when disabled"
        );
    }

    /// `start_management_server` must return `Some(JoinHandle)` when
    /// `enabled = true`, indicating a background task was spawned.
    /// The handle is aborted immediately to avoid port conflicts.
    #[tokio::test]
    async fn test_start_management_server_enabled_returns_some() {
        // Use a high port unlikely to conflict with any running service.
        let config = ManagementConfig {
            enabled: true,
            port: 19091,
        };
        let metrics = Arc::new(Metrics::new());
        let handle = start_management_server(&config, metrics, || false);
        assert!(
            handle.is_some(),
            "start_management_server must return Some(JoinHandle) when enabled"
        );
        // Abort the task so the test does not leave a dangling server.
        if let Some(h) = handle {
            h.abort();
        }
    }

    /// Encoding a fresh `Metrics` registry produces non-empty OpenMetrics
    /// text output containing at least the adapter_batches_total metric name.
    /// This validates the encode path exercised by `handle_metrics`.
    #[test]
    fn test_metrics_encoding_produces_non_empty_output() {
        let metrics = Metrics::new();
        metrics.adapter_batches_total.inc();

        let mut buf = String::new();
        prometheus_client::encoding::text::encode(&mut buf, metrics.registry())
            .expect("encoding must not fail");

        assert!(!buf.is_empty(), "encoded metrics output must be non-empty");
        assert!(
            buf.contains("adapter_batches_total"),
            "encoded output must contain adapter_batches_total"
        );
        assert!(
            !buf.contains("_total_total"),
            "counter names must not have duplicated _total suffix"
        );
    }

    /// RFC-0012: `/health` answers 503 `quarantined` once the instance is
    /// quarantined, so a readiness probe takes it out of rotation.
    #[tokio::test]
    async fn test_health_reports_quarantine() {
        let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let state = Arc::new(ManagementState {
            metrics: Arc::new(Metrics::new()),
            quarantined: Box::new({
                let flag = Arc::clone(&flag);
                move || flag.load(std::sync::atomic::Ordering::Relaxed)
            }),
        });
        let response = handle_health(Extension(Arc::clone(&state)))
            .await
            .into_response();
        assert_eq!(response.status(), StatusCode::OK);

        flag.store(true, std::sync::atomic::Ordering::Relaxed);
        let response = handle_health(Extension(state)).await.into_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    /// `management_router` can be constructed without panicking.
    /// This verifies the router setup does not perform any blocking I/O
    /// or fail during route registration.
    #[test]
    fn test_management_router_constructs_without_panic() {
        let metrics = Arc::new(Metrics::new());
        // If this panics the test fails; no assertion needed beyond no-panic.
        let _router = management_router(metrics, || false, Router::new());
    }
}
