//! Prometheus metrics and observability for the BDP pipeline.
//!
//! This crate provides comprehensive metrics collection across the sync
//! pipeline stages, provider integrations, and runtime health monitoring.
//! Metrics are exposed via a management HTTP interface with `/metrics` and
//! `/health` endpoints in OpenMetrics format.
//!
//! # Architecture
//!
//! Metrics are grouped into three categories:
//!
//! 1. **Pipeline Stage Metrics** — Throughput and latency for each sync stage
//!    - Adapter: batch counts, change counts by type, diffing latency
//!    - Commitment: tree mutations, KZG proof generation
//!    - Prover: signature generation, attestation outcomes
//!    - Orchestrator: sync sessions, transaction streaming, auth outcomes
//!
//! 2. **Provider Metrics** — API-level observability for integrations
//!    - API call counts and latencies
//!    - Auth failure tracking
//!    - Cursor state transitions
//!
//! 3. **Runtime Metrics** — Process health and resource usage
//!    - Memory (RSS, virtual)
//!    - Thread count
//!    - Uptime
//!    - Open file descriptors
//!    - CPU time
//!
//! # Usage
//!
//! ```ignore
//! use std::sync::Arc;
//! use bdp_metrics::{Metrics, ManagementConfig};
//!
//! // Create metrics instance
//! let metrics = Arc::new(Metrics::new());
//!
//! // Pass to pipeline stages
//! let adapter = TransactionSyncAdapter::new(integration, store, metrics.clone());
//! let commitment = TransactionSyncCommitment::new(adapter, store, metrics.clone());
//! let prover = TransactionSyncProver::new(commitment, enclave, metrics.clone());
//!
//! // On /metrics request, update runtime metrics and encode
//! metrics.update_runtime_metrics();
//! let mut buf = String::new();
//! metrics.registry().encode(&mut buf).expect("encode metrics");
//! ```

pub mod config;
pub mod http_limits;
pub mod metrics;
pub mod server;

pub use config::ManagementConfig;
pub use metrics::{
    ChangeTypeLabel, Metrics, OutcomeLabel, PairModeLabel, PairRouteLabel,
    ProviderAccountTypeLabel, ProviderErrorLabel, ProviderOpLabel, ProviderReasonLabel,
    ReasonLabel, SourceLabel, SourceOutcomeLabel,
};
pub use server::{start_management_server, start_management_server_with_routes};

/// Map a `-v` repeat count to a `tracing` filter directive.
///
/// The verbosity ladder every provider binary offers: no flag is errors
/// only, `-v` warnings, `-vv` info, `-vvv` debug, and anything beyond that
/// trace. `RUST_LOG` always wins when it is set, so an operator can ask for
/// a per-target filter the count cannot express.
pub fn verbosity_to_filter(level: u8) -> tracing_subscriber::EnvFilter {
    // RUST_LOG always wins when set.
    if let Ok(filter) = tracing_subscriber::EnvFilter::try_from_default_env() {
        return filter;
    }
    let directive = match level {
        0 => "error",
        1 => "warn",
        2 => "info",
        3 => "debug",
        _ => "trace",
    };
    tracing_subscriber::EnvFilter::new(directive)
}
