//! Transaction sync orchestration and snapshot diff.
//!
//! This crate provides the composable pipeline for transaction sync:
//!
//! - [`TransactionSyncAdapter`] — bridges `TransactionIntegration` (raw
//!   batches) to `TransactionSyncIntegration` (change batches) via
//!   snapshot diff.
//! - [`TransactionSyncCommitment`] — wraps any change-producing stage and
//!   enriches each change with commitment proofs.
//! - [`TransactionSyncProver`] — TEE prover pipeline stage (RFC-0004 stub,
//!   re-exported from `bdp-sync-prover`).
//! - [`TransactionSyncOrchestrator`] — consent resolution + pagination loop
//!   + streaming channel orchestration (generic over any pipeline stage).
//! - Snapshot diff logic: [`diff`], [`diff_page`], [`diff_removed`].
//! - [`cursor`] — the compact, tamper-evident cursor shared by the
//!   time-windowed (Path A) providers.
//! - [`http`] — retry-with-backoff and upstream CA pinning shared by the
//!   provider HTTP clients.

pub mod adapter;
pub mod cursor;
pub mod http;
pub mod snapshot;
pub mod store;

// Re-export primary types
pub use adapter::{TrackedBatchInfo, TransactionSyncAdapter};
pub use bdp_core::transaction::TransactionSyncOrchestrator;
pub use snapshot::{diff, diff_page, diff_removed};
pub use store::SnapshotStore;
