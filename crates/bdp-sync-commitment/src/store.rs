//! Persistence trait for authenticated tree state.

use std::future::Future;

use bdp_core::integration::error::DomainError;

/// Persistence for authenticated tree state (RFC-0003).
///
/// Each tree state is scoped to a `(consent_id, account_id, cursor)` triple.
/// The cursor parameter ties the state to the pagination position that
/// produced it, enabling idempotent retries: if a client replays the same
/// cursor the server loads the pre-mutation state and produces identical
/// output.
///
/// For the initial sync (no prior cursor), use the [`NO_CURSOR`] sentinel
/// from [`bdp_core::integration::transaction`].
///
/// Old states are cleaned up automatically by the underlying storage
/// backend's TTL mechanism — only the most recent states within the
/// retention window are kept. Implementors do **not** need to perform
/// manual eviction; the retention period is configured when the backend
/// is opened.
///
/// Generic over `S` — the state type produced by
/// [`SyncCommitmentState::to_state()`](crate::SyncCommitmentState::to_state).
pub trait SyncCommitmentStore<S>: Send + Sync {
    /// Load the tree state for a consent/account/cursor triple.
    ///
    /// Returns `None` when no state exists for this cursor (e.g.
    /// initial sync with `NO_CURSOR`).
    fn load(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &str,
    ) -> impl Future<Output = Result<Option<S>, DomainError>> + Send;

    /// Persist the tree state keyed to the outgoing cursor.
    ///
    /// The cursor is the one returned by `BatchLoadingState::Finished` —
    /// it represents the position *after* this sync completed.
    ///
    /// Retention / eviction is handled by the storage backend's TTL;
    /// implementations do not need to perform manual cleanup.
    fn store(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &str,
        state: &S,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;
}
