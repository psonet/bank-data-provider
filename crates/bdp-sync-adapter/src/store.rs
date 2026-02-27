//! Persistence trait for mutable-window snapshots.

use std::future::Future;

use bdp_core::integration::error::DomainError;
use bdp_core::integration::transaction::Snapshot;

/// Persistence layer for mutable-window snapshots.
///
/// Each snapshot is scoped to a `(consent_id, account_id, cursor)` triple.
/// The cursor parameter ties the snapshot to the pagination position that
/// produced it, enabling correct diffs when a client replays a previous
/// cursor.
///
/// For the initial sync (no prior cursor), use the [`NO_CURSOR`] sentinel
/// from [`bdp_core::integration::transaction`].
///
/// Only used by date-range providers (via `TransactionSyncAdapter`).
/// Native sync providers skip snapshot storage entirely.
pub trait SnapshotStore: Send + Sync {
    /// Load the snapshot for a previous cursor.
    ///
    /// Returns `None` when no snapshot exists for this cursor (e.g.
    /// initial sync with `NO_CURSOR`).
    fn load(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &str,
    ) -> impl Future<Output = Result<Option<Snapshot>, DomainError>> + Send;

    /// Store a snapshot keyed to the outgoing cursor.
    ///
    /// The cursor is the one returned by `BatchLoadingState::Finished` —
    /// it represents the position *after* this sync completed.
    fn store(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &str,
        snapshot: &Snapshot,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;
}
