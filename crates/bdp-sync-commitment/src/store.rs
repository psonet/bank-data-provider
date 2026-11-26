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

    /// The version of the state held under `cursor`, `None` when there is
    /// none, for [`store_if_version`](Self::store_if_version).
    fn version(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &str,
    ) -> impl Future<Output = Result<Option<u64>, DomainError>> + Send;

    /// [`store`](Self::store), but only while the cursor is still at
    /// `expected`. Returns `false`, having written nothing, otherwise.
    fn store_if_version(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &str,
        state: &S,
        expected: Option<u64>,
    ) -> impl Future<Output = Result<bool, DomainError>> + Send;
}

// ── Sync head (RFC-0012) ─────────────────────────────────────────────────

/// Where an account's chain of commitments stands, and who is extending it.
///
/// One record per `(consent_id, account_id)`. `sequence` counts the
/// commitments emitted for the account (0: none yet); `cursor` and
/// `commitment_root` are those of the last one. A sync holds the `lease`
/// from before it reads any state until it advances the head.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SyncHead {
    pub sequence: u64,
    pub cursor: String,
    pub commitment_root: Vec<u8>,
    /// Unix seconds of the last advance (0 before the first).
    pub updated_at: i64,
    pub lease: Option<Lease>,
}

/// The sync currently extending an account's chain.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Lease {
    /// Random per acquisition; identifies the holder without naming it.
    pub holder: [u8; 16],
    /// Unix seconds after which another sync may take the lease over.
    pub expires_at: i64,
}

impl SyncHead {
    /// The state of an account that has never been synced.
    pub fn genesis() -> Self {
        Self {
            sequence: 0,
            cursor: String::new(),
            commitment_root: Vec::new(),
            updated_at: 0,
            lease: None,
        }
    }
}

/// The lease a sync holds on an account's head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadHandle {
    /// The head as it was when the lease was taken (`sequence` 0 = never
    /// synced).
    pub head: SyncHead,
    /// Store version of the record with our lease on it; the advance is
    /// conditioned on it.
    pub version: u64,
    pub holder: [u8; 16],
}

/// Persistence for [`SyncHead`] records with lease semantics (RFC-0012).
///
/// Implementations serialize every writer of one account through the KV
/// layer's compare-and-swap: two `acquire`s of one account cannot both
/// succeed while a lease is live, and an `advance` fails if the record
/// changed under the holder.
pub trait SyncHeadStore: Send + Sync {
    /// Take the account's lease for `lease_secs` from `now`.
    ///
    /// Fails with [`DomainError::SyncInProgress`] when another holder's
    /// lease is live. `now` is the caller's clock, and `expires_at` is
    /// compared across instances: the instances of a deployment must agree
    /// to within `lease_secs` for the lease to mean anything, and they must
    /// all be configured with the same `lease_secs`. One lease of skew is
    /// tolerated -- a lease expiring at or before `now + 2 * lease_secs` is
    /// honoured, so a holder whose clock runs up to `lease_secs` ahead is
    /// not pre-empted by a reader whose clock lags. Beyond that the value
    /// cannot have been granted by a peer this instance agrees with (a far
    /// skew, or a bad write) and is treated as stale.
    fn acquire(
        &self,
        consent_id: &str,
        account_id: &str,
        holder: [u8; 16],
        now: i64,
        lease_secs: i64,
    ) -> impl Future<Output = Result<HeadHandle, DomainError>> + Send;

    /// Replace the head with `head` (lease cleared) if the record is still
    /// the one `handle` leased.
    fn advance(
        &self,
        consent_id: &str,
        account_id: &str,
        handle: &HeadHandle,
        head: SyncHead,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    /// Extend the lease from `now` for another `lease_secs` while the sync
    /// is still running (one call per page). Fails with
    /// [`DomainError::TemporarilyUnavailable`] when the lease was taken
    /// over, so a long sync learns it lost the account before it streams
    /// more work that its final `advance` would discard.
    fn renew(
        &self,
        consent_id: &str,
        account_id: &str,
        handle: &mut HeadHandle,
        now: i64,
        lease_secs: i64,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    /// Clear the lease without advancing (the sync failed). Best effort:
    /// a lease that was already taken over is left alone.
    fn release(
        &self,
        consent_id: &str,
        account_id: &str,
        handle: &HeadHandle,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;
}
