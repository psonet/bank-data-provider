//! Transaction domain types.
//!
//! Contains the core transaction types used across the workspace.
//! Sync pipeline (`TransactionSyncOrchestrator`, `TransactionSyncCommitment`),
//! snapshot diff logic, and the `TransactionSyncAdapter` live in the
//! `bdp-sync-adapter` crate.

use std::collections::HashMap;

use ark_ff::PrimeField;
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};

use crate::types::Money;

// ── Core types ─────────────────────────────────────────────────────────────

/// Sentinel cursor value representing the initial (no prior cursor) state.
pub const NO_CURSOR: &str = "__initial__";

/// Opaque cursor token returned by the bank data provider.
pub type Cursor = String;

/// Specifies a starting position for transaction loading.
///
/// # Variants
///
/// * `Cursor(String)` — resume from an opaque cursor returned by a
///   previous sync. Used for incremental transaction fetching.
/// * `StartDate(DateTime<Utc>)` — start loading from a specific date.
///   Used for the initial sync.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum After {
    Cursor(Cursor),
    StartDate(DateTime<Utc>),
}

/// A bank account transaction.
///
/// The `id_hash` and `content_hash` fields are pre-computed once at the
/// integration boundary (when the transaction is received from the
/// provider) and reused throughout the pipeline — snapshot diff,
/// commitment tree, and prover — without recomputation.
///
/// Use [`Transaction::new()`] to construct instances with hashes
/// computed automatically.
#[derive(Debug, Clone)]
pub struct Transaction {
    /// Transaction identifier.
    pub id: String,

    /// Bank identifier string (scheme-prefixed, e.g. `"bic:NWBKGB2L"`).
    pub bank_identifier: String,

    /// Transaction amount.
    pub amount: Money,

    pub initiation_date: Option<DateTime<Utc>>,
    pub settlement_date: Option<DateTime<Utc>>,

    /// Transaction description.
    pub name: String,

    pub status: TransactionStatus,

    /// Whether this transaction represents consumer spending.
    pub is_spending: bool,

    /// Whether this transaction is mutable (may change or disappear
    /// in a future sync). Used by the snapshot diff to determine which
    /// transactions to track between syncs.
    pub is_mutable: bool,

    /// Pre-computed SHA-256 hash of the transaction ID.
    /// Used as the commitment tree key.
    pub id_hash: [u8; 32],

    /// Pre-computed deterministic content hash (SHA-256) of all content
    /// fields. Used by snapshot diff and as the commitment tree leaf value.
    pub content_hash: Hash,
}

impl Transaction {
    /// Construct a new `Transaction` with `id_hash` and `content_hash`
    /// computed automatically from the content fields.
    #[expect(
        clippy::too_many_arguments,
        reason = "every parameter is a distinct content field that feeds the \
                  content hash; grouping them into a struct would just move \
                  the same nine values behind one more name"
    )]
    pub fn new(
        id: String,
        bank_identifier: String,
        amount: Money,
        initiation_date: Option<DateTime<Utc>>,
        settlement_date: Option<DateTime<Utc>>,
        name: String,
        status: TransactionStatus,
        is_spending: bool,
        is_mutable: bool,
    ) -> Self {
        let id_hash: Hash = Sha256::digest(id.as_bytes()).into();

        let mut hasher = Sha256::new();
        // Every update() below feeds the same bytes it always has: dropping a
        // borrow does not change what AsRef<[u8]> yields, and u8::from(bool)
        // is the same 0/1 the cast produced. The content hash is stable.
        hasher.update(&id);
        hasher.update(&bank_identifier);
        hasher.update(&name);
        hasher.update([status.clone() as u8]);
        hasher.update((amount.currency as u16).to_le_bytes());
        hasher.update(amount.base.to_le_bytes());
        hasher.update(amount.atto.to_le_bytes());
        hasher.update(
            initiation_date
                .map_or(0i64, |d| d.timestamp())
                .to_le_bytes(),
        );
        hasher.update(
            settlement_date
                .map_or(0i64, |d| d.timestamp())
                .to_le_bytes(),
        );
        hasher.update([u8::from(is_spending)]);

        let content_hash: Hash = hasher.finalize().into();

        Self {
            id,
            bank_identifier,
            amount,
            initiation_date,
            settlement_date,
            name,
            status,
            is_spending,
            is_mutable,
            id_hash,
            content_hash,
        }
    }
}

/// Current status of a bank transaction.
#[derive(Debug, Clone, Ord, PartialOrd, Eq, PartialEq)]
#[repr(u8)]
pub enum TransactionStatus {
    TransactionStatusUnspecified,
    TransactionStatusPending,
    TransactionStatusPosted,
    TransactionStatusCancelled,
}

/// A change to a transaction detected during sync.
///
/// The bank data provider does **not** store any PII or PFI data —
/// it only processes transaction data in-flight.  The snapshot stores
/// only opaque content hashes, so `Modified` carries only the current
/// state (the previous state is not available from the hash-only
/// snapshot).
#[derive(Debug, Clone)]
pub enum TransactionChange {
    /// New transaction not present in previous sync.
    Added(Transaction),
    /// Transaction exists but its content hash changed since the last
    /// sync. Carries only the current state.
    Modified(Transaction),
    /// Transaction was present in previous sync but is now absent.
    ///
    /// Only the transaction ID and its pre-computed hash are available —
    /// the snapshot stores only opaque content hashes, and provider-native
    /// sync endpoints (e.g. Plaid) supply no additional fields for removed
    /// transactions.
    Removed {
        /// The provider-issued transaction identifier (e.g. a Plaid
        /// transaction ID). Used for client-side tracking.
        id: String,
        /// Pre-computed `SHA-256(id)`, matching the key used in the
        /// commitment tree for `Added`/`Modified` of the same transaction.
        /// Computed once at the integration boundary via
        /// `Sha256::digest(id.as_bytes()).into()`.
        id_hash: [u8; 32],
    },
}

// ── Snapshot types ────────────────────────────────────────────────────────

/// Opaque content hash of a transaction's fields (SHA-256).
pub type Hash = [u8; 32];

/// A single entry in the snapshot: content hash + mutability flag.
///
/// Both mutable and immutable transactions are tracked. The `mutable`
/// flag controls diff behaviour:
/// - **Mutable entries** participate in full diff: Added, Modified,
///   and Removed detection.
/// - **Immutable entries** are tracked only for deduplication — they
///   prevent the same transaction from being re-emitted as `Added`
///   on subsequent syncs. They are NOT considered for `Removed`
///   detection (the query window may shift past them).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SnapshotEntry {
    pub content_hash: Hash,
    pub mutable: bool,
}

/// Snapshot of the sync window: maps transaction IDs to their
/// content hashes and mutability status.
///
/// The snapshot stores **only opaque hashes** — no PII or PFI data
/// is persisted. Transaction data is processed in-flight during
/// diff computation but never stored.
pub type Snapshot = HashMap<String, SnapshotEntry>;
