//! Transaction data integration traits and batch types.
//!
//! Contains both the raw-batch loading trait (`TransactionIntegration`) and
//! the change-aware loading trait (`TransactionSyncIntegration`).
//!
//! Providers satisfy `TransactionSyncIntegration` in one of two ways:
//!
//! 1. Implement `TransactionIntegration` (raw batches) and wrap with
//!    `TransactionSyncAdapter` (from `bdp-sync-adapter`).
//! 2. Implement `TransactionSyncIntegration` directly (native
//!    sync providers that return pre-computed changes).

use std::fmt::Debug;
use std::future::Future;

use chrono::{DateTime, Utc};

use crate::bank_identifier::BankIdentifier;
use crate::error::DomainError;
use crate::processing_version::ProcessingVersion;
use crate::transaction::{After, Transaction};
use crate::types::Currency;

/// Marker trait for provider-specific batch/pagination info.
///
/// Each data integration implementation defines its own `BatchInfo` type
/// that carries whatever state is needed to request the next page of data.
///
/// # Implementation Contract
///
/// Implementors of `TransactionSyncIntegration` must not hold per-session
/// mutable state in `&self`. All session state (trees, snapshots, cursors)
/// must flow through `BatchInfo` — received via `options.batch_info` and
/// returned via `BatchLoadingState::HasMore(...)`. The struct itself should
/// only hold immutable infrastructure references (`Arc<Store>`, `Arc<Inner>`).
pub trait BatchInfo: Debug + Send + Sync + Sized {
    fn try_from_after(after: After) -> Result<Self, DomainError>;

    /// The starting state for a sync, with everything the request named
    /// besides its starting position.
    ///
    /// `settlement_currency` is the currency the caller settles the consent
    /// in, when it named one. It is per-sync state exactly as the starting
    /// position is — constant across the pages of one sync and meaningless
    /// outside it — so it travels the way this trait's contract says such
    /// state travels: in the batch info, not in the stage. A stage that
    /// converts amounts keeps it; every other stage forwards it to the stage
    /// it wraps, so it reaches the one that needs it however deep that sits.
    ///
    /// The default ignores it and delegates to [`try_from_after`](Self::try_from_after),
    /// which is right for a stage whose batch info wraps nothing. A stage
    /// that *wraps* another's batch info must override this and forward, or
    /// the currency is lost at that stage.
    fn try_from_start(
        after: After,
        settlement_currency: Option<Currency>,
    ) -> Result<Self, DomainError> {
        let _ = settlement_currency;
        Self::try_from_after(after)
    }
}

/// Whether a batch load produced more pages or reached the end.
///
/// Both variants carry state:
/// - `HasMore(BI)` — the batch info for requesting the next page.
/// - `Finished(S)` — the session summary produced on completion.
///   Each pipeline stage defines its own `S` (e.g. `Cursor` for raw
///   providers, `BatchCommitment` for the commitment stage).
#[derive(Debug)]
pub enum BatchLoadingState<BI: BatchInfo, S> {
    HasMore(BI),
    Finished(S),
}

/// A batch of transactions returned by a data integration, including
/// the current loading state for pagination.
#[derive(Debug)]
pub struct DataBatch<BI: BatchInfo, S> {
    pub transactions: Vec<Transaction>,
    pub state: BatchLoadingState<BI, S>,
}

#[derive(Debug)]
pub struct LoadingOptions<BI: BatchInfo> {
    pub batch_info: BI,
    pub end_timestamp: DateTime<Utc>,
    /// Processing version from the consent. Controls behavioral changes
    /// across the pipeline (e.g. bank identifier hash format).
    pub processing_version: ProcessingVersion,
    /// Resolved bank identifier for this account. `None` for V0 consents
    /// or when the provider doesn't support bank identifier resolution.
    pub bank_identifier: Option<BankIdentifier>,
}

/// Trait for loading transaction data from financial integrations.
///
/// Every integration (Yapily, Plaid, TrueLayer, etc.) implements this
/// trait to provide paginated transaction loading. Consent management
/// is handled by the separate `ConsentIntegration` trait.
///
/// # Associated Types
///
/// * `BatchInfo` — provider-specific pagination state (e.g. cursor
///   position, offset, date window). Each call to `load_batch` receives
///   the current state and returns the next state via
///   [`BatchLoadingState`].
/// * `Summary` — the value produced when pagination finishes (e.g. a
///   cursor string for raw providers).
pub trait TransactionIntegration: Send + Sync {
    /// Provider-specific pagination / batch state.
    type BatchInfo: BatchInfo;

    /// Value produced on completion (carried by `BatchLoadingState::Finished`).
    type Summary: Send + Sync;

    /// Load a batch of transactions for a given consent and account.
    ///
    /// The `consent_token` is the provider-specific authentication
    /// credential resolved by the service layer via
    /// [`ConsentOperations::get_auth_token`](crate::consent::ConsentOperations::get_auth_token).
    fn load_batch(
        &self,
        consent_id: &str,
        account_id: &str,
        consent_token: &str,
        options: LoadingOptions<Self::BatchInfo>,
    ) -> impl Future<Output = Result<DataBatch<Self::BatchInfo, Self::Summary>, DomainError>> + Send;
}

/// A batch of changes with pagination state.
///
/// Generic over the change item type `C` and the summary type `S`,
/// allowing each pipeline stage to produce progressively richer items
/// (e.g. `TransactionChange` → `ProvedChange<TransactionChange>`) and
/// summaries (e.g. `Cursor` → `BatchCommitment`).
#[derive(Debug)]
pub struct ChangeBatch<C, BI: BatchInfo, S> {
    pub changes: Vec<C>,
    pub state: BatchLoadingState<BI, S>,
}

/// Trait for loading tracked transaction changes.
///
/// The orchestration layer depends only on this trait. It does not know
/// or care how changes are produced — whether from a snapshot diff
/// (date-range providers), a native sync endpoint, or a commitment
/// enrichment wrapper.
///
/// # Associated Types
///
/// * `BatchInfo` — provider-specific pagination state. Each call to
///   `load_changes` receives the current state and returns the next
///   state via [`BatchLoadingState`].
/// * `Change` — the item type produced by this pipeline stage (e.g.
///   `TransactionChange`, `ProvedChange<TransactionChange>`).
/// * `Summary` — the value produced when pagination finishes (carried
///   by `BatchLoadingState::Finished`). Each stage defines its own
///   summary type, progressively enriching it (e.g. `Cursor` →
///   `BatchCommitment` → `AttestedCommitment`).
pub trait TransactionSyncIntegration: Send + Sync {
    /// Provider-specific pagination / batch state.
    type BatchInfo: BatchInfo;

    /// The change item type produced by this pipeline stage.
    type Change: Send + Sync;

    /// Value produced on completion (carried by `BatchLoadingState::Finished`).
    type Summary: Send + Sync;

    /// Load a batch of changes for a given consent and account.
    ///
    /// The `consent_token` is the provider-specific authentication
    /// credential resolved by the service layer via
    /// [`ConsentOperations::get_auth_token`](crate::consent::ConsentOperations::get_auth_token).
    fn load_changes(
        &self,
        consent_id: &str,
        account_id: &str,
        consent_token: &str,
        options: LoadingOptions<Self::BatchInfo>,
    ) -> impl Future<
        Output = Result<ChangeBatch<Self::Change, Self::BatchInfo, Self::Summary>, DomainError>,
    > + Send;
}
