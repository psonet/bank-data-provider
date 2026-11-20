//! The raw transaction read (RFC-0021): a date-range read beside the sync.
//!
//! [`RawTransactionIntegration`] is what a provider implements to list an
//! account's transactions in a range, with the direction of each. It is not
//! a stage of the sync pipeline: it reads and writes no sync state, issues no
//! cursor, and nothing it returns is converted, fingerprinted or signed.

use std::fmt::Debug;
use std::future::Future;

use chrono::{DateTime, Utc};

use crate::bank_identifier::BankIdentifier;
use crate::error::DomainError;
use crate::processing_version::ProcessingVersion;
use crate::transaction::Transaction;

/// Which way money moved on the account, as the provider reported it.
///
/// [`Transaction::amount`] is unsigned; this is the sign it lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// The provider reported no direction, or the amount is zero.
    Unspecified,
    /// Money left the account.
    Outflow,
    /// Money entered the account.
    Inflow,
}

/// One transaction of a raw read: the record and its direction.
///
/// The direction travels beside the [`Transaction`] and not inside it, so
/// the content hash, the stored sync state and the fingerprint preimage are
/// what they were before the raw read existed.
#[derive(Debug, Clone)]
pub struct RawRecord {
    pub transaction: Transaction,
    pub direction: Direction,
}

/// One provider page of a raw read.
#[derive(Debug)]
pub struct RawBatch<P> {
    pub records: Vec<RawRecord>,
    /// The page to ask for next; `None` when the range is exhausted.
    pub next: Option<P>,
}

/// What a raw read asks one provider page for.
#[derive(Debug)]
pub struct RawLoadingOptions<P> {
    /// Start of the range, inclusive.
    pub start_timestamp: DateTime<Utc>,
    /// End of the range, exclusive.
    pub end_timestamp: DateTime<Utc>,
    /// Processing version from the consent, as in a sync.
    pub processing_version: ProcessingVersion,
    /// Resolved bank identifier for this account, as in a sync.
    pub bank_identifier: Option<BankIdentifier>,
    /// The page to load: `None` for the first one, then whatever the
    /// previous [`RawBatch::next`] carried.
    pub page: Option<P>,
}

/// Lists the transactions of one account in a date range (RFC-0021).
///
/// # Implementation Contract
///
/// - No side effects: an implementation reads and writes no sync state
///   (snapshots, commitment state, sync heads, stored provider streams) and
///   persists nothing.
/// - Nothing is filtered by eligibility: pending, posted and cancelled
///   records are returned, consumption or not, inflow or outflow.
/// - A page may hold records outside the range (a provider that takes
///   calendar dates returns whole days). The caller applies the exact
///   bounds; an implementation only has to stop paging once the range is
///   exhausted.
/// - A returned [`RawBatch::next`] differs from the page that was asked
///   for. The caller ends the read with an error when it does not, so a
///   provider that ignores its paging parameter cannot loop it forever.
/// - A range that starts before the history the provider holds returns what
///   is available, without an error.
pub trait RawTransactionIntegration: Send + Sync {
    /// Provider-specific position of the next page (an offset, a cursor).
    type Page: Debug + Clone + PartialEq + Send + Sync;

    /// Load one page of the range.
    ///
    /// The `consent_token` is the provider-specific authentication
    /// credential resolved by the service layer via
    /// [`ConsentOperations::get_auth_token`](crate::consent::ConsentOperations::get_auth_token).
    fn load_raw(
        &self,
        consent_id: &str,
        account_id: &str,
        consent_token: &str,
        options: RawLoadingOptions<Self::Page>,
    ) -> impl Future<Output = Result<RawBatch<Self::Page>, DomainError>> + Send;
}
