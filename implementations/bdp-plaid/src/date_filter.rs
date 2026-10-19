//! Plaid date-range filter with re-call cursor positioning.
//!
//! Provides [`PlaidDateRangeFilter`], which implements
//! [`TransactionSyncIntegration`] and enforces a `[start_date,
//! end_timestamp]` date range on Plaid's `/transactions/sync` changelog.
//! This is Layer 1 of the hybrid date-range enforcement strategy; Layer 2
//! is the commitment guard in `bdp-sync-commitment`.
//!
//! # Pipeline position
//!
//! ```mermaid
//! graph LR
//!     A[PlaidDateRangeFilter] --> B[TransactionSyncCommitment]
//!     B --> C[TransactionSyncProver]
//!     C --> D[TransactionSyncOrchestrator]
//! ```
//!
//! `PlaidIntegration` continues to handle `ConsentIntegration` and
//! `AccountIntegration`. Only the transaction sync role is filled by this
//! filter.
//!
//! # Why this wraps `PlaidClient` directly
//!
//! The re-call approach requires the raw Plaid response — specifically the
//! total item count across all accounts (`added.len() + modified.len() +
//! removed.len()`) — to compute an accurate `boundary_count`. This
//! information is not available from the domain-level `ChangeBatch` output
//! of `PlaidIntegration`. Wrapping `PlaidClient` directly avoids an
//! intermediate layer.
//!
//! # Re-call approach
//!
//! Plaid's `/transactions/sync` has no date parameters. Date filtering is
//! applied post-hoc:
//!
//! 1. Fetch a page with `count = SYNC_PAGE_COUNT`.
//! 2. Filter `Added`/`Modified` by date range; count post-end changes.
//! 3. If post-end changes are detected and there are more pages, re-call
//!    with `count = raw_total - post_end_count` to obtain a cursor that
//!    does not advance past the end-date boundary.
//! 4. Return the filtered in-range changes with the re-call cursor as the
//!    outgoing cursor (`Finished` state).
//!
//! If there are no more pages (last page), no re-call is needed — the cursor
//! is already at the end of the changelog.
//!
//! # `Removed` pass-through
//!
//! Plaid's `RemovedTransaction` carries only `transaction_id` — no
//! `account_id` and no date fields. `Removed` changes therefore pass
//! through the date filter unconditionally. The commitment guard (Layer 2)
//! handles removals for transactions that were never committed to the tree
//! (e.g. because they were date-filtered on a previous sync).

use std::future::Future;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use tracing::{debug, warn};

use bdp_integration::bank_identifier::BankIdentifier;
use bdp_integration::error::DomainError;
use bdp_integration::transaction::{After, Cursor, Transaction, TransactionChange};
use bdp_integration::{
    BatchInfo, BatchLoadingState, ChangeBatch, LoadingOptions, TransactionSyncIntegration,
};

use crate::client::PlaidClient;
use crate::cursor::{compute_scope_hash, PlaidCursorState};
use crate::integration::{plaid_to_domain, plaid_transaction_to_domain};

/// Page size for Plaid `/transactions/sync` requests.
const SYNC_PAGE_COUNT: i32 = 100;

// -- FilterBatchInfo ------------------------------------------------------

/// Pagination state for the date-range filter.
///
/// Carries the Plaid cursor, scope hash, and optional start date
/// for initial-load filtering.
#[derive(Debug, Clone)]
pub struct FilterBatchInfo {
    /// The Plaid `/transactions/sync` cursor. `None` for initial sync.
    pub plaid_cursor: Option<String>,
    /// Hash of `consent_id || "|" || account_id`. Zero for initial sync.
    pub scope_hash: u64,
    /// Start date for filtering (only set during initial load via
    /// `After::StartDate`; `None` for cursor-based incremental syncs).
    pub start_date: Option<DateTime<Utc>>,
}

impl BatchInfo for FilterBatchInfo {
    fn try_from_after(after: After) -> Result<Self, DomainError> {
        match after {
            After::StartDate(date) => Ok(FilterBatchInfo {
                plaid_cursor: None,
                scope_hash: 0,
                start_date: Some(date),
            }),
            After::Cursor(cursor) => {
                let state = PlaidCursorState::decode(&cursor)?;
                Ok(FilterBatchInfo {
                    plaid_cursor: Some(state.plaid_cursor),
                    scope_hash: state.scope_hash,
                    start_date: None,
                })
            }
        }
    }
}

// -- PlaidDateRangeFilter -------------------------------------------------

/// Date-range filter for Plaid transactions with re-call cursor
/// positioning.
///
/// Calls [`PlaidClient`] directly to access the raw Plaid response
/// for accurate cursor positioning. Filters `Added`/`Modified`
/// changes outside `[start_date, end_timestamp]` and uses the
/// re-call approach to avoid advancing the cursor past the end-date
/// boundary.
pub struct PlaidDateRangeFilter {
    client: Arc<PlaidClient>,
}

impl PlaidDateRangeFilter {
    /// Create a new date-range filter wrapping the given Plaid client.
    pub fn new(client: Arc<PlaidClient>) -> Self {
        Self { client }
    }
}

impl TransactionSyncIntegration for PlaidDateRangeFilter {
    type BatchInfo = FilterBatchInfo;
    type Change = TransactionChange;
    type Summary = Cursor;

    fn load_changes(
        &self,
        consent_id: &str,
        account_id: &str,
        consent_token: &str,
        options: LoadingOptions<FilterBatchInfo>,
    ) -> impl Future<
        Output = Result<ChangeBatch<Self::Change, Self::BatchInfo, Self::Summary>, DomainError>,
    > + Send {
        let client = Arc::clone(&self.client);
        let consent_id = consent_id.to_string();
        let account_id = account_id.to_string();
        let consent_token = consent_token.to_string();

        async move {
            let batch_info = options.batch_info;
            let end_timestamp = options.end_timestamp;
            let start_date = batch_info.start_date;

            // Validate cursor scope (same as PlaidIntegration)
            if batch_info.scope_hash != 0
                && batch_info.scope_hash != compute_scope_hash(&consent_id, &account_id)
            {
                return Err(DomainError::InvalidCursor {
                    message: "Cursor scope does not match request (consent_id/account_id)".into(),
                });
            }

            // 1. Fetch raw response from Plaid
            let sync_response = client
                .transactions_sync(
                    &consent_token,
                    batch_info.plaid_cursor.as_deref(),
                    Some(SYNC_PAGE_COUNT),
                )
                .await
                .map_err(|e| {
                    if e.is_item_login_required() {
                        DomainError::ReauthorizationRequired {
                            consent_id: consent_id.clone(),
                        }
                    } else {
                        plaid_to_domain(e)
                    }
                })?;

            debug!(
                added = sync_response.added.len(),
                modified = sync_response.modified.len(),
                removed = sync_response.removed.len(),
                has_more = sync_response.has_more,
                "Plaid sync page received (date filter)",
            );

            let raw_total = sync_response.added.len()
                + sync_response.modified.len()
                + sync_response.removed.len();

            // Bank identifier resolved from LoadingOptions (populated by the
            // orchestration layer from ConsentOperations::get_bank_identifier).
            let bank_id_str = options
                .bank_identifier
                .as_ref()
                .map(BankIdentifier::to_wire_string)
                .unwrap_or_default();

            // 2. Convert to domain + account filter + date filter
            let mut changes = Vec::new();
            let mut post_end_count = 0usize;

            for tx in &sync_response.added {
                if tx.account_id == account_id {
                    let domain_tx = plaid_transaction_to_domain(tx, &bank_id_str)?;
                    if is_past_end(&domain_tx, end_timestamp) {
                        post_end_count += 1;
                    } else if is_before_start(&domain_tx, start_date) {
                        // Filtered out by start date, cursor still advances
                    } else {
                        changes.push(TransactionChange::Added(domain_tx));
                    }
                }
            }

            for tx in &sync_response.modified {
                if tx.account_id == account_id {
                    let domain_tx = plaid_transaction_to_domain(tx, &bank_id_str)?;
                    if is_past_end(&domain_tx, end_timestamp) {
                        post_end_count += 1;
                    } else if is_before_start(&domain_tx, start_date) {
                        // Filtered out by start date
                    } else {
                        changes.push(TransactionChange::Modified(domain_tx));
                    }
                }
            }

            for removed in &sync_response.removed {
                // Removed transactions don't have account_id or date, so
                // include all. Layer 2 will guard uncommitted keys.
                let id = removed.transaction_id.clone();
                let id_hash = Sha256::digest(id.as_bytes()).into();
                changes.push(TransactionChange::Removed { id, id_hash });
            }

            debug_assert!(
                post_end_count <= raw_total,
                "post_end_count ({post_end_count}) must not exceed raw_total ({raw_total})",
            );

            // 3. Determine pagination state with re-call if needed
            if post_end_count > 0 && sync_response.has_more {
                // Re-call with reduced count to position cursor before
                // post-end changes
                // Safe: boundary_count is in [1, SYNC_PAGE_COUNT] which fits i32.
                let boundary_count = i32::try_from(raw_total.saturating_sub(post_end_count).max(1))
                    .expect("boundary count fits in i32 (bounded by SYNC_PAGE_COUNT)");

                warn!(
                    post_end_count,
                    raw_total, boundary_count, "Date boundary hit, re-calling with reduced count",
                );

                let re_call = client
                    .transactions_sync(
                        &consent_token,
                        batch_info.plaid_cursor.as_deref(),
                        Some(boundary_count),
                    )
                    .await
                    .map_err(|e| {
                        if e.is_item_login_required() {
                            DomainError::ReauthorizationRequired {
                                consent_id: consent_id.clone(),
                            }
                        } else {
                            plaid_to_domain(e)
                        }
                    })?;

                let cursor = PlaidCursorState::new_from_consent(
                    re_call.next_cursor,
                    &consent_id,
                    &account_id,
                )
                .encode();

                Ok(ChangeBatch {
                    changes,
                    state: BatchLoadingState::Finished(cursor),
                })
            } else if sync_response.has_more {
                // Normal pagination -- no boundary hit
                Ok(ChangeBatch {
                    changes,
                    state: BatchLoadingState::HasMore(FilterBatchInfo {
                        plaid_cursor: Some(sync_response.next_cursor),
                        scope_hash: compute_scope_hash(&consent_id, &account_id),
                        start_date,
                    }),
                })
            } else {
                // Last page
                let cursor = PlaidCursorState::new_from_consent(
                    sync_response.next_cursor,
                    &consent_id,
                    &account_id,
                )
                .encode();

                Ok(ChangeBatch {
                    changes,
                    state: BatchLoadingState::Finished(cursor),
                })
            }
        }
    }
}

// -- Date filter helpers --------------------------------------------------

/// Returns `true` if the transaction's settlement date is strictly
/// after `end_timestamp`. Transactions with no settlement date pass
/// through (not filtered).
fn is_past_end(tx: &Transaction, end_timestamp: DateTime<Utc>) -> bool {
    tx.settlement_date.is_some_and(|d| d > end_timestamp)
}

/// Returns `true` if the transaction's settlement date is strictly
/// before `start_date`. Transactions with no settlement date pass
/// through (not filtered). Returns `false` when `start_date` is
/// `None` (cursor-based incremental sync).
fn is_before_start(tx: &Transaction, start_date: Option<DateTime<Utc>>) -> bool {
    match start_date {
        Some(start) => tx.settlement_date.is_some_and(|d| d < start),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use bdp_integration::transaction::{After, TransactionStatus};
    use bdp_integration::types::{Currency, Money};

    use super::*;

    // -- Fixtures ---------------------------------------------------------

    /// Build a minimal `Money` value (USD, whole units, no fractions).
    fn make_money(base: u64) -> Money {
        Money {
            currency: Currency::UsDollar,
            base,
            atto: 0,
        }
    }

    /// Build a `Transaction` with a given settlement date. All other fields
    /// are set to minimal/irrelevant values so tests focus on date logic.
    fn make_tx(settlement_date: Option<DateTime<Utc>>) -> Transaction {
        Transaction::new(
            "tx-test-1".to_string(),
            "".to_string(), // bic empty (Plaid does not provide BIC)
            make_money(100),
            None, // initiation_date
            settlement_date,
            "Test Merchant".to_string(),
            TransactionStatus::TransactionStatusPosted,
            true,  // is_spending
            false, // is_mutable
        )
    }

    /// Construct a `DateTime<Utc>` for a given year/month/day at midnight UTC.
    fn date(year: i32, month: u32, day: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(year, month, day, 0, 0, 0).unwrap()
    }

    // -- is_past_end tests ------------------------------------------------

    #[test]
    fn test_is_past_end_settled_after() {
        // Settlement date is strictly after the end timestamp → must return true.
        let end = date(2024, 1, 31);
        let tx = make_tx(Some(date(2024, 2, 1)));

        assert!(is_past_end(&tx, end));
    }

    #[test]
    fn test_is_past_end_settled_before() {
        // Settlement date is before the end timestamp → must return false.
        let end = date(2024, 1, 31);
        let tx = make_tx(Some(date(2024, 1, 15)));

        assert!(!is_past_end(&tx, end));
    }

    #[test]
    fn test_is_past_end_settled_on_boundary() {
        // Settlement date exactly equal to end timestamp — not strictly after
        // → must return false (the boundary date itself is in range).
        let end = date(2024, 1, 31);
        let tx = make_tx(Some(end));

        assert!(!is_past_end(&tx, end));
    }

    #[test]
    fn test_is_past_end_no_settlement() {
        // No settlement date — transaction passes through the filter → false.
        let end = date(2024, 1, 31);
        let tx = make_tx(None);

        assert!(!is_past_end(&tx, end));
    }

    // -- is_before_start tests --------------------------------------------

    #[test]
    fn test_is_before_start_settled_before() {
        // Settlement date is strictly before start_date → must return true.
        let start = date(2024, 1, 10);
        let tx = make_tx(Some(date(2024, 1, 5)));

        assert!(is_before_start(&tx, Some(start)));
    }

    #[test]
    fn test_is_before_start_settled_after() {
        // Settlement date is after start_date → must return false.
        let start = date(2024, 1, 10);
        let tx = make_tx(Some(date(2024, 1, 15)));

        assert!(!is_before_start(&tx, Some(start)));
    }

    #[test]
    fn test_is_before_start_settled_on_boundary() {
        // Settlement date exactly equal to start_date — not strictly before
        // → must return false (the start date itself is in range).
        let start = date(2024, 1, 10);
        let tx = make_tx(Some(start));

        assert!(!is_before_start(&tx, Some(start)));
    }

    #[test]
    fn test_is_before_start_no_start_date() {
        // start_date is None — cursor-based incremental sync has no lower
        // bound, so is_before_start must always return false.
        let tx = make_tx(Some(date(2024, 1, 1)));

        assert!(!is_before_start(&tx, None));
    }

    #[test]
    fn test_is_before_start_no_settlement() {
        // Transaction has no settlement date and a start_date is set —
        // no settlement date means the transaction passes through (not
        // filtered) → false.
        let start = date(2024, 1, 10);
        let tx = make_tx(None);

        assert!(!is_before_start(&tx, Some(start)));
    }

    // -- FilterBatchInfo tests --------------------------------------------

    #[test]
    fn test_filter_batch_info_from_start_date() {
        // After::StartDate should produce a FilterBatchInfo with:
        //  - plaid_cursor = None  (no prior Plaid cursor on initial sync)
        //  - scope_hash = 0       (sentinel for initial sync)
        //  - start_date = Some(…) (the date that was passed in)
        let start = date(2024, 1, 1);
        let after = After::StartDate(start);

        let info = FilterBatchInfo::try_from_after(after).expect("StartDate should succeed");

        assert!(info.plaid_cursor.is_none());
        assert_eq!(info.scope_hash, 0);
        assert_eq!(info.start_date, Some(start));
    }

    #[test]
    fn test_filter_batch_info_from_cursor_roundtrip() {
        // Encode a PlaidCursorState, wrap it in After::Cursor, and verify
        // that try_from_after decodes the plaid_cursor string correctly.
        let plaid_cursor_value = "plaid-cursor-xyz-abc-123".to_string();
        let state = PlaidCursorState::new_from_consent(
            plaid_cursor_value.clone(),
            "consent-1",
            "account-1",
        );
        let encoded = state.encode();
        let after = After::Cursor(encoded);

        let info = FilterBatchInfo::try_from_after(after).expect("Cursor should decode");

        assert_eq!(
            info.plaid_cursor.as_deref(),
            Some(plaid_cursor_value.as_str()),
            "decoded plaid_cursor must match the original",
        );
        // Cursor-based incremental syncs carry no start_date.
        assert!(info.start_date.is_none());
        // scope_hash must be non-zero (derived from consent+account).
        assert_ne!(info.scope_hash, 0);
    }

    #[test]
    fn test_filter_batch_info_cursor_scope_hash_matches_consent() {
        // The scope_hash embedded in the decoded FilterBatchInfo must equal
        // compute_scope_hash for the same consent_id and account_id.
        let state = PlaidCursorState::new_from_consent(
            "some-plaid-cursor".to_string(),
            "consent-abc",
            "account-xyz",
        );
        let encoded = state.encode();
        let after = After::Cursor(encoded);

        let info = FilterBatchInfo::try_from_after(after).expect("Cursor should decode");

        let expected_hash = compute_scope_hash("consent-abc", "account-xyz");
        assert_eq!(info.scope_hash, expected_hash);
    }

    #[test]
    fn test_filter_batch_info_invalid_cursor_returns_error() {
        // An undecodable cursor must produce DomainError::InvalidCursor.
        let after = After::Cursor("!!!not-valid-base58!!!".to_string());
        let result = FilterBatchInfo::try_from_after(after);

        assert!(result.is_err());
        assert!(matches!(result, Err(DomainError::InvalidCursor { .. })));
    }

    /// The resolved bank identifier from `LoadingOptions` must be stamped on
    /// every emitted transaction. Regression test: the filter used to hardcode
    /// an empty identifier, so downstream fingerprinting rejected every Plaid
    /// transaction with `INVALID_ARGUMENT: no scheme separator`.
    #[tokio::test]
    async fn test_load_changes_stamps_bank_identifier_from_options() {
        use bdp_integration::bank_identifier::BankIdentifierScheme;
        use bdp_integration::processing_version::ProcessingVersion;
        use serde_json::json;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/transactions/sync"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "accounts": [],
                "added": [{
                    "account_id": "acct-1",
                    "account_owner": null,
                    "amount": 12.34,
                    "authorized_date": null,
                    "authorized_datetime": null,
                    "date": "2025-01-15",
                    "datetime": null,
                    "iso_currency_code": "USD",
                    "location": {
                        "address": null, "city": null, "country": null,
                        "lat": null, "lon": null, "postal_code": null,
                        "region": null, "store_number": null
                    },
                    "name": "Test Transaction",
                    "payment_channel": "other",
                    "payment_meta": {
                        "by_order_of": null, "payee": null, "payer": null,
                        "payment_method": null, "payment_processor": null,
                        "ppd_id": null, "reason": null, "reference_number": null
                    },
                    "pending": false,
                    "pending_transaction_id": null,
                    "transaction_id": "txn-1",
                    "unofficial_currency_code": null
                }],
                "modified": [],
                "removed": [],
                "next_cursor": "next-cursor-final",
                "has_more": false,
                "request_id": "req-sync-1",
                "transactions_update_status": "HISTORICAL_UPDATE_COMPLETE"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let filter =
            PlaidDateRangeFilter::new(Arc::new(PlaidClient::new_without_auth(&server.uri())));
        let batch = filter
            .load_changes(
                "consent-1",
                "acct-1",
                "access-token",
                LoadingOptions {
                    batch_info: FilterBatchInfo {
                        plaid_cursor: None,
                        scope_hash: 0,
                        start_date: None,
                    },
                    end_timestamp: Utc::now(),
                    settlement_currency: bdp_integration::types::Currency::UsDollar,
                    processing_version: ProcessingVersion::current(),
                    bank_identifier: Some(BankIdentifier::new(
                        BankIdentifierScheme::Aba,
                        "011401533".to_string(),
                    )),
                },
            )
            .await
            .expect("sync must succeed");

        assert_eq!(batch.changes.len(), 1);
        match &batch.changes[0] {
            TransactionChange::Added(tx) => {
                assert_eq!(tx.bank_identifier, "aba:011401533");
            }
            other => panic!("expected Added, got {other:?}"),
        }
    }
}
