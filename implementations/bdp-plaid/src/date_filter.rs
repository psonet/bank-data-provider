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
//! The last page is no exception: a post-end change there is held back the
//! same way, so the next day's sync reads it (RFC-0019 B4: nothing settled
//! after the request's end is claimed, and the adapter keeps it for the next
//! sync). Only a page with no post-end change leaves the cursor at the end
//! of what it read.
//!
//! A page whose changes are all after the end needs no re-call: the cursor
//! stays where the page started. On a first sync that is the beginning of
//! the changelog, before Plaid has given any cursor, so the cursor issued
//! carries the first sync's `start_date` instead, and the next sync, which
//! reads the changelog from the beginning again, filters by it.
//!
//! # The cursor carries the day (RFC-0019 B3)
//!
//! The outgoing cursor carries the worldwide day the request named, under
//! the enclave-held cursor key, and an incoming cursor is authenticated and
//! required to carry an earlier day before anything is fetched.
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
use bdp_sync_adapter::cursor::{cursor_day, CursorKeys};

use crate::client::{PlaidClient, TransactionsUpdateStatus};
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
    /// Start date for filtering: set during initial load via
    /// `After::StartDate`, and from a cursor that carries a start bound
    /// because it still resumes from the beginning of the changelog; `None`
    /// for other cursor-based incremental syncs.
    pub start_date: Option<DateTime<Utc>>,
    /// The request's cursor, not yet authenticated: the batch state is built
    /// before the filter, which holds the cursor key, sees the request. The
    /// first page decodes it under that key, checks its scope and its day,
    /// and fills `plaid_cursor`, `scope_hash` and `start_date` from it.
    pub incoming_cursor: Option<String>,
}

impl BatchInfo for FilterBatchInfo {
    fn try_from_after(after: After) -> Result<Self, DomainError> {
        match after {
            After::StartDate(date) => Ok(FilterBatchInfo {
                plaid_cursor: None,
                scope_hash: 0,
                start_date: Some(date),
                incoming_cursor: None,
            }),
            After::Cursor(cursor) => Ok(FilterBatchInfo {
                plaid_cursor: None,
                scope_hash: 0,
                start_date: None,
                incoming_cursor: Some(cursor),
            }),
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
    /// The enclave-held key the sync cursors are tagged under (RFC-0019 B3),
    /// installed at boot.
    cursor_keys: CursorKeys,
}

impl PlaidDateRangeFilter {
    /// Create a new date-range filter wrapping the given Plaid client,
    /// issuing and reading cursors under `cursor_keys`.
    pub fn new(client: Arc<PlaidClient>, cursor_keys: CursorKeys) -> Self {
        Self {
            client,
            cursor_keys,
        }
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
        let cursor_keys = self.cursor_keys.clone();
        let consent_id = consent_id.to_string();
        let account_id = account_id.to_string();
        let consent_token = consent_token.to_string();

        async move {
            let mut batch_info = options.batch_info;
            let end_timestamp = options.end_timestamp;
            let worldwide_day = options.worldwide_day;

            // The request's cursor: one this enclave issued, for this
            // consent and account, by the sync of an earlier day (RFC-0019
            // B3). Checked before anything is fetched.
            if let Some(incoming) = batch_info.incoming_cursor.take() {
                let state = PlaidCursorState::decode(&incoming, &cursor_keys)?;
                if !state.validate_scope(&consent_id, &account_id) {
                    return Err(DomainError::InvalidCursor {
                        message: "Cursor scope does not match request (consent_id/account_id)"
                            .into(),
                    });
                }
                state.ensure_before(&consent_id, worldwide_day)?;
                batch_info.plaid_cursor = state.resume_from();
                batch_info.scope_hash = state.scope_hash;
                batch_info.start_date = state.start_bound;
            }
            let day = cursor_day(worldwide_day)?;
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

            // 3. Determine pagination state with re-call if needed. A post-end
            //    change is held back on any page, the last one included: the
            //    next day's sync reads it (RFC-0019 B4).
            if post_end_count > 0 {
                let boundary = raw_total.saturating_sub(post_end_count);
                let state = if boundary == 0 {
                    // Every change of the page is after the end: the cursor
                    // stays where this page started.
                    warn!(
                        post_end_count,
                        raw_total, "Date boundary at the page start, keeping the incoming cursor",
                    );
                    match (batch_info.plaid_cursor.clone(), start_date) {
                        (Some(resume), _) => PlaidCursorState::new_from_consent(
                            resume,
                            &consent_id,
                            &account_id,
                            day,
                        ),
                        // The beginning of the changelog, before Plaid gave
                        // this account any cursor: the next sync reads it
                        // from there again, so it carries this sync's start
                        // bound and filters as this one does.
                        (None, Some(start)) => {
                            PlaidCursorState::from_start(start, &consent_id, &account_id, day)
                        }
                        (None, None) => PlaidCursorState::new_from_consent(
                            String::new(),
                            &consent_id,
                            &account_id,
                            day,
                        ),
                    }
                } else {
                    // Re-call with reduced count to position cursor before
                    // post-end changes
                    // Safe: boundary is in [1, SYNC_PAGE_COUNT] which fits i32.
                    let boundary_count = i32::try_from(boundary)
                        .expect("boundary count fits in i32 (bounded by SYNC_PAGE_COUNT)");

                    warn!(
                        post_end_count,
                        raw_total,
                        boundary_count,
                        "Date boundary hit, re-calling with reduced count",
                    );

                    let resume = client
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
                        })?
                        .next_cursor;
                    PlaidCursorState::new_from_consent(resume, &consent_id, &account_id, day)
                };

                let cursor = state.encode(&cursor_keys)?;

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
                        incoming_cursor: None,
                    }),
                })
            } else {
                // Until Plaid has pulled the Item's transactions it reports
                // NOT_READY with an empty cursor, a transient state.
                if sync_response.transactions_update_status == TransactionsUpdateStatus::NotReady
                    || sync_response.next_cursor.is_empty()
                {
                    return Err(DomainError::TemporarilyUnavailable {
                        message: "Plaid transactions are not ready yet".into(),
                    });
                }

                // Last page
                let cursor = PlaidCursorState::new_from_consent(
                    sync_response.next_cursor,
                    &consent_id,
                    &account_id,
                    day,
                )
                .encode(&cursor_keys)?;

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
/// `None` (a cursor-based incremental sync whose cursor carries no start
/// bound).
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
    use crate::cursor::test_keys;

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
        assert!(info.incoming_cursor.is_none());
    }

    #[test]
    fn test_filter_batch_info_holds_the_cursor_until_the_filter_checks_it() {
        // The batch state is built before the filter, which holds the cursor
        // key, sees the request: the cursor travels unread to the first page.
        let encoded = PlaidCursorState::new_from_consent(
            "plaid-cursor-xyz-abc-123".to_string(),
            "consent-1",
            "account-1",
            20_260_910,
        )
        .encode(&test_keys())
        .unwrap();
        let info = FilterBatchInfo::try_from_after(After::Cursor(encoded.clone()))
            .expect("Cursor is carried");

        assert_eq!(info.incoming_cursor.as_deref(), Some(encoded.as_str()));
        assert!(info.plaid_cursor.is_none());
        // Cursor-based incremental syncs carry no start_date.
        assert!(info.start_date.is_none());
    }

    fn options_from(after: After, day: u64) -> LoadingOptions<FilterBatchInfo> {
        LoadingOptions {
            batch_info: FilterBatchInfo::try_from_after(after).expect("batch info"),
            end_timestamp: Utc::now(),
            worldwide_day: day,
            settlement_currency: bdp_integration::types::Currency::UsDollar,
            processing_version: bdp_integration::processing_version::ProcessingVersion::current(),
            bank_identifier: None,
        }
    }

    /// RFC-0019 B3: a cursor that is not this enclave's, that names another
    /// account, or that carries the request's day or a later one is refused
    /// before any Plaid call — nothing listens at this address.
    #[tokio::test]
    async fn test_a_cursor_is_checked_before_anything_is_fetched() {
        let filter = PlaidDateRangeFilter::new(
            Arc::new(PlaidClient::new_without_auth("http://127.0.0.1:9")),
            test_keys(),
        );
        let issued = |account: &str, day: u32| {
            After::Cursor(
                PlaidCursorState::new_from_consent("c".into(), "consent-1", account, day)
                    .encode(&test_keys())
                    .unwrap(),
            )
        };
        for day in [20_260_910, 20_260_909] {
            let err = filter
                .load_changes(
                    "consent-1",
                    "acct-1",
                    "token",
                    options_from(issued("acct-1", 20_260_910), day),
                )
                .await
                .expect_err("refused");
            assert!(
                matches!(
                    err,
                    DomainError::WorldwideDayNotAfterCursor {
                        cursor_day: 20_260_910,
                        requested_day,
                        ..
                    } if u64::from(requested_day) == day
                ),
                "{err}"
            );
        }
        for (after, day) in [
            (issued("acct-2", 20_260_909), 20_260_910),
            (
                After::Cursor("!!!not-valid-base58!!!".to_string()),
                20_260_910,
            ),
        ] {
            let err = filter
                .load_changes("consent-1", "acct-1", "token", options_from(after, day))
                .await
                .expect_err("refused");
            assert!(matches!(err, DomainError::InvalidCursor { .. }), "{err}");
        }
    }

    /// A Plaid transaction as `/transactions/sync` returns it, dated `date`.
    fn sync_tx(id: &str, date: &str) -> serde_json::Value {
        serde_json::json!({
            "account_id": "acct-1",
            "account_owner": null,
            "amount": 12.34,
            "authorized_date": null,
            "authorized_datetime": null,
            "date": date,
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
            "transaction_id": id,
            "unofficial_currency_code": null
        })
    }

    /// RFC-0019 B4: a record settled after the request's end is held back
    /// on the last page too. The cursor is positioned before it with a
    /// re-call, so the next day's sync reads it, and the cursor carries the
    /// request's day.
    #[tokio::test]
    async fn test_a_post_end_record_on_the_last_page_waits_for_the_next_sync() {
        use serde_json::json;
        use wiremock::matchers::{body_partial_json, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let body = |added: Vec<serde_json::Value>, next: &str| {
            json!({
                "accounts": [],
                "added": added,
                "modified": [],
                "removed": [],
                "next_cursor": next,
                "has_more": false,
                "request_id": "req-sync",
                "transactions_update_status": "HISTORICAL_UPDATE_COMPLETE"
            })
        };
        // The re-call, positioned after the in-window record only.
        Mock::given(method("POST"))
            .and(path("/transactions/sync"))
            .and(body_partial_json(json!({ "count": 1 })))
            .respond_with(ResponseTemplate::new(200).set_body_json(body(
                vec![sync_tx("in-window", "2026-09-10")],
                "cursor-before-the-end",
            )))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/transactions/sync"))
            .and(body_partial_json(json!({ "count": SYNC_PAGE_COUNT })))
            .respond_with(ResponseTemplate::new(200).set_body_json(body(
                vec![
                    sync_tx("in-window", "2026-09-10"),
                    sync_tx("after-the-end", "2026-09-12"),
                ],
                "cursor-past-the-end",
            )))
            .expect(1)
            .mount(&server)
            .await;

        let filter = PlaidDateRangeFilter::new(
            Arc::new(PlaidClient::new_without_auth(&server.uri())),
            test_keys(),
        );
        let mut options = options_from(After::StartDate(date(2026, 9, 10)), 20_260_910);
        options.end_timestamp = date(2026, 9, 11);
        let batch = filter
            .load_changes("consent-1", "acct-1", "access-token", options)
            .await
            .expect("sync must succeed");

        assert_eq!(batch.changes.len(), 1, "only the in-window record");
        let BatchLoadingState::Finished(cursor) = batch.state else {
            panic!("the last page finishes the sync");
        };
        let state = PlaidCursorState::decode(&cursor, &test_keys()).expect("decodes");
        assert_eq!(state.plaid_cursor, "cursor-before-the-end");
        assert_eq!(state.worldwide_day, 20_260_910);
    }

    /// RFC-0019 B4 on a page whose changes are all after the end: nothing is
    /// delivered and no re-call is made. On a first sync Plaid has given no
    /// cursor yet, so the cursor issued resumes from the beginning of the
    /// changelog and carries the first sync's start bound, which the next
    /// sync filters by. A cursor sync keeps its incoming Plaid cursor.
    #[tokio::test]
    async fn test_a_page_entirely_after_the_end_keeps_where_it_started() {
        use serde_json::json;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let page = |added: Vec<serde_json::Value>| {
            json!({
                "accounts": [],
                "added": added,
                "modified": [],
                "removed": [],
                "next_cursor": "cursor-past-the-end",
                "has_more": false,
                "request_id": "req-sync",
                "transactions_update_status": "HISTORICAL_UPDATE_COMPLETE"
            })
        };
        let serve = |added: Vec<serde_json::Value>| async move {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/transactions/sync"))
                .respond_with(ResponseTemplate::new(200).set_body_json(page(added)))
                .expect(1)
                .mount(&server)
                .await;
            let filter = PlaidDateRangeFilter::new(
                Arc::new(PlaidClient::new_without_auth(&server.uri())),
                test_keys(),
            );
            (server, filter)
        };
        let finished = |batch: ChangeBatch<TransactionChange, FilterBatchInfo, Cursor>| {
            let BatchLoadingState::Finished(cursor) = batch.state else {
                panic!("the last page finishes the sync");
            };
            PlaidCursorState::decode(&cursor, &test_keys()).expect("decodes")
        };
        let start = date(2026, 9, 10);

        // A first sync: the only change settled after the end.
        let (_server, filter) = serve(vec![sync_tx("after-the-end", "2026-09-12")]).await;
        let mut options = options_from(After::StartDate(start), 20_260_910);
        options.end_timestamp = date(2026, 9, 11);
        let batch = filter
            .load_changes("consent-1", "acct-1", "access-token", options)
            .await
            .expect("sync must succeed");
        assert!(batch.changes.is_empty());
        let state = finished(batch);
        assert_eq!(state.resume_from(), None);
        assert_eq!(state.start_bound, Some(start));
        assert_eq!(state.worldwide_day, 20_260_910);
        let issued = state.encode(&test_keys()).unwrap();

        // The next day's sync reads the changelog from its beginning again
        // and leaves out what settled before the first sync's start.
        let (_server, filter) = serve(vec![
            sync_tx("before-the-start", "2026-09-01"),
            sync_tx("after-the-end", "2026-09-12"),
        ])
        .await;
        let mut options = options_from(After::Cursor(issued), 20_260_911);
        options.end_timestamp = date(2026, 9, 13);
        let batch = filter
            .load_changes("consent-1", "acct-1", "access-token", options)
            .await
            .expect("sync must succeed");
        let ids: Vec<_> = batch
            .changes
            .iter()
            .map(|c| match c {
                TransactionChange::Added(tx) => tx.id.clone(),
                other => panic!("unexpected change {other:?}"),
            })
            .collect();
        assert_eq!(ids, ["after-the-end"]);
        assert_eq!(finished(batch).plaid_cursor, "cursor-past-the-end");

        // A cursor sync keeps its incoming Plaid cursor.
        let (_server, filter) = serve(vec![sync_tx("after-the-end", "2026-09-12")]).await;
        let incoming = PlaidCursorState::new_from_consent(
            "cursor-before-the-end".into(),
            "consent-1",
            "acct-1",
            20_260_909,
        )
        .encode(&test_keys())
        .unwrap();
        let mut options = options_from(After::Cursor(incoming), 20_260_910);
        options.end_timestamp = date(2026, 9, 11);
        let batch = filter
            .load_changes("consent-1", "acct-1", "access-token", options)
            .await
            .expect("sync must succeed");
        assert!(batch.changes.is_empty());
        let state = finished(batch);
        assert_eq!(state.plaid_cursor, "cursor-before-the-end");
        assert_eq!(state.start_bound, None);
        assert_eq!(state.worldwide_day, 20_260_910);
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

        let filter = PlaidDateRangeFilter::new(
            Arc::new(PlaidClient::new_without_auth(&server.uri())),
            test_keys(),
        );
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
                        incoming_cursor: None,
                    },
                    end_timestamp: Utc::now(),
                    worldwide_day: bdp_integration::worldwide_day::utc_day_ending_at(Utc::now()),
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

    #[tokio::test]
    async fn test_load_changes_not_ready_is_retryable() {
        use bdp_integration::processing_version::ProcessingVersion;
        use serde_json::json;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        for (update_status, next_cursor) in [
            ("NOT_READY", ""),
            ("NOT_READY", "cursor-x"),
            ("INITIAL_UPDATE_COMPLETE", ""),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/transactions/sync"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "accounts": [],
                    "added": [],
                    "modified": [],
                    "removed": [],
                    "next_cursor": next_cursor,
                    "has_more": false,
                    "request_id": "req-sync-1",
                    "transactions_update_status": update_status
                })))
                .expect(1)
                .mount(&server)
                .await;

            let filter = PlaidDateRangeFilter::new(
                Arc::new(PlaidClient::new_without_auth(&server.uri())),
                test_keys(),
            );
            let result = filter
                .load_changes(
                    "consent-1",
                    "acct-1",
                    "access-token",
                    LoadingOptions {
                        batch_info: FilterBatchInfo {
                            plaid_cursor: None,
                            scope_hash: 0,
                            start_date: Some(date(2025, 1, 1)),
                            incoming_cursor: None,
                        },
                        end_timestamp: date(2025, 1, 31),
                        worldwide_day: 20_250_130,
                        settlement_currency: Currency::UsDollar,
                        processing_version: ProcessingVersion::current(),
                        bank_identifier: None,
                    },
                )
                .await;

            assert!(
                matches!(result, Err(DomainError::TemporarilyUnavailable { .. })),
                "{update_status} with cursor {next_cursor:?}: expected TemporarilyUnavailable, got {result:?}",
            );
        }
    }
}
