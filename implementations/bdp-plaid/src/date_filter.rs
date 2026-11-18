//! Plaid's transaction sync (RFC-0020): each account drains its own
//! `/transactions/sync` stream into the state stored under the cursor it was
//! given, and a sync releases what its window covers.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use tracing::{debug, warn};

use bdp_integration::bank_identifier::BankIdentifier;
use bdp_integration::error::DomainError;
use bdp_integration::transaction::{After, Cursor, TransactionChange};
use bdp_integration::{
    BatchInfo, BatchLoadingState, ChangeBatch, LoadingOptions, TransactionSyncIntegration,
};
use bdp_metrics::{Metrics, OutcomeLabel};
use bdp_sync_adapter::cursor::{cursor_day, CursorKeys, PlaidCursor};

use crate::client::{
    PlaidClient, PlaidError, PlaidTransaction, TransactionsSyncResponse, TransactionsUpdateStatus,
};
use crate::cursor::IncomingCursor;
use crate::integration::{plaid_to_domain, plaid_transaction_to_domain};
use crate::sync_state::{
    apply, reduce, AccountSyncState, Event, Held, Lower, Released, StoredTransaction, Window,
};
use crate::sync_store::PlaidSyncStore;

/// Page size for Plaid `/transactions/sync` requests: Plaid's maximum.
const SYNC_PAGE_COUNT: i32 = 500;

/// How often one sync restarts a drain the Item changed under before it
/// gives up as temporarily unavailable.
const MAX_DRAIN_RESTARTS: u8 = 3;

// -- FilterBatchInfo ------------------------------------------------------

/// Pagination state of one sync.
#[derive(Debug, Clone)]
pub struct FilterBatchInfo {
    /// The request's cursor, not yet authenticated: the batch state is built
    /// before the filter, which holds the cursor key, sees the request.
    pub(crate) incoming_cursor: Option<Cursor>,
    /// A first sync's start (`After::StartDate`).
    pub(crate) start_date: Option<DateTime<Utc>>,
    /// The drain, once the first page has started it.
    pub(crate) drain: Option<Drain>,
}

impl BatchInfo for FilterBatchInfo {
    fn try_from_after(after: After) -> Result<Self, DomainError> {
        let (incoming_cursor, start_date) = match after {
            After::StartDate(date) => (None, Some(date)),
            After::Cursor(cursor) => (Some(cursor), None),
        };
        Ok(Self {
            incoming_cursor,
            start_date,
            drain: None,
        })
    }
}

/// A drain in progress: what it started from, and what it has folded in.
#[derive(Debug, Clone)]
pub(crate) struct Drain {
    /// The stored Plaid cursor the drain starts and restarts from.
    base_cursor: Option<String>,
    base_held: BTreeMap<String, Held>,
    window: Window,
    outgoing: Cursor,
    /// The request's cursor, the predecessor of the state this sync writes.
    incoming: Option<Cursor>,
    /// The state this sync makes unneeded, deleted once its own is written.
    stale: Option<Cursor>,
    page_cursor: Option<String>,
    held: BTreeMap<String, Held>,
    restarts: u8,
}

impl Drain {
    fn restart(&mut self) {
        self.page_cursor.clone_from(&self.base_cursor);
        self.held.clone_from(&self.base_held);
    }
}

// -- PlaidDateRangeFilter -------------------------------------------------

/// Plaid's [`TransactionSyncIntegration`]: drains an account's stream and
/// delivers the changes its window covers (RFC-0020).
pub struct PlaidDateRangeFilter<PS> {
    client: Arc<PlaidClient>,
    sync_store: Arc<PS>,
    /// The enclave-held key the sync cursors are tagged under (RFC-0019 B3),
    /// installed at boot.
    cursor_keys: CursorKeys,
    metrics: Arc<Metrics>,
}

impl<PS: PlaidSyncStore> PlaidDateRangeFilter<PS> {
    /// Create a filter over `client`, keeping account states in `sync_store`
    /// and issuing and reading cursors under `cursor_keys`.
    pub fn new(
        client: Arc<PlaidClient>,
        sync_store: Arc<PS>,
        cursor_keys: CursorKeys,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self {
            client,
            sync_store,
            cursor_keys,
            metrics,
        }
    }
}

impl<PS: PlaidSyncStore + 'static> TransactionSyncIntegration for PlaidDateRangeFilter<PS> {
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
        let sync_store = Arc::clone(&self.sync_store);
        let cursor_keys = self.cursor_keys.clone();
        let metrics = Arc::clone(&self.metrics);
        let consent_id = consent_id.to_string();
        let account_id = account_id.to_string();
        let consent_token = consent_token.to_string();

        async move {
            let mut info = options.batch_info;
            let mut drain = match info.drain.take() {
                Some(drain) => drain,
                None => {
                    start_drain(
                        sync_store.as_ref(),
                        &cursor_keys,
                        &consent_id,
                        &account_id,
                        &mut info,
                        options.end_timestamp,
                        options.worldwide_day,
                    )
                    .await?
                }
            };

            let page = match client
                .transactions_sync(
                    &consent_token,
                    drain.page_cursor.as_deref(),
                    Some(SYNC_PAGE_COUNT),
                    Some(&account_id),
                )
                .await
            {
                Ok(page) => page,
                Err(e) if e.is_mutation_during_pagination() => {
                    drain.restarts += 1;
                    if drain.restarts > MAX_DRAIN_RESTARTS {
                        return Err(DomainError::TemporarilyUnavailable {
                            message: "the Plaid Item kept changing during the sync".into(),
                        });
                    }
                    metrics.plaid_sync_mutation_restarts_total.inc();
                    drain.restart();
                    info.drain = Some(drain);
                    return Ok(ChangeBatch {
                        changes: Vec::new(),
                        state: BatchLoadingState::HasMore(info),
                    });
                }
                Err(e) => return Err(sync_error(&consent_id, e)),
            };
            metrics.plaid_sync_pages_total.inc();
            debug!(
                added = page.added.len(),
                modified = page.modified.len(),
                removed = page.removed.len(),
                has_more = page.has_more,
                "Plaid sync page received",
            );

            let bank_identifier = options
                .bank_identifier
                .as_ref()
                .map(BankIdentifier::to_wire_string)
                .unwrap_or_default();
            fold_page(&mut drain.held, &page, &account_id, &bank_identifier)?;

            if page.has_more {
                drain.page_cursor = Some(page.next_cursor);
                info.drain = Some(drain);
                return Ok(ChangeBatch {
                    changes: Vec::new(),
                    state: BatchLoadingState::HasMore(info),
                });
            }
            // Until Plaid has pulled the Item's transactions it reports
            // NOT_READY with an empty cursor, a transient state.
            if page.transactions_update_status == TransactionsUpdateStatus::NotReady
                || page.next_cursor.is_empty()
            {
                return Err(DomainError::TemporarilyUnavailable {
                    message: "Plaid transactions are not ready yet".into(),
                });
            }

            let (changes, released) = reduce(&mut drain.held, &drain.window, &bank_identifier);
            let state = AccountSyncState {
                plaid_cursor: page.next_cursor,
                consumed_till: drain.window.end,
                predecessor: drain.incoming,
                held: drain.held,
            };
            sync_store
                .store(&consent_id, &account_id, &drain.outgoing, &state)
                .await?;
            if let Some(stale) = &drain.stale {
                if let Err(e) = sync_store.delete(&consent_id, &account_id, stale).await {
                    warn!(
                        consent_id,
                        account_id,
                        error = %e,
                        "Could not delete the previous Plaid sync state; it expires with its TTL",
                    );
                }
            }
            count(&metrics, released);

            Ok(ChangeBatch {
                changes,
                state: BatchLoadingState::Finished(drain.outgoing),
            })
        }
    }
}

/// Authenticate the request's cursor, load the state stored under it, and
/// issue the outgoing cursor.
async fn start_drain<PS: PlaidSyncStore>(
    sync_store: &PS,
    cursor_keys: &CursorKeys,
    consent_id: &str,
    account_id: &str,
    info: &mut FilterBatchInfo,
    end: DateTime<Utc>,
    worldwide_day: u64,
) -> Result<Drain, DomainError> {
    let incoming = info.incoming_cursor.take();
    let (base, lower, sequence) = match &incoming {
        None => (
            None,
            info.start_date
                .take()
                .map_or(Lower::Unbounded, Lower::Start),
            1,
        ),
        Some(encoded) => {
            let cursor = IncomingCursor::decode(encoded, cursor_keys)?;
            if !cursor.validate_scope(consent_id, account_id) {
                return Err(DomainError::InvalidCursor {
                    message: "Cursor scope does not match request (consent_id/account_id)".into(),
                });
            }
            cursor.ensure_before(consent_id, worldwide_day)?;
            let stored = match cursor {
                IncomingCursor::Current(_) => {
                    let stored = sync_store.load(consent_id, account_id, encoded).await?;
                    if stored.is_none() {
                        warn!(
                            consent_id,
                            account_id,
                            "No Plaid sync state under the cursor; draining the account's stream from its start",
                        );
                    }
                    stored
                }
                IncomingCursor::Legacy(_) => None,
            };
            let lower = match stored {
                Some(_) => Lower::Unbounded,
                None => cursor.fresh_lower()?,
            };
            (stored, lower, cursor.next_sequence())
        }
    };
    let day = cursor_day(worldwide_day)?;
    let outgoing = PlaidCursor::new_from_consent(consent_id, account_id, None, end, sequence, day)
        .encode(cursor_keys)?;
    let (base_cursor, base_held, stale) = match base {
        Some(state) => (Some(state.plaid_cursor), state.held, state.predecessor),
        None => (None, BTreeMap::new(), None),
    };
    Ok(Drain {
        page_cursor: base_cursor.clone(),
        held: base_held.clone(),
        base_cursor,
        base_held,
        window: Window { end, lower },
        outgoing,
        incoming,
        stale,
        restarts: 0,
    })
}

/// Fold this account's changes of one page into `held`.
fn fold_page(
    held: &mut BTreeMap<String, Held>,
    page: &TransactionsSyncResponse,
    account_id: &str,
    bank_identifier: &str,
) -> Result<(), DomainError> {
    let mapped = |tx: &PlaidTransaction| {
        plaid_transaction_to_domain(tx, bank_identifier).map(StoredTransaction::from)
    };
    for tx in page.added.iter().filter(|tx| tx.account_id == account_id) {
        apply(held, Event::Added(mapped(tx)?));
    }
    for tx in page
        .modified
        .iter()
        .filter(|tx| tx.account_id == account_id)
    {
        apply(held, Event::Modified(mapped(tx)?));
    }
    for removed in &page.removed {
        apply(held, Event::Removed(removed.transaction_id.clone()));
    }
    Ok(())
}

fn sync_error(consent_id: &str, e: PlaidError) -> DomainError {
    if e.is_item_login_required() {
        DomainError::ReauthorizationRequired {
            consent_id: consent_id.to_string(),
        }
    } else {
        plaid_to_domain(e)
    }
}

fn count(metrics: &Metrics, released: Released) {
    for (outcome, n) in [
        ("released", released.released),
        ("removed", released.removed),
        ("held", released.held),
        ("pre_start", released.pre_start),
        ("already_delivered", released.already_delivered),
    ] {
        if n == 0 {
            continue;
        }
        metrics
            .plaid_sync_changes_total
            .get_or_create(&OutcomeLabel {
                outcome: outcome.to_string(),
            })
            .inc_by(n);
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;
    use serde_json::{json, Value};
    use wiremock::matchers::{body_partial_json, method, path};
    use wiremock::{Match, Mock, MockServer, Request, ResponseTemplate};

    use bdp_kv_store::{KvStore, NamespaceConfig};
    use bdp_kv_store_inmemory::{InMemoryBackend, InMemoryNamespace};
    use bdp_sync_adapter::cursor::PlaidCursor;

    use super::*;
    use crate::cursor::{test_keys, PlaidCursorState};
    use crate::sync_store::{PlaidSyncStore, PlaidSyncStoreKv};

    const DAY: u64 = 20_260_910;
    const NEXT_DAY: u64 = 20_260_911;

    type Store = PlaidSyncStoreKv<InMemoryNamespace>;

    struct Harness {
        server: MockServer,
        backend: InMemoryBackend,
        store: Arc<Store>,
        metrics: Arc<Metrics>,
        filter: PlaidDateRangeFilter<Store>,
    }

    async fn harness() -> Harness {
        let server = MockServer::start().await;
        let backend = InMemoryBackend::open(&[NamespaceConfig::new("plaid_sync")]);
        let store = Arc::new(PlaidSyncStoreKv::new(backend.namespace("plaid_sync")));
        let metrics = Arc::new(Metrics::new());
        let filter = PlaidDateRangeFilter::new(
            Arc::new(PlaidClient::new_without_auth(&server.uri())),
            Arc::clone(&store),
            test_keys(),
            Arc::clone(&metrics),
        );
        Harness {
            server,
            backend,
            store,
            metrics,
            filter,
        }
    }

    fn at(rfc3339: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(rfc3339).unwrap().to_utc()
    }

    /// The end of local day `DAY` in UTC.
    fn end() -> DateTime<Utc> {
        at("2026-09-11T00:00:00Z")
    }

    fn next_end() -> DateTime<Utc> {
        at("2026-09-12T00:00:00Z")
    }

    struct SyncRequest {
        after: After,
        end: DateTime<Utc>,
        day: u64,
        bank: &'static str,
    }

    fn first_sync() -> SyncRequest {
        SyncRequest {
            after: After::StartDate(end() - chrono::Duration::hours(24)),
            end: end(),
            day: DAY,
            bank: "bic:AAAABBCC",
        }
    }

    fn from_cursor(cursor: &str) -> SyncRequest {
        SyncRequest {
            after: After::Cursor(cursor.to_string()),
            end: next_end(),
            day: NEXT_DAY,
            bank: "bic:AAAABBCC",
        }
    }

    fn options(
        batch_info: FilterBatchInfo,
        request: &SyncRequest,
    ) -> LoadingOptions<FilterBatchInfo> {
        LoadingOptions {
            batch_info,
            end_timestamp: request.end,
            worldwide_day: request.day,
            settlement_currency: bdp_integration::types::Currency::UsDollar,
            processing_version: bdp_integration::processing_version::ProcessingVersion::current(),
            bank_identifier: BankIdentifier::parse(request.bank),
        }
    }

    /// Drive one sync to its end the way the commitment stage does.
    async fn sync(
        h: &Harness,
        request: SyncRequest,
    ) -> Result<(Vec<TransactionChange>, Cursor), DomainError> {
        sync_as(h, "consent-1", request).await
    }

    async fn sync_as(
        h: &Harness,
        consent_id: &str,
        request: SyncRequest,
    ) -> Result<(Vec<TransactionChange>, Cursor), DomainError> {
        let mut info = FilterBatchInfo::try_from_after(request.after.clone())?;
        let mut changes = Vec::new();
        loop {
            let batch = h
                .filter
                .load_changes(consent_id, "acct-1", "token", options(info, &request))
                .await?;
            changes.extend(batch.changes);
            match batch.state {
                BatchLoadingState::HasMore(next) => info = next,
                BatchLoadingState::Finished(cursor) => return Ok((changes, cursor)),
            }
        }
    }

    fn ids(changes: &[TransactionChange]) -> Vec<String> {
        changes
            .iter()
            .map(|c| match c {
                TransactionChange::Added(t) => format!("added {}", t.id),
                TransactionChange::Modified(t) => format!("modified {}", t.id),
                TransactionChange::Removed { id, .. } => format!("removed {id}"),
            })
            .collect()
    }

    /// A Plaid transaction of `account`, dated `date` (midnight UTC) unless
    /// `datetime` names the instant.
    fn plaid_tx(id: &str, account: &str, date: &str, datetime: Option<&str>) -> Value {
        json!({
            "account_id": account,
            "account_owner": null,
            "amount": 12.34,
            "authorized_date": null,
            "authorized_datetime": null,
            "date": date,
            "datetime": datetime,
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

    fn tx(id: &str, date: &str) -> Value {
        plaid_tx(id, "acct-1", date, None)
    }

    fn page(added: Vec<Value>, next: &str, has_more: bool) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(json!({
            "accounts": [],
            "added": added,
            "modified": [],
            "removed": [],
            "next_cursor": next,
            "has_more": has_more,
            "request_id": "req-sync",
            "transactions_update_status": "HISTORICAL_UPDATE_COMPLETE"
        }))
    }

    fn plaid_error(error_code: &str) -> ResponseTemplate {
        ResponseTemplate::new(400).set_body_json(json!({
            "error_type": "TRANSACTIONS_ERROR",
            "error_code": error_code,
            "error_message": "test",
            "display_message": "",
            "request_id": "req-err"
        }))
    }

    /// A request without a Plaid cursor: the start of the account's stream.
    struct NoCursor;

    impl Match for NoCursor {
        fn matches(&self, request: &Request) -> bool {
            request
                .body_json::<Value>()
                .is_ok_and(|body| body.get("cursor").is_none_or(Value::is_null))
        }
    }

    /// Answer `/transactions/sync` from `cursor` (or from the start) with
    /// `response`, for this account's stream.
    fn plaid(cursor: Option<&str>, response: ResponseTemplate) -> Mock {
        let mock = Mock::given(method("POST"))
            .and(path("/transactions/sync"))
            .and(body_partial_json(json!({
                "count": 500,
                "options": { "account_id": "acct-1" }
            })));
        let mock = match cursor {
            Some(cursor) => mock.and(body_partial_json(json!({ "cursor": cursor }))),
            None => mock.and(NoCursor),
        };
        mock.respond_with(response)
    }

    async fn state_under(h: &Harness, cursor: &str) -> Option<AccountSyncState> {
        h.store.load("consent-1", "acct-1", cursor).await.unwrap()
    }

    fn outcome(h: &Harness, outcome: &str) -> u64 {
        h.metrics
            .plaid_sync_changes_total
            .get_or_create(&OutcomeLabel {
                outcome: outcome.to_string(),
            })
            .get()
    }

    // -- The drain ------------------------------------------------------

    #[tokio::test]
    async fn a_first_sync_drains_every_page_before_emitting() {
        let h = harness().await;
        plaid(None, page(vec![tx("a", "2026-09-10")], "p1", true))
            .expect(1)
            .mount(&h.server)
            .await;
        plaid(Some("p1"), page(vec![tx("b", "2026-09-10")], "p2", false))
            .expect(1)
            .mount(&h.server)
            .await;
        let request = first_sync();
        let info = FilterBatchInfo::try_from_after(request.after.clone()).unwrap();

        let first = h
            .filter
            .load_changes("consent-1", "acct-1", "token", options(info, &request))
            .await
            .unwrap();
        assert!(first.changes.is_empty(), "nothing is emitted mid-drain");
        let BatchLoadingState::HasMore(info) = first.state else {
            panic!("expected a second page");
        };
        let last = h
            .filter
            .load_changes("consent-1", "acct-1", "token", options(info, &request))
            .await
            .unwrap();

        assert_eq!(ids(&last.changes), ["added a", "added b"]);
        let BatchLoadingState::Finished(cursor) = last.state else {
            panic!("expected the last page");
        };
        let state = state_under(&h, &cursor).await.expect("state stored");
        assert_eq!(state.plaid_cursor, "p2");
        assert_eq!(state.consumed_till, end());
        assert_eq!(state.predecessor, None);
        assert!(state.held.is_empty());
        assert_eq!(h.metrics.plaid_sync_pages_total.get(), 2);
        let issued = PlaidCursor::decode(&cursor, &test_keys()).unwrap();
        assert_eq!(
            (issued.sequence, issued.worldwide_day, issued.end_timestamp),
            (1, 20_260_910, end())
        );
    }

    #[tokio::test]
    async fn a_post_end_change_is_held_and_released_by_the_next_day() {
        let h = harness().await;
        plaid(
            None,
            page(
                vec![tx("a", "2026-09-10"), tx("d", "2026-09-12")],
                "p1",
                false,
            ),
        )
        .mount(&h.server)
        .await;
        plaid(Some("p1"), page(vec![], "p2", false))
            .mount(&h.server)
            .await;

        let (changes, cursor_1) = sync(&h, first_sync()).await.unwrap();
        assert_eq!(ids(&changes), ["added a"]);
        assert!(state_under(&h, &cursor_1)
            .await
            .unwrap()
            .held
            .contains_key("d"));
        assert_eq!(outcome(&h, "held"), 1);

        let (changes, cursor_2) = sync(&h, from_cursor(&cursor_1)).await.unwrap();
        assert_eq!(ids(&changes), ["added d"]);
        let state_2 = state_under(&h, &cursor_2).await.unwrap();
        assert!(state_2.held.is_empty());
        assert_eq!(state_2.plaid_cursor, "p2");
        assert_eq!(state_2.predecessor.as_deref(), Some(cursor_1.as_str()));
    }

    #[tokio::test]
    async fn a_retry_from_the_same_cursor_issues_the_same_cursor_and_changes() {
        let h = harness().await;
        plaid(
            None,
            page(
                vec![tx("a", "2026-09-10"), tx("d", "2026-09-12")],
                "p1",
                false,
            ),
        )
        .mount(&h.server)
        .await;
        plaid(Some("p1"), page(vec![], "p2", false))
            .mount(&h.server)
            .await;
        let (_, cursor_1) = sync(&h, first_sync()).await.unwrap();

        let (first, cursor_2) = sync(&h, from_cursor(&cursor_1)).await.unwrap();
        let (retry, cursor_2_again) = sync(&h, from_cursor(&cursor_1)).await.unwrap();

        assert_eq!(cursor_2, cursor_2_again);
        assert_eq!(ids(&first), ids(&retry));
        assert!(state_under(&h, &cursor_2).await.is_some());
    }

    #[tokio::test]
    async fn a_retry_with_another_end_offset_still_reads_the_incoming_state() {
        let h = harness().await;
        plaid(
            None,
            page(
                vec![tx("a", "2026-09-10"), tx("d", "2026-09-12")],
                "p1",
                false,
            ),
        )
        .mount(&h.server)
        .await;
        plaid(Some("p1"), page(vec![], "p2", false))
            .mount(&h.server)
            .await;
        let (_, cursor_1) = sync(&h, first_sync()).await.unwrap();
        let (_, cursor_2) = sync(&h, from_cursor(&cursor_1)).await.unwrap();

        let mut later = from_cursor(&cursor_1);
        later.end = next_end() + chrono::Duration::hours(2);
        let (changes, cursor_2_later) = sync(&h, later).await.unwrap();

        assert_ne!(cursor_2, cursor_2_later);
        assert_eq!(ids(&changes), ["added d"]);
    }

    #[tokio::test]
    async fn a_sync_deletes_its_predecessors_state() {
        let h = harness().await;
        plaid(None, page(vec![], "p1", false))
            .mount(&h.server)
            .await;
        plaid(Some("p1"), page(vec![], "p2", false))
            .mount(&h.server)
            .await;
        plaid(Some("p2"), page(vec![], "p3", false))
            .mount(&h.server)
            .await;
        let (_, cursor_1) = sync(&h, first_sync()).await.unwrap();
        let (_, cursor_2) = sync(&h, from_cursor(&cursor_1)).await.unwrap();

        let third = || {
            let mut third = from_cursor(&cursor_2);
            third.end = next_end() + chrono::Duration::hours(24);
            third.day = 20_260_912;
            third
        };
        let (_, cursor_3) = sync(&h, third()).await.unwrap();

        assert!(state_under(&h, &cursor_1).await.is_none());
        assert!(state_under(&h, &cursor_2).await.is_some());
        assert!(state_under(&h, &cursor_3).await.is_some());
        let (_, retried) = sync(&h, third()).await.unwrap();
        assert_eq!(
            retried, cursor_3,
            "a retry from cursor 2 still finds its state"
        );
    }

    #[tokio::test]
    async fn a_mutation_during_pagination_restarts_from_the_base() {
        let h = harness().await;
        plaid(None, page(vec![tx("x", "2026-09-10")], "p1", true))
            .expect(2)
            .mount(&h.server)
            .await;
        plaid(
            Some("p1"),
            plaid_error("TRANSACTIONS_SYNC_MUTATION_DURING_PAGINATION"),
        )
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&h.server)
        .await;
        plaid(Some("p1"), page(vec![], "p2", false))
            .mount(&h.server)
            .await;

        let (changes, cursor) = sync(&h, first_sync()).await.unwrap();

        assert_eq!(ids(&changes), ["added x"]);
        assert_eq!(h.metrics.plaid_sync_mutation_restarts_total.get(), 1);
        assert_eq!(state_under(&h, &cursor).await.unwrap().plaid_cursor, "p2");
    }

    #[tokio::test]
    async fn a_restart_discards_what_the_aborted_drain_folded_in() {
        let h = harness().await;
        plaid(None, page(vec![tx("x", "2026-09-13")], "p1", false))
            .mount(&h.server)
            .await;
        let (_, cursor_1) = sync(&h, first_sync()).await.unwrap();
        plaid(
            Some("p1"),
            ResponseTemplate::new(200).set_body_json(json!({
                "accounts": [],
                "added": [],
                "modified": [],
                "removed": [{ "transaction_id": "x", "account_id": "acct-1" }],
                "next_cursor": "p1b",
                "has_more": true,
                "request_id": "req-sync",
                "transactions_update_status": "HISTORICAL_UPDATE_COMPLETE"
            })),
        )
        .expect(2)
        .mount(&h.server)
        .await;
        plaid(
            Some("p1b"),
            plaid_error("TRANSACTIONS_SYNC_MUTATION_DURING_PAGINATION"),
        )
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&h.server)
        .await;
        plaid(Some("p1b"), page(vec![], "p2", false))
            .mount(&h.server)
            .await;

        let (changes, cursor_2) = sync(&h, from_cursor(&cursor_1)).await.unwrap();

        assert!(changes.is_empty(), "{:?}", ids(&changes));
        assert!(state_under(&h, &cursor_2).await.unwrap().held.is_empty());
    }

    #[tokio::test]
    async fn more_than_three_restarts_are_temporarily_unavailable() {
        let h = harness().await;
        plaid(None, page(vec![tx("x", "2026-09-10")], "p1", true))
            .expect(4)
            .mount(&h.server)
            .await;
        plaid(
            Some("p1"),
            plaid_error("TRANSACTIONS_SYNC_MUTATION_DURING_PAGINATION"),
        )
        .expect(4)
        .mount(&h.server)
        .await;

        let err = sync(&h, first_sync()).await.unwrap_err();

        assert!(
            matches!(err, DomainError::TemporarilyUnavailable { .. }),
            "{err:?}"
        );
        assert!(h
            .backend
            .namespace("plaid_sync")
            .list_all()
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn a_failed_drain_stores_nothing() {
        let h = harness().await;
        plaid(None, page(vec![tx("x", "2026-09-10")], "p1", true))
            .mount(&h.server)
            .await;
        plaid(Some("p1"), plaid_error("INVALID_REQUEST"))
            .mount(&h.server)
            .await;

        assert!(sync(&h, first_sync()).await.is_err());
        assert!(h
            .backend
            .namespace("plaid_sync")
            .list_all()
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn another_accounts_changes_are_skipped() {
        let h = harness().await;
        plaid(
            None,
            page(
                vec![
                    tx("mine", "2026-09-10"),
                    plaid_tx("theirs", "acct-2", "2026-09-10", None),
                ],
                "p1",
                false,
            ),
        )
        .mount(&h.server)
        .await;

        let (changes, _) = sync(&h, first_sync()).await.unwrap();

        assert_eq!(ids(&changes), ["added mine"]);
    }

    #[tokio::test]
    async fn a_first_sync_drops_what_settled_before_its_start() {
        let h = harness().await;
        plaid(
            None,
            page(
                vec![tx("old", "2026-09-09"), tx("new", "2026-09-10")],
                "p1",
                false,
            ),
        )
        .mount(&h.server)
        .await;

        let (changes, _) = sync(&h, first_sync()).await.unwrap();

        assert_eq!(ids(&changes), ["added new"]);
        assert_eq!(outcome(&h, "pre_start"), 1);
    }

    // -- Cursors without a state -----------------------------------------

    #[tokio::test]
    async fn a_legacy_cursor_is_accepted_once() {
        let h = harness().await;
        plaid(
            None,
            page(
                vec![
                    tx("delivered", "2026-09-07"),
                    tx("skipped-day", "2026-09-08"),
                    tx("today", "2026-09-10"),
                ],
                "p1",
                false,
            ),
        )
        .expect(1)
        .mount(&h.server)
        .await;
        let legacy = PlaidCursorState::new_from_consent(
            "item-wide".into(),
            "consent-1",
            "acct-1",
            20_260_907,
        )
        .encode(&test_keys())
        .unwrap();
        let request = SyncRequest {
            after: After::Cursor(legacy),
            end: end(),
            day: DAY,
            bank: "bic:AAAABBCC",
        };

        let (changes, cursor) = sync(&h, request).await.unwrap();

        assert_eq!(ids(&changes), ["added skipped-day", "added today"]);
        assert_eq!(outcome(&h, "already_delivered"), 1);
        assert_eq!(
            PlaidCursor::decode(&cursor, &test_keys()).unwrap().sequence,
            1
        );
    }

    #[tokio::test]
    async fn a_legacy_start_bound_cursor_delivers_from_its_start() {
        let h = harness().await;
        plaid(
            None,
            page(
                vec![
                    tx("before-start", "2026-09-08"),
                    plaid_tx(
                        "first-day",
                        "acct-1",
                        "2026-09-09",
                        Some("2026-09-09T05:00:00Z"),
                    ),
                    tx("today", "2026-09-10"),
                ],
                "p1",
                false,
            ),
        )
        .mount(&h.server)
        .await;
        let legacy = PlaidCursorState::from_start(
            at("2026-09-09T00:00:00Z"),
            "consent-1",
            "acct-1",
            20_260_909,
        )
        .encode(&test_keys())
        .unwrap();
        let request = SyncRequest {
            after: After::Cursor(legacy),
            end: end(),
            day: DAY,
            bank: "bic:AAAABBCC",
        };

        let (changes, _) = sync(&h, request).await.unwrap();

        assert_eq!(ids(&changes), ["added first-day", "added today"]);
        assert_eq!(outcome(&h, "pre_start"), 1);
    }

    #[tokio::test]
    async fn a_missing_state_drains_a_fresh_stream() {
        let h = harness().await;
        plaid(
            None,
            page(
                vec![
                    tx("delivered", "2026-09-10"),
                    plaid_tx(
                        "after-it",
                        "acct-1",
                        "2026-09-11",
                        Some("2026-09-11T08:00:00Z"),
                    ),
                ],
                "p1",
                false,
            ),
        )
        .expect(1)
        .mount(&h.server)
        .await;
        let lost = PlaidCursor::new_from_consent("consent-1", "acct-1", None, end(), 4, 20_260_910)
            .encode(&test_keys())
            .unwrap();

        let (changes, cursor) = sync(&h, from_cursor(&lost)).await.unwrap();

        assert_eq!(ids(&changes), ["added after-it"]);
        assert_eq!(
            PlaidCursor::decode(&cursor, &test_keys()).unwrap().sequence,
            5
        );
    }

    // -- What a released transaction carries ----------------------------

    #[tokio::test]
    async fn a_held_transaction_is_stamped_with_the_release_time_bank_identifier() {
        let h = harness().await;
        plaid(None, page(vec![tx("d", "2026-09-12")], "p1", false))
            .mount(&h.server)
            .await;
        plaid(Some("p1"), page(vec![], "p2", false))
            .mount(&h.server)
            .await;
        let (_, cursor_1) = sync(&h, first_sync()).await.unwrap();
        let mut release = from_cursor(&cursor_1);
        release.bank = "bic:BBBBCCDD";
        let (released, _) = sync(&h, release).await.unwrap();

        let direct = SyncRequest {
            after: After::StartDate(next_end() - chrono::Duration::hours(24)),
            end: next_end() + chrono::Duration::hours(1),
            day: NEXT_DAY,
            bank: "bic:BBBBCCDD",
        };
        let (delivered, _) = sync_as(&h, "consent-2", direct).await.unwrap();

        let [TransactionChange::Added(released)] = released.as_slice() else {
            panic!("{:?}", ids(&released));
        };
        let [TransactionChange::Added(delivered)] = delivered.as_slice() else {
            panic!("{:?}", ids(&delivered));
        };
        assert_eq!(released.bank_identifier, delivered.bank_identifier);
        assert_eq!(released.content_hash, delivered.content_hash);
    }

    // -- Refusals ----------------------------------------------------------

    /// RFC-0019 B3, in either cursor format; nothing listens at the Plaid
    /// address, so a refusal comes before any call.
    #[tokio::test]
    async fn a_cursor_is_checked_before_anything_is_fetched() {
        let backend = InMemoryBackend::open(&[NamespaceConfig::new("plaid_sync")]);
        let filter = PlaidDateRangeFilter::new(
            Arc::new(PlaidClient::new_without_auth("http://127.0.0.1:9")),
            Arc::new(PlaidSyncStoreKv::new(backend.namespace("plaid_sync"))),
            test_keys(),
            Arc::new(Metrics::new()),
        );
        let v2 = |account: &str, day: u32| {
            PlaidCursor::new_from_consent("consent-1", account, None, end(), 1, day)
                .encode(&test_keys())
                .unwrap()
        };
        let legacy = |account: &str, day: u32| {
            PlaidCursorState::new_from_consent("c".into(), "consent-1", account, day)
                .encode(&test_keys())
                .unwrap()
        };
        let request = |cursor: String, day: u64| SyncRequest {
            after: After::Cursor(cursor),
            end: end(),
            day,
            bank: "bic:AAAABBCC",
        };
        for issued in [v2("acct-1", 20_260_910), legacy("acct-1", 20_260_910)] {
            for day in [20_260_910, 20_260_909] {
                let r = request(issued.clone(), day);
                let info = FilterBatchInfo::try_from_after(r.after.clone()).unwrap();
                let err = filter
                    .load_changes("consent-1", "acct-1", "token", options(info, &r))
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
        }
        for cursor in [
            v2("acct-2", 20_260_909),
            legacy("acct-2", 20_260_909),
            "!!!not-valid-base58!!!".to_string(),
        ] {
            let r = request(cursor, DAY);
            let info = FilterBatchInfo::try_from_after(r.after.clone()).unwrap();
            let err = filter
                .load_changes("consent-1", "acct-1", "token", options(info, &r))
                .await
                .expect_err("refused");
            assert!(matches!(err, DomainError::InvalidCursor { .. }), "{err}");
        }
    }

    #[tokio::test]
    async fn a_not_ready_stream_is_temporarily_unavailable() {
        for (update_status, next_cursor) in [
            ("NOT_READY", ""),
            ("NOT_READY", "cursor-x"),
            ("INITIAL_UPDATE_COMPLETE", ""),
        ] {
            let h = harness().await;
            plaid(
                None,
                ResponseTemplate::new(200).set_body_json(json!({
                    "accounts": [],
                    "added": [],
                    "modified": [],
                    "removed": [],
                    "next_cursor": next_cursor,
                    "has_more": false,
                    "request_id": "req-sync-1",
                    "transactions_update_status": update_status
                })),
            )
            .expect(1)
            .mount(&h.server)
            .await;

            let result = sync(&h, first_sync()).await;

            assert!(
                matches!(result, Err(DomainError::TemporarilyUnavailable { .. })),
                "{update_status} with cursor {next_cursor:?}: {result:?}",
            );
            assert!(h
                .backend
                .namespace("plaid_sync")
                .list_all()
                .await
                .unwrap()
                .is_empty());
        }
    }

    #[tokio::test]
    async fn a_login_required_item_needs_reauthorization() {
        let h = harness().await;
        plaid(None, plaid_error("ITEM_LOGIN_REQUIRED"))
            .mount(&h.server)
            .await;

        let err = sync(&h, first_sync()).await.unwrap_err();

        assert!(
            matches!(&err, DomainError::ReauthorizationRequired { consent_id } if consent_id == "consent-1"),
            "{err:?}"
        );
    }

    #[test]
    fn a_batch_state_carries_the_cursor_unread_to_the_first_page() {
        let info = FilterBatchInfo::try_from_after(After::Cursor("opaque".into())).unwrap();
        assert_eq!(info.incoming_cursor.as_deref(), Some("opaque"));
        assert!(info.start_date.is_none());

        let start = end() - chrono::Duration::hours(24);
        let info = FilterBatchInfo::try_from_after(After::StartDate(start)).unwrap();
        assert!(info.incoming_cursor.is_none());
        assert_eq!(info.start_date, Some(start));
    }
}
