pub mod client;
pub mod config;
pub mod consent_callback_handler;
pub mod integration;

use bdp_sync_adapter::cursor::YapilyCursor as CursorState;

pub use client::YapilyClient;
pub use consent_callback_handler::{callback_router, YapilyCallbackHandler};
pub use integration::{
    ConsentCallbackParams, YapilyIntegration, YapilyProviderData, YapilyRawPage,
};

use bdp_core::integration::{
    error::DomainError,
    transaction::{After, Transaction, TransactionStatus},
    types::Money,
    BatchInfo, Direction, RawRecord,
};
use chrono::{DateTime, Utc};

pub(crate) const PAGE_LIMIT: i32 = 100;

/// Represents information about a batch operation in the Yapily API.
///
/// Tracks the current cursor position, start date, oldest mutable
/// transaction date, and pagination offset across batch loads.
#[derive(Debug, Clone)]
pub struct YapilyBatchInfo {
    pub(crate) current_cursor: After,
    pub(crate) start_date: Option<DateTime<Utc>>,
    pub(crate) oldest_mutable_transaction_date: Option<DateTime<Utc>>,
    pub(crate) offset: u32,
    /// Sequence number from the incoming cursor (0 for initial sync).
    /// Incremented by 1 when producing the outgoing cursor.
    pub(crate) previous_sequence: u32,
}

impl BatchInfo for YapilyBatchInfo {
    fn try_from_after(after: After) -> Result<Self, DomainError> {
        let (oldest_mutable_transaction, previous_sequence) = match after {
            After::Cursor(ref cursor) => {
                // Read, not yet authenticated: the integration decodes the
                // same cursor under the enclave-held key, and checks its day,
                // before anything is fetched.
                let cursor = CursorState::peek(cursor).map_err(|e| DomainError::InvalidCursor {
                    message: format!("{}", e),
                })?;

                let start = match cursor.oldest_mutable_tx {
                    None => cursor.end_timestamp,
                    Some(tx) => tx,
                };
                (start, cursor.sequence)
            }
            After::StartDate(start_date) => (start_date, 0),
        };

        Ok(Self {
            current_cursor: after,
            start_date: Some(oldest_mutable_transaction),
            oldest_mutable_transaction_date: None,
            offset: 0,
            previous_sequence,
        })
    }
}

/// Converts a client transaction to the domain transaction model.
///
/// Maps:
/// - `booking_date_time` → `settlement_date`
/// - `date` → `initiation_date`
/// - `status` (Booked/Pending) → domain `TransactionStatus`
/// - `amount` → split into `amount_base` and `amount_atto`
pub(crate) fn api_to_domain(
    tx: &client::Transaction,
    bank_identifier: &str,
) -> anyhow::Result<Transaction> {
    let status = match tx.status {
        client::TransactionStatus::Booked => TransactionStatus::TransactionStatusPosted,
        client::TransactionStatus::Pending => TransactionStatus::TransactionStatusPending,
    };

    let amount: Money = (tx.amount.abs(), tx.currency.clone()).try_into()?;

    Ok(Transaction::new(
        tx.id.clone(),
        bank_identifier.to_string(),
        amount,
        tx.date,
        tx.booking_date_time,
        tx.description.clone(),
        status,
        tx.spending_reference.is_some(),
        tx.is_mutable,
    ))
}

/// Converts a client transaction to a raw record (RFC-0021): the domain
/// transaction [`api_to_domain`] makes, and the direction the client derived
/// from the sign of the reported amount before the amount lost it. A zero
/// amount has no direction.
pub(crate) fn api_to_raw(
    tx: &client::Transaction,
    bank_identifier: &str,
) -> anyhow::Result<RawRecord> {
    let transaction = api_to_domain(tx, bank_identifier)?;
    let direction = if transaction.amount.base == 0 && transaction.amount.atto == 0 {
        Direction::Unspecified
    } else {
        match tx.direction {
            client::TransactionDirection::Debit => Direction::Outflow,
            client::TransactionDirection::Credit => Direction::Inflow,
        }
    };
    Ok(RawRecord {
        transaction,
        direction,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Arc;

    use crate::client::TransactionDirection;
    use bdp_core::integration::{
        bank_identifier::BankIdentifierScheme, processing_version::ProcessingVersion,
        transaction::After, types::Currency, BatchLoadingState, LoadingOptions,
        TransactionIntegration,
    };
    use bdp_metrics::Metrics;
    use bdp_sync_adapter::cursor::{CursorKeys, YapilyCursor as CursorState};
    use chrono::{DateTime, TimeZone, Utc};
    use serde_json::json;
    use wiremock::matchers::{header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// The cursor key every test integration issues and reads cursors under.
    fn test_keys() -> CursorKeys {
        CursorKeys::installed([0x5C; 32])
    }

    /// The day a cursor of a sync ending at `end` carries: the UTC day that
    /// ends there.
    fn day_ending(end: DateTime<Utc>) -> u32 {
        u32::try_from(bdp_core::integration::worldwide_day::utc_day_ending_at(end))
            .expect("a YYYYMMDD day")
    }

    /// Helper to build a YapilyIntegration pointed at the mock server.
    ///
    /// Auth is now resolved at the service level, so the integration
    /// does not hold a store. The `consent_id` is used as the consent
    /// token in test calls to `load_batch`.
    fn mock_integration(server: &MockServer) -> integration::YapilyIntegration {
        let client = Arc::new(YapilyClient::new_without_auth(&server.uri()));
        let callback_url = format!("{}/callback", server.uri());
        let metrics = Arc::new(Metrics::new());
        integration::YapilyIntegration::new(
            client,
            callback_url,
            config::MutabilityConfig::default(),
            std::collections::HashSet::new(),
            metrics,
            BankIdentifierScheme::Dbc,
            false,
            test_keys(),
        )
    }

    /// Build a JSON transaction for the mock API response.
    fn make_api_transaction(
        id: &str,
        amount: f64,
        status: &str,
        date: Option<&str>,
        booking_date_time: Option<&str>,
    ) -> serde_json::Value {
        make_api_transaction_with_mutability(id, amount, status, date, booking_date_time, None)
    }

    /// Build a JSON transaction with explicit `transactionMutability`.
    fn make_api_transaction_with_mutability(
        id: &str,
        amount: f64,
        status: &str,
        date: Option<&str>,
        booking_date_time: Option<&str>,
        transaction_mutability: Option<&str>,
    ) -> serde_json::Value {
        let mut tx = json!({
            "id": id,
            "amount": amount,
            "currency": "GBP",
            "status": status,
            "description": format!("Transaction {}", id),
        });
        if let Some(d) = date {
            tx["date"] = json!(d);
        }
        if let Some(bdt) = booking_date_time {
            tx["bookingDateTime"] = json!(bdt);
        }
        if let Some(m) = transaction_mutability {
            tx["transactionMutability"] = json!(m);
        }
        tx
    }

    /// Build a Yapily API list response JSON.
    ///
    /// `offset` is echoed back as `meta.pagination.self.offset` — required
    /// by `has_more_pages`, which decides whether to paginate via
    /// `totalCount > returned + self.offset`.
    ///
    /// When `has_next` is true, `total_count` defaults to a value large
    /// enough to signal "more pages remain"; when false, it defaults to
    /// the offset plus the number of returned rows so the check resolves
    /// to "no more pages".
    fn make_api_response(
        transactions: Vec<serde_json::Value>,
        offset: i32,
        has_next: bool,
        total_count: Option<i64>,
    ) -> serde_json::Value {
        let total = if has_next {
            total_count.unwrap_or(1000)
        } else {
            total_count.unwrap_or(i64::from(offset) + transactions.len() as i64)
        };

        json!({
            "meta": {
                "count": transactions.len(),
                "pagination": {
                    "totalCount": total,
                    "self": {
                        "offset": offset,
                        "limit": 100,
                    },
                },
            },
            "data": transactions,
            "links": {},
            "forwardedData": [],
            "raw": [],
        })
    }

    /// Set up a mock for `GET /accounts/{account_id}/transactions`.
    async fn mock_transactions(
        server: &MockServer,
        account_id: &str,
        consent_id: &str,
        offset: i32,
        response_body: serde_json::Value,
    ) {
        Mock::given(method("GET"))
            .and(path(format!("/accounts/{}/transactions", account_id)))
            .and(header("consent", consent_id))
            .and(query_param("offset", offset.to_string()))
            .respond_with(ResponseTemplate::new(200).set_body_json(response_body))
            .expect(1)
            .mount(server)
            .await;
    }

    /// Like `mock_transactions` but also matches on the `from` query parameter.
    async fn mock_transactions_with_from(
        server: &MockServer,
        account_id: &str,
        consent_id: &str,
        offset: i32,
        from: &str,
        response_body: serde_json::Value,
    ) {
        Mock::given(method("GET"))
            .and(path(format!("/accounts/{}/transactions", account_id)))
            .and(header("consent", consent_id))
            .and(query_param("offset", offset.to_string()))
            .and(query_param("from", from))
            .respond_with(ResponseTemplate::new(200).set_body_json(response_body))
            .expect(1)
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn test_yapily_batch_info_from_start_date() {
        let start_date = Utc.with_ymd_and_hms(2024, 1, 1, 0, 0, 0).single().unwrap();
        let after = After::StartDate(start_date);

        let batch_info = YapilyBatchInfo::try_from_after(after).unwrap();

        assert_eq!(batch_info.start_date, Some(start_date));
        assert_eq!(batch_info.offset, 0);
        assert_eq!(batch_info.oldest_mutable_transaction_date, None);
    }

    #[tokio::test]
    async fn test_yapily_batch_info_from_cursor() {
        let consent_id = "consent-123";
        let account_id = "account-456";
        let end_timestamp = Utc
            .with_ymd_and_hms(2024, 1, 31, 23, 59, 59)
            .single()
            .unwrap();
        let pending_tx_date = Utc
            .with_ymd_and_hms(2024, 1, 15, 12, 0, 0)
            .single()
            .unwrap();

        let cursor_state = CursorState::new_from_consent(
            consent_id,
            account_id,
            Some(pending_tx_date),
            end_timestamp,
            1,
            day_ending(end_timestamp),
        );
        let cursor = cursor_state.encode(&test_keys()).unwrap();

        let after = After::Cursor(cursor);
        let batch_info = YapilyBatchInfo::try_from_after(after).unwrap();

        assert_eq!(batch_info.start_date, Some(pending_tx_date));
    }

    #[tokio::test]
    async fn test_yapily_batch_info_from_cursor_no_pending() {
        let consent_id = "consent-123";
        let account_id = "account-456";
        let end_timestamp = Utc
            .with_ymd_and_hms(2024, 1, 31, 23, 59, 59)
            .single()
            .unwrap();

        let cursor_state = CursorState::new_from_consent(
            consent_id,
            account_id,
            None,
            end_timestamp,
            1,
            day_ending(end_timestamp),
        );
        let cursor = cursor_state.encode(&test_keys()).unwrap();

        let after = After::Cursor(cursor);
        let batch_info = YapilyBatchInfo::try_from_after(after).unwrap();

        assert_eq!(batch_info.start_date, Some(end_timestamp));
    }

    #[tokio::test]
    async fn test_yapily_batch_info_invalid_cursor() {
        let invalid_cursor = "invalid-cursor-string";
        let after = After::Cursor(invalid_cursor.to_string());

        let result = YapilyBatchInfo::try_from_after(after);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_cursor_validation_logic() {
        let consent_id = "consent-123";
        let account_id = "account-456";
        let wrong_account_id = "account-999";
        let end_timestamp = Utc
            .with_ymd_and_hms(2024, 1, 31, 23, 59, 59)
            .single()
            .unwrap();

        let cursor_state = CursorState::new_from_consent(
            consent_id,
            account_id,
            None,
            end_timestamp,
            1,
            day_ending(end_timestamp),
        );

        assert!(cursor_state.validate_scope(consent_id, account_id));
        assert!(!cursor_state.validate_scope(consent_id, wrong_account_id));
        assert!(!cursor_state.validate_scope("wrong-consent", account_id));
    }

    #[tokio::test]
    async fn test_single_page_load() {
        let server = MockServer::start().await;
        let consent_id = "consent-123";
        let account_id = "account-456";

        let response = make_api_response(
            vec![
                make_api_transaction_with_mutability(
                    "tx-1",
                    10.50,
                    "BOOKED",
                    Some("2024-01-15T10:00:00Z"),
                    Some("2024-01-15T12:00:00Z"),
                    Some("Immutable"),
                ),
                make_api_transaction_with_mutability(
                    "tx-2",
                    25.00,
                    "BOOKED",
                    Some("2024-01-16T10:00:00Z"),
                    Some("2024-01-16T12:00:00Z"),
                    Some("Immutable"),
                ),
                make_api_transaction("tx-3", 5.99, "PENDING", Some("2024-01-17T10:00:00Z"), None),
            ],
            0,
            false,
            Some(3),
        );

        mock_transactions(&server, account_id, consent_id, 0, response).await;

        let provider = mock_integration(&server);

        let start_date = Utc.with_ymd_and_hms(2024, 1, 1, 0, 0, 0).single().unwrap();
        let end_timestamp = Utc
            .with_ymd_and_hms(2024, 1, 31, 23, 59, 59)
            .single()
            .unwrap();

        let after = After::StartDate(start_date);
        let batch_info = YapilyBatchInfo::try_from_after(after).unwrap();
        let batch = provider
            .load_batch(
                consent_id,
                account_id,
                consent_id, // consent_token = consent_id in tests
                LoadingOptions {
                    batch_info,
                    end_timestamp,
                    worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(
                        end_timestamp,
                    ),
                    settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                    processing_version: ProcessingVersion::default(),
                    bank_identifier: None,
                    referrer: None,
                },
            )
            .await
            .unwrap();

        assert_eq!(batch.transactions.len(), 3);
        assert_eq!(batch.transactions[0].id, "tx-1");
        assert_eq!(
            batch.transactions[0].status,
            TransactionStatus::TransactionStatusPosted
        );
        assert_eq!(batch.transactions[1].id, "tx-2");
        assert_eq!(batch.transactions[2].id, "tx-3");
        assert_eq!(
            batch.transactions[2].status,
            TransactionStatus::TransactionStatusPending
        );

        // Verify date fields are now properly mapped
        assert!(batch.transactions[0].initiation_date.is_some());
        assert!(batch.transactions[0].settlement_date.is_some());
        assert!(batch.transactions[2].initiation_date.is_some());
        // Pending transaction has no booking date
        assert!(batch.transactions[2].settlement_date.is_none());

        match batch.state {
            BatchLoadingState::Finished(cursor) => {
                let decoded = CursorState::decode(&cursor, &test_keys()).unwrap();
                assert!(decoded.validate_scope(consent_id, account_id));
            }
            BatchLoadingState::HasMore(_) => panic!("Expected Finished, got HasMore"),
        }
    }

    #[tokio::test]
    async fn test_multi_page_pagination() {
        let server = MockServer::start().await;
        let consent_id = "consent-123";
        let account_id = "account-456";

        // Page 1: has more
        let page1 = make_api_response(
            vec![
                make_api_transaction(
                    "tx-1",
                    10.00,
                    "BOOKED",
                    Some("2024-01-15T10:00:00Z"),
                    Some("2024-01-15T12:00:00Z"),
                ),
                make_api_transaction(
                    "tx-2",
                    20.00,
                    "BOOKED",
                    Some("2024-01-16T10:00:00Z"),
                    Some("2024-01-16T12:00:00Z"),
                ),
            ],
            0,
            true,
            Some(3),
        );
        mock_transactions(&server, account_id, consent_id, 0, page1).await;

        // Page 2: final
        let page2 = make_api_response(
            vec![make_api_transaction(
                "tx-3",
                30.00,
                "BOOKED",
                Some("2024-01-17T10:00:00Z"),
                Some("2024-01-17T12:00:00Z"),
            )],
            2,
            false,
            None,
        );
        mock_transactions(&server, account_id, consent_id, 2, page2).await;

        let provider = mock_integration(&server);

        let start_date = Utc.with_ymd_and_hms(2024, 1, 1, 0, 0, 0).single().unwrap();
        let end_timestamp = Utc
            .with_ymd_and_hms(2024, 1, 31, 23, 59, 59)
            .single()
            .unwrap();

        // First page
        let after = After::StartDate(start_date);
        let batch_info = YapilyBatchInfo::try_from_after(after).unwrap();
        let batch = provider
            .load_batch(
                consent_id,
                account_id,
                consent_id,
                LoadingOptions {
                    batch_info,
                    end_timestamp,
                    worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(
                        end_timestamp,
                    ),
                    settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                    processing_version: ProcessingVersion::default(),
                    bank_identifier: None,
                    referrer: None,
                },
            )
            .await
            .unwrap();

        assert_eq!(batch.transactions.len(), 2);
        let next_batch_info = match batch.state {
            BatchLoadingState::HasMore(info) => {
                assert_eq!(info.offset, 2);
                info
            }
            BatchLoadingState::Finished(_) => panic!("Expected HasMore, got Finished"),
        };

        // Second page
        let batch = provider
            .load_batch(
                consent_id,
                account_id,
                consent_id,
                LoadingOptions {
                    batch_info: next_batch_info,
                    end_timestamp,
                    worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(
                        end_timestamp,
                    ),
                    settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                    processing_version: ProcessingVersion::default(),
                    bank_identifier: None,
                    referrer: None,
                },
            )
            .await
            .unwrap();

        assert_eq!(batch.transactions.len(), 1);
        assert_eq!(batch.transactions[0].id, "tx-3");
        match batch.state {
            BatchLoadingState::Finished(cursor) => {
                let decoded = CursorState::decode(&cursor, &test_keys()).unwrap();
                assert!(decoded.validate_scope(consent_id, account_id));
            }
            BatchLoadingState::HasMore(_) => panic!("Expected Finished, got HasMore"),
        }
    }

    /// Verifies the `totalCount`-based has-more heuristic: when
    /// `totalCount` exceeds the returned count plus `self.offset`, the
    /// loader must continue paginating.
    #[tokio::test]
    async fn test_has_more_by_total_count() {
        let server = MockServer::start().await;
        let consent_id = "consent-123";
        let account_id = "account-456";

        // Page 1: totalCount=2 > returned=1 + self.offset=0 → has_more=true
        let page1 = make_api_response(
            vec![make_api_transaction(
                "tx-1",
                10.00,
                "BOOKED",
                Some("2024-01-15T10:00:00Z"),
                Some("2024-01-15T12:00:00Z"),
            )],
            0,
            false,
            Some(2),
        );
        mock_transactions(&server, account_id, consent_id, 0, page1).await;

        // Page 2: totalCount=2 == returned=1 + self.offset=1 → has_more=false
        let page2 = make_api_response(
            vec![make_api_transaction(
                "tx-2",
                20.00,
                "BOOKED",
                Some("2024-01-16T10:00:00Z"),
                Some("2024-01-16T12:00:00Z"),
            )],
            1,
            false,
            Some(2),
        );
        mock_transactions(&server, account_id, consent_id, 1, page2).await;

        let provider = mock_integration(&server);

        let start_date = Utc.with_ymd_and_hms(2024, 1, 1, 0, 0, 0).single().unwrap();
        let end_timestamp = Utc
            .with_ymd_and_hms(2024, 1, 31, 23, 59, 59)
            .single()
            .unwrap();

        let after = After::StartDate(start_date);
        let batch_info = YapilyBatchInfo::try_from_after(after).unwrap();
        let batch = provider
            .load_batch(
                consent_id,
                account_id,
                consent_id,
                LoadingOptions {
                    batch_info,
                    end_timestamp,
                    worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(
                        end_timestamp,
                    ),
                    settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                    processing_version: ProcessingVersion::default(),
                    bank_identifier: None,
                    referrer: None,
                },
            )
            .await
            .unwrap();

        let next_batch_info = match batch.state {
            BatchLoadingState::HasMore(info) => {
                assert_eq!(info.offset, 1);
                info
            }
            BatchLoadingState::Finished(_) => {
                panic!("Expected HasMore (signalled by totalCount > returned), got Finished")
            }
        };

        let batch = provider
            .load_batch(
                consent_id,
                account_id,
                consent_id,
                LoadingOptions {
                    batch_info: next_batch_info,
                    end_timestamp,
                    worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(
                        end_timestamp,
                    ),
                    settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                    processing_version: ProcessingVersion::default(),
                    bank_identifier: None,
                    referrer: None,
                },
            )
            .await
            .unwrap();

        assert!(matches!(batch.state, BatchLoadingState::Finished(_)));
    }

    #[tokio::test]
    async fn test_empty_batch() {
        let server = MockServer::start().await;
        let consent_id = "consent-123";
        let account_id = "account-456";

        let response = make_api_response(vec![], 0, false, Some(0));
        mock_transactions(&server, account_id, consent_id, 0, response).await;

        let provider = mock_integration(&server);

        let start_date = Utc.with_ymd_and_hms(2024, 1, 1, 0, 0, 0).single().unwrap();
        let end_timestamp = Utc
            .with_ymd_and_hms(2024, 1, 31, 23, 59, 59)
            .single()
            .unwrap();

        let after = After::StartDate(start_date);
        let batch_info = YapilyBatchInfo::try_from_after(after).unwrap();
        let batch = provider
            .load_batch(
                consent_id,
                account_id,
                consent_id,
                LoadingOptions {
                    batch_info,
                    end_timestamp,
                    worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(
                        end_timestamp,
                    ),
                    settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                    processing_version: ProcessingVersion::default(),
                    bank_identifier: None,
                    referrer: None,
                },
            )
            .await
            .unwrap();

        assert_eq!(batch.transactions.len(), 0);
        match batch.state {
            BatchLoadingState::Finished(cursor) => {
                let decoded = CursorState::decode(&cursor, &test_keys()).unwrap();
                assert!(decoded.validate_scope(consent_id, account_id));
                assert!(decoded.oldest_mutable_tx.is_none());
            }
            BatchLoadingState::HasMore(_) => panic!("Expected Finished, got HasMore"),
        }
    }

    #[tokio::test]
    async fn test_mutable_transaction_tracking() {
        let server = MockServer::start().await;
        let consent_id = "consent-123";
        let account_id = "account-456";

        // Page 1: mix of mutable and immutable transactions, has more
        //   tx-1: BOOKED + Immutable (Jan 10) → NOT tracked
        //   tx-2: PENDING (Jan 15)            → mutable, tracked
        //   tx-3: BOOKED + no flag (Jan 16)   → mutable (conservative), tracked
        let page1 = make_api_response(
            vec![
                make_api_transaction_with_mutability(
                    "tx-1",
                    10.00,
                    "BOOKED",
                    Some("2024-01-10T10:00:00Z"),
                    Some("2024-01-10T12:00:00Z"),
                    Some("Immutable"),
                ),
                make_api_transaction("tx-2", 20.00, "PENDING", Some("2024-01-15T10:00:00Z"), None),
                make_api_transaction(
                    "tx-3",
                    30.00,
                    "BOOKED",
                    Some("2024-01-16T10:00:00Z"),
                    Some("2024-01-16T12:00:00Z"),
                ),
            ],
            0,
            true,
            Some(5),
        );
        mock_transactions(&server, account_id, consent_id, 0, page1).await;

        // Page 2: more mixed, final
        //   tx-4: BOOKED + Mutable (Jan 17)   → mutable, tracked
        //   tx-5: BOOKED + Immutable (Jan 18) → NOT tracked
        let page2 = make_api_response(
            vec![
                make_api_transaction_with_mutability(
                    "tx-4",
                    40.00,
                    "BOOKED",
                    Some("2024-01-17T10:00:00Z"),
                    Some("2024-01-17T12:00:00Z"),
                    Some("Mutable"),
                ),
                make_api_transaction_with_mutability(
                    "tx-5",
                    50.00,
                    "BOOKED",
                    Some("2024-01-18T10:00:00Z"),
                    Some("2024-01-18T12:00:00Z"),
                    Some("Immutable"),
                ),
            ],
            3,
            false,
            None,
        );
        mock_transactions(&server, account_id, consent_id, 3, page2).await;

        let provider = mock_integration(&server);

        let start_date = Utc.with_ymd_and_hms(2024, 1, 1, 0, 0, 0).single().unwrap();
        let end_timestamp = Utc
            .with_ymd_and_hms(2024, 1, 31, 23, 59, 59)
            .single()
            .unwrap();

        // First page
        let after = After::StartDate(start_date);
        let batch_info = YapilyBatchInfo::try_from_after(after).unwrap();
        let batch = provider
            .load_batch(
                consent_id,
                account_id,
                consent_id,
                LoadingOptions {
                    batch_info,
                    end_timestamp,
                    worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(
                        end_timestamp,
                    ),
                    settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                    processing_version: ProcessingVersion::default(),
                    bank_identifier: None,
                    referrer: None,
                },
            )
            .await
            .unwrap();

        // Verify status mapping
        assert_eq!(
            batch.transactions[0].status,
            TransactionStatus::TransactionStatusPosted
        );
        assert_eq!(
            batch.transactions[1].status,
            TransactionStatus::TransactionStatusPending
        );
        assert_eq!(
            batch.transactions[2].status,
            TransactionStatus::TransactionStatusPosted
        );

        let next_batch_info = match batch.state {
            BatchLoadingState::HasMore(info) => {
                // Oldest mutable: tx-2 (PENDING, Jan 15) — tx-1 is Immutable and skipped
                let expected_oldest_mutable = Utc
                    .with_ymd_and_hms(2024, 1, 15, 10, 0, 0)
                    .single()
                    .unwrap();
                assert_eq!(
                    info.oldest_mutable_transaction_date,
                    Some(expected_oldest_mutable)
                );
                info
            }
            BatchLoadingState::Finished(_) => panic!("Expected HasMore, got Finished"),
        };

        // Second page
        let batch = provider
            .load_batch(
                consent_id,
                account_id,
                consent_id,
                LoadingOptions {
                    batch_info: next_batch_info,
                    end_timestamp,
                    worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(
                        end_timestamp,
                    ),
                    settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                    processing_version: ProcessingVersion::default(),
                    bank_identifier: None,
                    referrer: None,
                },
            )
            .await
            .unwrap();

        match batch.state {
            BatchLoadingState::Finished(cursor) => {
                let decoded = CursorState::decode(&cursor, &test_keys()).unwrap();
                // Oldest mutable across both pages is tx-2 (Jan 15):
                //   tx-1 Immutable, tx-2 PENDING (Jan 15), tx-3 no-flag (Jan 16),
                //   tx-4 Mutable (Jan 17), tx-5 Immutable
                let expected_oldest = Utc
                    .with_ymd_and_hms(2024, 1, 15, 10, 0, 0)
                    .single()
                    .unwrap();
                assert_eq!(decoded.oldest_mutable_tx, Some(expected_oldest));
            }
            BatchLoadingState::HasMore(_) => panic!("Expected Finished, got HasMore"),
        }
    }

    #[tokio::test]
    async fn test_resume_from_cursor() {
        let server = MockServer::start().await;
        let consent_id = "consent-123";
        let account_id = "account-456";
        let end_timestamp = Utc
            .with_ymd_and_hms(2024, 1, 31, 23, 59, 59)
            .single()
            .unwrap();

        // Create a cursor as if from a previous sync
        let cursor_state = CursorState::new_from_consent(
            consent_id,
            account_id,
            None,
            end_timestamp,
            1,
            day_ending(end_timestamp),
        );
        let cursor = cursor_state.encode(&test_keys()).unwrap();

        let response = make_api_response(
            vec![make_api_transaction(
                "tx-1",
                10.00,
                "BOOKED",
                Some("2024-02-01T10:00:00Z"),
                Some("2024-02-01T12:00:00Z"),
            )],
            0,
            false,
            Some(1),
        );
        mock_transactions(&server, account_id, consent_id, 0, response).await;

        let provider = mock_integration(&server);

        let new_end = Utc
            .with_ymd_and_hms(2024, 2, 28, 23, 59, 59)
            .single()
            .unwrap();

        let after = After::Cursor(cursor);
        let batch_info = YapilyBatchInfo::try_from_after(after).unwrap();
        let batch = provider
            .load_batch(
                consent_id,
                account_id,
                consent_id,
                LoadingOptions {
                    batch_info,
                    end_timestamp: new_end,
                    worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(new_end),
                    settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                    processing_version: ProcessingVersion::default(),
                    bank_identifier: None,
                    referrer: None,
                },
            )
            .await
            .unwrap();

        assert_eq!(batch.transactions.len(), 1);
    }

    #[tokio::test]
    async fn test_cursor_scope_mismatch() {
        let server = MockServer::start().await;
        let consent_id = "consent-123";
        let account_id = "account-456";
        let wrong_account_id = "account-999";
        let end_timestamp = Utc
            .with_ymd_and_hms(2024, 1, 31, 23, 59, 59)
            .single()
            .unwrap();

        // Create cursor scoped to account-456
        let cursor_state = CursorState::new_from_consent(
            consent_id,
            account_id,
            None,
            end_timestamp,
            1,
            day_ending(end_timestamp),
        );
        let cursor = cursor_state.encode(&test_keys()).unwrap();

        let provider = mock_integration(&server);

        let after = After::Cursor(cursor);
        let batch_info = YapilyBatchInfo::try_from_after(after).unwrap();

        // Call with wrong account_id
        let result = provider
            .load_batch(
                consent_id,
                wrong_account_id,
                consent_id,
                LoadingOptions {
                    batch_info,
                    end_timestamp,
                    worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(
                        end_timestamp,
                    ),
                    settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                    processing_version: ProcessingVersion::default(),
                    bank_identifier: None,
                    referrer: None,
                },
            )
            .await;

        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("does not match"),
            "Expected scope mismatch error, got: {}",
            err_msg
        );
    }

    #[tokio::test]
    async fn test_api_error_propagation() {
        let server = MockServer::start().await;
        let consent_id = "consent-123";
        let account_id = "account-456";

        // Return a 500 error
        Mock::given(method("GET"))
            .and(path(format!("/accounts/{}/transactions", account_id)))
            .respond_with(ResponseTemplate::new(500).set_body_json(json!({
                "error": {
                    "code": 500,
                    "message": "service unavailable"
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let provider = mock_integration(&server);

        let start_date = Utc.with_ymd_and_hms(2024, 1, 1, 0, 0, 0).single().unwrap();
        let end_timestamp = Utc
            .with_ymd_and_hms(2024, 1, 31, 23, 59, 59)
            .single()
            .unwrap();

        let after = After::StartDate(start_date);
        let batch_info = YapilyBatchInfo::try_from_after(after).unwrap();

        let result = provider
            .load_batch(
                consent_id,
                account_id,
                consent_id,
                LoadingOptions {
                    batch_info,
                    end_timestamp,
                    worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(
                        end_timestamp,
                    ),
                    settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                    processing_version: ProcessingVersion::default(),
                    bank_identifier: None,
                    referrer: None,
                },
            )
            .await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_unsupported_account_errors_and_alerts() {
        let server = MockServer::start().await;
        let consent_id = "consent-123";
        let account_id = "account-456";

        // Yapily 400 sourced to the user: the institution cannot serve
        // transactions for this account.
        Mock::given(method("GET"))
            .and(path(format!("/accounts/{}/transactions", account_id)))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "error": {
                    "tracingId": "trace-pot",
                    "code": 400,
                    "status": "BAD_REQUEST",
                    "source": "USER",
                    "message": "The institution does not support transactions for this account type"
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        // load_batch looks up the account to learn its accountType for the alert.
        Mock::given(method("GET"))
            .and(path(format!("/accounts/{}", account_id)))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "meta": { "tracingId": "trace-acc" },
                "data": {
                    "id": account_id,
                    "accountType": "SAVINGS",
                    "accountIdentifications": [
                        { "type": "IBAN", "identification": "GB29NWBK60161331926819" }
                    ]
                }
            })))
            .mount(&server)
            .await;

        let provider = mock_integration(&server);

        let start_date = Utc.with_ymd_and_hms(2024, 1, 1, 0, 0, 0).single().unwrap();
        let end_timestamp = Utc
            .with_ymd_and_hms(2024, 1, 31, 23, 59, 59)
            .single()
            .unwrap();

        let after = After::StartDate(start_date);
        let batch_info = YapilyBatchInfo::try_from_after(after).unwrap();

        let result = provider
            .load_batch(
                consent_id,
                account_id,
                consent_id,
                LoadingOptions {
                    batch_info,
                    end_timestamp,
                    worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(
                        end_timestamp,
                    ),
                    settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                    processing_version: ProcessingVersion::default(),
                    bank_identifier: None,
                    referrer: None,
                },
            )
            .await;

        // An unsupported account NOT in the denylist surfaces as an error
        // (so it is noticed and added to the denylist) rather than skipped.
        assert!(matches!(
            result,
            Err(bdp_core::integration::error::DomainError::ProviderError { .. })
        ));
    }

    #[tokio::test]
    async fn test_bad_request_not_sourced_to_user_still_errors() {
        let server = MockServer::start().await;
        let consent_id = "consent-123";
        let account_id = "account-456";

        // A 400 from the institution (not the user) is a genuine failure and
        // must still propagate as an error rather than being skipped.
        Mock::given(method("GET"))
            .and(path(format!("/accounts/{}/transactions", account_id)))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "error": {
                    "tracingId": "trace-inst",
                    "code": 400,
                    "status": "BAD_REQUEST",
                    "source": "INSTITUTION",
                    "message": "Bad request from institution"
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let provider = mock_integration(&server);

        let start_date = Utc.with_ymd_and_hms(2024, 1, 1, 0, 0, 0).single().unwrap();
        let end_timestamp = Utc
            .with_ymd_and_hms(2024, 1, 31, 23, 59, 59)
            .single()
            .unwrap();

        let after = After::StartDate(start_date);
        let batch_info = YapilyBatchInfo::try_from_after(after).unwrap();

        let result = provider
            .load_batch(
                consent_id,
                account_id,
                consent_id,
                LoadingOptions {
                    batch_info,
                    end_timestamp,
                    worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(
                        end_timestamp,
                    ),
                    settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                    processing_version: ProcessingVersion::default(),
                    bank_identifier: None,
                    referrer: None,
                },
            )
            .await;

        assert!(matches!(
            result,
            Err(bdp_core::integration::error::DomainError::ProviderError { .. })
        ));
    }

    fn raw_options(
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        page: Option<YapilyRawPage>,
    ) -> bdp_core::integration::RawLoadingOptions<YapilyRawPage> {
        bdp_core::integration::RawLoadingOptions {
            start_timestamp: start,
            end_timestamp: end,
            processing_version: ProcessingVersion::current(),
            bank_identifier: Some(bdp_core::integration::bank_identifier::BankIdentifier::new(
                BankIdentifierScheme::Dbc,
                "GB:TEST".to_string(),
            )),
            page,
        }
    }

    /// RFC-0021: a raw read asks Yapily for the range, keeps both
    /// directions, pages by offset and issues no cursor.
    #[tokio::test]
    async fn test_load_raw_reads_the_range_page_by_page() {
        use bdp_core::integration::RawTransactionIntegration;

        let server = MockServer::start().await;
        let (consent_id, account_id) = ("consent-raw", "account-raw");
        let start = Utc.with_ymd_and_hms(2024, 1, 1, 0, 0, 0).single().unwrap();
        let end = Utc.with_ymd_and_hms(2024, 4, 1, 0, 0, 0).single().unwrap();

        let page1 = make_api_response(
            vec![
                make_api_transaction(
                    "out",
                    -12.5,
                    "BOOKED",
                    Some("2024-01-15T10:00:00Z"),
                    Some("2024-01-15T14:00:00Z"),
                ),
                make_api_transaction("in", 1500.0, "PENDING", Some("2024-02-01T09:00:00Z"), None),
            ],
            0,
            true,
            Some(3),
        );
        Mock::given(method("GET"))
            .and(path(format!("/accounts/{account_id}/transactions")))
            .and(header("consent", consent_id))
            .and(query_param("offset", "0"))
            .and(query_param("from", "2024-01-01T00:00:00.000Z"))
            .and(query_param("before", "2024-04-01T00:00:00.000Z"))
            .respond_with(ResponseTemplate::new(200).set_body_json(page1))
            .expect(1)
            .mount(&server)
            .await;
        let page2 = make_api_response(
            vec![make_api_transaction(
                "zero",
                0.0,
                "BOOKED",
                Some("2024-03-01T10:00:00Z"),
                Some("2024-03-01T10:00:00Z"),
            )],
            2,
            false,
            Some(3),
        );
        mock_transactions_with_from(
            &server,
            account_id,
            consent_id,
            2,
            "2024-01-01T00:00:00.000Z",
            page2,
        )
        .await;

        let provider = mock_integration(&server);

        let first = provider
            .load_raw(
                consent_id,
                account_id,
                consent_id,
                raw_options(start, end, None),
            )
            .await
            .unwrap();
        let got: Vec<(&str, Direction)> = first
            .records
            .iter()
            .map(|r| (r.transaction.id.as_str(), r.direction))
            .collect();
        assert_eq!(
            got,
            [("out", Direction::Outflow), ("in", Direction::Inflow)]
        );
        assert_eq!(first.records[0].transaction.bank_identifier, "dbc:GB:TEST");
        assert_eq!(first.records[0].transaction.amount.base, 12);
        let next = first.next.expect("the first page has a successor");
        assert_eq!(next.offset, 2);

        let second = provider
            .load_raw(
                consent_id,
                account_id,
                consent_id,
                raw_options(start, end, Some(next)),
            )
            .await
            .unwrap();
        assert_eq!(second.records.len(), 1);
        assert_eq!(second.records[0].direction, Direction::Unspecified);
        assert!(second.next.is_none());
    }

    /// A provider failure on a raw read is the error a sync would report.
    #[tokio::test]
    async fn test_load_raw_maps_a_provider_failure() {
        use bdp_core::integration::RawTransactionIntegration;

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/accounts/account-raw/transactions"))
            .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
            .mount(&server)
            .await;
        let provider = mock_integration(&server);
        let start = Utc.with_ymd_and_hms(2024, 1, 1, 0, 0, 0).single().unwrap();
        let end = Utc.with_ymd_and_hms(2024, 4, 1, 0, 0, 0).single().unwrap();

        let result = provider
            .load_raw(
                "consent-raw",
                "account-raw",
                "consent-raw",
                raw_options(start, end, None),
            )
            .await;

        assert!(matches!(
            result,
            Err(bdp_core::integration::error::DomainError::ProviderError { .. })
        ));
    }

    #[tokio::test]
    async fn test_api_to_domain_mapping() {
        let tx = client::Transaction {
            id: "tx-123".to_string(),
            amount: 42.50,
            currency: "EUR".to_string(),
            status: client::TransactionStatus::Booked,
            direction: TransactionDirection::Debit,
            spending_reference: None,
            date: Some(
                Utc.with_ymd_and_hms(2024, 1, 15, 10, 0, 0)
                    .single()
                    .unwrap(),
            ),
            booking_date_time: Some(
                Utc.with_ymd_and_hms(2024, 1, 15, 14, 0, 0)
                    .single()
                    .unwrap(),
            ),
            description: "Coffee Shop".to_string(),
            is_mutable: false,
            raw_transaction_mutability: Some("Immutable".to_string()),
            inner: Default::default(),
        };

        let domain = api_to_domain(&tx, "").unwrap();

        assert_eq!(domain.id, "tx-123");
        assert_eq!(domain.amount.base, 42);
        assert_eq!(domain.amount.atto, 500_000_000_000_000_000); // 0.5 × 10^18
        assert_eq!(domain.amount.currency, Currency::Euro);
        assert_eq!(domain.status, TransactionStatus::TransactionStatusPosted);
        assert_eq!(domain.name, "Coffee Shop");
        assert!(domain.initiation_date.is_some());
        assert!(domain.settlement_date.is_some());
        assert!(!domain.is_mutable, "Booked+Immutable should not be mutable");
    }

    #[tokio::test]
    async fn test_api_to_domain_pending_no_dates() {
        let tx = client::Transaction {
            id: "tx-pending".to_string(),
            amount: 99.99,
            currency: "GBP".to_string(),
            status: client::TransactionStatus::Pending,
            direction: TransactionDirection::Debit,
            spending_reference: None,
            date: None,
            booking_date_time: None,
            description: String::new(),
            is_mutable: true,
            raw_transaction_mutability: None,
            inner: Default::default(),
        };

        let domain = api_to_domain(&tx, "").unwrap();

        assert_eq!(domain.id, "tx-pending");
        assert_eq!(domain.amount.base, 99);
        // 99.99 - 99.0 = 0.98999... in IEEE 754, scaled to atto
        // Tolerance accounts for f64 precision loss at 1e18 scale
        let expected_atto: i64 = 990_000_000_000_000_000;
        assert!(
            (domain.amount.atto as i64 - expected_atto).unsigned_abs() <= 10_000,
            "amount.atto {} not within tolerance of {}",
            domain.amount.atto,
            expected_atto
        );
        assert_eq!(domain.status, TransactionStatus::TransactionStatusPending);
        assert!(domain.initiation_date.is_none());
        assert!(domain.settlement_date.is_none());
        assert!(domain.is_mutable, "Pending should be mutable");
    }

    // ── Mutability strategy tests ──────────────────────────────────────────

    /// Helper: build a YapilyIntegration with a specific mutability strategy.
    fn mock_integration_with_strategy(
        server: &MockServer,
        strategy: config::MutabilityStrategy,
        immutable_after_days: u32,
    ) -> integration::YapilyIntegration {
        let client = Arc::new(YapilyClient::new_without_auth(&server.uri()));
        let callback_url = format!("{}/callback", server.uri());
        let metrics = Arc::new(Metrics::new());
        integration::YapilyIntegration::new(
            client,
            callback_url,
            config::MutabilityConfig {
                strategy,
                immutable_after_days,
            },
            std::collections::HashSet::new(),
            metrics,
            BankIdentifierScheme::Dbc,
            false,
            test_keys(),
        )
    }

    #[tokio::test]
    async fn test_pending_only_strategy_booked_is_immutable() {
        let server = MockServer::start().await;
        let consent_id = "consent-123";
        let account_id = "account-456";

        // Two BOOKED txns (one with no flag, one explicitly "Mutable")
        // and one PENDING txn. Under pending_only, only the PENDING is mutable.
        let page = make_api_response(
            vec![
                make_api_transaction(
                    "tx-booked-noflag",
                    10.00,
                    "BOOKED",
                    Some("2024-01-10T10:00:00Z"),
                    Some("2024-01-10T12:00:00Z"),
                ),
                make_api_transaction_with_mutability(
                    "tx-booked-mutable",
                    20.00,
                    "BOOKED",
                    Some("2024-01-12T10:00:00Z"),
                    Some("2024-01-12T12:00:00Z"),
                    Some("Mutable"),
                ),
                make_api_transaction(
                    "tx-pending",
                    30.00,
                    "PENDING",
                    Some("2024-01-15T10:00:00Z"),
                    None,
                ),
            ],
            0,
            false,
            Some(3),
        );
        mock_transactions(&server, account_id, consent_id, 0, page).await;

        let provider =
            mock_integration_with_strategy(&server, config::MutabilityStrategy::PendingOnly, 30);

        let start_date = Utc.with_ymd_and_hms(2024, 1, 1, 0, 0, 0).single().unwrap();
        let end_timestamp = Utc
            .with_ymd_and_hms(2024, 1, 31, 23, 59, 59)
            .single()
            .unwrap();
        let batch_info = YapilyBatchInfo::try_from_after(After::StartDate(start_date)).unwrap();

        let batch = provider
            .load_batch(
                consent_id,
                account_id,
                consent_id,
                LoadingOptions {
                    batch_info,
                    end_timestamp,
                    worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(
                        end_timestamp,
                    ),
                    settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                    processing_version: ProcessingVersion::default(),
                    bank_identifier: None,
                    referrer: None,
                },
            )
            .await
            .unwrap();

        // Under pending_only: both BOOKED txns → immutable, PENDING → mutable
        assert!(
            !batch.transactions[0].is_mutable,
            "BOOKED no-flag should be immutable under pending_only"
        );
        assert!(
            !batch.transactions[1].is_mutable,
            "BOOKED Mutable should be immutable under pending_only"
        );
        assert!(
            batch.transactions[2].is_mutable,
            "PENDING should be mutable under pending_only"
        );

        // Cursor should only track the PENDING txn as oldest mutable
        match batch.state {
            BatchLoadingState::Finished(cursor) => {
                let decoded = CursorState::decode(&cursor, &test_keys()).unwrap();
                let expected = Utc
                    .with_ymd_and_hms(2024, 1, 15, 10, 0, 0)
                    .single()
                    .unwrap();
                assert_eq!(decoded.oldest_mutable_tx, Some(expected));
            }
            _ => panic!("Expected Finished"),
        }
    }

    #[tokio::test]
    async fn test_yapily_field_strategy_old_booked_forced_immutable() {
        let server = MockServer::start().await;
        let consent_id = "consent-123";
        let account_id = "account-456";

        // BOOKED txn from 60 days before end_timestamp, no mutability flag
        // → under yapily_field with 30-day cutoff, should be forced immutable
        let page = make_api_response(
            vec![make_api_transaction(
                "tx-old-booked",
                10.00,
                "BOOKED",
                Some("2024-01-01T10:00:00Z"),
                Some("2024-01-01T12:00:00Z"),
            )],
            0,
            false,
            Some(1),
        );
        mock_transactions(&server, account_id, consent_id, 0, page).await;

        let provider =
            mock_integration_with_strategy(&server, config::MutabilityStrategy::YapilyField, 30);

        let start_date = Utc.with_ymd_and_hms(2023, 12, 1, 0, 0, 0).single().unwrap();
        // end_timestamp is March 1 → txn from Jan 1 is 59 days old, well past 30-day cutoff
        let end_timestamp = Utc.with_ymd_and_hms(2024, 3, 1, 0, 0, 0).single().unwrap();
        let batch_info = YapilyBatchInfo::try_from_after(After::StartDate(start_date)).unwrap();

        let batch = provider
            .load_batch(
                consent_id,
                account_id,
                consent_id,
                LoadingOptions {
                    batch_info,
                    end_timestamp,
                    worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(
                        end_timestamp,
                    ),
                    settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                    processing_version: ProcessingVersion::default(),
                    bank_identifier: None,
                    referrer: None,
                },
            )
            .await
            .unwrap();

        assert!(
            !batch.transactions[0].is_mutable,
            "Old booked txn should be forced immutable by age cutoff"
        );

        // No mutable transactions → oldest_mutable_tx should be None
        match batch.state {
            BatchLoadingState::Finished(cursor) => {
                let decoded = CursorState::decode(&cursor, &test_keys()).unwrap();
                assert_eq!(decoded.oldest_mutable_tx, None);
            }
            _ => panic!("Expected Finished"),
        }
    }

    #[tokio::test]
    async fn test_yapily_field_strategy_recent_booked_stays_mutable() {
        let server = MockServer::start().await;
        let consent_id = "consent-123";
        let account_id = "account-456";

        // BOOKED txn from 5 days before end_timestamp, no mutability flag
        // → under yapily_field with 30-day cutoff, should stay mutable
        let page = make_api_response(
            vec![make_api_transaction(
                "tx-recent-booked",
                10.00,
                "BOOKED",
                Some("2024-01-26T10:00:00Z"),
                Some("2024-01-26T12:00:00Z"),
            )],
            0,
            false,
            Some(1),
        );
        mock_transactions(&server, account_id, consent_id, 0, page).await;

        let provider =
            mock_integration_with_strategy(&server, config::MutabilityStrategy::YapilyField, 30);

        let start_date = Utc.with_ymd_and_hms(2024, 1, 1, 0, 0, 0).single().unwrap();
        let end_timestamp = Utc
            .with_ymd_and_hms(2024, 1, 31, 23, 59, 59)
            .single()
            .unwrap();
        let batch_info = YapilyBatchInfo::try_from_after(After::StartDate(start_date)).unwrap();

        let batch = provider
            .load_batch(
                consent_id,
                account_id,
                consent_id,
                LoadingOptions {
                    batch_info,
                    end_timestamp,
                    worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(
                        end_timestamp,
                    ),
                    settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                    processing_version: ProcessingVersion::default(),
                    bank_identifier: None,
                    referrer: None,
                },
            )
            .await
            .unwrap();

        assert!(
            batch.transactions[0].is_mutable,
            "Recent booked txn should stay mutable (within 30-day cutoff)"
        );
    }

    #[tokio::test]
    async fn test_yapily_field_strategy_explicit_immutable_respected() {
        let server = MockServer::start().await;
        let consent_id = "consent-123";
        let account_id = "account-456";

        // BOOKED txn from 5 days ago with explicit "Immutable" flag
        // → should be immutable regardless of age
        let page = make_api_response(
            vec![make_api_transaction_with_mutability(
                "tx-explicit-immutable",
                10.00,
                "BOOKED",
                Some("2024-01-26T10:00:00Z"),
                Some("2024-01-26T12:00:00Z"),
                Some("Immutable"),
            )],
            0,
            false,
            Some(1),
        );
        mock_transactions(&server, account_id, consent_id, 0, page).await;

        let provider =
            mock_integration_with_strategy(&server, config::MutabilityStrategy::YapilyField, 30);

        let start_date = Utc.with_ymd_and_hms(2024, 1, 1, 0, 0, 0).single().unwrap();
        let end_timestamp = Utc
            .with_ymd_and_hms(2024, 1, 31, 23, 59, 59)
            .single()
            .unwrap();
        let batch_info = YapilyBatchInfo::try_from_after(After::StartDate(start_date)).unwrap();

        let batch = provider
            .load_batch(
                consent_id,
                account_id,
                consent_id,
                LoadingOptions {
                    batch_info,
                    end_timestamp,
                    worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(
                        end_timestamp,
                    ),
                    settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                    processing_version: ProcessingVersion::default(),
                    bank_identifier: None,
                    referrer: None,
                },
            )
            .await
            .unwrap();

        assert!(
            !batch.transactions[0].is_mutable,
            "Explicit Immutable flag should be respected"
        );
    }

    /// Verifies that the `from` date sent to the API remains constant across
    /// all pages of a multi-page batch load, even when mutable transactions
    /// cause `oldest_mutable_transaction_date` to be set in the batch info.
    ///
    /// The offset is accumulated relative to the original start date, so
    /// shifting the `from` parameter mid-pagination would create a gap
    /// (transactions between the original start and the mutable date would
    /// be skipped on the following pages).
    #[tokio::test]
    async fn test_batch_loading_start_date_constant_across_pages() {
        let server = MockServer::start().await;
        let consent_id = "consent-123";
        let account_id = "account-456";

        let start_date = Utc.with_ymd_and_hms(2024, 1, 1, 0, 0, 0).single().unwrap();
        let end_timestamp = Utc
            .with_ymd_and_hms(2024, 1, 31, 23, 59, 59)
            .single()
            .unwrap();

        // Page 1: 3 txns, has_more = true
        //   tx-1: BOOKED + Immutable (Jan 10) — NOT mutable
        //   tx-2: PENDING (Jan 15)            — mutable → sets oldest_mutable = Jan 15
        //   tx-3: BOOKED + no flag (Jan 16)   — mutable (conservative)
        let page1 = make_api_response(
            vec![
                make_api_transaction_with_mutability(
                    "tx-1",
                    10.00,
                    "BOOKED",
                    Some("2024-01-10T10:00:00Z"),
                    Some("2024-01-10T12:00:00Z"),
                    Some("Immutable"),
                ),
                make_api_transaction("tx-2", 20.00, "PENDING", Some("2024-01-15T10:00:00Z"), None),
                make_api_transaction(
                    "tx-3",
                    30.00,
                    "BOOKED",
                    Some("2024-01-16T10:00:00Z"),
                    Some("2024-01-16T12:00:00Z"),
                ),
            ],
            0,
            true,
            Some(5),
        );
        // Page 1 must use from=2024-01-01, offset=0
        mock_transactions_with_from(
            &server,
            account_id,
            consent_id,
            0,
            "2024-01-01T00:00:00.000Z",
            page1,
        )
        .await;

        // Page 2: 2 txns, final page
        //   tx-4, tx-5: BOOKED + Immutable — no new mutable transactions
        let page2 = make_api_response(
            vec![
                make_api_transaction_with_mutability(
                    "tx-4",
                    40.00,
                    "BOOKED",
                    Some("2024-01-17T10:00:00Z"),
                    Some("2024-01-17T12:00:00Z"),
                    Some("Immutable"),
                ),
                make_api_transaction_with_mutability(
                    "tx-5",
                    50.00,
                    "BOOKED",
                    Some("2024-01-18T10:00:00Z"),
                    Some("2024-01-18T12:00:00Z"),
                    Some("Immutable"),
                ),
            ],
            3,
            false,
            None,
        );
        // Page 2 must ALSO use from=2024-01-01, offset=3
        // With the bug, this would be from=2024-01-15 (oldest_mutable_transaction_date)
        // causing a wiremock mismatch and API error.
        mock_transactions_with_from(
            &server,
            account_id,
            consent_id,
            3,
            "2024-01-01T00:00:00.000Z",
            page2,
        )
        .await;

        let provider = mock_integration(&server);

        // Drive the pagination loop.
        // The wiremock mocks above enforce that EVERY page uses from=2024-01-01.
        // With the bug, page 2 would send from=2024-01-15 (oldest_mutable_transaction_date)
        // instead of from=2024-01-01, causing a wiremock mismatch and a failed API call.
        let after = After::StartDate(start_date);
        let mut current_batch_info = YapilyBatchInfo::try_from_after(after).unwrap();
        let mut all_transactions = vec![];
        let mut page_count = 0u32;

        loop {
            let current_offset = current_batch_info.offset;
            let current_oldest_mutable = current_batch_info.oldest_mutable_transaction_date;
            let batch = provider
                .load_batch(
                    consent_id,
                    account_id,
                    consent_id,
                    LoadingOptions {
                        batch_info: current_batch_info,
                        end_timestamp,
                        worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(
                            end_timestamp,
                        ),
                        settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                        processing_version: ProcessingVersion::default(),
                        bank_identifier: None,
                        referrer: None,
                    },
                )
                .await
                .unwrap_or_else(|e| {
                    panic!(
                        "load_batch page {} failed: {e}. \
                         The API `from` parameter likely shifted from the original \
                         start_date ({start_date}) to oldest_mutable_transaction_date \
                         ({current_oldest_mutable:?}), while offset={current_offset} was \
                         accumulated against the original start_date — creating a gap.",
                        page_count + 1,
                    )
                });

            page_count += 1;
            all_transactions.extend(batch.transactions);

            match batch.state {
                BatchLoadingState::HasMore(next) => {
                    current_batch_info = next;
                }
                BatchLoadingState::Finished(cursor) => {
                    let decoded = CursorState::decode(&cursor, &test_keys()).unwrap();
                    assert!(decoded.validate_scope(consent_id, account_id));
                    break;
                }
            }
        }

        assert_eq!(page_count, 2, "Expected exactly 2 pages");
        assert_eq!(all_transactions.len(), 5, "Expected all 5 transactions");
    }

    /// Verifies that the cursor sequence increments on each sync, so that
    /// repeated syncs with identical data produce distinct cursors and
    /// don't overwrite each other's snapshots in the store.
    #[tokio::test]
    async fn test_cursor_sequence_increments_across_syncs() {
        let server = MockServer::start().await;
        let consent_id = "consent-123";
        let account_id = "account-456";

        let start_date = Utc.with_ymd_and_hms(2024, 1, 1, 0, 0, 0).single().unwrap();
        let end_timestamp = Utc
            .with_ymd_and_hms(2024, 1, 31, 23, 59, 59)
            .single()
            .unwrap();

        // Single-page response with one immutable transaction (no mutable → oldest_mutable = None).
        // Identical data on every call so the only varying cursor field is sequence.
        let response = make_api_response(
            vec![make_api_transaction_with_mutability(
                "tx-1",
                10.00,
                "BOOKED",
                Some("2024-01-15T10:00:00Z"),
                Some("2024-01-15T12:00:00Z"),
                Some("Immutable"),
            )],
            0,
            false,
            Some(1),
        );

        // Allow this mock to be called multiple times (one per sync).
        Mock::given(method("GET"))
            .and(path(format!("/accounts/{}/transactions", account_id)))
            .and(header("consent", consent_id))
            .respond_with(ResponseTemplate::new(200).set_body_json(response))
            .expect(3)
            .mount(&server)
            .await;

        let provider = mock_integration(&server);

        // ── Sync 1: initial (After::StartDate) ──────────────────────────
        let batch_info = YapilyBatchInfo::try_from_after(After::StartDate(start_date)).unwrap();
        assert_eq!(
            batch_info.previous_sequence, 0,
            "initial sync starts at sequence 0"
        );

        let batch = provider
            .load_batch(
                consent_id,
                account_id,
                consent_id,
                LoadingOptions {
                    batch_info,
                    end_timestamp,
                    worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(
                        end_timestamp,
                    ),
                    settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                    processing_version: ProcessingVersion::default(),
                    bank_identifier: None,
                    referrer: None,
                },
            )
            .await
            .unwrap();

        let cursor_1 = match batch.state {
            BatchLoadingState::Finished(c) => c,
            _ => panic!("Expected Finished"),
        };
        let decoded_1 = CursorState::decode(&cursor_1, &test_keys()).unwrap();
        assert_eq!(decoded_1.sequence, 1, "first sync must produce sequence 1");

        // ── Sync 2: resume from cursor_1 (same end_timestamp, same data) ──
        // A sync from a cursor names a later day than the cursor's (RFC-0019).
        let batch_info = YapilyBatchInfo::try_from_after(After::Cursor(cursor_1.clone())).unwrap();
        assert_eq!(batch_info.previous_sequence, 1);

        let batch = provider
            .load_batch(
                consent_id,
                account_id,
                consent_id,
                LoadingOptions {
                    batch_info,
                    end_timestamp,
                    worldwide_day: 20_240_201,
                    settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                    processing_version: ProcessingVersion::default(),
                    bank_identifier: None,
                    referrer: None,
                },
            )
            .await
            .unwrap();

        let cursor_2 = match batch.state {
            BatchLoadingState::Finished(c) => c,
            _ => panic!("Expected Finished"),
        };
        let decoded_2 = CursorState::decode(&cursor_2, &test_keys()).unwrap();
        assert_eq!(decoded_2.sequence, 2, "second sync must produce sequence 2");

        // ── Sync 3: resume from cursor_2 ────────────────────────────────
        let batch_info = YapilyBatchInfo::try_from_after(After::Cursor(cursor_2.clone())).unwrap();
        assert_eq!(batch_info.previous_sequence, 2);

        let batch = provider
            .load_batch(
                consent_id,
                account_id,
                consent_id,
                LoadingOptions {
                    batch_info,
                    end_timestamp,
                    worldwide_day: 20_240_202,
                    settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                    processing_version: ProcessingVersion::default(),
                    bank_identifier: None,
                    referrer: None,
                },
            )
            .await
            .unwrap();

        let cursor_3 = match batch.state {
            BatchLoadingState::Finished(c) => c,
            _ => panic!("Expected Finished"),
        };
        let decoded_3 = CursorState::decode(&cursor_3, &test_keys()).unwrap();
        assert_eq!(decoded_3.sequence, 3, "third sync must produce sequence 3");

        // Core assertion: all three cursors must be distinct even though
        // the underlying data and end_timestamp are identical.
        assert_ne!(cursor_1, cursor_2, "cursor 1 and 2 must differ");
        assert_ne!(cursor_2, cursor_3, "cursor 2 and 3 must differ");
        assert_ne!(cursor_1, cursor_3, "cursor 1 and 3 must differ");
    }

    /// Verifies that the sequence is preserved through multi-page pagination
    /// (carried in batch_info) and only incremented in the final cursor.
    #[tokio::test]
    async fn test_cursor_sequence_preserved_during_pagination() {
        let server = MockServer::start().await;
        let consent_id = "consent-123";
        let account_id = "account-456";

        let end_timestamp = Utc
            .with_ymd_and_hms(2024, 1, 31, 23, 59, 59)
            .single()
            .unwrap();

        // Create a cursor with sequence=5 to simulate a previous sync history
        let prev_cursor = CursorState::new_from_consent(
            consent_id,
            account_id,
            None,
            end_timestamp,
            5,
            day_ending(end_timestamp),
        )
        .encode(&test_keys())
        .unwrap();

        // Page 1: has more
        let page1 = make_api_response(
            vec![make_api_transaction(
                "tx-1",
                10.00,
                "BOOKED",
                Some("2024-02-01T10:00:00Z"),
                Some("2024-02-01T12:00:00Z"),
            )],
            0,
            true,
            Some(2),
        );
        mock_transactions(&server, account_id, consent_id, 0, page1).await;

        // Page 2: final
        let page2 = make_api_response(
            vec![make_api_transaction(
                "tx-2",
                20.00,
                "BOOKED",
                Some("2024-02-02T10:00:00Z"),
                Some("2024-02-02T12:00:00Z"),
            )],
            1,
            false,
            None,
        );
        mock_transactions(&server, account_id, consent_id, 1, page2).await;

        let provider = mock_integration(&server);

        let new_end = Utc
            .with_ymd_and_hms(2024, 2, 28, 23, 59, 59)
            .single()
            .unwrap();

        // Page 1
        let batch_info = YapilyBatchInfo::try_from_after(After::Cursor(prev_cursor)).unwrap();
        assert_eq!(
            batch_info.previous_sequence, 5,
            "sequence from cursor must be extracted"
        );

        let batch = provider
            .load_batch(
                consent_id,
                account_id,
                consent_id,
                LoadingOptions {
                    batch_info,
                    end_timestamp: new_end,
                    worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(new_end),
                    settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                    processing_version: ProcessingVersion::default(),
                    bank_identifier: None,
                    referrer: None,
                },
            )
            .await
            .unwrap();

        let next_batch_info = match batch.state {
            BatchLoadingState::HasMore(info) => {
                assert_eq!(
                    info.previous_sequence, 5,
                    "sequence must be carried unchanged during pagination"
                );
                info
            }
            _ => panic!("Expected HasMore"),
        };

        // Page 2 (final)
        let batch = provider
            .load_batch(
                consent_id,
                account_id,
                consent_id,
                LoadingOptions {
                    batch_info: next_batch_info,
                    end_timestamp: new_end,
                    worldwide_day: bdp_core::integration::worldwide_day::utc_day_ending_at(new_end),
                    settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                    processing_version: ProcessingVersion::default(),
                    bank_identifier: None,
                    referrer: None,
                },
            )
            .await
            .unwrap();

        match batch.state {
            BatchLoadingState::Finished(cursor) => {
                let decoded = CursorState::decode(&cursor, &test_keys()).unwrap();
                assert_eq!(
                    decoded.sequence, 6,
                    "final cursor must increment sequence from 5 to 6"
                );
            }
            _ => panic!("Expected Finished"),
        }
    }

    /// RFC-0019 B3: a cursor issued by the sync of day D refuses a request
    /// for D or any earlier day, before any call to Yapily.
    #[tokio::test]
    async fn test_load_batch_refuses_a_day_at_or_before_the_cursors() {
        let server = MockServer::start().await;
        let provider = mock_integration(&server);
        let end_timestamp = Utc.with_ymd_and_hms(2026, 9, 11, 0, 0, 0).single().unwrap();
        let cursor = CursorState::new_from_consent(
            "consent-123",
            "account-456",
            None,
            end_timestamp,
            1,
            20_260_910,
        )
        .encode(&test_keys())
        .unwrap();

        for day in [20_260_910, 20_260_909] {
            let batch_info =
                YapilyBatchInfo::try_from_after(After::Cursor(cursor.clone())).unwrap();
            let err = provider
                .load_batch(
                    "consent-123",
                    "account-456",
                    "consent-123",
                    LoadingOptions {
                        batch_info,
                        end_timestamp,
                        worldwide_day: day,
                        settlement_currency: bdp_core::integration::types::Currency::UsDollar,
                        processing_version: ProcessingVersion::default(),
                        bank_identifier: None,
                        referrer: None,
                    },
                )
                .await
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    DomainError::WorldwideDayNotAfterCursor {
                        cursor_day: 20_260_910,
                        requested_day,
                        ..
                    } if u64::from(requested_day) == day
                ),
                "{day}: {err}"
            );
        }
        assert!(
            server
                .received_requests()
                .await
                .unwrap_or_default()
                .is_empty(),
            "nothing is fetched before the cursor is checked"
        );
    }
}
