//! Teller (<https://teller.io>) bank data provider.
//!
//! Teller exposes paginated transaction lists with no native delta-sync
//! endpoint, so this is a **Path A** provider: it implements
//! [`TransactionIntegration`](bdp_core::integration::TransactionIntegration)
//! and relies on `TransactionSyncAdapter` + snapshots to compute deltas.
//!
//! Consent uses Teller Connect, a client-side widget. There is no hosted
//! redirect or `public_token` exchange, so this crate serves its own Connect
//! page ([`consent_callback_handler`]) that embeds the widget and POSTs the
//! resulting enrollment access token back to a per-consent callback.

pub mod client;
pub mod config;
pub mod consent_callback_handler;
pub mod integration;
pub mod webhook;

use bdp_sync_adapter::cursor::TellerCursor as CursorState;

pub use client::TellerClient;
pub use consent_callback_handler::{connect_router, TellerConnectHandler};
pub use integration::{TellerIntegration, TellerProviderData, TellerRawPage};
pub use webhook::{webhook_router, TellerWebhookHandler};

use bdp_core::integration::{
    account::Account,
    error::DomainError,
    transaction::{After, Transaction, TransactionStatus},
    types::Money,
    BatchInfo, Direction, RawRecord,
};
use chrono::{DateTime, NaiveDate, Utc};

/// Max transactions requested per Teller `GET .../transactions` page.
pub(crate) const PAGE_LIMIT: u32 = 100;

/// Pagination state for Teller transaction loading.
///
/// Teller pages backward (newest → oldest) via `from_id`. `start_date` is the
/// lower bound of the window to fetch; `currency` is resolved once per sync and
/// carried across pages to avoid re-fetching it.
#[derive(Debug, Clone)]
pub struct TellerBatchInfo {
    pub(crate) current_cursor: After,
    pub(crate) start_date: DateTime<Utc>,
    /// Cursor into the next (older) page; `None` on the first page of a sync.
    pub(crate) from_id: Option<String>,
    /// Account currency, resolved lazily on the first page and carried forward.
    pub(crate) currency: Option<String>,
    /// Oldest mutable transaction seen so far, threaded into the next cursor.
    pub(crate) oldest_mutable_transaction_date: Option<DateTime<Utc>>,
    /// Sequence from the incoming cursor (0 on initial sync); incremented by 1
    /// when producing the outgoing cursor.
    pub(crate) previous_sequence: u32,
}

impl BatchInfo for TellerBatchInfo {
    fn try_from_after(after: After) -> Result<Self, DomainError> {
        let (start_date, previous_sequence) = match after {
            After::Cursor(ref cursor) => {
                // Read, not yet authenticated: the integration decodes the
                // same cursor under the enclave-held key, and checks its day,
                // before anything is fetched.
                let state = CursorState::peek(cursor).map_err(|e| DomainError::InvalidCursor {
                    message: e.to_string(),
                })?;
                // Resume from the oldest still-mutable transaction if known,
                // otherwise from the previous window end.
                let start = state.oldest_mutable_tx.unwrap_or(state.end_timestamp);
                (start, state.sequence)
            }
            After::StartDate(date) => (date, 0),
        };

        Ok(Self {
            current_cursor: after,
            start_date,
            from_id: None,
            currency: None,
            oldest_mutable_transaction_date: None,
            previous_sequence,
        })
    }
}

/// Map a Teller account to the domain [`Account`].
///
/// Teller serves US accounts, which have no IBAN, so `urn` is always `None`;
/// the global identifier is the ABA routing number resolved separately via
/// [`TellerIntegration::resolve_bank_identifier`](integration::TellerIntegration).
pub(crate) fn map_account(account: &client::TellerAccount) -> Account {
    Account {
        id: account.id.clone(),
        name: Some(account.name.clone()),
        official_name: None,
        mask: account.last_four.clone(),
        urn: None,
    }
}

/// Map a Teller transaction to the domain [`Transaction`].
///
/// `currency` comes from the owning account (Teller transactions carry no
/// currency of their own) and `bank_identifier` is the pre-resolved
/// scheme-prefixed value (e.g. `"aba:021000021"`).
pub(crate) fn map_transaction(
    tx: &client::TellerTransaction,
    currency: &str,
    bank_identifier: &str,
) -> anyhow::Result<Transaction> {
    map_raw_transaction(tx, currency, bank_identifier).map(|record| record.transaction)
}

/// Map a Teller transaction to a raw record (RFC-0021): the domain
/// [`Transaction`] and the direction the sign of the reported amount gave,
/// before the amount lost it. Negative is an outflow, as `is_spending` reads
/// it; a zero amount has no direction.
pub(crate) fn map_raw_transaction(
    tx: &client::TellerTransaction,
    currency: &str,
    bank_identifier: &str,
) -> anyhow::Result<RawRecord> {
    let amount: f64 = tx
        .amount
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid Teller amount '{}': {e}", tx.amount))?;

    // Teller renders outflows (consumer spending) as negative amounts on
    // depository accounts. The sign convention is under-specified in Teller's
    // docs, so this keys `is_spending` off the negative sign and is pinned by a
    // unit test — verify against the sandbox before relying on it in prod.
    let is_spending = amount < 0.0;
    let money: Money = (amount.abs(), currency.to_string()).try_into()?;

    let status = match tx.status.as_str() {
        "posted" => TransactionStatus::TransactionStatusPosted,
        "pending" => TransactionStatus::TransactionStatusPending,
        _ => TransactionStatus::TransactionStatusUnspecified,
    };

    // Teller exposes a single `date`; use it for both initiation and
    // settlement. Pending transactions may be re-dated/updated when they post,
    // so track them as mutable; posted transactions are immutable.
    let date = parse_teller_date(&tx.date)?;
    let is_mutable = matches!(status, TransactionStatus::TransactionStatusPending);

    let direction = if money.base == 0 && money.atto == 0 {
        Direction::Unspecified
    } else if amount < 0.0 {
        Direction::Outflow
    } else {
        Direction::Inflow
    };

    Ok(RawRecord {
        transaction: Transaction::new(
            tx.id.clone(),
            bank_identifier.to_string(),
            money,
            Some(date),
            Some(date),
            tx.description.clone(),
            status,
            is_spending,
            is_mutable,
        ),
        direction,
    })
}

/// Parse a Teller `YYYY-MM-DD` date as midnight UTC.
fn parse_teller_date(s: &str) -> anyhow::Result<DateTime<Utc>> {
    let naive = NaiveDate::parse_from_str(s, "%Y-%m-%d")
        .map_err(|e| anyhow::anyhow!("invalid Teller date '{s}': {e}"))?;
    Ok(naive
        .and_hms_opt(0, 0, 0)
        .expect("midnight is a valid time")
        .and_utc())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{TellerAccount, TellerInstitution, TellerTransaction};

    fn sample_tx(amount: &str, status: &str) -> TellerTransaction {
        TellerTransaction {
            id: "txn_1".to_string(),
            account_id: "acc_1".to_string(),
            amount: amount.to_string(),
            date: "2026-01-15".to_string(),
            description: "STARBUCKS".to_string(),
            status: status.to_string(),
            transaction_type: Some("card_payment".to_string()),
            running_balance: Some("100.00".to_string()),
            details: None,
        }
    }

    #[test]
    fn map_account_uses_last_four_as_mask_and_no_urn() {
        let account = TellerAccount {
            id: "acc_1".to_string(),
            enrollment_id: "enr_1".to_string(),
            name: "Checking".to_string(),
            account_type: "depository".to_string(),
            subtype: Some("checking".to_string()),
            currency: "USD".to_string(),
            last_four: Some("1234".to_string()),
            status: Some("open".to_string()),
            institution: TellerInstitution {
                id: "chase".to_string(),
                name: "Chase".to_string(),
            },
        };
        let mapped = map_account(&account);
        assert_eq!(mapped.id, "acc_1");
        assert_eq!(mapped.name.as_deref(), Some("Checking"));
        assert_eq!(mapped.mask.as_deref(), Some("1234"));
        assert!(mapped.urn.is_none());
    }

    #[test]
    fn negative_amount_is_spending_and_uses_magnitude() {
        let tx = sample_tx("-12.34", "posted");
        let mapped = map_transaction(&tx, "USD", "aba:021000021").unwrap();
        assert!(mapped.is_spending);
        assert_eq!(mapped.amount.base, 12);
        assert_eq!(mapped.amount.atto, 340_000_000_000_000_000);
        assert_eq!(mapped.bank_identifier, "aba:021000021");
        assert_eq!(mapped.status, TransactionStatus::TransactionStatusPosted);
        assert!(!mapped.is_mutable);
    }

    #[test]
    fn positive_amount_is_not_spending() {
        let tx = sample_tx("250.00", "posted");
        let mapped = map_transaction(&tx, "USD", "aba:021000021").unwrap();
        assert!(!mapped.is_spending);
        assert_eq!(mapped.amount.base, 250);
    }

    /// RFC-0021: the direction is the sign the amount lost, and a zero
    /// amount has none.
    #[test]
    fn raw_direction_is_the_sign_of_the_reported_amount() {
        for (amount, direction) in [
            ("-12.34", Direction::Outflow),
            ("250.00", Direction::Inflow),
            ("0.00", Direction::Unspecified),
            ("-0.00", Direction::Unspecified),
        ] {
            let record =
                map_raw_transaction(&sample_tx(amount, "posted"), "USD", "aba:021000021").unwrap();
            assert_eq!(record.direction, direction, "{amount}");
        }
    }

    /// The sync's mapper is the raw one without the direction: the same
    /// transaction, so the same content hash.
    #[test]
    fn raw_mapping_keeps_the_sync_transaction() {
        let tx = sample_tx("-12.34", "posted");
        let synced = map_transaction(&tx, "USD", "aba:021000021").unwrap();
        let raw = map_raw_transaction(&tx, "USD", "aba:021000021").unwrap();
        assert_eq!(raw.transaction.content_hash, synced.content_hash);
        assert_eq!(raw.transaction.id_hash, synced.id_hash);
    }

    #[test]
    fn pending_transactions_are_mutable() {
        let tx = sample_tx("-5.00", "pending");
        let mapped = map_transaction(&tx, "USD", "aba:021000021").unwrap();
        assert_eq!(mapped.status, TransactionStatus::TransactionStatusPending);
        assert!(mapped.is_mutable);
    }

    #[test]
    fn invalid_amount_is_an_error() {
        let tx = sample_tx("not-a-number", "posted");
        assert!(map_transaction(&tx, "USD", "aba:021000021").is_err());
    }

    #[test]
    fn batch_info_from_start_date_has_zero_sequence() {
        let start = Utc::now();
        let info = TellerBatchInfo::try_from_after(After::StartDate(start)).unwrap();
        assert_eq!(info.start_date, start);
        assert_eq!(info.previous_sequence, 0);
        assert!(info.from_id.is_none());
    }

    #[test]
    fn batch_info_from_cursor_resumes_from_oldest_mutable() {
        // A resume cursor carries the oldest mutable transaction timestamp;
        // try_from_after must restore it as the next window's start_date.
        let oldest = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        let end = DateTime::from_timestamp(1_700_100_000, 0).unwrap();
        let cursor =
            CursorState::new_from_consent("c-1", "acc-1", Some(oldest), end, 3, 20_231_116)
                .encode(&bdp_sync_adapter::cursor::CursorKeys::installed([0x5C; 32]))
                .unwrap();

        let info = TellerBatchInfo::try_from_after(After::Cursor(cursor)).unwrap();
        assert_eq!(info.start_date, oldest);
        assert_eq!(info.previous_sequence, 3);
    }

    #[test]
    fn batch_info_from_invalid_cursor_errors() {
        let err = TellerBatchInfo::try_from_after(After::Cursor("not-a-cursor".to_string()));
        assert!(matches!(err, Err(DomainError::InvalidCursor { .. })));
    }
}
