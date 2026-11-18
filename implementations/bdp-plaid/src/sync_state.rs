//! RFC-0020's account sync state: what an account's Plaid stream reported
//! and the submitter has not received yet, with [`apply`] and [`reduce`].

use std::collections::BTreeMap;

use bdp_integration::transaction::{Transaction, TransactionChange, TransactionStatus};
use bdp_integration::types::{Currency, Money};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// A held transaction: every field of the mapped [`Transaction`] except the
/// bank identifier, which belongs to the account and is stamped on release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StoredTransaction {
    id: String,
    #[serde(with = "StatusDef")]
    status: TransactionStatus,
    #[serde(with = "MoneyDef")]
    amount: Money,
    settlement_date: Option<DateTime<Utc>>,
    is_spending: bool,
    is_mutable: bool,
    name: String,
    initiation_date: Option<DateTime<Utc>>,
}

impl From<Transaction> for StoredTransaction {
    fn from(tx: Transaction) -> Self {
        Self {
            id: tx.id,
            status: tx.status,
            amount: tx.amount,
            settlement_date: tx.settlement_date,
            is_spending: tx.is_spending,
            is_mutable: tx.is_mutable,
            name: tx.name,
            initiation_date: tx.initiation_date,
        }
    }
}

impl StoredTransaction {
    /// The transaction as it was mapped, stamped with the account's current
    /// bank identifier.
    pub(crate) fn into_transaction(self, bank_identifier: &str) -> Transaction {
        Transaction::new(
            self.id,
            bank_identifier.to_owned(),
            self.amount,
            self.initiation_date,
            self.settlement_date,
            self.name,
            self.status,
            self.is_spending,
            self.is_mutable,
        )
    }
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "TransactionStatus")]
#[expect(
    clippy::enum_variant_names,
    reason = "serde's remote derive needs TransactionStatus's own variant names"
)]
enum StatusDef {
    TransactionStatusUnspecified,
    TransactionStatusPending,
    TransactionStatusPosted,
    TransactionStatusCancelled,
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "Money")]
struct MoneyDef {
    #[serde(with = "currency_code")]
    currency: Currency,
    base: u64,
    atto: u64,
}

/// The ISO 4217 numeric code; `iso4217_static`'s own helper needs a
/// self-describing format, which bincode is not.
mod currency_code {
    use bdp_integration::types::Currency;
    use serde::de::{Error, Unexpected};
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(
        currency: &Currency,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_u16(*currency as u16)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Currency, D::Error> {
        let code = u16::deserialize(deserializer)?;
        Currency::try_from(code).map_err(|_| {
            D::Error::invalid_value(
                Unexpected::Unsigned(code.into()),
                &"an ISO 4217 numeric code",
            )
        })
    }
}

/// A change received and not yet delivered: one entry per transaction, with
/// its latest content and whether the submitter has seen it before.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Held {
    /// Never delivered.
    Added(StoredTransaction),
    /// Delivered before, changed since.
    Modified(StoredTransaction),
    /// Removed by Plaid since the last sync.
    Removed,
}

impl Held {
    fn settlement_date(&self) -> Option<DateTime<Utc>> {
        match self {
            Held::Added(tx) | Held::Modified(tx) => tx.settlement_date,
            Held::Removed => None,
        }
    }
}

/// What a sync leaves for the next one on its cursor chain, stored under the
/// client cursor it issued.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSyncState {
    /// The account stream's cursor, from a page with `has_more = false`.
    pub(crate) plaid_cursor: String,
    /// The `end_timestamp` of the window that wrote this state.
    pub(crate) consumed_till: DateTime<Utc>,
    /// The incoming cursor of the sync that wrote this state.
    pub(crate) predecessor: Option<String>,
    pub(crate) held: BTreeMap<String, Held>,
}

/// One entry of a `/transactions/sync` page, mapped.
#[derive(Debug, Clone)]
pub(crate) enum Event {
    Added(StoredTransaction),
    Modified(StoredTransaction),
    Removed(String),
}

/// Fold one of Plaid's changes into `held` (RFC-0020 "apply").
pub(crate) fn apply(held: &mut BTreeMap<String, Held>, event: Event) {
    match event {
        Event::Added(tx) => {
            let next = match held.get(&tx.id) {
                None | Some(Held::Added(_)) => Held::Added,
                Some(Held::Modified(_) | Held::Removed) => Held::Modified,
            };
            held.insert(tx.id.clone(), next(tx));
        }
        Event::Modified(tx) => {
            let next = match held.get(&tx.id) {
                Some(Held::Added(_)) => Held::Added,
                None | Some(Held::Modified(_) | Held::Removed) => Held::Modified,
            };
            held.insert(tx.id.clone(), next(tx));
        }
        Event::Removed(id) => {
            if matches!(held.get(&id), Some(Held::Added(_))) {
                held.remove(&id);
            } else {
                held.insert(id, Held::Removed);
            }
        }
    }
}

/// The lower bound of a window, below which entries are dropped unsent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lower {
    /// A chain's later syncs: everything up to the end is released.
    Unbounded,
    /// A first sync: nothing settled before its start (RFC-0019 B2).
    Start(DateTime<Utc>),
    /// A state rebuilt from a fresh stream: an `Added` settled at or before
    /// this was delivered by an earlier sync.
    Delivered(DateTime<Utc>),
}

/// The window a sync releases.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Window {
    pub(crate) end: DateTime<Utc>,
    pub(crate) lower: Lower,
}

/// What [`reduce`] did with each entry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Released {
    pub(crate) released: u64,
    pub(crate) removed: u64,
    pub(crate) held: u64,
    pub(crate) pre_start: u64,
    pub(crate) already_delivered: u64,
}

/// Release from `held` what `window` covers, in transaction-id order
/// (RFC-0020 "reduce"). Entries settled after the window end stay held.
pub(crate) fn reduce(
    held: &mut BTreeMap<String, Held>,
    window: &Window,
    bank_identifier: &str,
) -> (Vec<TransactionChange>, Released) {
    let mut changes = Vec::new();
    let mut released = Released::default();
    for (id, entry) in std::mem::take(held) {
        let settled = entry.settlement_date();
        match (window.lower, entry) {
            (_, Held::Removed) => {
                released.removed += 1;
                let id_hash = Sha256::digest(id.as_bytes()).into();
                changes.push(TransactionChange::Removed { id, id_hash });
            }
            (Lower::Start(start), _) if settled.is_some_and(|at| at < start) => {
                released.pre_start += 1;
            }
            (Lower::Delivered(till), Held::Added(_)) if settled.is_some_and(|at| at <= till) => {
                released.already_delivered += 1;
            }
            (_, entry) if settled.is_some_and(|at| at > window.end) => {
                released.held += 1;
                held.insert(id, entry);
            }
            (_, Held::Added(tx)) => {
                released.released += 1;
                changes.push(TransactionChange::Added(
                    tx.into_transaction(bank_identifier),
                ));
            }
            (_, Held::Modified(tx)) => {
                released.released += 1;
                changes.push(TransactionChange::Modified(
                    tx.into_transaction(bank_identifier),
                ));
            }
        }
    }
    (changes, released)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{PersonalFinanceCategory, PlaidTransaction};
    use crate::integration::plaid_transaction_to_domain;
    use bdp_integration::types::Currency;
    use chrono::{Duration, TimeZone};

    fn end() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 9, 11, 0, 0, 0).unwrap()
    }

    fn stored(id: &str, settled: Option<DateTime<Utc>>) -> StoredTransaction {
        StoredTransaction::from(Transaction::new(
            id.to_string(),
            "bic:X".to_string(),
            Money {
                currency: Currency::UsDollar,
                base: 4,
                atto: 500_000_000_000_000_000,
            },
            None,
            settled,
            "Coffee".to_string(),
            TransactionStatus::TransactionStatusPosted,
            true,
            true,
        ))
    }

    fn window(lower: Lower) -> Window {
        Window { end: end(), lower }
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

    #[test]
    fn stored_transaction_rebuilds_the_mapped_transaction() {
        let tx = PlaidTransaction {
            transaction_id: "tx-1".to_string(),
            account_id: "acct-1".to_string(),
            amount: 12.34,
            iso_currency_code: Some("EUR".to_string()),
            unofficial_currency_code: None,
            date: "2026-09-10".to_string(),
            datetime: Some("2026-09-10T14:05:09Z".to_string()),
            authorized_date: Some("2026-09-09".to_string()),
            authorized_datetime: None,
            name: "Coffee Shop".to_string(),
            pending: true,
            pending_transaction_id: None,
            merchant_name: Some("Bean Co".to_string()),
            personal_finance_category: Some(PersonalFinanceCategory {
                primary: "FOOD_AND_DRINK".to_string(),
                detailed: "FOOD_AND_DRINK_COFFEE".to_string(),
            }),
        };
        let mapped = plaid_transaction_to_domain(&tx, "bic:X").unwrap();

        let rebuilt = StoredTransaction::from(mapped.clone()).into_transaction("bic:X");

        assert_eq!(rebuilt.id, mapped.id);
        assert_eq!(rebuilt.bank_identifier, mapped.bank_identifier);
        assert_eq!(rebuilt.amount, mapped.amount);
        assert_eq!(rebuilt.initiation_date, mapped.initiation_date);
        assert_eq!(rebuilt.settlement_date, mapped.settlement_date);
        assert_eq!(rebuilt.name, mapped.name);
        assert_eq!(rebuilt.status, mapped.status);
        assert_eq!(rebuilt.is_spending, mapped.is_spending);
        assert_eq!(rebuilt.is_mutable, mapped.is_mutable);
        assert_eq!(rebuilt.id_hash, mapped.id_hash);
        assert_eq!(rebuilt.content_hash, mapped.content_hash);
    }

    #[test]
    fn stored_transaction_keeps_is_mutable() {
        let mut tx = stored("m", Some(end())).into_transaction("bic:X");
        tx = Transaction::new(
            tx.id,
            tx.bank_identifier,
            tx.amount,
            tx.initiation_date,
            tx.settlement_date,
            tx.name,
            tx.status,
            tx.is_spending,
            false,
        );

        assert!(
            !StoredTransaction::from(tx)
                .into_transaction("bic:X")
                .is_mutable
        );
    }

    #[test]
    fn apply_follows_the_rfc_table() {
        let old = stored("t", Some(end()));
        let new = stored("t", Some(end() + Duration::hours(1)));
        let event = |kind: &str| match kind {
            "added" => Event::Added(new.clone()),
            "modified" => Event::Modified(new.clone()),
            _ => Event::Removed("t".to_string()),
        };
        let rows: [(Option<Held>, &str, Option<Held>); 12] = [
            (None, "added", Some(Held::Added(new.clone()))),
            (None, "modified", Some(Held::Modified(new.clone()))),
            (None, "removed", Some(Held::Removed)),
            (
                Some(Held::Added(old.clone())),
                "added",
                Some(Held::Added(new.clone())),
            ),
            (
                Some(Held::Added(old.clone())),
                "modified",
                Some(Held::Added(new.clone())),
            ),
            (Some(Held::Added(old.clone())), "removed", None),
            (
                Some(Held::Modified(old.clone())),
                "added",
                Some(Held::Modified(new.clone())),
            ),
            (
                Some(Held::Modified(old.clone())),
                "modified",
                Some(Held::Modified(new.clone())),
            ),
            (
                Some(Held::Modified(old.clone())),
                "removed",
                Some(Held::Removed),
            ),
            (
                Some(Held::Removed),
                "added",
                Some(Held::Modified(new.clone())),
            ),
            (
                Some(Held::Removed),
                "modified",
                Some(Held::Modified(new.clone())),
            ),
            (Some(Held::Removed), "removed", Some(Held::Removed)),
        ];
        for (prior, kind, expected) in rows {
            let mut held = BTreeMap::new();
            if let Some(prior) = prior.clone() {
                held.insert("t".to_string(), prior);
            }
            apply(&mut held, event(kind));
            assert_eq!(held.get("t"), expected.as_ref(), "{prior:?} then {kind}");
        }
    }

    #[test]
    fn reduce_emits_removed_and_in_window_entries_and_keeps_post_end() {
        let mut held = BTreeMap::from([
            (
                "a".to_string(),
                Held::Added(stored("a", Some(end() - Duration::seconds(1)))),
            ),
            ("b".to_string(), Held::Modified(stored("b", Some(end())))),
            ("c".to_string(), Held::Removed),
            (
                "d".to_string(),
                Held::Added(stored("d", Some(end() + Duration::seconds(1)))),
            ),
        ]);

        let (changes, released) = reduce(&mut held, &window(Lower::Unbounded), "bic:X");

        assert_eq!(ids(&changes), ["added a", "modified b", "removed c"]);
        let TransactionChange::Removed { id_hash, .. } = &changes[2] else {
            unreachable!()
        };
        assert_eq!(*id_hash, <[u8; 32]>::from(Sha256::digest(b"c")));
        assert_eq!(held.keys().collect::<Vec<_>>(), ["d"]);
        assert_eq!(
            released,
            Released {
                released: 2,
                removed: 1,
                held: 1,
                pre_start: 0,
                already_delivered: 0,
            }
        );
    }

    #[test]
    fn reduce_drops_pre_start_entries_on_a_first_sync() {
        let start = end() - Duration::hours(24);
        let mut held = BTreeMap::from([
            (
                "e".to_string(),
                Held::Added(stored("e", Some(start - Duration::seconds(1)))),
            ),
            ("f".to_string(), Held::Added(stored("f", Some(start)))),
        ]);

        let (changes, released) = reduce(&mut held, &window(Lower::Start(start)), "bic:X");

        assert_eq!(ids(&changes), ["added f"]);
        assert!(held.is_empty());
        assert_eq!((released.pre_start, released.released), (1, 1));
    }

    #[test]
    fn reduce_drops_already_delivered_added_entries_of_a_rebuilt_state() {
        let till = end() - Duration::hours(24);
        let mut held = BTreeMap::from([
            ("g".to_string(), Held::Added(stored("g", Some(till)))),
            (
                "h".to_string(),
                Held::Added(stored("h", Some(till + Duration::seconds(1)))),
            ),
            (
                "i".to_string(),
                Held::Modified(stored("i", Some(till - Duration::seconds(1)))),
            ),
        ]);

        let (changes, released) = reduce(&mut held, &window(Lower::Delivered(till)), "bic:X");

        assert_eq!(ids(&changes), ["added h", "modified i"]);
        assert!(held.is_empty());
        assert_eq!((released.already_delivered, released.released), (1, 2));
    }

    #[test]
    fn reduce_releases_a_late_entry_without_a_lower_bound() {
        let mut held = BTreeMap::from([(
            "j".to_string(),
            Held::Added(stored("j", Some(end() - Duration::days(10)))),
        )]);

        let (changes, _) = reduce(&mut held, &window(Lower::Unbounded), "bic:X");

        assert_eq!(ids(&changes), ["added j"]);
    }

    #[test]
    fn reduce_releases_an_entry_without_a_settlement_date() {
        let mut held = BTreeMap::from([("k".to_string(), Held::Added(stored("k", None)))]);

        let (changes, _) = reduce(&mut held, &window(Lower::Unbounded), "bic:X");

        assert_eq!(ids(&changes), ["added k"]);
    }

    #[test]
    fn released_transactions_carry_the_release_time_bank_identifier() {
        let mut held = BTreeMap::from([("l".to_string(), Held::Added(stored("l", Some(end()))))]);

        let (changes, _) = reduce(&mut held, &window(Lower::Unbounded), "bic:B");

        let TransactionChange::Added(tx) = &changes[0] else {
            unreachable!()
        };
        assert_eq!(tx.bank_identifier, "bic:B");
    }
}
