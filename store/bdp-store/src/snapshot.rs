//! [`SnapshotStore`] adapter backed by [`KvStore`].

use bdp_integration::error::DomainError;
use bdp_integration::transaction::Snapshot;
use bdp_kv_store::KvStore;
use bdp_sync_adapter::SnapshotStore;

use crate::account_key::account_key_part;
use crate::{deserialize, kv_to_domain, serialize};

/// [`SnapshotStore`] implementation backed by a [`KvStore`] namespace.
///
/// Key format: `{consent_id}:{account_id}:{cursor}`.
/// Value format: bincode-serialized [`Snapshot`].
#[derive(Debug)]
pub struct SnapshotStoreKv<S> {
    store: S,
}

impl<S: KvStore> SnapshotStoreKv<S> {
    pub fn new(store: S) -> Self {
        Self { store }
    }

    fn key(consent_id: &str, account_id: &str, cursor: &str) -> Vec<u8> {
        format!("{}:{}:{}", consent_id, account_key_part(account_id), cursor).into_bytes()
    }
}

impl<S: KvStore> SnapshotStore for SnapshotStoreKv<S> {
    async fn load(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &str,
    ) -> Result<Option<Snapshot>, DomainError> {
        let key = Self::key(consent_id, account_id, cursor);
        match self.store.get(&key).await.map_err(|e| kv_to_domain(&e))? {
            Some(bytes) => Ok(Some(deserialize(&bytes)?)),
            None => Ok(None),
        }
    }

    async fn store(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &str,
        snapshot: &Snapshot,
    ) -> Result<(), DomainError> {
        let key = Self::key(consent_id, account_id, cursor);
        let value = serialize(snapshot)?;
        self.store
            .put(&key, &value)
            .await
            .map_err(|e| kv_to_domain(&e))
    }
}

// ── Tests ──────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use bdp_integration::transaction::{SnapshotEntry, Transaction, TransactionStatus, NO_CURSOR};
    use bdp_integration::types::{Currency, Money};
    use bdp_kv_store::NamespaceConfig;
    use bdp_kv_store_inmemory::InMemoryBackend;
    use chrono::{TimeZone, Utc};

    fn make_tx(id: &str, name: &str, amount_base: u64) -> Transaction {
        Transaction::new(
            id.to_string(),
            "BCEELU21".to_string(),
            Money {
                currency: Currency::Euro,
                base: amount_base,
                atto: 0,
            },
            Some(
                Utc.with_ymd_and_hms(2024, 1, 15, 10, 0, 0)
                    .single()
                    .unwrap(),
            ),
            Some(
                Utc.with_ymd_and_hms(2024, 1, 15, 14, 0, 0)
                    .single()
                    .unwrap(),
            ),
            name.to_string(),
            TransactionStatus::TransactionStatusPosted,
            false,
            true,
        )
    }

    fn make_snapshot(txs: &[Transaction]) -> Snapshot {
        txs.iter()
            .map(|tx| {
                (
                    tx.id.clone(),
                    SnapshotEntry {
                        content_hash: tx.content_hash,
                        mutable: tx.is_mutable,
                    },
                )
            })
            .collect()
    }

    fn make_store() -> SnapshotStoreKv<bdp_kv_store_inmemory::InMemoryNamespace> {
        let backend = InMemoryBackend::open(&[NamespaceConfig::new("snapshots")]);
        SnapshotStoreKv::new(backend.namespace("snapshots"))
    }

    #[tokio::test]
    async fn test_load_empty_returns_none() {
        let store = make_store();
        let result = SnapshotStore::load(&store, "consent-1", "account-1", "cursor-1")
            .await
            .unwrap();
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn test_store_and_load() {
        let store = make_store();
        let tx1 = make_tx("tx-1", "Coffee", 5);
        let tx2 = make_tx("tx-2", "Lunch", 15);
        let snapshot = make_snapshot(&[tx1, tx2]);

        SnapshotStore::store(&store, "consent-1", "account-1", "cursor-1", &snapshot)
            .await
            .unwrap();

        let loaded = SnapshotStore::load(&store, "consent-1", "account-1", "cursor-1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded.get("tx-1"), snapshot.get("tx-1"));
        assert_eq!(loaded.get("tx-2"), snapshot.get("tx-2"));
    }

    #[tokio::test]
    async fn test_store_replaces_previous_at_same_cursor() {
        let store = make_store();
        let snap_v1 = make_snapshot(&[make_tx("tx-1", "Coffee", 5)]);
        let snap_v2 = make_snapshot(&[make_tx("tx-2", "Lunch", 15)]);

        SnapshotStore::store(&store, "consent-1", "account-1", "cursor-1", &snap_v1)
            .await
            .unwrap();
        SnapshotStore::store(&store, "consent-1", "account-1", "cursor-1", &snap_v2)
            .await
            .unwrap();

        let loaded = SnapshotStore::load(&store, "consent-1", "account-1", "cursor-1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded.len(), 1);
        assert!(loaded.contains_key("tx-2"));
        assert!(!loaded.contains_key("tx-1"));
    }

    #[tokio::test]
    async fn test_separate_cursors() {
        let store = make_store();
        let snap_v1 = make_snapshot(&[make_tx("tx-1", "Coffee", 5)]);
        let snap_v2 = make_snapshot(&[make_tx("tx-2", "Lunch", 15)]);

        SnapshotStore::store(&store, "consent-1", "account-1", "cursor-1", &snap_v1)
            .await
            .unwrap();
        SnapshotStore::store(&store, "consent-1", "account-1", "cursor-2", &snap_v2)
            .await
            .unwrap();

        let loaded_v1 = SnapshotStore::load(&store, "consent-1", "account-1", "cursor-1")
            .await
            .unwrap()
            .unwrap();
        let loaded_v2 = SnapshotStore::load(&store, "consent-1", "account-1", "cursor-2")
            .await
            .unwrap()
            .unwrap();

        assert!(loaded_v1.contains_key("tx-1"));
        assert!(loaded_v2.contains_key("tx-2"));
    }

    #[tokio::test]
    async fn test_separate_accounts() {
        let store = make_store();
        let snap_a = make_snapshot(&[make_tx("tx-1", "Coffee", 5)]);
        let snap_b = make_snapshot(&[make_tx("tx-2", "Lunch", 15)]);

        SnapshotStore::store(&store, "consent-1", "account-A", "cursor-1", &snap_a)
            .await
            .unwrap();
        SnapshotStore::store(&store, "consent-1", "account-B", "cursor-1", &snap_b)
            .await
            .unwrap();

        let loaded_a = SnapshotStore::load(&store, "consent-1", "account-A", "cursor-1")
            .await
            .unwrap()
            .unwrap();
        let loaded_b = SnapshotStore::load(&store, "consent-1", "account-B", "cursor-1")
            .await
            .unwrap()
            .unwrap();

        assert!(loaded_a.contains_key("tx-1"));
        assert!(loaded_b.contains_key("tx-2"));
    }

    #[test]
    fn test_key_is_unchanged_for_an_account_without_the_delimiter() {
        type Store = SnapshotStoreKv<bdp_kv_store_inmemory::InMemoryNamespace>;
        assert_eq!(Store::key("c", "a1", "cur"), b"c:a1:cur");
        assert_eq!(Store::key("c", "a:1", "cur"), b"c::613a31:cur");
    }

    #[tokio::test]
    async fn test_account_with_a_delimiter_is_not_another_accounts_cursor() {
        let store = make_store();
        let snap = make_snapshot(&[make_tx("tx-1", "Coffee", 5)]);
        SnapshotStore::store(&store, "consent-1", "a:b", "c", &snap)
            .await
            .expect("store");

        let other = SnapshotStore::load(&store, "consent-1", "a", "b:c")
            .await
            .expect("load");
        assert!(other.is_none());
        let own = SnapshotStore::load(&store, "consent-1", "a:b", "c")
            .await
            .expect("load");
        assert!(own.is_some_and(|s| s.contains_key("tx-1")));
    }

    #[tokio::test]
    async fn test_no_cursor_sentinel() {
        let store = make_store();
        let snapshot = make_snapshot(&[make_tx("tx-1", "Coffee", 5)]);

        SnapshotStore::store(&store, "consent-1", "account-1", NO_CURSOR, &snapshot)
            .await
            .unwrap();

        let loaded = SnapshotStore::load(&store, "consent-1", "account-1", NO_CURSOR)
            .await
            .unwrap();
        assert!(loaded.is_some());

        let other = SnapshotStore::load(&store, "consent-1", "account-1", "cursor-1")
            .await
            .unwrap();
        assert!(other.is_none());
    }
}
