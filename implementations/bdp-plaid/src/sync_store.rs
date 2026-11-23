//! [`PlaidSyncStore`]: the account sync states of RFC-0020, one per issued
//! cursor, in the sealed `plaid_sync` namespace.

use std::future::Future;

use bdp_integration::error::DomainError;
use bdp_kv_store::{KvError, KvStore};
use bdp_store::versioned;
use tracing::warn;

use crate::sync_state::AccountSyncState;

pub const PLAID_SYNC_NAMESPACE: &str = "plaid_sync";

const MAGIC: &[u8; 4] = b"BDPS";
const VERSION: u8 = 1;

/// Account sync states, by the client cursor whose sync wrote them.
pub trait PlaidSyncStore: Send + Sync {
    fn load(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &str,
    ) -> impl Future<Output = Result<Option<AccountSyncState>, DomainError>> + Send;

    fn store(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &str,
        state: &AccountSyncState,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    fn delete(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &str,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;
}

/// [`PlaidSyncStore`] over a [`KvStore`] namespace, keyed
/// `{consent_id}:{account_id}:{cursor}` so the consent eraser finds it.
#[derive(Debug)]
pub struct PlaidSyncStoreKv<S> {
    store: S,
}

impl<S: KvStore> PlaidSyncStoreKv<S> {
    pub fn new(store: S) -> Self {
        Self { store }
    }

    fn key(consent_id: &str, account_id: &str, cursor: &str) -> Vec<u8> {
        format!("{consent_id}:{account_id}:{cursor}").into_bytes()
    }
}

fn kv_to_domain(e: &KvError) -> DomainError {
    DomainError::Internal {
        message: e.to_string(),
    }
}

impl<S: KvStore> PlaidSyncStore for PlaidSyncStoreKv<S> {
    async fn load(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &str,
    ) -> Result<Option<AccountSyncState>, DomainError> {
        let key = Self::key(consent_id, account_id, cursor);
        let Some(bytes) = self.store.get(&key).await.map_err(|e| kv_to_domain(&e))? else {
            return Ok(None);
        };
        // An unreadable state costs a fresh drain, like a lost one (RFC-0020 R5).
        Ok(versioned::deserialize(MAGIC, VERSION, &bytes)
            .inspect_err(|e| {
                warn!(consent_id, account_id, error = %e, "Unreadable Plaid sync state, treated as lost");
            })
            .ok())
    }

    async fn store(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &str,
        state: &AccountSyncState,
    ) -> Result<(), DomainError> {
        let key = Self::key(consent_id, account_id, cursor);
        let value = versioned::serialize(MAGIC, VERSION, state)?;
        self.store
            .put(&key, &value)
            .await
            .map_err(|e| kv_to_domain(&e))
    }

    async fn delete(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &str,
    ) -> Result<(), DomainError> {
        let key = Self::key(consent_id, account_id, cursor);
        self.store.delete(&key).await.map_err(|e| kv_to_domain(&e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync_state::{Held, StoredTransaction};
    use bdp_integration::transaction::{Transaction, TransactionStatus};
    use bdp_integration::types::{Currency, Money};
    use bdp_kv_store::NamespaceConfig;
    use bdp_kv_store_inmemory::{InMemoryBackend, InMemoryNamespace};
    use chrono::{TimeZone, Utc};
    use std::collections::BTreeMap;

    fn store() -> PlaidSyncStoreKv<InMemoryNamespace> {
        let backend = InMemoryBackend::open(&[NamespaceConfig::new("plaid_sync")]);
        PlaidSyncStoreKv::new(backend.namespace("plaid_sync"))
    }

    fn state(plaid_cursor: &str) -> AccountSyncState {
        let held = Transaction::new(
            "tx-1".to_string(),
            "bic:X".to_string(),
            Money {
                currency: Currency::Euro,
                base: 12,
                atto: 340_000_000_000_000_000,
            },
            None,
            Some(Utc.with_ymd_and_hms(2026, 9, 11, 9, 30, 0).unwrap()),
            "Coffee".to_string(),
            TransactionStatus::TransactionStatusPending,
            true,
            true,
        );
        AccountSyncState {
            plaid_cursor: plaid_cursor.to_string(),
            consumed_till: Utc.with_ymd_and_hms(2026, 9, 11, 0, 0, 0).unwrap(),
            predecessor: Some("k0".to_string()),
            held: BTreeMap::from([
                (
                    "tx-1".to_string(),
                    Held::Added(StoredTransaction::from(held)),
                ),
                ("tx-2".to_string(), Held::Removed),
            ]),
        }
    }

    #[tokio::test]
    async fn store_then_load_round_trips() {
        let store = store();
        store.store("c1", "a1", "k1", &state("p1")).await.unwrap();

        assert_eq!(
            store.load("c1", "a1", "k1").await.unwrap(),
            Some(state("p1"))
        );
    }

    #[tokio::test]
    async fn load_of_a_missing_cursor_is_none() {
        let store = store();
        store.store("c1", "a1", "k1", &state("p1")).await.unwrap();

        assert_eq!(store.load("c1", "a2", "k1").await.unwrap(), None);
        assert_eq!(store.load("c1", "a1", "k2").await.unwrap(), None);
    }

    #[tokio::test]
    async fn store_replaces_the_state_under_the_same_cursor() {
        let store = store();
        store.store("c1", "a1", "k1", &state("p1")).await.unwrap();
        store.store("c1", "a1", "k1", &state("p2")).await.unwrap();

        assert_eq!(
            store.load("c1", "a1", "k1").await.unwrap(),
            Some(state("p2"))
        );
    }

    #[tokio::test]
    async fn delete_removes_only_that_cursor() {
        let store = store();
        store.store("c1", "a1", "k1", &state("p1")).await.unwrap();
        store.store("c1", "a1", "k2", &state("p2")).await.unwrap();

        store.delete("c1", "a1", "k1").await.unwrap();

        assert_eq!(store.load("c1", "a1", "k1").await.unwrap(), None);
        assert_eq!(
            store.load("c1", "a1", "k2").await.unwrap(),
            Some(state("p2"))
        );
    }

    #[tokio::test]
    async fn an_unreadable_state_loads_as_lost() {
        let backend = InMemoryBackend::open(&[NamespaceConfig::new("plaid_sync")]);
        let store = PlaidSyncStoreKv::new(backend.namespace("plaid_sync"));
        let mut other_version = versioned::serialize(MAGIC, VERSION + 1, &state("p1")).unwrap();
        for (cursor, bytes) in [
            ("k1", b"garbage".to_vec()),
            ("k2", std::mem::take(&mut other_version)),
        ] {
            backend
                .namespace("plaid_sync")
                .put(format!("c1:a1:{cursor}").as_bytes(), &bytes)
                .await
                .unwrap();

            assert_eq!(store.load("c1", "a1", cursor).await.unwrap(), None);
        }
    }

    #[tokio::test]
    async fn delete_of_a_missing_cursor_is_ok() {
        assert!(store().delete("c1", "a1", "k1").await.is_ok());
    }
}
