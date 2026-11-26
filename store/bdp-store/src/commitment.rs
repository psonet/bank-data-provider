//! [`SyncCommitmentStore`] adapter backed by [`KvStore`].

use std::marker::PhantomData;

use serde::de::DeserializeOwned;
use serde::Serialize;

use bdp_integration::error::DomainError;
use bdp_kv_store::{CasOutcome, KvStore};
use bdp_sync_commitment::SyncCommitmentStore;

use crate::account_key::account_key_part;
use crate::{deserialize, kv_to_domain, serialize};

/// [`SyncCommitmentStore`] implementation backed by a [`KvStore`] namespace.
///
/// Key format: `{consent_id}:{account_id}:{cursor}`.
/// Value format: bincode-serialized `State`.
///
/// Retention / eviction is handled by the underlying KV backend
/// (e.g. RocksDB native TTL) — this adapter does not manage it.
pub struct CommitmentStoreKv<S, State> {
    store: S,
    _state: PhantomData<State>,
}

impl<S: std::fmt::Debug, State> std::fmt::Debug for CommitmentStoreKv<S, State> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommitmentStoreKv")
            .field("store", &self.store)
            .finish()
    }
}

impl<S: KvStore, State> CommitmentStoreKv<S, State> {
    pub fn new(store: S) -> Self {
        Self {
            store,
            _state: PhantomData,
        }
    }

    fn key(consent_id: &str, account_id: &str, cursor: &str) -> Vec<u8> {
        format!("{}:{}:{}", consent_id, account_key_part(account_id), cursor).into_bytes()
    }
}

impl<S, State> SyncCommitmentStore<State> for CommitmentStoreKv<S, State>
where
    S: KvStore,
    State: Serialize + DeserializeOwned + Clone + Send + Sync,
{
    async fn load(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &str,
    ) -> Result<Option<State>, DomainError> {
        // TODO check against MO_CURSOR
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
        state: &State,
    ) -> Result<(), DomainError> {
        let key = Self::key(consent_id, account_id, cursor);
        let value = serialize(state)?;
        self.store
            .put(&key, &value)
            .await
            .map_err(|e| kv_to_domain(&e))
    }

    async fn version(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &str,
    ) -> Result<Option<u64>, DomainError> {
        let key = Self::key(consent_id, account_id, cursor);
        let held = self
            .store
            .get_versioned(&key)
            .await
            .map_err(|e| kv_to_domain(&e))?;
        Ok(held.map(|held| held.version))
    }

    async fn store_if_version(
        &self,
        consent_id: &str,
        account_id: &str,
        cursor: &str,
        state: &State,
        expected: Option<u64>,
    ) -> Result<bool, DomainError> {
        let key = Self::key(consent_id, account_id, cursor);
        let value = serialize(state)?;
        let outcome = self
            .store
            .put_if_version(&key, expected, &value)
            .await
            .map_err(|e| kv_to_domain(&e))?;
        Ok(matches!(outcome, CasOutcome::Stored { .. }))
    }
}

// ── Tests ──────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use bdp_kv_store::NamespaceConfig;
    use bdp_kv_store_inmemory::InMemoryBackend;

    fn make_store() -> CommitmentStoreKv<bdp_kv_store_inmemory::InMemoryNamespace, Vec<u8>> {
        let backend = InMemoryBackend::open(&[NamespaceConfig::new("sync_state")]);
        CommitmentStoreKv::new(backend.namespace("sync_state"))
    }

    #[tokio::test]
    async fn test_load_missing_returns_none() {
        let store = make_store();
        let result = SyncCommitmentStore::load(&store, "consent-1", "account-1", "cursor-1")
            .await
            .unwrap();
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn test_store_and_load_roundtrip() {
        let store = make_store();
        let data = vec![1u8, 2, 3, 4];

        SyncCommitmentStore::store(&store, "consent-1", "account-1", "cursor-1", &data)
            .await
            .unwrap();

        let loaded = SyncCommitmentStore::load(&store, "consent-1", "account-1", "cursor-1")
            .await
            .unwrap();
        assert_eq!(loaded, Some(data));
    }

    #[tokio::test]
    async fn test_store_if_version_refuses_a_cursor_written_since_its_version_was_read() {
        let store = make_store();
        let (consent, account, cursor) = ("consent-1", "account-1", "cursor-1");

        let absent = store.version(consent, account, cursor).await.unwrap();
        assert_eq!(absent, None);
        for (data, stored) in [(vec![1u8], true), (vec![2u8], false)] {
            let wrote = store
                .store_if_version(consent, account, cursor, &data, absent)
                .await
                .unwrap();
            assert_eq!(wrote, stored);
        }

        let held = store.version(consent, account, cursor).await.unwrap();
        for (data, stored) in [(vec![3u8], true), (vec![4u8], false)] {
            let wrote = store
                .store_if_version(consent, account, cursor, &data, held)
                .await
                .unwrap();
            assert_eq!(wrote, stored);
        }
        let loaded = SyncCommitmentStore::load(&store, consent, account, cursor)
            .await
            .unwrap();
        assert_eq!(loaded, Some(vec![3u8]));
    }

    #[tokio::test]
    async fn test_separate_consent_account_scopes() {
        let store = make_store();
        let data_a = vec![10u8];
        let data_b = vec![20u8];

        SyncCommitmentStore::store(&store, "consent-1", "account-A", "cursor-1", &data_a)
            .await
            .unwrap();
        SyncCommitmentStore::store(&store, "consent-1", "account-B", "cursor-1", &data_b)
            .await
            .unwrap();

        let loaded_a = SyncCommitmentStore::load(&store, "consent-1", "account-A", "cursor-1")
            .await
            .unwrap()
            .unwrap();
        let loaded_b = SyncCommitmentStore::load(&store, "consent-1", "account-B", "cursor-1")
            .await
            .unwrap()
            .unwrap();

        assert_eq!(loaded_a, data_a);
        assert_eq!(loaded_b, data_b);
    }

    #[tokio::test]
    async fn test_multiple_cursors_per_account() {
        let store = make_store();

        SyncCommitmentStore::store(&store, "consent-1", "account-1", "cursor-1", &vec![1u8])
            .await
            .unwrap();
        SyncCommitmentStore::store(&store, "consent-1", "account-1", "cursor-2", &vec![2u8])
            .await
            .unwrap();

        let loaded_1 = SyncCommitmentStore::load(&store, "consent-1", "account-1", "cursor-1")
            .await
            .unwrap()
            .unwrap();
        let loaded_2 = SyncCommitmentStore::load(&store, "consent-1", "account-1", "cursor-2")
            .await
            .unwrap()
            .unwrap();

        assert_eq!(loaded_1, vec![1u8]);
        assert_eq!(loaded_2, vec![2u8]);
    }
}
