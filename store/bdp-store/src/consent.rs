//! [`ConsentStore`] adapter backed by three [`KvStore`] namespaces.
//!
//! Uses one namespace for consent records (keyed by `consent_id`),
//! another for a secondary pending index (keyed by `{installation_id}:{bank_id}`),
//! and a third for provider-specific reference lookups (keyed by a
//! provider-defined string, e.g. Yapily's `consent_request_id`).

use std::fmt::Debug;

use chrono::{DateTime, Utc};
use serde::de::DeserializeOwned;
use serde::Serialize;
use tracing::info;

use bdp_core::consent::{ConsentFeature, ConsentRecord, ConsentRecordStatus, ConsentStore};
use bdp_integration::error::DomainError;
use bdp_integration::processing_version::ProcessingVersion;
use bdp_kv_store::KvStore;

use crate::{deserialize, kv_to_domain, serialize};

// ── Fallback deserialization for bincode compatibility ────────────────────────

/// Legacy consent record layout (before `processing_version` and
/// `bank_identifier_scheme` were added). Used as a fallback when
/// deserializing old bincode data that lacks the trailing fields.
#[derive(serde::Deserialize)]
#[serde(bound(deserialize = "D: serde::de::DeserializeOwned"))]
struct LegacyConsentRecord<D: Clone> {
    consent_id: String,
    bank_id: String,
    installation_id: String,
    status: ConsentRecordStatus,
    redirect_url: String,
    error_detail: Option<String>,
    provider_data: D,
    #[serde(default)]
    features: Vec<ConsentFeature>,
    #[serde(default)]
    expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    authorization_url_expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    provider_ref: Option<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl<D: Clone> From<LegacyConsentRecord<D>> for ConsentRecord<D> {
    fn from(legacy: LegacyConsentRecord<D>) -> Self {
        Self {
            consent_id: legacy.consent_id,
            bank_id: legacy.bank_id,
            installation_id: legacy.installation_id,
            status: legacy.status,
            redirect_url: legacy.redirect_url,
            error_detail: legacy.error_detail,
            provider_data: legacy.provider_data,
            features: legacy.features,
            expires_at: legacy.expires_at,
            authorization_url_expires_at: legacy.authorization_url_expires_at,
            provider_ref: legacy.provider_ref,
            created_at: legacy.created_at,
            updated_at: legacy.updated_at,
            processing_version: ProcessingVersion::V0,
            bank_identifier_scheme: None,
        }
    }
}

/// Deserialize a `ConsentRecord` with fallback to the legacy layout.
///
/// Tries the current layout first. If bincode fails (e.g. unexpected EOF
/// from old data missing trailing fields), falls back to the legacy layout
/// and fills defaults for the new fields.
///
/// Returns `(record, migrated)` where `migrated` is `true` if the legacy
/// fallback was used. Callers should re-save the record to persist the
/// new layout and avoid repeated migration on subsequent reads.
fn deserialize_consent<D>(bytes: &[u8]) -> Result<(ConsentRecord<D>, bool), DomainError>
where
    D: Clone + DeserializeOwned,
{
    match deserialize::<ConsentRecord<D>>(bytes) {
        Ok(record) => Ok((record, false)),
        Err(_) => {
            let legacy: LegacyConsentRecord<D> = deserialize(bytes)?;
            let record: ConsentRecord<D> = legacy.into();
            info!(
                consent_id = %record.consent_id,
                "Migrated legacy consent record to current layout (processing_version=V0)",
            );
            Ok((record, true))
        }
    }
}

/// [`ConsentStore`] implementation backed by three [`KvStore`] namespaces.
///
/// - `records`: primary store keyed by `consent_id`
/// - `pending_index`: secondary index keyed by `{installation_id}:{bank_id}`
///   → `consent_id` (for fast pending consent lookup)
/// - `provider_ref_index`: secondary index keyed by a provider-specific
///   reference string → `consent_id` (for O(1) callback/webhook lookup)
pub struct ConsentStoreKv<S> {
    records: S,
    pending_index: S,
    provider_ref_index: S,
}

impl<S: KvStore> ConsentStoreKv<S> {
    pub fn new(records: S, pending_index: S, provider_ref_index: S) -> Self {
        Self {
            records,
            pending_index,
            provider_ref_index,
        }
    }

    fn pending_key(installation_id: &str, bank_id: &str) -> Vec<u8> {
        format!("{}:{}", installation_id, bank_id).into_bytes()
    }
}

impl<S, D> ConsentStore<D> for ConsentStoreKv<S>
where
    S: KvStore,
    D: Clone + Send + Sync + Debug + Serialize + DeserializeOwned + 'static,
{
    async fn save(&self, record: ConsentRecord<D>) -> Result<(), DomainError> {
        let key = record.consent_id.as_bytes();
        let value = serialize(&record)?;
        self.records.put(key, &value).await.map_err(kv_to_domain)?;

        if record.status == ConsentRecordStatus::AwaitingAuthorization {
            let idx_key = Self::pending_key(&record.installation_id, &record.bank_id);
            self.pending_index
                .put(&idx_key, record.consent_id.as_bytes())
                .await
                .map_err(kv_to_domain)?;
        }

        Ok(())
    }

    async fn get_by_id(&self, consent_id: &str) -> Result<Option<ConsentRecord<D>>, DomainError> {
        match self
            .records
            .get(consent_id.as_bytes())
            .await
            .map_err(kv_to_domain)?
        {
            Some(bytes) => {
                let (record, migrated) = deserialize_consent(&bytes)?;
                if migrated {
                    let value = serialize(&record)?;
                    self.records
                        .put(consent_id.as_bytes(), &value)
                        .await
                        .map_err(kv_to_domain)?;
                }
                Ok(Some(record))
            }
            None => Ok(None),
        }
    }

    async fn find_pending_by_installation_and_bank(
        &self,
        installation_id: &str,
        bank_id: &str,
    ) -> Result<Option<ConsentRecord<D>>, DomainError> {
        let idx_key = Self::pending_key(installation_id, bank_id);
        match self
            .pending_index
            .get(&idx_key)
            .await
            .map_err(kv_to_domain)?
        {
            Some(consent_id_bytes) => {
                match self
                    .records
                    .get(&consent_id_bytes)
                    .await
                    .map_err(kv_to_domain)?
                {
                    Some(bytes) => {
                        let (record, migrated) = deserialize_consent(&bytes)?;
                        if migrated {
                            let value = serialize(&record)?;
                            self.records
                                .put(&consent_id_bytes, &value)
                                .await
                                .map_err(kv_to_domain)?;
                        }
                        if record.status == ConsentRecordStatus::AwaitingAuthorization {
                            Ok(Some(record))
                        } else {
                            // Stale index entry — clean up.
                            self.pending_index
                                .delete(&idx_key)
                                .await
                                .map_err(kv_to_domain)?;
                            Ok(None)
                        }
                    }
                    None => {
                        // Orphaned index entry — clean up.
                        self.pending_index
                            .delete(&idx_key)
                            .await
                            .map_err(kv_to_domain)?;
                        Ok(None)
                    }
                }
            }
            None => Ok(None),
        }
    }

    async fn update(&self, record: ConsentRecord<D>) -> Result<(), DomainError> {
        let old_bytes = self
            .records
            .get(record.consent_id.as_bytes())
            .await
            .map_err(kv_to_domain)?
            .ok_or_else(|| DomainError::ConsentNotFound {
                consent_id: record.consent_id.clone(),
            })?;
        let (old_record, _) = deserialize_consent::<D>(&old_bytes)?;

        let value = serialize(&record)?;
        self.records
            .put(record.consent_id.as_bytes(), &value)
            .await
            .map_err(kv_to_domain)?;

        let idx_key = Self::pending_key(&record.installation_id, &record.bank_id);
        if old_record.status == ConsentRecordStatus::AwaitingAuthorization
            && record.status != ConsentRecordStatus::AwaitingAuthorization
        {
            self.pending_index
                .delete(&idx_key)
                .await
                .map_err(kv_to_domain)?;
        } else if old_record.status != ConsentRecordStatus::AwaitingAuthorization
            && record.status == ConsentRecordStatus::AwaitingAuthorization
        {
            self.pending_index
                .put(&idx_key, record.consent_id.as_bytes())
                .await
                .map_err(kv_to_domain)?;
        }

        Ok(())
    }

    async fn delete(&self, consent_id: &str) -> Result<(), DomainError> {
        self.records
            .delete(consent_id.as_bytes())
            .await
            .map_err(kv_to_domain)
    }

    async fn find_by<F>(&self, predicate: F) -> Result<Option<ConsentRecord<D>>, DomainError>
    where
        F: Fn(&ConsentRecord<D>) -> bool + Send + Sync,
    {
        let all = self.records.list_all().await.map_err(kv_to_domain)?;
        for (key, value) in all {
            let (record, migrated) = deserialize_consent::<D>(&value)?;
            if migrated {
                let new_value = serialize(&record)?;
                self.records
                    .put(&key, &new_value)
                    .await
                    .map_err(kv_to_domain)?;
            }
            if predicate(&record) {
                return Ok(Some(record));
            }
        }
        Ok(None)
    }

    async fn set_provider_ref(
        &self,
        provider_ref: &str,
        consent_id: &str,
    ) -> Result<(), DomainError> {
        self.provider_ref_index
            .put(provider_ref.as_bytes(), consent_id.as_bytes())
            .await
            .map_err(kv_to_domain)
    }

    async fn get_by_provider_ref(
        &self,
        provider_ref: &str,
    ) -> Result<Option<ConsentRecord<D>>, DomainError> {
        match self
            .provider_ref_index
            .get(provider_ref.as_bytes())
            .await
            .map_err(kv_to_domain)?
        {
            Some(consent_id_bytes) => {
                let consent_id =
                    String::from_utf8(consent_id_bytes).map_err(|e| DomainError::Internal {
                        message: format!("invalid consent_id in provider_ref index: {e}"),
                    })?;
                self.get_by_id(&consent_id).await
            }
            None => Ok(None),
        }
    }

    async fn delete_provider_ref(&self, provider_ref: &str) -> Result<(), DomainError> {
        self.provider_ref_index
            .delete(provider_ref.as_bytes())
            .await
            .map_err(kv_to_domain)
    }
}

// ── Tests ──────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use bdp_kv_store::NamespaceConfig;
    use bdp_kv_store_inmemory::InMemoryBackend;
    use chrono::Utc;

    #[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
    struct TestProviderData {
        token: Option<String>,
        user_id: String,
    }

    fn make_record(
        consent_id: &str,
        installation_id: &str,
        bank_id: &str,
    ) -> ConsentRecord<TestProviderData> {
        ConsentRecord {
            consent_id: consent_id.to_string(),
            bank_id: bank_id.to_string(),
            installation_id: installation_id.to_string(),
            status: ConsentRecordStatus::AwaitingAuthorization,
            redirect_url: "https://example.com/callback".to_string(),
            error_detail: None,
            provider_data: TestProviderData {
                token: None,
                user_id: installation_id.to_string(),
            },
            created_at: Utc::now(),
            updated_at: Utc::now(),
            features: vec![],
            expires_at: None,
            authorization_url_expires_at: None,
            provider_ref: None,
            processing_version: Default::default(),
            bank_identifier_scheme: None,
        }
    }

    fn make_store() -> ConsentStoreKv<bdp_kv_store_inmemory::InMemoryNamespace> {
        let backend = InMemoryBackend::open(&[
            NamespaceConfig::new("consent_records"),
            NamespaceConfig::new("pending_index"),
            NamespaceConfig::new("provider_ref_index"),
        ]);
        ConsentStoreKv::new(
            backend.namespace("consent_records"),
            backend.namespace("pending_index"),
            backend.namespace("provider_ref_index"),
        )
    }

    #[tokio::test]
    async fn test_save_and_get_by_id() {
        let store = make_store();
        let record = make_record("c-1", "installation-1", "bank-1");

        ConsentStore::<TestProviderData>::save(&store, record)
            .await
            .unwrap();

        let retrieved: Option<ConsentRecord<TestProviderData>> =
            store.get_by_id("c-1").await.unwrap();
        assert!(retrieved.is_some());
        let retrieved = retrieved.unwrap();
        assert_eq!(retrieved.consent_id, "c-1");
        assert_eq!(retrieved.installation_id, "installation-1");
    }

    #[tokio::test]
    async fn test_get_by_id_not_found() {
        let store = make_store();
        let result: Option<ConsentRecord<TestProviderData>> =
            store.get_by_id("nonexistent").await.unwrap();
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn test_find_pending_by_installation_and_bank() {
        let store = make_store();
        let record = make_record("c-1", "installation-1", "bank-1");
        store.save(record).await.unwrap();

        let found: Option<ConsentRecord<TestProviderData>> = store
            .find_pending_by_installation_and_bank("installation-1", "bank-1")
            .await
            .unwrap();
        assert!(found.is_some());

        let not_found: Option<ConsentRecord<TestProviderData>> = store
            .find_pending_by_installation_and_bank("installation-1", "bank-2")
            .await
            .unwrap();
        assert!(not_found.is_none());
    }

    #[tokio::test]
    async fn test_find_pending_ignores_authorized() {
        let store = make_store();
        let mut record = make_record("c-1", "installation-1", "bank-1");
        record.status = ConsentRecordStatus::Authorized;
        store.save(record).await.unwrap();

        let result: Option<ConsentRecord<TestProviderData>> = store
            .find_pending_by_installation_and_bank("installation-1", "bank-1")
            .await
            .unwrap();
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn test_update() {
        let store = make_store();
        let record = make_record("c-1", "installation-1", "bank-1");
        store.save(record).await.unwrap();

        let mut updated: ConsentRecord<TestProviderData> =
            store.get_by_id("c-1").await.unwrap().unwrap();
        updated.status = ConsentRecordStatus::Authorized;
        updated.provider_data.token = Some("token-123".to_string());
        store.update(updated).await.unwrap();

        let retrieved: ConsentRecord<TestProviderData> =
            store.get_by_id("c-1").await.unwrap().unwrap();
        assert_eq!(retrieved.status, ConsentRecordStatus::Authorized);
        assert_eq!(retrieved.provider_data.token, Some("token-123".to_string()));
    }

    #[tokio::test]
    async fn test_update_nonexistent_fails() {
        let store = make_store();
        let record = make_record("nonexistent", "installation-1", "bank-1");
        let result: Result<(), DomainError> = store.update(record).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_pending_index_cleanup_on_update() {
        let store = make_store();
        let record = make_record("c-1", "installation-1", "bank-1");
        store.save(record).await.unwrap();

        let found: Option<ConsentRecord<TestProviderData>> = store
            .find_pending_by_installation_and_bank("installation-1", "bank-1")
            .await
            .unwrap();
        assert!(found.is_some());

        let mut updated: ConsentRecord<TestProviderData> =
            store.get_by_id("c-1").await.unwrap().unwrap();
        updated.status = ConsentRecordStatus::Authorized;
        store.update(updated).await.unwrap();

        let not_found: Option<ConsentRecord<TestProviderData>> = store
            .find_pending_by_installation_and_bank("installation-1", "bank-1")
            .await
            .unwrap();
        assert!(not_found.is_none());
    }

    /// Verifies that creating a new consent for the same (installation_id, bank_id)
    /// succeeds when the previous consent has been transitioned to a terminal state.
    #[tokio::test]
    async fn test_new_consent_allowed_after_terminal_states() {
        for terminal_status in [
            ConsentRecordStatus::Authorized,
            ConsentRecordStatus::Expired,
            ConsentRecordStatus::Revoked,
            ConsentRecordStatus::Error,
            ConsentRecordStatus::ReauthenticationRequired,
        ] {
            let store = make_store();

            // 1. Save the first consent as AwaitingAuthorization
            let record = make_record("c-old", "installation-1", "bank-1");
            store.save(record).await.unwrap();

            // Verify the pending index entry exists
            let found: Option<ConsentRecord<TestProviderData>> = store
                .find_pending_by_installation_and_bank("installation-1", "bank-1")
                .await
                .unwrap();
            assert!(found.is_some(), "pending index should contain old consent");

            // 2. Transition to terminal state
            let mut updated: ConsentRecord<TestProviderData> =
                store.get_by_id("c-old").await.unwrap().unwrap();
            updated.status = terminal_status.clone();
            store.update(updated).await.unwrap();

            // 3. Verify the pending check returns None
            let result: Option<ConsentRecord<TestProviderData>> = store
                .find_pending_by_installation_and_bank("installation-1", "bank-1")
                .await
                .unwrap();
            assert!(
                result.is_none(),
                "pending check should return None for status {:?}",
                terminal_status,
            );

            // 4. Save a new consent for the same (installation_id, bank_id)
            let new_record = make_record("c-new", "installation-1", "bank-1");
            store.save(new_record).await.unwrap();

            // 5. Verify the new consent is now pending
            let found: Option<ConsentRecord<TestProviderData>> = store
                .find_pending_by_installation_and_bank("installation-1", "bank-1")
                .await
                .unwrap();
            assert!(found.is_some(), "new consent should be found as pending");
            assert_eq!(found.unwrap().consent_id, "c-new");
        }
    }

    #[tokio::test]
    async fn test_find_by_predicate() {
        let store = make_store();
        let record = make_record("c-1", "installation-1", "bank-1");
        store.save(record).await.unwrap();

        let found: Option<ConsentRecord<TestProviderData>> = store
            .find_by(|r: &ConsentRecord<TestProviderData>| {
                r.provider_data.user_id == "installation-1"
                    && r.status == ConsentRecordStatus::AwaitingAuthorization
            })
            .await
            .unwrap();
        assert!(found.is_some());
        assert_eq!(found.unwrap().consent_id, "c-1");

        let not_found: Option<ConsentRecord<TestProviderData>> = store
            .find_by(|r: &ConsentRecord<TestProviderData>| r.provider_data.user_id == "nonexistent")
            .await
            .unwrap();
        assert!(not_found.is_none());
    }
}
