//! [`ConsentStore`] adapter backed by three [`KvStore`] namespaces.
//!
//! Uses one namespace for consent records (keyed by `consent_id`),
//! another for a secondary pending index (keyed by `{installation_id}:{bank_id}`),
//! and a third for provider-specific reference lookups (keyed by a
//! provider-defined string, e.g. Yapily's `consent_request_id`).

use std::fmt::Debug;

use serde::de::DeserializeOwned;
use serde::Serialize;

use bdp_core::consent::{ConsentRecord, ConsentRecordStatus, ConsentStore};
use bdp_integration::error::DomainError;
use bdp_kv_store::KvStore;

use crate::{deserialize, kv_to_domain, serialize};

// ── Versioned (de)serialization with legacy bare-record fallback ──────────────

/// Versioned on-disk consent record. bincode tags the enum variant, so reads
/// dispatch by version with no trial-deserialization. All new writes use the
/// latest variant.
///
/// Adding a field later: snapshot the current `ConsentRecord` layout as a frozen
/// `ConsentRecordVN` struct, add a `VN` variant, write it, and convert older
/// variants forward. `V1` currently wraps the live `ConsentRecord`; freeze it
/// into a snapshot struct at the next layout change.
#[derive(serde::Deserialize)]
#[serde(bound(deserialize = "D: serde::de::DeserializeOwned"))]
enum StoredConsentRecord<D: Clone> {
    V1(ConsentRecord<D>),
}

/// Borrowing mirror of [`StoredConsentRecord`] used for serialization so writes
/// don't clone the record. Must encode identically to the owned form.
#[derive(serde::Serialize)]
#[serde(bound(serialize = "D: serde::Serialize"))]
enum StoredConsentRecordRef<'a, D: Clone> {
    V1(&'a ConsentRecord<D>),
}

/// Serialize a consent record in the current versioned envelope.
fn serialize_consent<D>(record: &ConsentRecord<D>) -> Result<Vec<u8>, DomainError>
where
    D: Clone + Serialize,
{
    serialize(&StoredConsentRecordRef::V1(record))
}

/// Deserialize a consent record from the versioned [`StoredConsentRecord`]
/// envelope.
fn deserialize_consent<D>(bytes: &[u8]) -> Result<ConsentRecord<D>, DomainError>
where
    D: Clone + DeserializeOwned,
{
    match deserialize::<StoredConsentRecord<D>>(bytes)? {
        StoredConsentRecord::V1(record) => Ok(record),
    }
}

/// Decode a stored consent record. Read-only counterpart used by CLI tools and
/// support scripts so they decode records exactly as [`ConsentStoreKv`] does.
pub fn decode_consent_record<D>(bytes: &[u8]) -> Result<ConsentRecord<D>, DomainError>
where
    D: Clone + DeserializeOwned,
{
    deserialize_consent(bytes)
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
        let value = serialize_consent(&record)?;
        self.records.put(key, &value).await.map_err(kv_to_domain)?;

        if record.status() == ConsentRecordStatus::AwaitingAuthorization {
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
            Some(bytes) => Ok(Some(deserialize_consent(&bytes)?)),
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
                        let record = deserialize_consent(&bytes)?;
                        if record.status() == ConsentRecordStatus::AwaitingAuthorization {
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
        let old_record = deserialize_consent::<D>(&old_bytes)?;

        let value = serialize_consent(&record)?;
        self.records
            .put(record.consent_id.as_bytes(), &value)
            .await
            .map_err(kv_to_domain)?;

        let idx_key = Self::pending_key(&record.installation_id, &record.bank_id);
        if old_record.status() == ConsentRecordStatus::AwaitingAuthorization
            && record.status() != ConsentRecordStatus::AwaitingAuthorization
        {
            self.pending_index
                .delete(&idx_key)
                .await
                .map_err(kv_to_domain)?;
        } else if old_record.status() != ConsentRecordStatus::AwaitingAuthorization
            && record.status() == ConsentRecordStatus::AwaitingAuthorization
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
        for (_key, value) in all {
            let record = deserialize_consent::<D>(&value)?;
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
    use bdp_core::consent::{AwaitingAuthorizationConsentState, ConsentErrorCode, ConsentRecordState};
    use bdp_integration::bank_identifier::BankIdentifierScheme;
    use bdp_kv_store::NamespaceConfig;
    use bdp_kv_store_inmemory::InMemoryBackend;
    use chrono::{Duration, Utc};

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
        let now = Utc::now();
        ConsentRecord {
            consent_id: consent_id.to_string(),
            bank_id: bank_id.to_string(),
            installation_id: installation_id.to_string(),
            created_at: now,
            updated_at: now,
            processing_version: Default::default(),
            bank_identifier_scheme: BankIdentifierScheme::Bic,
            redirect_url: "https://example.com/callback".parse().unwrap(),
            features: vec![],
            provider_data: TestProviderData {
                token: None,
                user_id: installation_id.to_string(),
            },
            state: ConsentRecordState::AwaitingAuthorization(AwaitingAuthorizationConsentState {
                provider_ref: String::new(),
                authorization_url_expires_at: now + Duration::days(1),
            }),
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
        record.set_authorized(Utc::now(), Utc::now() + Duration::days(90));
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
        updated.set_authorized(Utc::now(), Utc::now() + Duration::days(90));
        updated.provider_data.token = Some("token-123".to_string());
        store.update(updated).await.unwrap();

        let retrieved: ConsentRecord<TestProviderData> =
            store.get_by_id("c-1").await.unwrap().unwrap();
        assert_eq!(retrieved.status(), ConsentRecordStatus::Authorized);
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
        updated.set_authorized(Utc::now(), Utc::now() + Duration::days(90));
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
            ConsentRecordStatus::ReauthorizationRequired,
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
            let now = Utc::now();
            match &terminal_status {
                ConsentRecordStatus::Authorized => {
                    updated.set_authorized(now, now + Duration::days(90))
                }
                ConsentRecordStatus::Expired => updated.set_expired(now),
                ConsentRecordStatus::Revoked => updated.set_revoked(now),
                ConsentRecordStatus::Error => {
                    updated.set_error(now, ConsentErrorCode::ProviderError, "err".to_string())
                }
                ConsentRecordStatus::ReauthorizationRequired => {
                    updated.set_reauthorization_required(now)
                }
                ConsentRecordStatus::AwaitingAuthorization => unreachable!(),
            }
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
                    && r.status() == ConsentRecordStatus::AwaitingAuthorization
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

    /// Records written in the current versioned envelope round-trip cleanly.
    #[test]
    fn test_versioned_round_trip() {
        let record = make_record("c-rt", "inst-1", "bank-1");
        let bytes = serialize_consent(&record).expect("serialize versioned");

        let back: ConsentRecord<TestProviderData> =
            deserialize_consent(&bytes).expect("versioned record must deserialize");

        assert_eq!(back.consent_id, "c-rt");
        assert_eq!(back.status(), ConsentRecordStatus::AwaitingAuthorization);
    }
}
