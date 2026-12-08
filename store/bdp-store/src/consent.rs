//! [`ConsentStore`] adapter backed by three [`KvStore`] namespaces.
//!
//! Uses one namespace for consent records (keyed by `consent_id`),
//! another for a secondary pending index (keyed by `{installation_id}:{institution_id}`),
//! and a third for provider-specific reference lookups (keyed by a
//! provider-defined string, e.g. Yapily's `consent_request_id`).

use std::fmt::Debug;

use serde::de::DeserializeOwned;
use serde::Serialize;

use chrono::{DateTime, Utc};

use bdp_core::consent::{ConsentRecord, ConsentRecordStatus, ConsentStore};
use bdp_integration::error::DomainError;
use bdp_kv_store::{CasOutcome, KvStore};

use crate::consent_codec;
use crate::kv_to_domain;

// ── On-disk (de)serialization ────────────────────────────────────────────────
//
// A consent record is one tagged, self-describing CBOR document (see
// [`consent_codec`]): the Rust types are the schema, an added field with a
// default decodes from an older record, and the provider's data is encoded
// inline by the same rules.

/// Serialize a consent record to its on-disk form.
fn serialize_consent<D>(record: &ConsentRecord<D>) -> Result<Vec<u8>, DomainError>
where
    D: Clone + Serialize,
{
    consent_codec::encode(record)
}

/// Deserialize a consent record from its on-disk form.
fn deserialize_consent<D>(bytes: &[u8]) -> Result<ConsentRecord<D>, DomainError>
where
    D: Clone + DeserializeOwned,
{
    consent_codec::decode(bytes)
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
/// - `pending_index`: secondary index keyed by `{installation_id}:{institution_id}`
///   → `consent_id` (for fast pending consent lookup)
/// - `provider_ref_index`: secondary index keyed by a provider-specific
///   reference string → `consent_id` (for O(1) callback/webhook lookup)
#[derive(Debug)]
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

    fn pending_key(installation_id: &str, institution_id: &str) -> Vec<u8> {
        format!("{}:{}", installation_id, institution_id).into_bytes()
    }

    /// Keep the pending index in step with a record that moved from
    /// `old_status` to `record`'s status.
    async fn reindex_pending<D: Clone>(
        &self,
        old_status: ConsentRecordStatus,
        record: &ConsentRecord<D>,
    ) -> Result<(), DomainError> {
        let idx_key = Self::pending_key(&record.installation_id, &record.institution_id);
        if old_status == ConsentRecordStatus::AwaitingAuthorization
            && record.status() != ConsentRecordStatus::AwaitingAuthorization
        {
            self.pending_index
                .delete(&idx_key)
                .await
                .map_err(|e| kv_to_domain(&e))?;
        } else if old_status != ConsentRecordStatus::AwaitingAuthorization
            && record.status() == ConsentRecordStatus::AwaitingAuthorization
        {
            self.pending_index
                .put(&idx_key, record.consent_id.as_bytes())
                .await
                .map_err(|e| kv_to_domain(&e))?;
        }
        Ok(())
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
        self.records
            .put(key, &value)
            .await
            .map_err(|e| kv_to_domain(&e))?;

        if record.status() == ConsentRecordStatus::AwaitingAuthorization {
            let idx_key = Self::pending_key(&record.installation_id, &record.institution_id);
            self.pending_index
                .put(&idx_key, record.consent_id.as_bytes())
                .await
                .map_err(|e| kv_to_domain(&e))?;
        }

        Ok(())
    }

    async fn get_by_id(&self, consent_id: &str) -> Result<Option<ConsentRecord<D>>, DomainError> {
        match self
            .records
            .get(consent_id.as_bytes())
            .await
            .map_err(|e| kv_to_domain(&e))?
        {
            Some(bytes) => Ok(Some(deserialize_consent(&bytes)?)),
            None => Ok(None),
        }
    }

    async fn find_pending_by_installation_and_institution(
        &self,
        installation_id: &str,
        institution_id: &str,
    ) -> Result<Option<ConsentRecord<D>>, DomainError> {
        let idx_key = Self::pending_key(installation_id, institution_id);
        match self
            .pending_index
            .get(&idx_key)
            .await
            .map_err(|e| kv_to_domain(&e))?
        {
            Some(consent_id_bytes) => {
                if let Some(bytes) = self
                    .records
                    .get(&consent_id_bytes)
                    .await
                    .map_err(|e| kv_to_domain(&e))?
                {
                    let record: ConsentRecord<D> = deserialize_consent(&bytes)?;
                    // The key joins two free-form ids with `:`, so another pair can share it.
                    if record.installation_id != installation_id
                        || record.institution_id != institution_id
                    {
                        Ok(None)
                    } else if record.status() == ConsentRecordStatus::AwaitingAuthorization {
                        Ok(Some(record))
                    } else {
                        // Stale index entry — clean up.
                        self.pending_index
                            .delete(&idx_key)
                            .await
                            .map_err(|e| kv_to_domain(&e))?;
                        Ok(None)
                    }
                } else {
                    // Orphaned index entry — clean up.
                    self.pending_index
                        .delete(&idx_key)
                        .await
                        .map_err(|e| kv_to_domain(&e))?;
                    Ok(None)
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
            .map_err(|e| kv_to_domain(&e))?
            .ok_or_else(|| DomainError::ConsentNotFound {
                consent_id: record.consent_id.clone(),
            })?;
        let old_record = deserialize_consent::<D>(&old_bytes)?;

        let value = serialize_consent(&record)?;
        self.records
            .put(record.consent_id.as_bytes(), &value)
            .await
            .map_err(|e| kv_to_domain(&e))?;

        self.reindex_pending(old_record.status(), &record).await
    }

    async fn update_if_unchanged(
        &self,
        record: ConsentRecord<D>,
        expected_updated_at: DateTime<Utc>,
    ) -> Result<bool, DomainError> {
        let key = record.consent_id.as_bytes();
        let Some(current) = self
            .records
            .get_versioned(key)
            .await
            .map_err(|e| kv_to_domain(&e))?
        else {
            return Ok(false);
        };
        let old_record = deserialize_consent::<D>(&current.value)?;
        if old_record.updated_at != expected_updated_at {
            return Ok(false);
        }

        let value = serialize_consent(&record)?;
        match self
            .records
            .put_if_version(key, Some(current.version), &value)
            .await
            .map_err(|e| kv_to_domain(&e))?
        {
            CasOutcome::Stored { .. } => {}
            CasOutcome::Conflict { .. } => return Ok(false),
        }

        self.reindex_pending(old_record.status(), &record).await?;
        Ok(true)
    }

    async fn delete(&self, consent_id: &str) -> Result<(), DomainError> {
        // Drop the pending-index entry that points at this consent, so a
        // deleted (or janitor-swept) pending consent leaves no orphan row.
        if let Some(bytes) = self
            .records
            .get(consent_id.as_bytes())
            .await
            .map_err(|e| kv_to_domain(&e))?
        {
            let record = deserialize_consent::<D>(&bytes)?;
            let idx_key = Self::pending_key(&record.installation_id, &record.institution_id);
            let points_here = self
                .pending_index
                .get(&idx_key)
                .await
                .map_err(|e| kv_to_domain(&e))?
                .is_some_and(|v| v == consent_id.as_bytes());
            if points_here {
                self.pending_index
                    .delete(&idx_key)
                    .await
                    .map_err(|e| kv_to_domain(&e))?;
            }
        }
        self.records
            .delete(consent_id.as_bytes())
            .await
            .map_err(|e| kv_to_domain(&e))
    }

    async fn list_all(&self) -> Result<Vec<ConsentRecord<D>>, DomainError> {
        let all = self
            .records
            .list_all()
            .await
            .map_err(|e| kv_to_domain(&e))?;
        all.iter()
            .map(|(_, value)| deserialize_consent::<D>(value))
            .collect()
    }

    async fn find_by<F>(&self, predicate: F) -> Result<Option<ConsentRecord<D>>, DomainError>
    where
        F: Fn(&ConsentRecord<D>) -> bool + Send + Sync,
    {
        let all = self
            .records
            .list_all()
            .await
            .map_err(|e| kv_to_domain(&e))?;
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
            .map_err(|e| kv_to_domain(&e))
    }

    async fn get_by_provider_ref(
        &self,
        provider_ref: &str,
    ) -> Result<Option<ConsentRecord<D>>, DomainError> {
        match self
            .provider_ref_index
            .get(provider_ref.as_bytes())
            .await
            .map_err(|e| kv_to_domain(&e))?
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
            .map_err(|e| kv_to_domain(&e))
    }
}

// ── Tests ──────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use bdp_core::consent::{
        AwaitingAuthorizationConsentState, ConsentErrorCode, ConsentRecordState,
    };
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
        institution_id: &str,
    ) -> ConsentRecord<TestProviderData> {
        let now = Utc::now();
        ConsentRecord {
            consent_id: consent_id.to_string(),
            institution_id: institution_id.to_string(),
            installation_id: installation_id.to_string(),
            created_at: now,
            updated_at: now,
            processing_version: Default::default(),
            bank_identifiers: Default::default(),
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

    /// RFC-0010: through the envelope, the backend never sees the token.
    #[tokio::test]
    async fn test_records_are_sealed_at_rest() {
        use crate::envelope::{
            is_sealed, EnvelopeKeyring, EnvelopeKvStore, SealStrategy, StoreKek,
        };

        let backend = InMemoryBackend::open(&[
            NamespaceConfig::new("consent_records"),
            NamespaceConfig::new("pending_index"),
            NamespaceConfig::new("provider_ref_index"),
        ]);
        let ring = EnvelopeKeyring::with_keys(StoreKek::new([7u8; 32]), StoreKek::new([8u8; 32]));
        let seal = |ns: &str| {
            EnvelopeKvStore::new(backend.namespace(ns), ns, ring.clone(), SealStrategy::Seed)
        };
        let store = ConsentStoreKv::new(
            seal("consent_records"),
            seal("pending_index"),
            seal("provider_ref_index"),
        );

        let mut record = make_record("c-sealed", "inst-1", "bank-1");
        record.provider_data.token = Some("live-bank-token-SECRET".to_string());
        store.save(record).await.unwrap();
        ConsentStore::<TestProviderData>::set_provider_ref(
            &store,
            "provider-ref-SECRET",
            "c-sealed",
        )
        .await
        .unwrap();

        for ns in ["consent_records", "pending_index", "provider_ref_index"] {
            for (_, raw) in backend.namespace(ns).list_all().await.unwrap() {
                assert!(is_sealed(&raw), "{ns} holds an unsealed record");
                assert!(
                    !raw.windows(6).any(|w| w == b"SECRET"),
                    "{ns} leaks plaintext"
                );
            }
        }
        let back: ConsentRecord<TestProviderData> =
            store.get_by_id("c-sealed").await.unwrap().unwrap();
        assert_eq!(
            back.provider_data.token.as_deref(),
            Some("live-bank-token-SECRET")
        );
        let by_ref: ConsentRecord<TestProviderData> = store
            .get_by_provider_ref("provider-ref-SECRET")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(by_ref.consent_id, "c-sealed");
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
    async fn test_find_pending_by_installation_and_institution() {
        let store = make_store();
        let record = make_record("c-1", "installation-1", "bank-1");
        store.save(record).await.unwrap();

        let found: Option<ConsentRecord<TestProviderData>> = store
            .find_pending_by_installation_and_institution("installation-1", "bank-1")
            .await
            .unwrap();
        assert!(found.is_some());

        let not_found: Option<ConsentRecord<TestProviderData>> = store
            .find_pending_by_installation_and_institution("installation-1", "bank-2")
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
            .find_pending_by_installation_and_institution("installation-1", "bank-1")
            .await
            .unwrap();
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn test_find_pending_does_not_return_a_record_whose_key_collides() {
        let store = make_store();
        store
            .save(make_record("c-1", "app:bank", "x"))
            .await
            .unwrap();

        let found: Option<ConsentRecord<TestProviderData>> = store
            .find_pending_by_installation_and_institution("app", "bank:x")
            .await
            .unwrap();
        assert!(found.is_none());

        let own: Option<ConsentRecord<TestProviderData>> = store
            .find_pending_by_installation_and_institution("app:bank", "x")
            .await
            .unwrap();
        assert_eq!(own.map(|r| r.consent_id).as_deref(), Some("c-1"));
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
    async fn test_update_if_unchanged_applies_when_record_is_as_read() {
        let store = make_store();
        store
            .save(make_record("c-1", "installation-1", "bank-1"))
            .await
            .unwrap();

        let mut updated: ConsentRecord<TestProviderData> =
            store.get_by_id("c-1").await.unwrap().unwrap();
        let read_at = updated.updated_at;
        updated.set_authorized(Utc::now(), Utc::now() + Duration::days(90));
        assert!(store.update_if_unchanged(updated, read_at).await.unwrap());

        let retrieved: ConsentRecord<TestProviderData> =
            store.get_by_id("c-1").await.unwrap().unwrap();
        assert_eq!(retrieved.status(), ConsentRecordStatus::Authorized);
        let pending: Option<ConsentRecord<TestProviderData>> = store
            .find_pending_by_installation_and_institution("installation-1", "bank-1")
            .await
            .unwrap();
        assert!(pending.is_none());
    }

    #[tokio::test]
    async fn test_update_if_unchanged_refuses_a_record_written_since_it_was_read() {
        let store = make_store();
        store
            .save(make_record("c-1", "installation-1", "bank-1"))
            .await
            .unwrap();

        let mut stale: ConsentRecord<TestProviderData> =
            store.get_by_id("c-1").await.unwrap().unwrap();
        let read_at = stale.updated_at;

        let mut revoked: ConsentRecord<TestProviderData> =
            store.get_by_id("c-1").await.unwrap().unwrap();
        revoked.set_revoked(read_at + Duration::seconds(1));
        store.update(revoked).await.unwrap();

        stale.set_authorized(Utc::now(), Utc::now() + Duration::days(90));
        assert!(!store.update_if_unchanged(stale, read_at).await.unwrap());

        let retrieved: ConsentRecord<TestProviderData> =
            store.get_by_id("c-1").await.unwrap().unwrap();
        assert_eq!(retrieved.status(), ConsentRecordStatus::Revoked);
    }

    #[tokio::test]
    async fn test_update_if_unchanged_refuses_a_deleted_record() {
        let store = make_store();
        store
            .save(make_record("c-1", "installation-1", "bank-1"))
            .await
            .unwrap();

        let mut stale: ConsentRecord<TestProviderData> =
            store.get_by_id("c-1").await.unwrap().unwrap();
        let read_at = stale.updated_at;
        ConsentStore::<TestProviderData>::delete(&store, "c-1")
            .await
            .unwrap();

        stale.set_authorized(Utc::now(), Utc::now() + Duration::days(90));
        assert!(!store.update_if_unchanged(stale, read_at).await.unwrap());
        let retrieved: Option<ConsentRecord<TestProviderData>> =
            store.get_by_id("c-1").await.unwrap();
        assert!(retrieved.is_none());
    }

    #[tokio::test]
    async fn test_pending_index_cleanup_on_update() {
        let store = make_store();
        let record = make_record("c-1", "installation-1", "bank-1");
        store.save(record).await.unwrap();

        let found: Option<ConsentRecord<TestProviderData>> = store
            .find_pending_by_installation_and_institution("installation-1", "bank-1")
            .await
            .unwrap();
        assert!(found.is_some());

        let mut updated: ConsentRecord<TestProviderData> =
            store.get_by_id("c-1").await.unwrap().unwrap();
        updated.set_authorized(Utc::now(), Utc::now() + Duration::days(90));
        store.update(updated).await.unwrap();

        let not_found: Option<ConsentRecord<TestProviderData>> = store
            .find_pending_by_installation_and_institution("installation-1", "bank-1")
            .await
            .unwrap();
        assert!(not_found.is_none());
    }

    /// Mirrors `test_pending_index_cleanup_on_update`, but for `delete`:
    /// deleting a still-pending consent must drop its pending-index entry
    /// too, not just the primary record.
    ///
    /// Inspects the `pending_index` namespace directly instead of going
    /// through `find_pending_by_installation_and_institution`: that lookup
    /// opportunistically deletes an orphaned index entry itself (its
    /// primary-record lookup would already miss after `delete` removes the
    /// record), which would mask a `delete` that skipped the index cleanup
    /// it is supposed to do up front.
    #[tokio::test]
    async fn test_delete_removes_pending_index_entry() {
        let backend = InMemoryBackend::open(&[
            NamespaceConfig::new("consent_records"),
            NamespaceConfig::new("pending_index"),
            NamespaceConfig::new("provider_ref_index"),
        ]);
        let store = ConsentStoreKv::new(
            backend.namespace("consent_records"),
            backend.namespace("pending_index"),
            backend.namespace("provider_ref_index"),
        );
        let record = make_record("c-1", "installation-1", "bank-1");
        store.save(record).await.unwrap();

        let idx_key = ConsentStoreKv::<bdp_kv_store_inmemory::InMemoryNamespace>::pending_key(
            "installation-1",
            "bank-1",
        );
        assert!(
            backend
                .namespace("pending_index")
                .get(&idx_key)
                .await
                .unwrap()
                .is_some(),
            "pending index entry must exist before delete"
        );

        ConsentStore::<TestProviderData>::delete(&store, "c-1")
            .await
            .unwrap();

        assert!(
            backend
                .namespace("pending_index")
                .get(&idx_key)
                .await
                .unwrap()
                .is_none(),
            "delete must remove the pending-index entry itself, not rely on \
             find_pending's own orphan self-heal on the next lookup"
        );
    }

    /// Deleting a consent must not disturb a different consent's pending
    /// index entry, even one for the same (installation_id, institution_id)
    /// pair that has since been re-used.
    #[tokio::test]
    async fn test_delete_does_not_remove_a_different_consents_pending_entry() {
        let store = make_store();
        let old = make_record("c-old", "installation-1", "bank-1");
        store.save(old).await.unwrap();

        // c-old moves to a terminal state, freeing the (installation,
        // institution) pair, then a new consent claims the same pair.
        let mut old_updated: ConsentRecord<TestProviderData> =
            store.get_by_id("c-old").await.unwrap().unwrap();
        old_updated.set_authorized(Utc::now(), Utc::now() + Duration::days(90));
        store.update(old_updated).await.unwrap();

        let new = make_record("c-new", "installation-1", "bank-1");
        store.save(new).await.unwrap();

        // Deleting the now-authorized old consent must not remove the
        // pending index entry that now points at c-new.
        ConsentStore::<TestProviderData>::delete(&store, "c-old")
            .await
            .unwrap();

        let found: Option<ConsentRecord<TestProviderData>> = store
            .find_pending_by_installation_and_institution("installation-1", "bank-1")
            .await
            .unwrap();
        assert_eq!(
            found.map(|r| r.consent_id),
            Some("c-new".to_string()),
            "deleting an old consent must not remove a newer consent's pending-index entry"
        );
    }

    /// Verifies that creating a new consent for the same (installation_id, institution_id)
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
                .find_pending_by_installation_and_institution("installation-1", "bank-1")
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
                .find_pending_by_installation_and_institution("installation-1", "bank-1")
                .await
                .unwrap();
            assert!(
                result.is_none(),
                "pending check should return None for status {:?}",
                terminal_status,
            );

            // 4. Save a new consent for the same (installation_id, institution_id)
            let new_record = make_record("c-new", "installation-1", "bank-1");
            store.save(new_record).await.unwrap();

            // 5. Verify the new consent is now pending
            let found: Option<ConsentRecord<TestProviderData>> = store
                .find_pending_by_installation_and_institution("installation-1", "bank-1")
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
