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
use bdp_integration::bank_identifier::BankIdentifierScheme;
use bdp_integration::error::DomainError;
use bdp_integration::processing_version::ProcessingVersion;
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
            error_code: None,
        }
    }
}

/// Consent record layout immediately before `error_code` was appended
/// (i.e. through `bank_identifier_scheme`). Used as a fallback so records
/// persisted in that layout still deserialize — bincode is positional and
/// rejects/ignores the trailing bytes, so the 13-field [`LegacyConsentRecord`]
/// cannot decode them without losing `processing_version` /
/// `bank_identifier_scheme`.
#[derive(serde::Deserialize)]
#[serde(bound(deserialize = "D: serde::de::DeserializeOwned"))]
struct PreErrorCodeConsentRecord<D: Clone> {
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
    #[serde(default)]
    processing_version: ProcessingVersion,
    #[serde(default)]
    bank_identifier_scheme: Option<BankIdentifierScheme>,
}

impl<D: Clone> From<PreErrorCodeConsentRecord<D>> for ConsentRecord<D> {
    fn from(r: PreErrorCodeConsentRecord<D>) -> Self {
        Self {
            consent_id: r.consent_id,
            bank_id: r.bank_id,
            installation_id: r.installation_id,
            status: r.status,
            redirect_url: r.redirect_url,
            error_detail: r.error_detail,
            provider_data: r.provider_data,
            features: r.features,
            expires_at: r.expires_at,
            authorization_url_expires_at: r.authorization_url_expires_at,
            provider_ref: r.provider_ref,
            created_at: r.created_at,
            updated_at: r.updated_at,
            processing_version: r.processing_version,
            bank_identifier_scheme: r.bank_identifier_scheme,
            error_code: None,
        }
    }
}

/// Read a pre-versioning bare consent record (no envelope). Tries the
/// pre-error_code (15-field) layout, then the oldest legacy (13-field) layout.
/// Only reached for records written before versioning was introduced.
fn deserialize_legacy_bare<D>(bytes: &[u8]) -> Result<ConsentRecord<D>, DomainError>
where
    D: Clone + DeserializeOwned,
{
    // Pre-error_code records still carry processing_version /
    // bank_identifier_scheme, so decode them with that layout to preserve them.
    if let Ok(pre) = deserialize::<PreErrorCodeConsentRecord<D>>(bytes) {
        let record: ConsentRecord<D> = pre.into();
        info!(
            consent_id = %record.consent_id,
            "Migrated pre-error_code consent record to versioned layout",
        );
        return Ok(record);
    }
    // Oldest layout: predates processing_version / bank_identifier_scheme.
    let legacy: LegacyConsentRecord<D> = deserialize(bytes)?;
    let record: ConsentRecord<D> = legacy.into();
    info!(
        consent_id = %record.consent_id,
        "Migrated legacy consent record to versioned layout (processing_version=V0)",
    );
    Ok(record)
}

/// Deserialize a consent record, returning `(record, migrated)`.
///
/// New records are stored in the versioned [`StoredConsentRecord`] envelope and
/// dispatched by variant tag. Records written before versioning are bare structs
/// with no tag; they fail the envelope decode (their leading bytes are the
/// `consent_id` length, never a valid variant index) and are read via
/// [`deserialize_legacy_bare`]. `migrated == true` means a pre-versioning record
/// was read; callers re-save it so it is upgraded to the versioned envelope.
fn deserialize_consent<D>(bytes: &[u8]) -> Result<(ConsentRecord<D>, bool), DomainError>
where
    D: Clone + DeserializeOwned,
{
    match deserialize::<StoredConsentRecord<D>>(bytes) {
        Ok(StoredConsentRecord::V1(record)) => Ok((record, false)),
        Err(_) => Ok((deserialize_legacy_bare(bytes)?, true)),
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
        let value = serialize_consent(&record)?;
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
                    let value = serialize_consent(&record)?;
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
                            let value = serialize_consent(&record)?;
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

        let value = serialize_consent(&record)?;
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
                let new_value = serialize_consent(&record)?;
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
            error_code: None,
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

    /// A record persisted before `error_code` was appended (the 15-field layout
    /// through `bank_identifier_scheme`) must still deserialize, preserving
    /// `processing_version` and `bank_identifier_scheme`, with `error_code`
    /// defaulting to `None`. Without the pre-error_code fallback this read
    /// fails (or silently drops those two fields via the 13-field legacy path),
    /// which would break every existing consent record.
    #[test]
    fn test_deserialize_pre_error_code_record_preserves_trailing_fields() {
        use bdp_integration::bank_identifier::BankIdentifierScheme;

        // Mirrors the exact field order of the pre-error_code layout.
        #[derive(serde::Serialize)]
        struct OldConsentRecord {
            consent_id: String,
            bank_id: String,
            installation_id: String,
            status: ConsentRecordStatus,
            redirect_url: String,
            error_detail: Option<String>,
            provider_data: TestProviderData,
            features: Vec<ConsentFeature>,
            expires_at: Option<DateTime<Utc>>,
            authorization_url_expires_at: Option<DateTime<Utc>>,
            provider_ref: Option<String>,
            created_at: DateTime<Utc>,
            updated_at: DateTime<Utc>,
            processing_version: ProcessingVersion,
            bank_identifier_scheme: Option<BankIdentifierScheme>,
        }

        let old = OldConsentRecord {
            consent_id: "c-old".to_string(),
            bank_id: "bank-1".to_string(),
            installation_id: "inst-1".to_string(),
            status: ConsentRecordStatus::Authorized,
            redirect_url: "https://example.com/callback".to_string(),
            error_detail: None,
            provider_data: TestProviderData {
                token: Some("tok".to_string()),
                user_id: "inst-1".to_string(),
            },
            features: vec![],
            expires_at: None,
            authorization_url_expires_at: None,
            provider_ref: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            processing_version: ProcessingVersion::current(),
            bank_identifier_scheme: Some(BankIdentifierScheme::Bic),
        };

        let bytes = bincode::serialize(&old).expect("serialize old layout");

        let (record, migrated): (ConsentRecord<TestProviderData>, bool) =
            deserialize_consent(&bytes).expect("pre-error_code record must deserialize");

        assert!(
            migrated,
            "should be flagged as migrated so it is re-saved in the current layout"
        );
        assert_eq!(record.consent_id, "c-old");
        assert_eq!(record.provider_data.token, Some("tok".to_string()));
        // The trailing fields must be preserved, not reset by the legacy path.
        assert_eq!(record.processing_version, ProcessingVersion::current());
        assert_eq!(
            record.bank_identifier_scheme,
            Some(BankIdentifierScheme::Bic)
        );
        // The newly appended field defaults to None for old records.
        assert_eq!(record.error_code, None);
    }

    /// Serialize a record in the oldest bare layout (13 fields, pre-`processing_version`),
    /// simulating data written before versioning existed.
    fn bare_legacy_bytes(consent_id: &str) -> Vec<u8> {
        #[derive(serde::Serialize)]
        struct OldLegacyRecord {
            consent_id: String,
            bank_id: String,
            installation_id: String,
            status: ConsentRecordStatus,
            redirect_url: String,
            error_detail: Option<String>,
            provider_data: TestProviderData,
            features: Vec<ConsentFeature>,
            expires_at: Option<DateTime<Utc>>,
            authorization_url_expires_at: Option<DateTime<Utc>>,
            provider_ref: Option<String>,
            created_at: DateTime<Utc>,
            updated_at: DateTime<Utc>,
        }
        bincode::serialize(&OldLegacyRecord {
            consent_id: consent_id.to_string(),
            bank_id: "bank-1".to_string(),
            installation_id: "inst-1".to_string(),
            status: ConsentRecordStatus::Authorized,
            redirect_url: "https://example.com/callback".to_string(),
            error_detail: None,
            provider_data: TestProviderData {
                token: None,
                user_id: "inst-1".to_string(),
            },
            features: vec![],
            expires_at: None,
            authorization_url_expires_at: None,
            provider_ref: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        })
        .expect("serialize legacy layout")
    }

    /// Records written in the current versioned envelope round-trip and are not
    /// flagged as migrated.
    #[test]
    fn test_versioned_round_trip() {
        let record = make_record("c-rt", "inst-1", "bank-1");
        let bytes = serialize_consent(&record).expect("serialize versioned");

        let (back, migrated): (ConsentRecord<TestProviderData>, bool) =
            deserialize_consent(&bytes).expect("versioned record must deserialize");

        assert!(!migrated, "a versioned record is already current");
        assert_eq!(back.consent_id, "c-rt");
        assert_eq!(back.status, ConsentRecordStatus::AwaitingAuthorization);
        assert_eq!(back.error_code, None);
    }

    /// The oldest bare layout still reads (migrated), defaulting the fields it
    /// never carried.
    #[test]
    fn test_deserialize_legacy_13field_record() {
        let bytes = bare_legacy_bytes("c-legacy");

        let (record, migrated): (ConsentRecord<TestProviderData>, bool) =
            deserialize_consent(&bytes).expect("legacy record must deserialize");

        assert!(migrated);
        assert_eq!(record.consent_id, "c-legacy");
        assert_eq!(record.processing_version, ProcessingVersion::V0);
        assert_eq!(record.bank_identifier_scheme, None);
        assert_eq!(record.error_code, None);
    }

    /// A legacy bare record is migrated and re-saved in the versioned envelope on
    /// read, so a subsequent decode is no longer flagged as migrated.
    #[tokio::test]
    async fn test_legacy_record_migrates_to_versioned_on_read() {
        let store = make_store();
        store
            .records
            .put(b"c-mig", &bare_legacy_bytes("c-mig"))
            .await
            .expect("seed bare record");

        // First read migrates the bare record and re-saves it versioned.
        let first: ConsentRecord<TestProviderData> = store
            .get_by_id("c-mig")
            .await
            .unwrap()
            .expect("record present");
        assert_eq!(first.consent_id, "c-mig");

        // The stored bytes are now the versioned envelope: decoding them directly
        // is not flagged as migrated.
        let raw = store
            .records
            .get(b"c-mig")
            .await
            .unwrap()
            .expect("still present");
        let (_, migrated): (ConsentRecord<TestProviderData>, bool) =
            deserialize_consent(&raw).expect("re-saved record decodes");
        assert!(
            !migrated,
            "record should have been upgraded to the versioned envelope"
        );
    }
}
