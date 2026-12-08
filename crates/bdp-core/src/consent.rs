//! Consent lifecycle management.
//!
//! Domain types (`ConsentStatus`, `ConsentRecord`, etc.) and traits
//! (`ConsentOperations`) are defined in `bdp-integration` and re-exported
//! here for backward compatibility.
//!
//! This module adds the orchestration service [`ConsentServiceOrchestrator`] which
//! coordinates between the provider and storage layers.

use std::fmt::Debug;
use std::future::Future;
use std::sync::Arc;
use std::time::Instant;

use chrono::{DateTime, Utc};

use tracing::{debug, error, info, warn};

// Re-export all consent types from bdp-integration so that
// `use bdp_core::consent::*` keeps working.
use bdp_integration::bank_identifier::{BankIdentifier, BankIdentifierScheme};
pub use bdp_integration::consent::*;
use bdp_integration::processing_version::ProcessingVersion;
use bdp_integration::{ConsentIntegration, DomainError};
use bdp_metrics::{Metrics, ReasonLabel};
use url::Url;

// ── ConsentStore trait ──────────────────────────────────────────────────────

/// Generic persistence for consent records.
///
/// Designed to be backed by a database in production. The in-memory
/// implementation is enough for development and testing.
///
/// The `D` type parameter matches [`ConsentIntegration::ProviderData`](bdp_integration::integration::ConsentIntegration::ProviderData).
pub trait ConsentStore<D: Clone + Send + Sync + Debug>: Send + Sync {
    /// Save a new consent record.
    fn save(
        &self,
        record: ConsentRecord<D>,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    /// Retrieve a consent by its internal ID.
    fn get_by_id(
        &self,
        consent_id: &str,
    ) -> impl Future<Output = Result<Option<ConsentRecord<D>>, DomainError>> + Send;

    /// Find a consent in `AwaitingAuthorization` status for the given
    /// installation and bank. Used to prevent duplicate pending consents.
    fn find_pending_by_installation_and_institution(
        &self,
        installation_id: &str,
        institution_id: &str,
    ) -> impl Future<Output = Result<Option<ConsentRecord<D>>, DomainError>> + Send;

    /// Update an existing consent record.
    fn update(
        &self,
        record: ConsentRecord<D>,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    /// Update a consent record only if the stored one still has
    /// `expected_updated_at`, i.e. nothing wrote or deleted it since the
    /// caller read it. Every state transition restamps `updated_at`.
    /// Returns `false`, having written nothing, when the record changed.
    fn update_if_unchanged(
        &self,
        record: ConsentRecord<D>,
        expected_updated_at: DateTime<Utc>,
    ) -> impl Future<Output = Result<bool, DomainError>> + Send;

    /// Delete a consent record by its internal ID.
    fn delete(&self, consent_id: &str) -> impl Future<Output = Result<(), DomainError>> + Send;

    /// Every consent record (full scan). Used by the retention janitor
    /// (RFC-0014); not for request paths.
    fn list_all(&self) -> impl Future<Output = Result<Vec<ConsentRecord<D>>, DomainError>> + Send;

    /// Find a consent record matching a predicate (full scan).
    ///
    /// Used by provider-specific callback handlers that need to locate a
    /// consent by provider-specific data (e.g. Yapily's `application_user_id`).
    fn find_by<F>(
        &self,
        predicate: F,
    ) -> impl Future<Output = Result<Option<ConsentRecord<D>>, DomainError>> + Send
    where
        F: Fn(&ConsentRecord<D>) -> bool + Send + Sync;

    /// Store a provider-specific reference that maps to a consent ID.
    ///
    /// Used by providers to register a lookup key (e.g. Yapily's
    /// `consent_request_id`, Plaid's `item_id`) for O(1) retrieval
    /// in callback/webhook handlers via [`get_by_provider_ref`].
    fn set_provider_ref(
        &self,
        provider_ref: &str,
        consent_id: &str,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    /// Retrieve a consent record by a provider-specific reference.
    ///
    /// Returns `None` if no mapping exists for the given reference.
    fn get_by_provider_ref(
        &self,
        provider_ref: &str,
    ) -> impl Future<Output = Result<Option<ConsentRecord<D>>, DomainError>> + Send;

    /// Delete a provider-specific reference from the index.
    ///
    /// Called when a consent is expired or cleaned up so that stale
    /// references do not accumulate.
    fn delete_provider_ref(
        &self,
        provider_ref: &str,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;
}

// ── ConsentService ──────────────────────────────────────────────────────────

/// What a consent's erasure removed besides the record itself (RFC-0014).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ErasureReport {
    pub snapshots: usize,
    pub sync_states: usize,
    pub sync_heads: usize,
    /// Entries of the provider's own namespaces.
    pub extra: usize,
}

/// Removes everything a consent left behind in the sync stores: its
/// snapshots, tree states and sync heads for every account, and what the
/// provider keeps in its own namespaces (RFC-0014, design OQ-K5).
/// Object-safe so a binary can hand it to the consent service whatever the
/// backend.
pub trait ConsentStateEraser: Send + Sync {
    fn erase_consent<'a>(
        &'a self,
        consent_id: &'a str,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<ErasureReport, DomainError>> + Send + 'a>>;
}

/// How long consents that can no longer produce data are kept (RFC-0014).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionPolicy {
    /// Delete `Revoked`, `Expired` and `Error` consents this long after
    /// their last update.
    pub terminal_days: u32,
    /// Delete consents still `AwaitingAuthorization` this long after
    /// creation.
    pub pending_hours: u32,
    /// How often the janitor sweeps.
    pub sweep_interval_secs: u64,
}

impl RetentionPolicy {
    /// Refuse horizons that would delete on the first sweep (AR-2).
    pub fn validate(&self) -> Result<(), String> {
        if self.terminal_days == 0 {
            return Err("consent.retention.terminal_days must be at least 1".into());
        }
        if self.pending_hours == 0 {
            return Err("consent.retention.pending_hours must be at least 1".into());
        }
        if self.sweep_interval_secs < 60 {
            return Err("consent.retention.sweep_interval_secs must be at least 60".into());
        }
        Ok(())
    }
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            terminal_days: 30,
            pending_hours: 24,
            sweep_interval_secs: 3600,
        }
    }
}

/// The `consent.retention { … }` configuration section (RFC-0014), shared
/// by every provider binary: the switch, and the [`RetentionPolicy`] it
/// enables. The horizons default to the policy's own defaults, so the
/// numbers live in one place.
///
/// The fields are spelled out rather than flattening a [`RetentionPolicy`]
/// because serde's `flatten` cannot be combined with `deny_unknown_fields`,
/// and a misspelt horizon must be a startup error, not a silent default.
#[cfg(feature = "serde")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RetentionConfig {
    /// Run the retention janitor. Off by default: consent-service owns the
    /// consent lifecycle today, and a BDP that deletes on its own clock
    /// changes what other services see. Turn on deliberately.
    pub enabled: bool,
    /// Delete revoked, expired and errored consents this many days after
    /// their last update.
    pub terminal_days: u32,
    /// Delete consents never authorized this many hours after creation.
    pub pending_hours: u32,
    /// Sweep interval, in seconds.
    pub sweep_interval_secs: u64,
}

#[cfg(feature = "serde")]
impl RetentionConfig {
    /// The policy this section configures.
    pub fn policy(&self) -> RetentionPolicy {
        RetentionPolicy {
            terminal_days: self.terminal_days,
            pending_hours: self.pending_hours,
            sweep_interval_secs: self.sweep_interval_secs,
        }
    }
}

#[cfg(feature = "serde")]
impl Default for RetentionConfig {
    fn default() -> Self {
        let policy = RetentionPolicy::default();
        Self {
            enabled: false,
            terminal_days: policy.terminal_days,
            pending_hours: policy.pending_hours,
            sweep_interval_secs: policy.sweep_interval_secs,
        }
    }
}

#[cfg(all(test, feature = "serde"))]
mod retention_config_tests {
    use super::*;

    #[test]
    fn defaults_follow_the_policy_and_are_off() {
        let c: RetentionConfig = serde_json::from_str("{}").expect("empty section");
        assert!(!c.enabled);
        assert_eq!(c.policy(), RetentionPolicy::default());
    }

    #[test]
    fn partial_sections_keep_the_other_defaults_and_typos_are_refused() {
        let c: RetentionConfig =
            serde_json::from_str(r#"{"enabled": true, "terminal_days": 7}"#).expect("partial");
        assert!(c.enabled);
        assert_eq!(c.policy().terminal_days, 7);
        assert_eq!(
            c.policy().pending_hours,
            RetentionPolicy::default().pending_hours
        );
        assert!(serde_json::from_str::<RetentionConfig>(r#"{"terminal_day": 7}"#).is_err());
    }
}

/// What one retention sweep did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetentionSweep {
    pub scanned: usize,
    /// Consent ids deleted, with the reason.
    pub deleted: Vec<(String, &'static str)>,
    /// Consent ids whose deletion failed, with the error text.
    pub failed: Vec<(String, String)>,
}

/// Orchestration layer for the consent lifecycle.
///
/// Coordinates between the provider (bank API calls via
/// `ConsentIntegration`) and storage (`ConsentStore`), managing:
///
/// - Duplicate consent prevention
/// - Consent ID generation
/// - Status transitions and validation
/// - Persistence of consent records
///
/// # Type Parameters
///
/// - `P`: The provider implementation ([`ConsentIntegration`])
/// - `S`: The storage backend ([`ConsentStore`])
pub struct ConsentServiceOrchestrator<P, S>
where
    P: ConsentIntegration,
{
    provider: Arc<P>,
    store: Arc<S>,
    /// Maximum age in seconds for `user_confirmed_at` in `extend_consent`.
    /// Defaults to 300 seconds (5 minutes). Configurable per provider.
    max_confirmation_age_secs: u64,
    metrics: Arc<Metrics>,
    /// RFC-0014: cascades a consent's deletion to the sync stores.
    eraser: Option<Arc<dyn ConsentStateEraser>>,
}

impl<P, S> ConsentServiceOrchestrator<P, S>
where
    P: ConsentIntegration,
{
    pub fn new(
        provider: Arc<P>,
        store: Arc<S>,
        max_confirmation_age_secs: u64,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self {
            provider,
            store,
            max_confirmation_age_secs,
            metrics,
            eraser: None,
        }
    }

    /// Erase a consent's sync-store state when it is deleted (RFC-0014).
    pub fn with_eraser(mut self, eraser: Arc<dyn ConsentStateEraser>) -> Self {
        self.eraser = Some(eraser);
        self
    }
}

impl<P, S> ConsentServiceOrchestrator<P, S>
where
    P: ConsentIntegration,
    P::ProviderData: Debug,
    S: ConsentStore<P::ProviderData>,
{
    /// Keep `identifier` as `account_id`'s bank identifier for good, and
    /// return the one the account is kept under: another sync of the same
    /// account may have kept its own first.
    ///
    /// Only an authorized consent keeps one; any other is answered unkept,
    /// so a write never restamps a record its retention is timed from. A
    /// write that loses to another (a sync of another account of the
    /// consent, a state transition) reads the record again and retries.
    async fn pin_bank_identifier(
        &self,
        mut record: ConsentRecord<P::ProviderData>,
        account_id: &str,
        identifier: BankIdentifier,
    ) -> Result<BankIdentifier, DomainError> {
        const ATTEMPTS: usize = 3;
        let consent_id = record.consent_id.clone();
        for _ in 0..ATTEMPTS {
            if let Some(pinned) = record.bank_identifiers.get(account_id) {
                return Ok(pinned.clone());
            }
            if record.status() != ConsentRecordStatus::Authorized {
                return Ok(identifier);
            }
            let read_at = record.updated_at;
            record
                .bank_identifiers
                .insert(account_id.to_string(), identifier.clone());
            record.updated_at = Utc::now();
            if self.store.update_if_unchanged(record, read_at).await? {
                info!(
                    consent_id,
                    account_id,
                    scheme = %identifier.scheme,
                    "Kept the account's bank identifier"
                );
                return Ok(identifier);
            }
            record = self.store.get_by_id(&consent_id).await?.ok_or_else(|| {
                DomainError::ConsentNotFound {
                    consent_id: consent_id.clone(),
                }
            })?;
        }
        Err(changed_while(
            &consent_id,
            "given an account's bank identifier",
        ))
    }

    /// The pending `record` as the provider settles it, else as stored now. An
    /// authorization that loses its write and that no consent holds is revoked.
    async fn settle_pending(
        &self,
        consent_id: &str,
        mut record: ConsentRecord<P::ProviderData>,
    ) -> Result<ConsentRecord<P::ProviderData>, DomainError> {
        let refresh = match self
            .provider
            .refresh_pending_authorization(&record.provider_data)
            .await
        {
            Ok(Some(refresh)) => refresh,
            Ok(None) => {
                debug!(
                    consent_id,
                    "Skipping force-refresh: consent is awaiting authorization"
                );
                return Ok(record);
            }
            Err(err) => {
                warn!(consent_id, error = %err, "Pending authorization lookup failed");
                return Ok(record);
            }
        };

        // Only an authorization is settled here: every other outcome stays with
        // the callback and the stale-pending cleanup, which answer the browser for it.
        let (ConsentRecordStatus::Authorized, Some(expires_at)) =
            (refresh.status, refresh.expires_at)
        else {
            return Ok(record);
        };
        let read_at = record.updated_at;
        record.provider_data = refresh.provider_data;
        record.set_authorized(Utc::now(), expires_at);

        if self
            .store
            .update_if_unchanged(record.clone(), read_at)
            .await?
        {
            info!(consent_id, status = ?record.status(), "Pending consent settled from provider");
            return Ok(record);
        }
        debug!(
            consent_id,
            "Pending consent changed while it was being settled"
        );
        let current = self.store.get_by_id(consent_id).await?;
        // Only a first authorization is settled here, so a consent stored with
        // a token took the grant itself; otherwise nothing holds it.
        let held = current.as_ref().is_some_and(|stored| {
            self.provider
                .consent_access_token(&stored.provider_data)
                .is_some()
        });
        if !held {
            if let Err(err) = self.provider.revoke(&record.provider_data).await {
                warn!(consent_id, error = %err, "Could not revoke the authorization of a consent that changed");
            }
        }
        current.ok_or_else(|| DomainError::ConsentNotFound {
            consent_id: consent_id.to_string(),
        })
    }

    /// Write a refreshed `record`, or return the stored one when the consent
    /// changed since `read_at`: a refresh never overwrites a newer write.
    async fn write_refreshed(
        &self,
        consent_id: &str,
        record: ConsentRecord<P::ProviderData>,
        read_at: DateTime<Utc>,
    ) -> Result<ConsentRecord<P::ProviderData>, DomainError> {
        if self
            .store
            .update_if_unchanged(record.clone(), read_at)
            .await?
        {
            return Ok(record);
        }
        debug!(consent_id, "Consent changed while it was being refreshed");
        self.store
            .get_by_id(consent_id)
            .await?
            .ok_or_else(|| DomainError::ConsentNotFound {
                consent_id: consent_id.to_string(),
            })
    }
}

// ── Domain mapping helpers ──────────────────────────────────────────────────

/// The error for a conditional update that found `consent_id` changed since
/// it was read: the status the consent has now, or that it is gone.
pub async fn changed_consent_error<D, S>(store: &S, consent_id: &str) -> DomainError
where
    D: Clone + Send + Sync + Debug,
    S: ConsentStore<D>,
{
    match store.get_by_id(consent_id).await {
        Ok(Some(record)) => DomainError::InvalidConsentStatus {
            consent_id: consent_id.to_string(),
            status: record_status_to_domain(&record.status()),
        },
        Ok(None) => DomainError::ConsentNotFound {
            consent_id: consent_id.to_string(),
        },
        Err(e) => e,
    }
}

/// A consent written by someone else while this request was changing it.
/// Retryable: the next attempt reads the record as it is now.
fn changed_while(consent_id: &str, operation: &str) -> DomainError {
    DomainError::TemporarilyUnavailable {
        message: format!("consent {consent_id} changed while it was being {operation}; retry"),
    }
}

/// The domain [`ConsentStatus`] a stored record status is reported as.
pub fn record_status_to_domain(status: &ConsentRecordStatus) -> ConsentStatus {
    match status {
        ConsentRecordStatus::AwaitingAuthorization => ConsentStatus::Pending,
        ConsentRecordStatus::Authorized => ConsentStatus::Active,
        ConsentRecordStatus::Revoked => ConsentStatus::Revoked,
        ConsentRecordStatus::Expired => ConsentStatus::Expired,
        ConsentRecordStatus::ReauthorizationRequired => ConsentStatus::ReauthorizationRequired,
        ConsentRecordStatus::Error => ConsentStatus::Error,
    }
}

fn record_to_consent_info<D: Clone>(record: &ConsentRecord<D>) -> ConsentInfo {
    // Read state-specific fields straight from the variant that owns them, so the
    // invariants are enforced by the match rather than re-derived from `status`.
    let (expires_at, error_code, error_detail) = match &record.state {
        ConsentRecordState::Authorized(s) => (Some(s.expires_at), None, None),
        ConsentRecordState::Error(s) => (None, Some(s.error_code), Some(s.error_detail.clone())),
        ConsentRecordState::AwaitingAuthorization(_)
        | ConsentRecordState::Revoked(_)
        | ConsentRecordState::Expired(_)
        | ConsentRecordState::ReauthorizationRequired(_) => (None, None, None),
    };

    ConsentInfo {
        consent_id: record.consent_id.clone(),
        institution_id: record.institution_id.clone(),
        installation_id: record.installation_id.clone(),
        status: record_status_to_domain(&record.state.status()),
        error_code,
        error_detail,
        last_successful_transactions_update: None,
        last_failed_transactions_update: None,
        redirect_url: record.redirect_url.to_string(),
        features: record.features.clone(),
        expires_at,
        bank_identifier_scheme: Some(record.bank_identifier_scheme),
    }
}

// ── Retention (RFC-0014) ─────────────────────────────────────────────────────

impl<P, S> ConsentServiceOrchestrator<P, S>
where
    P: ConsentIntegration + 'static,
    S: ConsentStore<P::ProviderData> + 'static,
    P::ProviderData: Clone + Send + Sync + Debug,
{
    /// Whether `record` is past its retention at `now`, and why.
    fn retention_reason(
        record: &ConsentRecord<P::ProviderData>,
        policy: &RetentionPolicy,
        now: DateTime<Utc>,
    ) -> Option<&'static str> {
        match record.status() {
            ConsentRecordStatus::Revoked
            | ConsentRecordStatus::Expired
            | ConsentRecordStatus::Error => {
                let horizon = chrono::Duration::days(i64::from(policy.terminal_days));
                (now - record.updated_at >= horizon).then_some("terminal state past retention")
            }
            ConsentRecordStatus::AwaitingAuthorization => {
                // Measured from the last update, not from creation: a consent
                // that re-enters the pending state through RecoverConsent
                // (set_awaiting_authorization touches updated_at) gets a
                // fresh window instead of being swept mid-authorization.
                let horizon = chrono::Duration::hours(i64::from(policy.pending_hours));
                (now - record.updated_at >= horizon).then_some("not authorized")
            }
            ConsentRecordStatus::Authorized | ConsentRecordStatus::ReauthorizationRequired => None,
        }
    }

    /// One retention pass: delete every consent past `policy` through the
    /// ordinary `delete_consent` path (the provider is told, the sync state
    /// is erased). Authorized consents are never touched.
    pub async fn sweep_retention(
        &self,
        policy: &RetentionPolicy,
        now: DateTime<Utc>,
    ) -> Result<RetentionSweep, DomainError> {
        let mut sweep = RetentionSweep::default();
        for record in self.store.list_all().await? {
            sweep.scanned += 1;
            let Some(reason) = Self::retention_reason(&record, policy, now) else {
                continue;
            };
            match ConsentOperations::delete_consent(self, &record.consent_id).await {
                Ok(_) => {
                    info!(consent_id = %record.consent_id, reason, "Consent deleted by retention");
                    sweep.deleted.push((record.consent_id, reason));
                }
                // Another instance's janitor got there first: already gone.
                Err(DomainError::ConsentNotFound { .. }) => {
                    debug!(consent_id = %record.consent_id, reason, "Consent already deleted by another sweep");
                }
                Err(e) => {
                    warn!(consent_id = %record.consent_id, reason, error = %e, "Retention could not delete consent");
                    sweep.failed.push((record.consent_id, e.to_string()));
                }
            }
        }
        Ok(sweep)
    }

    /// Sweep every `policy.sweep_interval_secs` until the process ends.
    /// Spawn with `tokio::spawn`.
    ///
    /// The policy is validated again here as a backstop; every binary
    /// validates it at startup (AR-2), so an invalid policy never reaches
    /// this point.
    pub async fn run_retention_janitor(self: Arc<Self>, policy: RetentionPolicy) {
        if let Err(e) = policy.validate() {
            error!(error = %e, "consent retention janitor not started: invalid policy");
            return;
        }
        info!(
            terminal_days = policy.terminal_days,
            pending_hours = policy.pending_hours,
            sweep_interval_secs = policy.sweep_interval_secs,
            "consent retention janitor started (RFC-0014)"
        );
        // Let the boot finish (the store envelope's keys are installed after
        // the services are built) and spread the instances' sweeps out.
        let jitter = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| u64::from(d.subsec_nanos() % 60))
            .unwrap_or(0);
        let first_delay = 30 + jitter;
        tokio::time::sleep(std::time::Duration::from_secs(first_delay)).await;
        loop {
            match self.sweep_retention(&policy, Utc::now()).await {
                Ok(sweep) if sweep.deleted.is_empty() && sweep.failed.is_empty() => {
                    debug!(
                        scanned = sweep.scanned,
                        "retention sweep: nothing to delete"
                    );
                }
                Ok(sweep) => info!(
                    scanned = sweep.scanned,
                    deleted = sweep.deleted.len(),
                    failed = sweep.failed.len(),
                    "retention sweep"
                ),
                Err(e) => warn!(error = %e, "retention sweep failed"),
            }
            tokio::time::sleep(std::time::Duration::from_secs(policy.sweep_interval_secs)).await;
        }
    }
}

// ── ConsentOperations implementation ────────────────────────────────────────

impl<P, S> ConsentOperations for ConsentServiceOrchestrator<P, S>
where
    P: ConsentIntegration + 'static,
    P::ProviderData: Debug,
    S: ConsentStore<P::ProviderData> + 'static,
{
    async fn initialize_consent(
        &self,
        institution_id: &str,
        country_code: &str,
        installation_id: &str,
        redirect_url: &str,
        locale: &str,
    ) -> Result<ConsentInitResult, DomainError> {
        info!(institution_id, installation_id, "Initializing consent");

        // 1. Check for duplicate pending consent
        if let Some(mut pending) = self
            .store
            .find_pending_by_installation_and_institution(installation_id, institution_id)
            .await?
        {
            // If the authorization URL has expired (or was never set), the user
            // can no longer complete this consent. Transition it to Expired and
            // allow creating a new one.
            // find_pending only ever returns AwaitingAuthorization consents, so
            // read that state's fields directly. Anything else is a stale index
            // entry and is treated as always-replaceable.
            let (url_expired, stale_provider_ref) = match &pending.state {
                ConsentRecordState::AwaitingAuthorization(s) => (
                    s.authorization_url_expires_at < Utc::now(),
                    (!s.provider_ref.is_empty()).then(|| s.provider_ref.clone()),
                ),
                _ => (true, None),
            };

            if !url_expired {
                warn!(
                    institution_id,
                    installation_id, "Pending consent already exists"
                );
                return Err(DomainError::PendingConsentExists {
                    installation_id: installation_id.to_string(),
                    institution_id: institution_id.to_string(),
                });
            }

            info!(
                institution_id,
                installation_id,
                expired_consent_id = %pending.consent_id,
                "Pending consent has expired authorization URL, transitioning to Expired"
            );

            let expired_consent_id = pending.consent_id.clone();
            let read_at = pending.updated_at;
            pending.set_expired(Utc::now());
            if !self.store.update_if_unchanged(pending, read_at).await? {
                return Err(changed_while(&expired_consent_id, "expired"));
            }

            // Clean up the provider_ref index entry of the expired consent. A retry
            // no longer finds it pending, so a failure is logged, not returned.
            if let Some(provider_ref) = stale_provider_ref {
                if let Err(err) = self.store.delete_provider_ref(&provider_ref).await {
                    warn!(%expired_consent_id, error = %err, "Could not drop the provider reference of an expired consent");
                }
            }
        }

        // 2. Delegate to provider for bank API calls
        let (init_result, provider_data) = self
            .provider
            .initialize(
                institution_id,
                country_code,
                installation_id,
                redirect_url,
                locale,
            )
            .await?;

        // 3. Persist the consent record
        let now = Utc::now();
        let consent_id = init_result.consent_id.clone();
        // `redirect_url` is validated upstream (gRPC layer) but stored as a parsed
        // `Url`; reject defensively if it is not a valid absolute URL.
        let redirect_url = Url::parse(redirect_url).map_err(|e| DomainError::InvalidRequest {
            message: format!("invalid redirect_url: {e}"),
        })?;
        let record = ConsentRecord {
            consent_id: consent_id.clone(),
            institution_id: institution_id.to_string(),
            installation_id: installation_id.to_string(),
            created_at: now,
            updated_at: now,
            processing_version: init_result.processing_version,
            // New consents always carry a scheme; default defensively if absent.
            bank_identifiers: Default::default(),
            bank_identifier_scheme: init_result
                .bank_identifier_scheme
                .unwrap_or(BankIdentifierScheme::Bic),
            redirect_url,
            features: init_result.features.clone(),
            provider_data,
            state: ConsentRecordState::AwaitingAuthorization(AwaitingAuthorizationConsentState {
                provider_ref: init_result.provider_ref.clone().unwrap_or_default(),
                authorization_url_expires_at: init_result
                    .authorization_url_expires_at
                    .unwrap_or(now),
            }),
        };

        self.store.save(record).await?;

        // Store provider-specific reference for O(1) callback lookup.
        if let Some(ref provider_ref) = init_result.provider_ref {
            self.store
                .set_provider_ref(provider_ref, &consent_id)
                .await?;
        }

        info!(
            consent_id,
            institution_id, installation_id, "Consent initialized"
        );

        Ok(init_result)
    }

    async fn get_consent(
        &self,
        consent_id: &str,
        force_refresh: bool,
    ) -> Result<ConsentInfo, DomainError> {
        debug!(consent_id, force_refresh, "Getting consent");

        let mut record = self.store.get_by_id(consent_id).await?.ok_or_else(|| {
            DomainError::ConsentNotFound {
                consent_id: consent_id.to_string(),
            }
        })?;

        // Skip provider refresh for statuses the provider has no concept of:
        //
        // - `AwaitingAuthorization`: a transient local state set by
        //   initialize/extend/recover. The provider (e.g. Plaid) would
        //   report "Authorized" based on the still-valid access_token,
        //   overwriting our local AwaitingAuthorization. A provider that can
        //   tell a pending authorization apart settles it through
        //   `refresh_pending_authorization` instead.
        // - `Error`: set locally when the user cancels at the bank/consent
        //   page (we receive an error callback or the user clicks Cancel
        //   on the mock consent page). The provider, having no notion of
        //   the user's cancel-vs-still-pending intent, reports the
        //   underlying token state — which for a never-completed flow is
        //   AwaitingAuthorization-equivalent — and would clobber the local
        //   Error back to AwaitingAuthorization on the next refetch.
        if force_refresh
            && !matches!(
                record.status(),
                ConsentRecordStatus::AwaitingAuthorization | ConsentRecordStatus::Error,
            )
        {
            debug!(consent_id, "Force-refreshing consent status from provider");
            let read_at = record.updated_at;

            match self
                .provider
                .refresh_consent_status(&record.provider_data)
                .await
            {
                Ok(refresh) => {
                    let now = Utc::now();
                    let old_status = record.status();
                    if refresh.status != old_status {
                        info!(
                            consent_id,
                            ?old_status,
                            new_status = ?refresh.status,
                            "Consent status reconciled from provider",
                        );
                    }

                    // Provider data may change even when the status does not
                    // (e.g. token refresh).
                    let ConsentRefreshResult {
                        status,
                        provider_data,
                        error_detail,
                        error_code,
                        expires_at,
                    } = refresh;
                    record.provider_data = provider_data;

                    match status {
                        ConsentRecordStatus::Authorized => {
                            // Prefer the freshly reported expiry, else keep the
                            // one we already hold. Never fall back to `now` — a
                            // consent "expiring the instant we refresh it" is
                            // nonsensical; with no expiry anywhere, leave the
                            // record untouched (just restamp) rather than
                            // fabricate one. `reconcile_authorized` preserves
                            // `authorized_at` so a routine refresh does not look
                            // like a brand-new authorization.
                            if let Some(exp) = expires_at.or(record.expires_at()) {
                                record.reconcile_authorized(now, exp);
                            } else {
                                warn!(
                                    consent_id,
                                    "Provider reports Authorized but no expiry is known; \
                                     leaving expiry unchanged",
                                );
                                record.updated_at = now;
                            }
                        }
                        ConsentRecordStatus::Error => record.set_error(
                            now,
                            error_code.unwrap_or_default(),
                            error_detail.unwrap_or_default(),
                        ),
                        ConsentRecordStatus::Revoked => record.set_revoked(now),
                        ConsentRecordStatus::Expired => record.set_expired(now),
                        ConsentRecordStatus::ReauthorizationRequired => {
                            record.set_reauthorization_required(now)
                        }
                        // The provider has no concept of AwaitingAuthorization;
                        // leave the local state untouched and just restamp.
                        ConsentRecordStatus::AwaitingAuthorization => record.updated_at = now,
                    }
                    record = self.write_refreshed(consent_id, record, read_at).await?;
                }
                // Translate reauth signals into a status transition instead of
                // propagating as a gRPC error.
                Err(err @ DomainError::ReauthorizationRequired { .. }) => {
                    info!(
                        consent_id,
                        old_status = ?record.status(),
                        error = %err,
                        "Provider signalled reauthorization required",
                    );
                    record.set_reauthorization_required(Utc::now());
                    record = self.write_refreshed(consent_id, record, read_at).await?;
                }
                Err(err) => return Err(err),
            }
        } else if force_refresh && record.status() == ConsentRecordStatus::AwaitingAuthorization {
            record = self.settle_pending(consent_id, record).await?;
        } else if force_refresh {
            debug!(consent_id, "Skipping force-refresh: consent is in error");
        }

        debug!(consent_id, status = ?record.status(), "Consent retrieved");

        Ok(record_to_consent_info(&record))
    }

    async fn revoke_consent(&self, consent_id: &str) -> Result<String, DomainError> {
        info!(consent_id, "Revoking consent");

        // 1. Look up the consent
        let mut record = self.store.get_by_id(consent_id).await?.ok_or_else(|| {
            DomainError::ConsentNotFound {
                consent_id: consent_id.to_string(),
            }
        })?;

        if record.status() == ConsentRecordStatus::Revoked {
            info!(consent_id, "Consent already revoked, ignore request");
        } else {
            let read_at = record.updated_at;
            // 2. Revoke at provider only in Authorized state
            if record.status() == ConsentRecordStatus::Authorized {
                self.provider.revoke(&record.provider_data).await?;
            }

            // 3. Update local status
            record.set_revoked(Utc::now());
            if !self.store.update_if_unchanged(record, read_at).await? {
                return Err(changed_while(consent_id, "revoked"));
            }
            info!(consent_id, "Consent revoked");
        }

        Ok(consent_id.to_string())
    }

    async fn delete_consent(&self, consent_id: &str) -> Result<String, DomainError> {
        info!(consent_id, "Deleting consent");

        let Some(record) = self.store.get_by_id(consent_id).await? else {
            // No record: the consent never existed or was already deleted
            // (RFC-0014). Its sync state would otherwise outlive it —
            // `sync_heads` has no TTL — so erase what a consent of that id
            // left behind before reporting it missing. Erasure is
            // idempotent, so this is a no-op for the first two cases.
            // Erasure goes by key prefix: an id like `{consent}:{account}`
            // would erase another consent's state, so only a consent id may.
            if let Some(eraser) = &self.eraser {
                if is_well_formed_consent_id(consent_id) {
                    let erased = eraser.erase_consent(consent_id).await?;
                    if erased != ErasureReport::default() {
                        info!(
                            consent_id,
                            snapshots = erased.snapshots,
                            sync_states = erased.sync_states,
                            sync_heads = erased.sync_heads,
                            extra = erased.extra,
                            "Erased the sync state of a consent with no record",
                        );
                    }
                }
            }
            return Err(DomainError::ConsentNotFound {
                consent_id: consent_id.to_string(),
            });
        };

        if !matches!(
            record.status(),
            ConsentRecordStatus::Revoked
                | ConsentRecordStatus::Expired
                | ConsentRecordStatus::Error
                | ConsentRecordStatus::AwaitingAuthorization
        ) {
            warn!(consent_id, status = ?record.status(), "Cannot delete consent in current status");
            return Err(DomainError::InvalidConsentStatus {
                consent_id: consent_id.to_string(),
                status: record_status_to_domain(&record.status()),
            });
        }

        // Only a pending consent can gain a grant from a callback. Restamp it before
        // anything is torn down, so a callback that read it earlier loses its write.
        if record.status() == ConsentRecordStatus::AwaitingAuthorization {
            let mut fenced = record.clone();
            fenced.updated_at = Utc::now();
            if !self
                .store
                .update_if_unchanged(fenced, record.updated_at)
                .await?
            {
                return Err(changed_while(consent_id, "deleted"));
            }
        }

        // Capture the provider_ref index key before the record is gone, so the
        // `provider_ref → consent_id` mapping does not outlive the consent.
        let provider_ref = self.provider.provider_ref(&record.provider_data);

        // RFC-0014: everything the consent left in the sync stores goes
        // first, so a failure there never leaves orphans behind a deleted
        // record. It also runs before the provider is told, because it
        // carries the RFC-0012 lease check: a refusal must not leave the
        // provider-side item already deleted, and erasure is idempotent, so
        // a retry after the lease expires repeats it safely.
        if let Some(eraser) = &self.eraser {
            let erased = eraser.erase_consent(consent_id).await?;
            info!(
                consent_id,
                snapshots = erased.snapshots,
                sync_states = erased.sync_states,
                sync_heads = erased.sync_heads,
                extra = erased.extra,
                "Consent sync state erased",
            );
        }

        self.provider.delete(&record.provider_data).await?;

        self.store.delete(consent_id).await?;

        // Drop the index entry too (no-op when the provider registered none).
        if let Some(provider_ref) = provider_ref {
            self.store.delete_provider_ref(&provider_ref).await?;
        }

        info!(consent_id, "Consent deleted");

        Ok(consent_id.to_string())
    }

    async fn recover_consent(
        &self,
        consent_id: &str,
        locale: &str,
    ) -> Result<ConsentRecoverResult, DomainError> {
        info!(consent_id, "Recovering consent");

        // 1. Look up the consent
        let mut record = self.store.get_by_id(consent_id).await?.ok_or_else(|| {
            DomainError::ConsentNotFound {
                consent_id: consent_id.to_string(),
            }
        })?;

        // 2. Validate status (must be expired, reauth required, error, or active)
        match record.status() {
            ConsentRecordStatus::Expired
            | ConsentRecordStatus::ReauthorizationRequired
            | ConsentRecordStatus::Error
            | ConsentRecordStatus::Authorized => {}
            _ => {
                warn!(consent_id, status = ?record.status(), "Cannot recover consent in current status");
                return Err(DomainError::InvalidConsentStatus {
                    consent_id: consent_id.to_string(),
                    status: record_status_to_domain(&record.status()),
                });
            }
        }

        // 3. Verify the consent has an access token (required for reauthorization).
        //    A consent in a recoverable status without a token never reached the
        //    authorized state, so recovery is not applicable in this status.
        if self
            .provider
            .consent_access_token(&record.provider_data)
            .is_none()
        {
            warn!(consent_id, "Cannot recover consent: no access token");
            return Err(DomainError::InvalidConsentStatus {
                consent_id: consent_id.to_string(),
                status: record_status_to_domain(&record.status()),
            });
        }

        // 4. Request reauthorization at provider; provider may return updated
        //    provider_data carrying per-reauthorization state (e.g. a fresh
        //    Plaid link_token needed by the post-redirect callback).
        let read_at = record.updated_at;
        let (result, updated_provider_data) =
            self.provider.recover(&record.provider_data, locale).await?;

        // 5. Persist updated provider_data and transition to AwaitingAuthorization.
        //
        // NOTE: `provider_ref` was dropped when the consent left
        // `AwaitingAuthorization` and `recover_consent` is not given a new one,
        // so it is empty here. `redirect_url` is a top-level field and survives.
        record.provider_data = updated_provider_data;
        record.set_awaiting_authorization(
            Utc::now(),
            String::new(),
            result.authorization_url_expires_at.unwrap_or_else(Utc::now),
        );
        if !self.store.update_if_unchanged(record, read_at).await? {
            return Err(changed_while(consent_id, "recovered"));
        }

        info!(consent_id, "Consent recovery initiated");

        Ok(result)
    }

    async fn get_auth_token(&self, consent_id: &str) -> Result<Option<String>, DomainError> {
        let record = self.store.get_by_id(consent_id).await?.ok_or_else(|| {
            DomainError::ConsentNotFound {
                consent_id: consent_id.to_string(),
            }
        })?;

        if record.status() != ConsentRecordStatus::Authorized {
            return Err(DomainError::InvalidConsentStatus {
                consent_id: consent_id.to_string(),
                status: record_status_to_domain(&record.status()),
            });
        }

        Ok(self.provider.consent_access_token(&record.provider_data))
    }

    async fn get_bank_identifier(
        &self,
        consent_id: &str,
        account_id: &str,
    ) -> Result<BankIdentifier, DomainError> {
        let record = self.store.get_by_id(consent_id).await?.ok_or_else(|| {
            DomainError::ConsentNotFound {
                consent_id: consent_id.to_string(),
            }
        })?;
        if let Some(pinned) = record.bank_identifiers.get(account_id) {
            return Ok(pinned.clone());
        }

        let identifier = self
            .provider
            .resolve_bank_identifier(
                &record.provider_data,
                record.bank_identifier_scheme,
                consent_id,
                &record.institution_id,
                account_id,
            )
            .await?
            .ok_or_else(|| DomainError::BankIdentifierUnavailable {
                consent_id: consent_id.to_string(),
                institution_id: record.institution_id.clone(),
                account_id: account_id.to_string(),
                reason: "provider resolved none".to_string(),
            })?;
        self.pin_bank_identifier(record, account_id, identifier)
            .await
    }

    async fn get_processing_version(
        &self,
        consent_id: &str,
    ) -> Result<ProcessingVersion, DomainError> {
        let record = self.store.get_by_id(consent_id).await?.ok_or_else(|| {
            DomainError::ConsentNotFound {
                consent_id: consent_id.to_string(),
            }
        })?;

        Ok(record.processing_version)
    }

    async fn extend_consent(
        &self,
        consent_id: &str,
        user_confirmed_at: DateTime<Utc>,
    ) -> Result<ConsentExtendResult, DomainError> {
        // Start timer at entry
        let start = Instant::now();

        // Execute business logic
        let result: Result<ConsentExtendResult, DomainError> = async {
            info!(consent_id, "Extending consent");

            // 1. Load record
            let mut record = self.store.get_by_id(consent_id).await?.ok_or_else(|| {
                DomainError::ConsentNotFound {
                    consent_id: consent_id.to_string(),
                }
            })?;

            // 2. Validate status == Authorized
            if record.status() != ConsentRecordStatus::Authorized {
                warn!(
                    consent_id,
                    status = ?record.status(),
                    "Cannot extend consent in current status"
                );
                return Err(DomainError::InvalidConsentStatus {
                    consent_id: consent_id.to_string(),
                    status: record_status_to_domain(&record.status()),
                });
            }

            // 3. Check feature flag (after status guard, before provider call)
            if !record.features.contains(&ConsentFeature::Extension) {
                info!(consent_id, "Consent does not have Extension feature");
                // TODO: Should we call recover here to extend consent via reauthorization?
                return Err(DomainError::ConsentFeatureNotSupported {
                    consent_id: consent_id.to_string(),
                    feature: "Extension".to_string(),
                });
            }

            // 4. Validate user_confirmed_at recency
            let now = Utc::now();
            let age = now.signed_duration_since(user_confirmed_at);
            // The bound comes from config; saturate rather than wrap, so an
            // absurd value means "never too old" instead of "always too old".
            let max_age = i64::try_from(self.max_confirmation_age_secs).unwrap_or(i64::MAX);
            if age.num_seconds() > max_age {
                return Err(DomainError::InvalidRequest {
                    message: format!(
                        "user_confirmed_at is too old: {}s (max {}s)",
                        age.num_seconds(),
                        self.max_confirmation_age_secs
                    ),
                });
            }
            // Must not be more than 30 seconds in the future
            if age.num_seconds() < -30 {
                return Err(DomainError::InvalidRequest {
                    message: "user_confirmed_at is too far in the future".to_string(),
                });
            }

            // 5. Delegate to provider
            let read_at = record.updated_at;
            let (mut result, updated_provider_data) = self
                .provider
                .extend_consent(&record.provider_data, user_confirmed_at)
                .await?;

            // Enforce domain consent_id (provider may return its own internal id)
            result.consent_id = consent_id.to_string();

            // 6. Update record in store
            record.provider_data = updated_provider_data;

            // If the provider returned an authorization URL, the user must
            // complete reauthorization via the redirect flow (webhook callback
            // will finalize). Transition to AwaitingAuthorization so that
            // the consent is not used for data access in the meantime.
            if result.authorization_url.is_some() {
                debug!(
                    consent_id,
                    "Extension requires reauthorization; transitioning to AwaitingAuthorization"
                );
                // provider_ref was dropped on authorization and is not re-supplied
                // here; redirect_url is a top-level field and survives.
                record.set_awaiting_authorization(
                    now,
                    String::new(),
                    result.authorization_url_expires_at.unwrap_or(now),
                );
            } else {
                // Silent extension: remain Authorized, just restamp.
                record.updated_at = now;
            }

            if !self.store.update_if_unchanged(record, read_at).await? {
                return Err(changed_while(consent_id, "extended"));
            }

            info!(consent_id, "Consent extended");
            Ok(result)
        }
        .await;

        // ── CENTRALIZED METRICS RECORDING ──
        let elapsed = start.elapsed().as_secs_f64();

        // Always increment total counter
        self.metrics.consent_extend_total.inc();

        // Always record latency
        self.metrics
            .consent_extend_duration_seconds
            .observe(elapsed);

        // On error, determine reason and increment failure counter
        if let Err(ref err) = result {
            let reason = match err {
                DomainError::ConsentNotFound { .. } => "not_found",
                DomainError::InvalidConsentStatus { .. } => "invalid_status",
                DomainError::ConsentFeatureNotSupported { .. } => "feature_not_supported",
                DomainError::InvalidRequest { .. } => "timestamp_invalid",
                DomainError::ProviderError { .. } => "provider_error",
                _ => "internal_error",
            };

            self.metrics
                .consent_extend_failures_total
                .get_or_create(&ReasonLabel {
                    reason: reason.to_string(),
                })
                .inc();
        }

        result
    }
}

// ── Tests ──────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use bdp_integration::bank_identifier::BankIdentifierScheme;
    use bdp_integration::consent::{
        AuthorizedConsentState, AwaitingAuthorizationConsentState, ConsentExtendResult,
        ConsentFeature, ConsentInitResult, ConsentRecord, ConsentRecordState, ConsentRecordStatus,
        ConsentRecoverResult, ConsentRefreshResult, ErrorConsentState,
        ReauthorizationRequiredConsentState, RevokedConsentState,
    };
    use bdp_integration::processing_version::ProcessingVersion;
    use bdp_metrics::Metrics;
    use chrono::{Duration, Utc};
    use std::fmt::Debug;
    use std::future::Future;

    // ── Minimal provider data ───────────────────────────────────────────

    #[derive(Debug, Clone)]
    struct TestProviderData {
        token: Option<String>,
    }

    // ── Mock ConsentIntegration ─────────────────────────────────────────

    /// Simple mock for `ConsentIntegration` using closures (extend_consent only).
    struct ExtendMockProvider {
        extend_fn: Box<
            dyn Fn(
                    &TestProviderData,
                    DateTime<Utc>,
                ) -> Result<(ConsentExtendResult, TestProviderData), DomainError>
                + Send
                + Sync,
        >,
        /// What `resolve_bank_identifier` answers.
        resolved: Option<BankIdentifier>,
    }

    impl ExtendMockProvider {
        /// Resolves every account to `resolved`.
        fn resolving(resolved: BankIdentifier) -> Self {
            Self {
                resolved: Some(resolved),
                ..Self::not_supported()
            }
        }

        fn not_supported() -> Self {
            Self {
                resolved: None,
                extend_fn: Box::new(|_, _| {
                    Err(DomainError::NotSupported {
                        message: "Consent extension is not supported by this provider".to_string(),
                    })
                }),
            }
        }

        fn succeeds_with(reconfirm_by: Option<DateTime<Utc>>) -> Self {
            Self {
                resolved: None,
                extend_fn: Box::new(move |pd, _| {
                    Ok((
                        ConsentExtendResult {
                            consent_id: "provider-internal-id".to_string(),
                            reconfirm_by,
                            authorization_url: None,
                            authorization_url_expires_at: None,
                        },
                        pd.clone(),
                    ))
                }),
            }
        }

        fn succeeds_with_authorization_url(url: String, expires_at: DateTime<Utc>) -> Self {
            Self {
                resolved: None,
                extend_fn: Box::new(move |pd, _| {
                    Ok((
                        ConsentExtendResult {
                            consent_id: "provider-internal-id".to_string(),
                            reconfirm_by: None,
                            authorization_url: Some(url.clone()),
                            authorization_url_expires_at: Some(expires_at),
                        },
                        pd.clone(),
                    ))
                }),
            }
        }
    }

    impl ConsentIntegration for ExtendMockProvider {
        type ProviderData = TestProviderData;

        fn initialize(
            &self,
            _institution_id: &str,
            _country_code: &str,
            _installation_id: &str,
            _redirect_url: &str,
            _locale: &str,
        ) -> impl Future<Output = Result<(ConsentInitResult, Self::ProviderData), DomainError>> + Send
        {
            std::future::ready(Err(DomainError::Internal {
                message: "not implemented in mock".to_string(),
            }))
        }

        fn refresh_consent_status(
            &self,
            _provider_data: &Self::ProviderData,
        ) -> impl Future<Output = Result<ConsentRefreshResult<Self::ProviderData>, DomainError>> + Send
        {
            std::future::ready(Err(DomainError::Internal {
                message: "not implemented in mock".to_string(),
            }))
        }

        fn revoke(
            &self,
            _provider_data: &Self::ProviderData,
        ) -> impl Future<Output = Result<(), DomainError>> + Send {
            std::future::ready(Err(DomainError::Internal {
                message: "not implemented in mock".to_string(),
            }))
        }

        fn recover(
            &self,
            _provider_data: &Self::ProviderData,
            _locale: &str,
        ) -> impl Future<Output = Result<(ConsentRecoverResult, Self::ProviderData), DomainError>> + Send
        {
            std::future::ready(Err(DomainError::Internal {
                message: "not implemented in mock".to_string(),
            }))
        }

        fn consent_access_token(&self, provider_data: &Self::ProviderData) -> Option<String> {
            provider_data.token.clone()
        }

        fn resolve_bank_identifier(
            &self,
            _provider_data: &Self::ProviderData,
            _scheme: BankIdentifierScheme,
            _consent_id: &str,
            _institution_id: &str,
            _account_id: &str,
        ) -> impl std::future::Future<Output = Result<Option<BankIdentifier>, DomainError>> + Send
        {
            std::future::ready(Ok(self.resolved.clone()))
        }

        fn extend_consent(
            &self,
            provider_data: &Self::ProviderData,
            user_confirmed_at: DateTime<Utc>,
        ) -> impl Future<Output = Result<(ConsentExtendResult, Self::ProviderData), DomainError>> + Send
        {
            let result = (self.extend_fn)(provider_data, user_confirmed_at);
            std::future::ready(result)
        }
    }

    // ── In-memory ConsentStore ──────────────────────────────────────────

    struct InMemoryConsentStore {
        records: tokio::sync::RwLock<Vec<ConsentRecord<TestProviderData>>>,
        /// Ids `get_by_id` reports absent while `list_all` still returns
        /// them: a record another instance deleted between the two calls.
        absent: tokio::sync::RwLock<Vec<String>>,
    }

    impl InMemoryConsentStore {
        fn new() -> Self {
            Self {
                records: tokio::sync::RwLock::new(Vec::new()),
                absent: tokio::sync::RwLock::new(Vec::new()),
            }
        }

        async fn seed(&self, record: ConsentRecord<TestProviderData>) {
            self.records.write().await.push(record);
        }

        /// Make `consent_id` read as absent without removing the row.
        async fn hide(&self, consent_id: &str) {
            self.absent.write().await.push(consent_id.to_string());
        }
    }

    impl ConsentStore<TestProviderData> for InMemoryConsentStore {
        async fn save(&self, record: ConsentRecord<TestProviderData>) -> Result<(), DomainError> {
            self.records.write().await.push(record);
            Ok(())
        }

        async fn get_by_id(
            &self,
            consent_id: &str,
        ) -> Result<Option<ConsentRecord<TestProviderData>>, DomainError> {
            if self.absent.read().await.iter().any(|id| id == consent_id) {
                return Ok(None);
            }
            let records = self.records.read().await;
            Ok(records.iter().find(|r| r.consent_id == consent_id).cloned())
        }

        async fn find_pending_by_installation_and_institution(
            &self,
            installation_id: &str,
            institution_id: &str,
        ) -> Result<Option<ConsentRecord<TestProviderData>>, DomainError> {
            let records = self.records.read().await;
            Ok(records
                .iter()
                .find(|r| {
                    r.installation_id == installation_id
                        && r.institution_id == institution_id
                        && r.status() == ConsentRecordStatus::AwaitingAuthorization
                })
                .cloned())
        }

        async fn update(&self, record: ConsentRecord<TestProviderData>) -> Result<(), DomainError> {
            let mut records = self.records.write().await;
            if let Some(existing) = records
                .iter_mut()
                .find(|r| r.consent_id == record.consent_id)
            {
                *existing = record;
                Ok(())
            } else {
                Err(DomainError::ConsentNotFound {
                    consent_id: record.consent_id,
                })
            }
        }

        async fn update_if_unchanged(
            &self,
            record: ConsentRecord<TestProviderData>,
            expected_updated_at: DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            let mut records = self.records.write().await;
            match records
                .iter_mut()
                .find(|r| r.consent_id == record.consent_id)
            {
                Some(existing) if existing.updated_at == expected_updated_at => {
                    *existing = record;
                    Ok(true)
                }
                _ => Ok(false),
            }
        }

        async fn delete(&self, consent_id: &str) -> Result<(), DomainError> {
            let mut records = self.records.write().await;
            records.retain(|r| r.consent_id != consent_id);
            Ok(())
        }

        async fn list_all(&self) -> Result<Vec<ConsentRecord<TestProviderData>>, DomainError> {
            Ok(self.records.read().await.clone())
        }

        async fn find_by<F>(
            &self,
            predicate: F,
        ) -> Result<Option<ConsentRecord<TestProviderData>>, DomainError>
        where
            F: Fn(&ConsentRecord<TestProviderData>) -> bool + Send + Sync,
        {
            let records = self.records.read().await;
            Ok(records.iter().find(|r| predicate(r)).cloned())
        }

        async fn set_provider_ref(
            &self,
            _provider_ref: &str,
            _consent_id: &str,
        ) -> Result<(), DomainError> {
            Ok(())
        }

        async fn get_by_provider_ref(
            &self,
            _provider_ref: &str,
        ) -> Result<Option<ConsentRecord<TestProviderData>>, DomainError> {
            Ok(None)
        }

        async fn delete_provider_ref(&self, _provider_ref: &str) -> Result<(), DomainError> {
            Ok(())
        }
    }

    // ── Test helpers ────────────────────────────────────────────────────

    fn make_authorized_record(
        consent_id: &str,
        features: Vec<ConsentFeature>,
    ) -> ConsentRecord<TestProviderData> {
        ConsentRecord {
            consent_id: consent_id.to_string(),
            institution_id: "bank-1".to_string(),
            installation_id: "install-1".to_string(),
            provider_data: TestProviderData {
                token: Some("token-123".to_string()),
            },
            features,
            processing_version: Default::default(),
            bank_identifiers: Default::default(),
            bank_identifier_scheme: BankIdentifierScheme::Bic,
            redirect_url: "https://example.com/callback".parse().unwrap(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            state: ConsentRecordState::Authorized(AuthorizedConsentState {
                authorized_at: Utc::now(),
                expires_at: Utc::now() + Duration::days(90),
            }),
        }
    }

    async fn make_service(
        provider: ExtendMockProvider,
        store: Arc<InMemoryConsentStore>,
    ) -> ConsentServiceOrchestrator<ExtendMockProvider, InMemoryConsentStore> {
        ConsentServiceOrchestrator::new(Arc::new(provider), store, 300, Arc::new(Metrics::new()))
    }

    // ── get_bank_identifier tests ───────────────────────────────────────

    #[tokio::test]
    async fn test_get_bank_identifier_fails_when_provider_resolves_none() {
        let store = Arc::new(InMemoryConsentStore::new());
        store.seed(make_authorized_record("c-1", vec![])).await;

        let service = make_service(ExtendMockProvider::not_supported(), store).await;

        let err = service
            .get_bank_identifier("c-1", "acct-1")
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "No bank identifier for account acct-1 (consent c-1, institution bank-1): \
             provider resolved none"
        );
    }

    /// The identifier a provider resolves is passed on as resolved,
    /// whatever its scheme: an account may be identified under another
    /// scheme than the consent's.
    #[tokio::test]
    async fn test_get_bank_identifier_passes_on_the_providers_scheme() {
        let store = Arc::new(InMemoryConsentStore::new());
        store.seed(make_authorized_record("c-1", vec![])).await;
        let plaid = BankIdentifier::new(BankIdentifierScheme::Plaid, "ins_3".to_string());

        let service = make_service(ExtendMockProvider::resolving(plaid.clone()), store).await;

        assert_eq!(
            service.get_bank_identifier("c-1", "acct-1").await.unwrap(),
            plaid
        );
    }

    fn dbc() -> BankIdentifier {
        BankIdentifier::new(BankIdentifierScheme::Dbc, "GB:NWBK".to_string())
    }

    fn plaid() -> BankIdentifier {
        BankIdentifier::new(BankIdentifierScheme::Plaid, "ins_3".to_string())
    }

    /// An account keeps the identifier it was first resolved to: a provider
    /// that later resolves another (Plaid's Auth gone for the Item) is not
    /// asked again, so the account's fingerprints do not change.
    #[tokio::test]
    async fn test_get_bank_identifier_keeps_the_first_resolution() {
        let store = Arc::new(InMemoryConsentStore::new());
        store.seed(make_authorized_record("c-1", vec![])).await;

        let first = make_service(ExtendMockProvider::resolving(dbc()), Arc::clone(&store)).await;
        assert_eq!(
            first.get_bank_identifier("c-1", "acct-1").await.unwrap(),
            dbc()
        );

        let later = make_service(ExtendMockProvider::resolving(plaid()), Arc::clone(&store)).await;
        assert_eq!(
            later.get_bank_identifier("c-1", "acct-1").await.unwrap(),
            dbc()
        );
        // Another account of the consent resolves on its own.
        assert_eq!(
            later.get_bank_identifier("c-1", "acct-2").await.unwrap(),
            plaid()
        );

        let kept = store
            .get_by_id("c-1")
            .await
            .unwrap()
            .unwrap()
            .bank_identifiers;
        assert_eq!(kept.get("acct-1"), Some(&dbc()));
        assert_eq!(kept.get("acct-2"), Some(&plaid()));
    }

    /// A consent that is not authorized is answered, but keeps nothing: its
    /// record, and the retention timed from it, stay as they are.
    #[tokio::test]
    async fn test_get_bank_identifier_keeps_nothing_on_an_unauthorized_consent() {
        let store = Arc::new(InMemoryConsentStore::new());
        let mut record = make_authorized_record("c-1", vec![]);
        record.state = ConsentRecordState::Expired(ExpiredConsentState {
            expired_at: Utc::now(),
            was_active_for: Duration::days(1),
        });
        let updated_at = record.updated_at;
        store.seed(record).await;

        let service = make_service(ExtendMockProvider::resolving(dbc()), Arc::clone(&store)).await;
        assert_eq!(
            service.get_bank_identifier("c-1", "acct-1").await.unwrap(),
            dbc()
        );

        let stored = store.get_by_id("c-1").await.unwrap().unwrap();
        assert!(stored.bank_identifiers.is_empty());
        assert_eq!(stored.updated_at, updated_at);
    }

    /// A write that loses to another reads the record again: it keeps what
    /// the winner wrote, and the account's identifier if the winner kept one.
    #[tokio::test]
    async fn test_pin_bank_identifier_retries_a_lost_write() {
        let store = Arc::new(InMemoryConsentStore::new());
        let stale = make_authorized_record("c-1", vec![]);
        let mut current = stale.clone();
        current.updated_at = stale.updated_at + Duration::seconds(1);
        current
            .bank_identifiers
            .insert("acct-2".to_string(), plaid());
        store.seed(current.clone()).await;
        let service = make_service(ExtendMockProvider::not_supported(), Arc::clone(&store)).await;

        // Another account won: this one is kept beside it.
        let kept = service
            .pin_bank_identifier(stale.clone(), "acct-1", dbc())
            .await
            .unwrap();
        assert_eq!(kept, dbc());
        let stored = store
            .get_by_id("c-1")
            .await
            .unwrap()
            .unwrap()
            .bank_identifiers;
        assert_eq!(stored.get("acct-1"), Some(&dbc()));
        assert_eq!(stored.get("acct-2"), Some(&plaid()));

        // The same account won: its identifier is the one answered.
        let kept = service
            .pin_bank_identifier(stale, "acct-2", dbc())
            .await
            .unwrap();
        assert_eq!(kept, plaid());
    }

    // ── extend_consent tests ────────────────────────────────────────────

    #[tokio::test]
    async fn test_extend_consent_feature_not_supported() {
        let store = Arc::new(InMemoryConsentStore::new());
        let record = make_authorized_record("c-1", vec![]); // no features
        store.seed(record).await;

        let service = make_service(ExtendMockProvider::not_supported(), store).await;

        let result = service.extend_consent("c-1", Utc::now()).await;
        assert!(result.is_err());
        match result.unwrap_err() {
            DomainError::ConsentFeatureNotSupported {
                consent_id,
                feature,
            } => {
                assert_eq!(consent_id, "c-1");
                assert_eq!(feature, "Extension");
            }
            other => panic!("expected ConsentFeatureNotSupported, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_extend_consent_wrong_status() {
        let store = Arc::new(InMemoryConsentStore::new());
        let mut record = make_authorized_record("c-1", vec![ConsentFeature::Extension]);
        record.set_revoked(Utc::now());
        store.seed(record).await;

        let service = make_service(ExtendMockProvider::not_supported(), store).await;

        let result = service.extend_consent("c-1", Utc::now()).await;
        assert!(result.is_err());
        match result.unwrap_err() {
            DomainError::InvalidConsentStatus { consent_id, .. } => {
                assert_eq!(consent_id, "c-1");
            }
            other => panic!("expected InvalidConsentStatus, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_extend_consent_not_found() {
        let store = Arc::new(InMemoryConsentStore::new());
        let service = make_service(ExtendMockProvider::not_supported(), store).await;

        let result = service.extend_consent("nonexistent", Utc::now()).await;
        assert!(result.is_err());
        match result.unwrap_err() {
            DomainError::ConsentNotFound { consent_id } => {
                assert_eq!(consent_id, "nonexistent");
            }
            other => panic!("expected ConsentNotFound, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_extend_consent_user_confirmed_at_too_old() {
        let store = Arc::new(InMemoryConsentStore::new());
        let record = make_authorized_record("c-1", vec![ConsentFeature::Extension]);
        store.seed(record).await;

        let service = make_service(ExtendMockProvider::succeeds_with(None), store).await;

        // 600 seconds ago — exceeds the 300s max
        let old_time = Utc::now() - Duration::seconds(600);
        let result = service.extend_consent("c-1", old_time).await;
        assert!(result.is_err());
        match result.unwrap_err() {
            DomainError::InvalidRequest { message } => {
                assert!(
                    message.contains("too old"),
                    "expected 'too old' in message, got: {message}"
                );
            }
            other => panic!("expected InvalidRequest, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_extend_consent_user_confirmed_at_too_future() {
        let store = Arc::new(InMemoryConsentStore::new());
        let record = make_authorized_record("c-1", vec![ConsentFeature::Extension]);
        store.seed(record).await;

        let service = make_service(ExtendMockProvider::succeeds_with(None), store).await;

        // 60 seconds in the future — exceeds the 30s tolerance
        let future_time = Utc::now() + Duration::seconds(60);
        let result = service.extend_consent("c-1", future_time).await;
        assert!(result.is_err());
        match result.unwrap_err() {
            DomainError::InvalidRequest { message } => {
                assert!(
                    message.contains("future"),
                    "expected 'future' in message, got: {message}"
                );
            }
            other => panic!("expected InvalidRequest, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_extend_consent_default_impl_returns_not_supported() {
        // A provider that doesn't override extend_consent
        struct NoExtendProvider;
        impl ConsentIntegration for NoExtendProvider {
            type ProviderData = TestProviderData;

            fn initialize(
                &self,
                _: &str,
                _: &str,
                _: &str,
                _: &str,
                _: &str,
            ) -> impl Future<Output = Result<(ConsentInitResult, Self::ProviderData), DomainError>> + Send
            {
                std::future::ready(Err(DomainError::Internal {
                    message: "unused".to_string(),
                }))
            }

            fn refresh_consent_status(
                &self,
                _: &Self::ProviderData,
            ) -> impl Future<Output = Result<ConsentRefreshResult<Self::ProviderData>, DomainError>> + Send
            {
                std::future::ready(Err(DomainError::Internal {
                    message: "unused".to_string(),
                }))
            }

            fn revoke(
                &self,
                _: &Self::ProviderData,
            ) -> impl Future<Output = Result<(), DomainError>> + Send {
                std::future::ready(Err(DomainError::Internal {
                    message: "unused".to_string(),
                }))
            }

            fn recover(
                &self,
                _: &Self::ProviderData,
                _: &str,
            ) -> impl Future<Output = Result<(ConsentRecoverResult, Self::ProviderData), DomainError>>
                   + Send {
                std::future::ready(Err(DomainError::Internal {
                    message: "unused".to_string(),
                }))
            }

            fn consent_access_token(&self, _: &Self::ProviderData) -> Option<String> {
                None
            }
            // Does NOT override extend_consent — uses default NotSupported
        }

        let store = Arc::new(InMemoryConsentStore::new());
        let record = make_authorized_record("c-1", vec![ConsentFeature::Extension]);
        store.seed(record).await;

        let service = ConsentServiceOrchestrator::new(
            Arc::new(NoExtendProvider),
            store,
            300,
            Arc::new(Metrics::new()),
        );

        let result = service.extend_consent("c-1", Utc::now()).await;
        assert!(result.is_err());
        match result.unwrap_err() {
            DomainError::NotSupported { message } => {
                assert!(
                    message.contains("not supported"),
                    "expected 'not supported' in message, got: {message}"
                );
            }
            other => panic!("expected NotSupported, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_extend_consent_happy_path() {
        let store = Arc::new(InMemoryConsentStore::new());
        let record = make_authorized_record("c-1", vec![ConsentFeature::Extension]);
        store.seed(record).await;

        let reconfirm_by = Utc::now() + Duration::days(90);
        let service = make_service(
            ExtendMockProvider::succeeds_with(Some(reconfirm_by)),
            store.clone(),
        )
        .await;

        let result = service.extend_consent("c-1", Utc::now()).await;
        assert!(result.is_ok());
        let result = result.unwrap();
        // Orchestrator must overwrite consent_id with domain ID, not provider internal ID
        assert_eq!(result.consent_id, "c-1");
        assert_eq!(result.reconfirm_by, Some(reconfirm_by));

        // Store should have been updated
        let updated = store.get_by_id("c-1").await.unwrap().unwrap();
        assert_eq!(updated.status(), ConsentRecordStatus::Authorized);
    }

    #[tokio::test]
    async fn test_extend_consent_overwrites_provider_consent_id() {
        let store = Arc::new(InMemoryConsentStore::new());
        let record = make_authorized_record("c-1", vec![ConsentFeature::Extension]);
        store.seed(record).await;

        // Provider returns a different internal ID
        let service = make_service(ExtendMockProvider::succeeds_with(None), store).await;

        let result = service.extend_consent("c-1", Utc::now()).await.unwrap();
        // Must be the domain consent_id, not "provider-internal-id"
        assert_eq!(result.consent_id, "c-1");
    }

    #[tokio::test]
    async fn test_extend_consent_with_url_transitions_to_awaiting_authorization() {
        let store = Arc::new(InMemoryConsentStore::new());
        let record = make_authorized_record("c-1", vec![ConsentFeature::Extension]);
        store.seed(record).await;

        let expires_at = Utc::now() + Duration::hours(4);
        let service = make_service(
            ExtendMockProvider::succeeds_with_authorization_url(
                "https://hosted.example.com/link?token=abc".to_string(),
                expires_at,
            ),
            store.clone(),
        )
        .await;

        let result = service.extend_consent("c-1", Utc::now()).await;
        assert!(result.is_ok());
        let result = result.unwrap();
        assert_eq!(result.consent_id, "c-1");
        assert_eq!(
            result.authorization_url.as_deref(),
            Some("https://hosted.example.com/link?token=abc")
        );
        assert_eq!(result.authorization_url_expires_at, Some(expires_at));

        // Consent should have transitioned to AwaitingAuthorization
        let updated = store.get_by_id("c-1").await.unwrap().unwrap();
        assert_eq!(updated.status(), ConsentRecordStatus::AwaitingAuthorization);
    }

    #[tokio::test]
    async fn test_extend_consent_without_url_stays_authorized() {
        let store = Arc::new(InMemoryConsentStore::new());
        let record = make_authorized_record("c-1", vec![ConsentFeature::Extension]);
        store.seed(record).await;

        let reconfirm_by = Utc::now() + Duration::days(90);
        let service = make_service(
            ExtendMockProvider::succeeds_with(Some(reconfirm_by)),
            store.clone(),
        )
        .await;

        let result = service.extend_consent("c-1", Utc::now()).await.unwrap();
        assert_eq!(result.consent_id, "c-1");
        assert!(result.authorization_url.is_none());

        // Consent should remain Authorized (silent extension)
        let updated = store.get_by_id("c-1").await.unwrap().unwrap();
        assert_eq!(updated.status(), ConsentRecordStatus::Authorized);
    }

    // ── record_status_to_domain mapping tests ───────────────────────────

    #[test]
    fn test_record_status_to_domain_reauthorization_required_maps_to_own_variant() {
        assert_eq!(
            record_status_to_domain(&ConsentRecordStatus::ReauthorizationRequired),
            ConsentStatus::ReauthorizationRequired,
        );
    }

    #[test]
    fn test_record_status_to_domain_expired_maps_to_expired() {
        assert_eq!(
            record_status_to_domain(&ConsentRecordStatus::Expired),
            ConsentStatus::Expired,
        );
    }

    #[test]
    fn test_record_status_to_domain_all_variants() {
        assert_eq!(
            record_status_to_domain(&ConsentRecordStatus::AwaitingAuthorization),
            ConsentStatus::Pending,
        );
        assert_eq!(
            record_status_to_domain(&ConsentRecordStatus::Authorized),
            ConsentStatus::Active,
        );
        assert_eq!(
            record_status_to_domain(&ConsentRecordStatus::Revoked),
            ConsentStatus::Revoked,
        );
        assert_eq!(
            record_status_to_domain(&ConsentRecordStatus::Expired),
            ConsentStatus::Expired,
        );
        assert_eq!(
            record_status_to_domain(&ConsentRecordStatus::ReauthorizationRequired),
            ConsentStatus::ReauthorizationRequired,
        );
        assert_eq!(
            record_status_to_domain(&ConsentRecordStatus::Error),
            ConsentStatus::Error,
        );
    }

    // ── record_to_consent_info tests ────────────────────────────────────

    #[test]
    fn test_record_to_consent_info_reauthorization_required() {
        let record = ConsentRecord {
            consent_id: "c-1".to_string(),
            institution_id: "TESTBANK".to_string(),
            installation_id: "inst-1".to_string(),
            provider_data: (),
            features: vec![],
            processing_version: Default::default(),
            bank_identifiers: Default::default(),
            bank_identifier_scheme: BankIdentifierScheme::Bic,
            redirect_url: "https://example.com/callback".parse().unwrap(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            state: ConsentRecordState::ReauthorizationRequired(
                ReauthorizationRequiredConsentState {
                    requested_at: Utc::now(),
                    was_active_for: Duration::zero(),
                },
            ),
        };
        let info = record_to_consent_info(&record);
        assert_eq!(info.consent_id, "c-1");
        assert_eq!(info.status, ConsentStatus::ReauthorizationRequired);
        // ReauthorizationRequired no longer carries error_detail, so ConsentInfo.error_detail is None.
        assert_eq!(info.error_detail, None);
    }

    #[test]
    fn test_record_to_consent_info_surfaces_error_code() {
        // A persisted error code must flow through to the ConsentInfo so the
        // gRPC ConsentIntegrationDetails.error_code is populated on refetch.
        let record = ConsentRecord {
            consent_id: "c-2".to_string(),
            institution_id: "TESTBANK".to_string(),
            installation_id: "inst-1".to_string(),
            provider_data: (),
            features: vec![],
            processing_version: Default::default(),
            bank_identifiers: Default::default(),
            bank_identifier_scheme: BankIdentifierScheme::Bic,
            redirect_url: "https://example.com/callback".parse().unwrap(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            state: ConsentRecordState::Error(ErrorConsentState {
                failed_at: Utc::now(),
                error_code: ConsentErrorCode::BankRejected,
                error_detail: "bank declined".to_string(),
            }),
        };
        let info = record_to_consent_info(&record);
        assert_eq!(info.status, ConsentStatus::Error);
        assert_eq!(info.error_code, Some(ConsentErrorCode::BankRejected));
    }

    // ── Mock implementations for testing the orchestrator ────────────────

    use std::sync::Mutex;

    mockall::mock! {
        Provider {}
        impl ConsentIntegration for Provider {
            type ProviderData = TestProviderData;

            fn initialize(
                &self,
                institution_id: &str,
                country_code: &str,
                installation_id: &str,
                redirect_url: &str,
                locale: &str,
            ) -> impl Future<Output = Result<(ConsentInitResult, TestProviderData), DomainError>>
                     + Send;

            fn refresh_consent_status(
                &self,
                provider_data: &TestProviderData,
            ) -> impl Future<
                Output = Result<ConsentRefreshResult<TestProviderData>, DomainError>,
            > + Send;

            fn refresh_pending_authorization(
                &self,
                provider_data: &TestProviderData,
            ) -> impl Future<
                Output = Result<Option<ConsentRefreshResult<TestProviderData>>, DomainError>,
            > + Send;

            fn revoke(
                &self,
                provider_data: &TestProviderData,
            ) -> impl Future<Output = Result<(), DomainError>> + Send;

            fn recover(
                &self,
                provider_data: &TestProviderData,
                locale: &str,
            ) -> impl Future<
                Output = Result<(ConsentRecoverResult, TestProviderData), DomainError>,
            > + Send;

            fn consent_access_token(&self, provider_data: &TestProviderData) -> Option<String>;

            fn extend_consent(
                &self,
                provider_data: &TestProviderData,
                user_confirmed_at: DateTime<Utc>,
            ) -> impl Future<
                Output = Result<(ConsentExtendResult, TestProviderData), DomainError>,
            > + Send;

            fn delete(
                &self,
                provider_data: &TestProviderData,
            ) -> impl Future<Output = Result<(), DomainError>> + Send;
        }
    }

    /// Creates a `MockProvider` expecting a single `recover()` call returning success.
    fn mock_provider_for_recover() -> MockProvider {
        let mut mock = MockProvider::new();
        mock.expect_consent_access_token()
            .returning(|_| Some("token".to_string()));
        mock.expect_recover()
            .times(1)
            .returning(|provider_data, _| {
                let updated = provider_data.clone();
                Box::pin(async move {
                    Ok((
                        ConsentRecoverResult {
                            consent_id: "c-1".to_string(),
                            authorization_url: "https://bank.example.com/reauth".to_string(),
                            authorization_url_expires_at: None,
                        },
                        updated,
                    ))
                })
            });
        mock
    }

    /// Creates a `MockProvider` expecting a single `revoke()` call returning success.
    fn mock_provider_for_revoke() -> MockProvider {
        let mut mock = MockProvider::new();
        mock.expect_revoke()
            .times(1)
            .returning(|_| Box::pin(async { Ok(()) }));
        mock
    }

    fn mock_provider_for_delete() -> MockProvider {
        let mut mock = MockProvider::new();
        mock.expect_delete()
            .times(1)
            .returning(|_| Box::pin(async { Ok(()) }));
        mock
    }

    /// Creates a `MockProvider` expecting a single `refresh_consent_status()` call.
    fn mock_provider_for_refresh(result: ConsentRefreshResult<TestProviderData>) -> MockProvider {
        let mut mock = MockProvider::new();
        mock.expect_refresh_consent_status()
            .times(1)
            .returning(move |_| {
                let r = result.clone();
                Box::pin(async move { Ok(r) })
            });
        mock
    }

    /// Creates a `MockProvider` whose `refresh_consent_status()` returns the given error.
    fn mock_provider_for_refresh_err(err: DomainError) -> MockProvider {
        let mut mock = MockProvider::new();
        mock.expect_refresh_consent_status()
            .times(1)
            .returning(move |_| {
                let e = err.clone();
                Box::pin(async move { Err(e) })
            });
        mock
    }

    /// Creates a `MockProvider` expecting a single `refresh_pending_authorization()` call.
    fn mock_provider_for_pending(
        answer: Result<Option<ConsentRefreshResult<TestProviderData>>, DomainError>,
    ) -> MockProvider {
        let mut mock = MockProvider::new();
        mock.expect_refresh_pending_authorization()
            .times(1)
            .returning(move |_| {
                let a = answer.clone();
                Box::pin(async move { a })
            });
        mock
    }

    /// Creates a `MockProvider` returning the given token from `consent_access_token()`.
    fn mock_provider_for_access_token(token: &str) -> MockProvider {
        let token = token.to_string();
        let mut mock = MockProvider::new();
        mock.expect_consent_access_token()
            .returning(move |_| Some(token.clone()));
        mock
    }

    /// Creates a `MockProvider` expecting a single `initialize()` call.
    fn mock_provider_for_init(result: ConsentInitResult, data: TestProviderData) -> MockProvider {
        let mut mock = MockProvider::new();
        mock.expect_initialize()
            .times(1)
            .returning(move |_, _, _, _, _| {
                let r = result.clone();
                let d = data.clone();
                Box::pin(async move { Ok((r, d)) })
            });
        mock
    }

    struct MockStore {
        record: Mutex<Option<ConsentRecord<TestProviderData>>>,
        has_pending: Mutex<bool>,
        saved: Mutex<Option<ConsentRecord<TestProviderData>>>,
        /// Replaces `record` right after the pending lookup answers.
        written_after_lookup: Mutex<Option<ConsentRecord<TestProviderData>>>,
        provider_ref_unavailable: Mutex<bool>,
    }

    impl MockStore {
        fn empty() -> Self {
            Self {
                record: Mutex::new(None),
                has_pending: Mutex::new(false),
                saved: Mutex::new(None),
                written_after_lookup: Mutex::new(None),
                provider_ref_unavailable: Mutex::new(false),
            }
        }

        fn with_record(record: ConsentRecord<TestProviderData>) -> Self {
            Self {
                record: Mutex::new(Some(record)),
                ..Self::empty()
            }
        }

        fn with_pending(self) -> Self {
            *self.has_pending.lock().expect("lock poisoned") = true;
            self
        }
    }

    impl ConsentStore<TestProviderData> for MockStore {
        async fn save(&self, record: ConsentRecord<TestProviderData>) -> Result<(), DomainError> {
            *self.record.lock().expect("lock poisoned") = Some(record.clone());
            *self.saved.lock().expect("lock poisoned") = Some(record);
            Ok(())
        }

        async fn get_by_id(
            &self,
            _consent_id: &str,
        ) -> Result<Option<ConsentRecord<TestProviderData>>, DomainError> {
            Ok(self.record.lock().expect("lock poisoned").clone())
        }

        async fn find_pending_by_installation_and_institution(
            &self,
            _installation_id: &str,
            _institution_id: &str,
        ) -> Result<Option<ConsentRecord<TestProviderData>>, DomainError> {
            if !*self.has_pending.lock().expect("lock poisoned") {
                return Ok(None);
            }
            let mut record = self.record.lock().expect("lock poisoned");
            let found = record.clone();
            if let Some(written) = self
                .written_after_lookup
                .lock()
                .expect("lock poisoned")
                .take()
            {
                *record = Some(written);
            }
            Ok(found)
        }

        async fn update(&self, record: ConsentRecord<TestProviderData>) -> Result<(), DomainError> {
            *self.record.lock().expect("lock poisoned") = Some(record);
            Ok(())
        }

        async fn update_if_unchanged(
            &self,
            record: ConsentRecord<TestProviderData>,
            expected_updated_at: DateTime<Utc>,
        ) -> Result<bool, DomainError> {
            let mut stored = self.record.lock().expect("lock poisoned");
            if stored
                .as_ref()
                .is_some_and(|r| r.updated_at == expected_updated_at)
            {
                *stored = Some(record);
                Ok(true)
            } else {
                Ok(false)
            }
        }

        async fn delete(&self, _consent_id: &str) -> Result<(), DomainError> {
            *self.record.lock().expect("lock poisoned") = None;
            Ok(())
        }

        async fn list_all(&self) -> Result<Vec<ConsentRecord<TestProviderData>>, DomainError> {
            Ok(self
                .record
                .lock()
                .expect("lock poisoned")
                .clone()
                .into_iter()
                .collect())
        }

        async fn find_by<F>(
            &self,
            _predicate: F,
        ) -> Result<Option<ConsentRecord<TestProviderData>>, DomainError>
        where
            F: Fn(&ConsentRecord<TestProviderData>) -> bool + Send + Sync,
        {
            Ok(None)
        }

        async fn set_provider_ref(
            &self,
            _provider_ref: &str,
            _consent_id: &str,
        ) -> Result<(), DomainError> {
            Ok(())
        }

        async fn get_by_provider_ref(
            &self,
            _provider_ref: &str,
        ) -> Result<Option<ConsentRecord<TestProviderData>>, DomainError> {
            Ok(None)
        }

        async fn delete_provider_ref(&self, _provider_ref: &str) -> Result<(), DomainError> {
            if *self.provider_ref_unavailable.lock().expect("lock poisoned") {
                return Err(DomainError::Internal {
                    message: "store unavailable".to_string(),
                });
            }
            Ok(())
        }
    }

    fn make_record(status: ConsentRecordStatus) -> ConsentRecord<TestProviderData> {
        let now = Utc::now();
        // Build the state variant matching the requested status, with sensible
        // defaults (state-specific fields are not asserted on by callers).
        let state = match status {
            ConsentRecordStatus::AwaitingAuthorization => {
                ConsentRecordState::AwaitingAuthorization(AwaitingAuthorizationConsentState {
                    provider_ref: String::new(),
                    authorization_url_expires_at: now,
                })
            }
            ConsentRecordStatus::Authorized => {
                ConsentRecordState::Authorized(AuthorizedConsentState {
                    authorized_at: now,
                    expires_at: now + Duration::days(90),
                })
            }
            ConsentRecordStatus::Error => ConsentRecordState::Error(ErrorConsentState {
                failed_at: now,
                error_code: ConsentErrorCode::default(),
                error_detail: String::new(),
            }),
            ConsentRecordStatus::Revoked => ConsentRecordState::Revoked(RevokedConsentState {
                revoked_at: now,
                was_active_for: Duration::zero(),
            }),
            ConsentRecordStatus::Expired => ConsentRecordState::Expired(ExpiredConsentState {
                expired_at: now,
                was_active_for: Duration::zero(),
            }),
            ConsentRecordStatus::ReauthorizationRequired => {
                ConsentRecordState::ReauthorizationRequired(ReauthorizationRequiredConsentState {
                    requested_at: now,
                    was_active_for: Duration::zero(),
                })
            }
        };
        ConsentRecord {
            consent_id: "c-1".to_string(),
            institution_id: "TESTBANK".to_string(),
            installation_id: "inst-1".to_string(),
            provider_data: TestProviderData { token: None },
            features: vec![],
            processing_version: Default::default(),
            bank_identifiers: Default::default(),
            bank_identifier_scheme: BankIdentifierScheme::Bic,
            redirect_url: "https://example.com/callback".parse().unwrap(),
            created_at: now,
            updated_at: now,
            state,
        }
    }

    // ── recover_consent tests ───────────────────────────────────────────

    #[tokio::test]
    async fn test_recover_consent_from_reauthorization_required() {
        let record = make_record(ConsentRecordStatus::ReauthorizationRequired);
        let store = Arc::new(MockStore::with_record(record));
        // mockall verifies recover() is called exactly once (times(1)).
        let service = ConsentServiceOrchestrator::new(
            Arc::new(mock_provider_for_recover()),
            Arc::clone(&store),
            300,
            Arc::new(Metrics::new()),
        );

        let result = service.recover_consent("c-1", "en").await;
        assert!(
            result.is_ok(),
            "recover_consent should succeed from ReauthorizationRequired"
        );

        // Status should transition to AwaitingAuthorization.
        let updated = store.get_by_id("c-1").await.unwrap().unwrap();
        assert_eq!(updated.status(), ConsentRecordStatus::AwaitingAuthorization);
    }

    #[tokio::test]
    async fn test_recover_consent_from_expired() {
        let record = make_record(ConsentRecordStatus::Expired);
        let store = Arc::new(MockStore::with_record(record));
        let service = ConsentServiceOrchestrator::new(
            Arc::new(mock_provider_for_recover()),
            store,
            300,
            Arc::new(Metrics::new()),
        );

        let result = service.recover_consent("c-1", "en").await;
        assert!(
            result.is_ok(),
            "recover_consent should succeed from Expired"
        );
    }

    #[tokio::test]
    async fn test_recover_consent_from_error() {
        let record = make_record(ConsentRecordStatus::Error);
        let store = Arc::new(MockStore::with_record(record));
        let service = ConsentServiceOrchestrator::new(
            Arc::new(mock_provider_for_recover()),
            store,
            300,
            Arc::new(Metrics::new()),
        );

        let result = service.recover_consent("c-1", "en").await;
        assert!(result.is_ok(), "recover_consent should succeed from Error");
    }

    #[tokio::test]
    async fn test_recover_consent_from_authorized() {
        let record = make_record(ConsentRecordStatus::Authorized);
        let store = Arc::new(MockStore::with_record(record));
        let service = ConsentServiceOrchestrator::new(
            Arc::new(mock_provider_for_recover()),
            Arc::clone(&store),
            300,
            Arc::new(Metrics::new()),
        );

        let result = service.recover_consent("c-1", "en").await;
        assert!(
            result.is_ok(),
            "recover_consent should succeed from Authorized"
        );

        let updated = store.get_by_id("c-1").await.unwrap().unwrap();
        assert_eq!(updated.status(), ConsentRecordStatus::AwaitingAuthorization);
    }

    #[tokio::test]
    async fn test_recover_consent_rejects_awaiting_authorization() {
        let record = make_record(ConsentRecordStatus::AwaitingAuthorization);
        let provider = Arc::new(MockProvider::new());
        let store = Arc::new(MockStore::with_record(record));
        let service =
            ConsentServiceOrchestrator::new(provider, store, 300, Arc::new(Metrics::new()));

        let err = service.recover_consent("c-1", "en").await.unwrap_err();
        assert!(
            matches!(err, DomainError::InvalidConsentStatus { .. }),
            "Expected InvalidConsentStatus, got: {:?}",
            err,
        );
    }

    #[tokio::test]
    async fn test_recover_consent_rejects_missing_access_token() {
        let record = make_record(ConsentRecordStatus::Expired);
        let mut provider = MockProvider::new();
        // consent_access_token returns None — no token available.
        provider.expect_consent_access_token().returning(|_| None);
        let store = Arc::new(MockStore::with_record(record));
        let service = ConsentServiceOrchestrator::new(
            Arc::new(provider),
            store,
            300,
            Arc::new(Metrics::new()),
        );

        let err = service.recover_consent("c-1", "en").await.unwrap_err();
        assert!(
            matches!(err, DomainError::InvalidConsentStatus { .. }),
            "Expected InvalidConsentStatus, got: {:?}",
            err,
        );
    }

    // ── get_consent tests ───────────────────────────────────────────────

    #[tokio::test]
    async fn test_get_consent_without_force_refresh() {
        let record = make_record(ConsentRecordStatus::Authorized);
        let provider = Arc::new(MockProvider::new());
        let store = Arc::new(MockStore::with_record(record));
        let service =
            ConsentServiceOrchestrator::new(provider, store, 300, Arc::new(Metrics::new()));

        let info = service.get_consent("c-1", false).await.unwrap();
        assert_eq!(info.consent_id, "c-1");
        assert_eq!(info.status, ConsentStatus::Active);
    }

    #[tokio::test]
    async fn test_get_consent_missing_returns_not_found() {
        let provider = Arc::new(MockProvider::new());
        let store = Arc::new(MockStore::empty());
        let service =
            ConsentServiceOrchestrator::new(provider, store, 300, Arc::new(Metrics::new()));

        let err = service.get_consent("c-missing", false).await.unwrap_err();
        assert!(
            matches!(err, DomainError::ConsentNotFound { .. }),
            "Expected ConsentNotFound, got: {:?}",
            err,
        );
    }

    #[tokio::test]
    async fn test_get_consent_force_refresh_status_change() {
        let record = make_record(ConsentRecordStatus::Authorized);
        let refresh = ConsentRefreshResult {
            status: ConsentRecordStatus::Expired,
            provider_data: TestProviderData { token: None },
            error_detail: Some("token expired".to_string()),
            error_code: None,
            expires_at: None,
        };
        let store = Arc::new(MockStore::with_record(record));
        let service = ConsentServiceOrchestrator::new(
            Arc::new(mock_provider_for_refresh(refresh)),
            Arc::clone(&store),
            300,
            Arc::new(Metrics::new()),
        );

        let info = service.get_consent("c-1", true).await.unwrap();

        // Status should reflect the refreshed value.
        assert_eq!(info.status, ConsentStatus::Expired);
        // error_detail is only carried by the Error state; an Expired consent
        // exposes no detail, so ConsentInfo.error_detail is None.
        assert_eq!(info.error_detail, None);

        // Store should have been updated.
        let stored = store.get_by_id("c-1").await.unwrap().unwrap();
        assert_eq!(stored.status(), ConsentRecordStatus::Expired);
    }

    #[tokio::test]
    async fn test_get_consent_force_refresh_persists_error_code() {
        // A provider that reports an Error status with an error_code must have
        // that code both returned in the ConsentInfo and persisted on the record.
        let record = make_record(ConsentRecordStatus::Authorized);
        let refresh = ConsentRefreshResult {
            status: ConsentRecordStatus::Error,
            provider_data: TestProviderData { token: None },
            error_detail: Some("provider rejected".to_string()),
            error_code: Some(ConsentErrorCode::ProviderError),
            expires_at: None,
        };
        let store = Arc::new(MockStore::with_record(record));
        let service = ConsentServiceOrchestrator::new(
            Arc::new(mock_provider_for_refresh(refresh)),
            Arc::clone(&store),
            300,
            Arc::new(Metrics::new()),
        );

        let info = service.get_consent("c-1", true).await.unwrap();

        // Returned ConsentInfo should surface the error status and code.
        assert_eq!(info.status, ConsentStatus::Error);
        assert_eq!(info.error_code, Some(ConsentErrorCode::ProviderError));

        // Store should have persisted the error_code.
        let stored = store.get_by_id("c-1").await.unwrap().unwrap();
        assert_eq!(stored.error_code(), Some(ConsentErrorCode::ProviderError));
    }

    #[tokio::test]
    async fn test_get_consent_force_refresh_same_status_updates_store() {
        let record = make_record(ConsentRecordStatus::Authorized);
        let refresh = ConsentRefreshResult {
            status: ConsentRecordStatus::Authorized,
            provider_data: TestProviderData { token: None },
            error_detail: None,
            error_code: None,
            expires_at: None,
        };
        let store = Arc::new(MockStore::with_record(record));
        let service = ConsentServiceOrchestrator::new(
            Arc::new(mock_provider_for_refresh(refresh)),
            Arc::clone(&store),
            300,
            Arc::new(Metrics::new()),
        );

        let info = service.get_consent("c-1", true).await.unwrap();

        // Status unchanged — still Active.
        assert_eq!(info.status, ConsentStatus::Active);

        // Store should still be updated (provider_data may have changed).
        let stored = store.get_by_id("c-1").await.unwrap().unwrap();
        assert_eq!(stored.status(), ConsentRecordStatus::Authorized);
    }

    #[tokio::test]
    async fn test_get_consent_force_refresh_preserves_expires_at_when_provider_returns_none() {
        let original_expiry = Utc::now() + chrono::Duration::days(90);
        let mut record = make_record(ConsentRecordStatus::Authorized);
        // expires_at now lives inside the Authorized state.
        record.set_authorized(Utc::now(), original_expiry);

        let refresh = ConsentRefreshResult {
            status: ConsentRecordStatus::Authorized,
            provider_data: TestProviderData { token: None },
            error_detail: None,
            error_code: None,
            expires_at: None,
        };
        let store = Arc::new(MockStore::with_record(record));
        let service = ConsentServiceOrchestrator::new(
            Arc::new(mock_provider_for_refresh(refresh)),
            Arc::clone(&store),
            300,
            Arc::new(Metrics::new()),
        );

        service.get_consent("c-1", true).await.unwrap();

        let stored = store.get_by_id("c-1").await.unwrap().unwrap();
        assert_eq!(
            stored.expires_at(),
            Some(original_expiry),
            "expires_at should be preserved when provider returns None"
        );
    }

    #[tokio::test]
    async fn test_get_consent_force_refresh_preserves_authorized_at() {
        // A routine reconcile of an already-Authorized consent must NOT reset
        // authorized_at — otherwise the active-period clock (`was_active_for`,
        // stamped on later transitions out of Authorized) restarts on every
        // GetConsent(force_refresh=true) poll.
        let original_authorized_at = Utc::now() - Duration::days(30);
        let original_expiry = Utc::now() + Duration::days(60);
        let mut record = make_record(ConsentRecordStatus::Authorized);
        record.set_authorized(original_authorized_at, original_expiry);

        let refresh = ConsentRefreshResult {
            status: ConsentRecordStatus::Authorized,
            provider_data: TestProviderData { token: None },
            error_detail: None,
            error_code: None,
            expires_at: None,
        };
        let store = Arc::new(MockStore::with_record(record));
        let service = ConsentServiceOrchestrator::new(
            Arc::new(mock_provider_for_refresh(refresh)),
            Arc::clone(&store),
            300,
            Arc::new(Metrics::new()),
        );

        service.get_consent("c-1", true).await.unwrap();

        let stored = store.get_by_id("c-1").await.unwrap().unwrap();
        assert_eq!(
            stored.authorized_at(),
            Some(original_authorized_at),
            "authorized_at must be preserved across a routine force-refresh",
        );
        // Expiry is retained (provider returned None), never reset to `now`.
        assert_eq!(stored.expires_at(), Some(original_expiry));
    }

    #[tokio::test]
    async fn test_get_consent_force_refresh_updates_expires_at_when_provider_returns_some() {
        let original_expiry = Utc::now() + chrono::Duration::days(90);
        let new_expiry = Utc::now() + chrono::Duration::days(180);
        let mut record = make_record(ConsentRecordStatus::Authorized);
        // expires_at now lives inside the Authorized state.
        record.set_authorized(Utc::now(), original_expiry);

        let refresh = ConsentRefreshResult {
            status: ConsentRecordStatus::Authorized,
            provider_data: TestProviderData { token: None },
            error_detail: None,
            error_code: None,
            expires_at: Some(new_expiry),
        };
        let store = Arc::new(MockStore::with_record(record));
        let service = ConsentServiceOrchestrator::new(
            Arc::new(mock_provider_for_refresh(refresh)),
            Arc::clone(&store),
            300,
            Arc::new(Metrics::new()),
        );

        service.get_consent("c-1", true).await.unwrap();

        let stored = store.get_by_id("c-1").await.unwrap().unwrap();
        assert_eq!(
            stored.expires_at(),
            Some(new_expiry),
            "expires_at should be updated when provider returns a value"
        );
    }

    #[tokio::test]
    async fn test_get_consent_force_refresh_reauth_error_transitions_to_reauth_status() {
        let record = make_record(ConsentRecordStatus::Authorized);
        let store = Arc::new(MockStore::with_record(record));
        let service = ConsentServiceOrchestrator::new(
            Arc::new(mock_provider_for_refresh_err(
                DomainError::ReauthorizationRequired {
                    consent_id: "c-1".to_string(),
                },
            )),
            Arc::clone(&store),
            300,
            Arc::new(Metrics::new()),
        );

        let info = service
            .get_consent("c-1", true)
            .await
            .expect("reauth error should be translated to status, not propagated");
        assert_eq!(info.status, ConsentStatus::ReauthorizationRequired);

        let stored = store.get_by_id("c-1").await.unwrap().unwrap();
        assert_eq!(
            stored.status(),
            ConsentRecordStatus::ReauthorizationRequired
        );
        // ReauthorizationRequired carries no error_detail in the new state model.
        assert!(stored.error_detail().is_none());
    }

    fn pending_expiry() -> DateTime<Utc> {
        "2030-01-02T03:04:05Z".parse().expect("valid timestamp")
    }

    fn pending_authorized() -> ConsentRefreshResult<TestProviderData> {
        ConsentRefreshResult {
            status: ConsentRecordStatus::Authorized,
            provider_data: TestProviderData {
                token: Some("granted-token".to_string()),
            },
            error_detail: None,
            error_code: None,
            expires_at: Some(pending_expiry()),
        }
    }

    /// Runs `get_consent(force_refresh)` on a pending consent against
    /// `provider` and returns the consent, the record before and after.
    async fn get_pending_consent(
        provider: MockProvider,
        force_refresh: bool,
    ) -> (
        ConsentInfo,
        ConsentRecord<TestProviderData>,
        ConsentRecord<TestProviderData>,
    ) {
        let record = make_record(ConsentRecordStatus::AwaitingAuthorization);
        let store = Arc::new(MockStore::with_record(record.clone()));
        // MockProvider panics on any call it does not expect, refresh_consent_status included.
        let service = ConsentServiceOrchestrator::new(
            Arc::new(provider),
            Arc::clone(&store),
            300,
            Arc::new(Metrics::new()),
        );

        let info = service
            .get_consent("c-1", force_refresh)
            .await
            .expect("get_consent succeeds");
        let stored = store
            .get_by_id("c-1")
            .await
            .expect("store read")
            .expect("consent exists");
        (info, record, stored)
    }

    #[tokio::test]
    async fn test_get_consent_force_refresh_authorizes_pending_consent_the_provider_settled() {
        let provider = mock_provider_for_pending(Ok(Some(pending_authorized())));

        let (info, _, stored) = get_pending_consent(provider, true).await;

        assert_eq!(info.status, ConsentStatus::Active);
        assert_eq!(info.expires_at, Some(pending_expiry()));
        assert_eq!(stored.status(), ConsentRecordStatus::Authorized);
        assert_eq!(stored.expires_at(), Some(pending_expiry()));
        assert_eq!(stored.provider_data.token.as_deref(), Some("granted-token"));
    }

    #[tokio::test]
    async fn test_get_consent_force_refresh_leaves_pending_consent_the_provider_cannot_tell() {
        let provider = mock_provider_for_pending(Ok(None));

        let (info, before, stored) = get_pending_consent(provider, true).await;

        assert_eq!(info.status, ConsentStatus::Pending);
        assert_eq!(stored.updated_at, before.updated_at);
        assert_eq!(format!("{stored:?}"), format!("{before:?}"));
    }

    #[tokio::test]
    async fn test_get_consent_force_refresh_keeps_pending_consent_when_the_provider_fails() {
        let provider = mock_provider_for_pending(Err(DomainError::ProviderError {
            message: "lookup failed".to_string(),
        }));

        let (info, before, stored) = get_pending_consent(provider, true).await;

        assert_eq!(info.status, ConsentStatus::Pending);
        assert_eq!(stored.updated_at, before.updated_at);
        assert_eq!(format!("{stored:?}"), format!("{before:?}"));
    }

    #[tokio::test]
    async fn test_get_consent_without_force_refresh_never_asks_about_a_pending_consent() {
        let mut provider = MockProvider::new();
        provider.expect_refresh_pending_authorization().never();

        let (info, before, stored) = get_pending_consent(provider, false).await;

        assert_eq!(info.status, ConsentStatus::Pending);
        assert_eq!(format!("{stored:?}"), format!("{before:?}"));
    }

    /// A provider reporting the pending consent authorized while another
    /// request leaves `stored` in the store.
    fn mock_provider_settling_while(
        store: &Arc<MockStore>,
        stored: Option<ConsentRecord<TestProviderData>>,
    ) -> MockProvider {
        let mut provider = MockProvider::new();
        let concurrent = Arc::clone(store);
        provider
            .expect_refresh_pending_authorization()
            .times(1)
            .returning(move |_| {
                *concurrent.record.lock().expect("lock poisoned") = stored.clone();
                Box::pin(async { Ok(Some(pending_authorized())) })
            });
        provider
            .expect_consent_access_token()
            .returning(|data| data.token.clone());
        provider
    }

    /// Expects one revocation of the authorization `pending_authorized` reports.
    fn expect_settled_authorization_revoked(
        provider: &mut MockProvider,
        answer: Result<(), DomainError>,
    ) {
        provider
            .expect_revoke()
            .withf(|data| data.token.as_deref() == Some("granted-token"))
            .times(1)
            .returning(move |_| {
                let answer = answer.clone();
                Box::pin(async move { answer })
            });
    }

    /// The consent is revoked while the provider is asked: the settlement
    /// loses, the revocation stands and the authorization nothing holds is revoked.
    #[tokio::test]
    async fn test_get_consent_force_refresh_settlement_never_overwrites_a_concurrent_change() {
        let record = make_record(ConsentRecordStatus::AwaitingAuthorization);
        let mut revoked = record.clone();
        revoked.set_revoked(record.updated_at + Duration::seconds(1));
        let store = Arc::new(MockStore::with_record(record));
        let mut provider = mock_provider_settling_while(&store, Some(revoked));
        expect_settled_authorization_revoked(&mut provider, Ok(()));
        let service = ConsentServiceOrchestrator::new(
            Arc::new(provider),
            Arc::clone(&store),
            300,
            Arc::new(Metrics::new()),
        );

        let info = service
            .get_consent("c-1", true)
            .await
            .expect("get_consent succeeds");

        assert_eq!(info.status, ConsentStatus::Revoked);
        let stored = store
            .get_by_id("c-1")
            .await
            .expect("store read")
            .expect("consent exists");
        assert_eq!(stored.status(), ConsentRecordStatus::Revoked);
        assert_eq!(stored.provider_data.token, None);
    }

    #[tokio::test]
    async fn test_get_consent_force_refresh_settlement_of_a_deleted_consent_is_not_found() {
        let store = Arc::new(MockStore::with_record(make_record(
            ConsentRecordStatus::AwaitingAuthorization,
        )));
        let mut provider = mock_provider_settling_while(&store, None);
        expect_settled_authorization_revoked(&mut provider, Ok(()));
        let service = ConsentServiceOrchestrator::new(
            Arc::new(provider),
            Arc::clone(&store),
            300,
            Arc::new(Metrics::new()),
        );

        let result = service.get_consent("c-1", true).await;

        assert!(
            matches!(result, Err(DomainError::ConsentNotFound { ref consent_id }) if consent_id == "c-1"),
            "{result:?}"
        );
        assert!(store.record.lock().expect("lock poisoned").is_none());
    }

    /// A callback authorizes the consent while the provider is asked: the
    /// consent as stored holds the authorization, so it is not revoked.
    #[tokio::test]
    async fn test_get_consent_force_refresh_settlement_keeps_an_authorization_the_consent_holds() {
        let record = make_record(ConsentRecordStatus::AwaitingAuthorization);
        let mut authorized = record.clone();
        authorized.provider_data.token = Some("callback-token".to_string());
        authorized.set_authorized(record.updated_at + Duration::seconds(1), pending_expiry());
        let store = Arc::new(MockStore::with_record(record));
        let mut provider = mock_provider_settling_while(&store, Some(authorized));
        provider.expect_revoke().never();
        let service = service_over(provider, &store);

        let info = service
            .get_consent("c-1", true)
            .await
            .expect("get_consent succeeds");

        assert_eq!(info.status, ConsentStatus::Active);
        let stored = store
            .get_by_id("c-1")
            .await
            .expect("store read")
            .expect("consent exists");
        assert_eq!(
            stored.provider_data.token.as_deref(),
            Some("callback-token")
        );
    }

    #[tokio::test]
    async fn test_get_consent_force_refresh_settlement_answers_when_the_revocation_fails() {
        let record = make_record(ConsentRecordStatus::AwaitingAuthorization);
        let mut revoked = record.clone();
        revoked.set_revoked(record.updated_at + Duration::seconds(1));
        let store = Arc::new(MockStore::with_record(record));
        let mut provider = mock_provider_settling_while(&store, Some(revoked));
        expect_settled_authorization_revoked(
            &mut provider,
            Err(DomainError::ProviderError {
                message: "revoke failed".to_string(),
            }),
        );
        let service = service_over(provider, &store);

        let info = service
            .get_consent("c-1", true)
            .await
            .expect("get_consent succeeds");

        assert_eq!(info.status, ConsentStatus::Revoked);
    }

    /// A store holding an authorized consent, and its revocation by another
    /// request, for a provider mock to run in the middle of its call.
    fn store_with_concurrent_revoke() -> (Arc<MockStore>, impl Fn() + Send + 'static) {
        let mut record = make_record(ConsentRecordStatus::Authorized);
        record.features = vec![ConsentFeature::Extension];
        let mut revoked = record.clone();
        revoked.set_revoked(record.updated_at + Duration::seconds(1));
        let store = Arc::new(MockStore::with_record(record));
        let concurrent = Arc::clone(&store);
        (store, move || {
            *concurrent.record.lock().expect("lock poisoned") = Some(revoked.clone());
        })
    }

    fn service_over(
        provider: MockProvider,
        store: &Arc<MockStore>,
    ) -> ConsentServiceOrchestrator<MockProvider, MockStore> {
        ConsentServiceOrchestrator::new(
            Arc::new(provider),
            Arc::clone(store),
            300,
            Arc::new(Metrics::new()),
        )
    }

    async fn assert_still_revoked(store: &MockStore) {
        let stored = store
            .get_by_id("c-1")
            .await
            .expect("store read")
            .expect("consent exists");
        assert_eq!(stored.status(), ConsentRecordStatus::Revoked);
        assert_eq!(stored.provider_data.token, None);
    }

    #[tokio::test]
    async fn test_get_consent_force_refresh_never_overwrites_a_concurrent_revoke() {
        let (store, revoke) = store_with_concurrent_revoke();
        let mut provider = MockProvider::new();
        provider
            .expect_refresh_consent_status()
            .times(1)
            .returning(move |_| {
                revoke();
                Box::pin(async { Ok(pending_authorized()) })
            });

        let info = service_over(provider, &store)
            .get_consent("c-1", true)
            .await
            .expect("get_consent succeeds");

        assert_eq!(info.status, ConsentStatus::Revoked);
        assert_still_revoked(&store).await;
    }

    #[tokio::test]
    async fn test_get_consent_force_refresh_reauth_error_never_overwrites_a_concurrent_revoke() {
        let (store, revoke) = store_with_concurrent_revoke();
        let mut provider = MockProvider::new();
        provider
            .expect_refresh_consent_status()
            .times(1)
            .returning(move |_| {
                revoke();
                Box::pin(async {
                    Err(DomainError::ReauthorizationRequired {
                        consent_id: "c-1".to_string(),
                    })
                })
            });

        let info = service_over(provider, &store)
            .get_consent("c-1", true)
            .await
            .expect("get_consent succeeds");

        assert_eq!(info.status, ConsentStatus::Revoked);
        assert_still_revoked(&store).await;
    }

    #[tokio::test]
    async fn test_recover_consent_never_overwrites_a_concurrent_revoke() {
        let (store, revoke) = store_with_concurrent_revoke();
        let mut provider = MockProvider::new();
        provider
            .expect_consent_access_token()
            .returning(|_| Some("token".to_string()));
        provider.expect_recover().times(1).returning(move |_, _| {
            revoke();
            Box::pin(async {
                Ok((
                    ConsentRecoverResult {
                        consent_id: "c-1".to_string(),
                        authorization_url: "https://bank.example.com/reauth".to_string(),
                        authorization_url_expires_at: None,
                    },
                    TestProviderData {
                        token: Some("token".to_string()),
                    },
                ))
            })
        });

        let result = service_over(provider, &store)
            .recover_consent("c-1", "en")
            .await;

        assert!(matches!(
            result,
            Err(DomainError::TemporarilyUnavailable { .. })
        ));
        assert_still_revoked(&store).await;
    }

    #[tokio::test]
    async fn test_extend_consent_never_overwrites_a_concurrent_revoke() {
        let (store, revoke) = store_with_concurrent_revoke();
        let mut provider = MockProvider::new();
        provider
            .expect_extend_consent()
            .times(1)
            .returning(move |_, _| {
                revoke();
                Box::pin(async {
                    Ok((
                        ConsentExtendResult {
                            consent_id: "c-1".to_string(),
                            reconfirm_by: None,
                            authorization_url: None,
                            authorization_url_expires_at: None,
                        },
                        TestProviderData {
                            token: Some("token".to_string()),
                        },
                    ))
                })
            });

        let result = service_over(provider, &store)
            .extend_consent("c-1", Utc::now())
            .await;

        assert!(matches!(
            result,
            Err(DomainError::TemporarilyUnavailable { .. })
        ));
        assert_still_revoked(&store).await;
    }

    // ── get_auth_token tests ────────────────────────────────────────────

    #[tokio::test]
    async fn test_get_auth_token_authorized_consent() {
        let record = make_record(ConsentRecordStatus::Authorized);
        let store = Arc::new(MockStore::with_record(record));
        let service = ConsentServiceOrchestrator::new(
            Arc::new(mock_provider_for_access_token("secret-token")),
            store,
            300,
            Arc::new(Metrics::new()),
        );

        let token = service.get_auth_token("c-1").await.unwrap();
        assert_eq!(token, Some("secret-token".to_string()));
    }

    #[tokio::test]
    async fn test_get_auth_token_non_authorized_returns_invalid_status() {
        let record = make_record(ConsentRecordStatus::AwaitingAuthorization);
        let provider = Arc::new(MockProvider::new());
        let store = Arc::new(MockStore::with_record(record));
        let service =
            ConsentServiceOrchestrator::new(provider, store, 300, Arc::new(Metrics::new()));

        let err = service.get_auth_token("c-1").await.unwrap_err();
        assert!(
            matches!(err, DomainError::InvalidConsentStatus { .. }),
            "Expected InvalidConsentStatus, got: {:?}",
            err,
        );
    }

    #[tokio::test]
    async fn test_get_auth_token_missing_consent() {
        let provider = Arc::new(MockProvider::new());
        let store = Arc::new(MockStore::empty());
        let service =
            ConsentServiceOrchestrator::new(provider, store, 300, Arc::new(Metrics::new()));

        let err = service.get_auth_token("c-missing").await.unwrap_err();
        assert!(
            matches!(err, DomainError::ConsentNotFound { .. }),
            "Expected ConsentNotFound, got: {:?}",
            err,
        );
    }

    // ── initialize_consent tests ────────────────────────────────────────

    #[tokio::test]
    async fn test_initialize_consent_success() {
        let init_result = ConsentInitResult {
            consent_id: "c-new".to_string(),
            authorization_url: "https://bank.example.com/auth".to_string(),
            authorization_url_expires_at: None,
            features: vec![],
            provider_ref: None,
            processing_version: ProcessingVersion::current(),
            bank_identifier_scheme: None,
        };
        let store = Arc::new(MockStore::empty());
        let service = ConsentServiceOrchestrator::new(
            Arc::new(mock_provider_for_init(
                init_result,
                TestProviderData { token: None },
            )),
            Arc::clone(&store),
            300,
            Arc::new(Metrics::new()),
        );

        let result = service
            .initialize_consent("TESTBANK", "US", "inst-1", "https://example.com", "en")
            .await
            .unwrap();

        assert_eq!(result.consent_id, "c-new");
        assert_eq!(result.authorization_url, "https://bank.example.com/auth");

        // Record should have been saved.
        let saved = store.saved.lock().expect("lock poisoned").clone().unwrap();
        assert_eq!(saved.consent_id, "c-new");
        assert_eq!(saved.status(), ConsentRecordStatus::AwaitingAuthorization);
        assert_eq!(saved.institution_id, "TESTBANK");
        assert_eq!(saved.installation_id, "inst-1");
    }

    /// Verifies in isolation that the orchestrator forwards `institution_id`
    /// and `country_code` (and the remaining request arguments) verbatim to
    /// the provider's `initialize()`.
    #[tokio::test]
    async fn test_initialize_consent_forwards_arguments_to_provider() {
        let init_result = ConsentInitResult {
            consent_id: "c-new".to_string(),
            authorization_url: "https://bank.example.com/auth".to_string(),
            authorization_url_expires_at: None,
            features: vec![],
            provider_ref: None,
            processing_version: ProcessingVersion::current(),
            bank_identifier_scheme: None,
        };
        let mut provider = MockProvider::new();
        provider
            .expect_initialize()
            .times(1)
            .withf(
                |institution_id, country_code, installation_id, redirect_url, locale| {
                    institution_id == "TESTBANK"
                        && country_code == "US"
                        && installation_id == "inst-1"
                        && redirect_url == "https://example.com"
                        && locale == "en"
                },
            )
            .returning(move |_, _, _, _, _| {
                let r = init_result.clone();
                Box::pin(async move { Ok((r, TestProviderData { token: None })) })
            });
        let service = ConsentServiceOrchestrator::new(
            Arc::new(provider),
            Arc::new(MockStore::empty()),
            300,
            Arc::new(Metrics::new()),
        );

        service
            .initialize_consent("TESTBANK", "US", "inst-1", "https://example.com", "en")
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_initialize_consent_duplicate_pending_rejected() {
        let mut record = make_record(ConsentRecordStatus::AwaitingAuthorization);
        // authorization_url_expires_at now lives inside the AwaitingAuthorization state.
        record.set_awaiting_authorization(
            Utc::now(),
            String::new(),
            Utc::now() + Duration::seconds(300),
        );

        let store = Arc::new(InMemoryConsentStore::new());
        store.seed(record).await;

        let provider = Arc::new(MockProvider::new());
        let service =
            ConsentServiceOrchestrator::new(provider, store, 300, Arc::new(Metrics::new()));

        let err = service
            .initialize_consent("TESTBANK", "US", "inst-1", "https://example.com", "en")
            .await
            .unwrap_err();

        assert!(
            matches!(err, DomainError::PendingConsentExists { .. }),
            "Expected PendingConsentExists, got: {:?}",
            err,
        );
    }

    /// Verifies that `initialize_consent` succeeds when an existing consent
    /// for the same (installation_id, institution_id) is in a non-pending state.
    /// Only `AwaitingAuthorization` should block new consent creation.
    #[tokio::test]
    async fn test_initialize_consent_allowed_when_existing_consent_not_pending() {
        for status in [
            ConsentRecordStatus::Authorized,
            ConsentRecordStatus::Expired,
            ConsentRecordStatus::Revoked,
            ConsentRecordStatus::Error,
            ConsentRecordStatus::ReauthorizationRequired,
        ] {
            let mut existing = make_record(status.clone());
            existing.consent_id = "c-old".to_string();

            let store = Arc::new(InMemoryConsentStore::new());
            store.seed(existing).await;

            let init_result = ConsentInitResult {
                consent_id: "c-new".to_string(),
                authorization_url: "https://bank.example.com/auth".to_string(),
                authorization_url_expires_at: None,
                features: vec![],
                provider_ref: None,
                processing_version: ProcessingVersion::current(),
                bank_identifier_scheme: None,
            };
            let service = ConsentServiceOrchestrator::new(
                Arc::new(mock_provider_for_init(
                    init_result,
                    TestProviderData { token: None },
                )),
                Arc::clone(&store),
                300,
                Arc::new(Metrics::new()),
            );

            let result = service
                .initialize_consent("TESTBANK", "US", "inst-1", "https://example.com", "en")
                .await;
            assert!(
                result.is_ok(),
                "initialize_consent should succeed when existing consent is {:?}, got: {:?}",
                status,
                result.unwrap_err(),
            );
        }
    }

    #[tokio::test]
    async fn test_initialize_consent_expires_pending_with_expired_url() {
        let mut existing = make_record(ConsentRecordStatus::AwaitingAuthorization);
        existing.consent_id = "c-old".to_string();
        // Pending consent whose authorization URL has already expired.
        existing.set_awaiting_authorization(
            Utc::now() - Duration::seconds(600),
            String::new(),
            Utc::now() - Duration::seconds(60),
        );

        let store = Arc::new(InMemoryConsentStore::new());
        store.seed(existing).await;

        let init_result = ConsentInitResult {
            consent_id: "c-new".to_string(),
            authorization_url: "https://bank.example.com/auth".to_string(),
            authorization_url_expires_at: None,
            features: vec![],
            provider_ref: None,
            processing_version: ProcessingVersion::current(),
            bank_identifier_scheme: None,
        };
        let service = ConsentServiceOrchestrator::new(
            Arc::new(mock_provider_for_init(
                init_result,
                TestProviderData { token: None },
            )),
            Arc::clone(&store),
            300,
            Arc::new(Metrics::new()),
        );

        let result = service
            .initialize_consent("TESTBANK", "US", "inst-1", "https://example.com", "en")
            .await;
        assert!(
            result.is_ok(),
            "should allow new consent when pending consent's URL has expired"
        );

        // The old pending consent should have been transitioned to Expired.
        let old = store.get_by_id("c-old").await.unwrap().unwrap();
        assert_eq!(old.status(), ConsentRecordStatus::Expired);
    }

    /// A callback authorizes the pending consent right after it was found
    /// expired: the authorization stands and the request is retried.
    #[tokio::test]
    async fn test_initialize_consent_never_expires_a_consent_authorized_meanwhile() {
        let mut pending = make_record(ConsentRecordStatus::AwaitingAuthorization);
        pending.set_awaiting_authorization(
            Utc::now() - Duration::seconds(600),
            String::new(),
            Utc::now() - Duration::seconds(60),
        );
        let mut authorized = pending.clone();
        authorized.provider_data.token = Some("granted-token".to_string());
        authorized.set_authorized(Utc::now(), pending_expiry());
        let store = Arc::new(MockStore::with_record(pending).with_pending());
        *store.written_after_lookup.lock().expect("lock poisoned") = Some(authorized);
        // MockProvider panics on any call: the provider must not be asked.
        let service = service_over(MockProvider::new(), &store);

        let result = service
            .initialize_consent("TESTBANK", "US", "inst-1", "https://example.com", "en")
            .await;

        assert!(matches!(
            result,
            Err(DomainError::TemporarilyUnavailable { .. })
        ));
        let stored = store
            .get_by_id("c-1")
            .await
            .expect("store read")
            .expect("consent exists");
        assert_eq!(stored.status(), ConsentRecordStatus::Authorized);
        assert_eq!(stored.provider_data.token.as_deref(), Some("granted-token"));
    }

    /// The expired consent's provider reference cannot be dropped: a retry
    /// would no longer find that consent, so the new one is created anyway.
    #[tokio::test]
    async fn test_initialize_consent_succeeds_when_the_expired_provider_ref_cannot_be_dropped() {
        let mut pending = make_record(ConsentRecordStatus::AwaitingAuthorization);
        pending.set_awaiting_authorization(
            Utc::now() - Duration::seconds(600),
            "stale-ref".to_string(),
            Utc::now() - Duration::seconds(60),
        );
        let store = Arc::new(MockStore::with_record(pending).with_pending());
        *store
            .provider_ref_unavailable
            .lock()
            .expect("lock poisoned") = true;
        let init_result = ConsentInitResult {
            consent_id: "c-new".to_string(),
            authorization_url: "https://bank.example.com/auth".to_string(),
            authorization_url_expires_at: None,
            features: vec![],
            provider_ref: None,
            processing_version: ProcessingVersion::current(),
            bank_identifier_scheme: None,
        };
        let service = service_over(
            mock_provider_for_init(init_result, TestProviderData { token: None }),
            &store,
        );

        let result = service
            .initialize_consent("TESTBANK", "US", "inst-1", "https://example.com", "en")
            .await;

        assert_eq!(
            result.expect("initialize_consent succeeds").consent_id,
            "c-new"
        );
        let saved = store.saved.lock().expect("lock poisoned").clone();
        assert_eq!(saved.expect("the new consent is saved").consent_id, "c-new");
    }

    #[tokio::test]
    async fn test_initialize_consent_expires_pending_with_no_url_expiry() {
        let mut existing = make_record(ConsentRecordStatus::AwaitingAuthorization);
        existing.consent_id = "c-old".to_string();
        // In the new model AwaitingAuthorization always carries a concrete
        // authorization_url_expires_at. The "no URL expiry" case maps to an
        // already-elapsed expiry, which is what now allows replacement.
        existing.set_awaiting_authorization(
            Utc::now() - Duration::seconds(600),
            String::new(),
            Utc::now() - Duration::seconds(1),
        );

        let store = Arc::new(InMemoryConsentStore::new());
        store.seed(existing).await;

        let init_result = ConsentInitResult {
            consent_id: "c-new".to_string(),
            authorization_url: "https://bank.example.com/auth".to_string(),
            authorization_url_expires_at: None,
            features: vec![],
            provider_ref: None,
            processing_version: ProcessingVersion::current(),
            bank_identifier_scheme: None,
        };
        let service = ConsentServiceOrchestrator::new(
            Arc::new(mock_provider_for_init(
                init_result,
                TestProviderData { token: None },
            )),
            Arc::clone(&store),
            300,
            Arc::new(Metrics::new()),
        );

        let result = service
            .initialize_consent("TESTBANK", "US", "inst-1", "https://example.com", "en")
            .await;
        assert!(
            result.is_ok(),
            "should allow new consent when pending consent has no URL expiry"
        );

        // The old pending consent should have been transitioned to Expired.
        let old = store.get_by_id("c-old").await.unwrap().unwrap();
        assert_eq!(old.status(), ConsentRecordStatus::Expired);
    }

    #[tokio::test]
    async fn test_initialize_consent_blocked_when_pending_url_not_expired() {
        let mut existing = make_record(ConsentRecordStatus::AwaitingAuthorization);
        existing.consent_id = "c-old".to_string();
        // Pending consent whose authorization URL is still valid (future expiry).
        existing.set_awaiting_authorization(
            Utc::now(),
            String::new(),
            Utc::now() + Duration::seconds(300),
        );

        let store = Arc::new(InMemoryConsentStore::new());
        store.seed(existing).await;

        let provider = Arc::new(MockProvider::new());
        let service =
            ConsentServiceOrchestrator::new(provider, store, 300, Arc::new(Metrics::new()));

        let err = service
            .initialize_consent("TESTBANK", "US", "inst-1", "https://example.com", "en")
            .await
            .unwrap_err();
        assert!(
            matches!(err, DomainError::PendingConsentExists { .. }),
            "should block when pending consent's URL is still valid, got: {:?}",
            err,
        );
    }

    // ── revoke_consent tests ────────────────────────────────────────────

    #[tokio::test]
    async fn test_revoke_consent_authorized() {
        let record = make_record(ConsentRecordStatus::Authorized);
        let store = Arc::new(MockStore::with_record(record));
        // mockall verifies revoke() is called exactly once (times(1)).
        let service = ConsentServiceOrchestrator::new(
            Arc::new(mock_provider_for_revoke()),
            Arc::clone(&store),
            300,
            Arc::new(Metrics::new()),
        );

        let result = service.revoke_consent("c-1").await.unwrap();
        assert_eq!(result, "c-1");

        // Status should transition to Revoked.
        let stored = store.get_by_id("c-1").await.unwrap().unwrap();
        assert_eq!(stored.status(), ConsentRecordStatus::Revoked);
    }

    #[tokio::test]
    async fn test_revoke_consent_non_authorized_transitions_to_revoked() {
        let record = make_record(ConsentRecordStatus::Expired);
        let provider = Arc::new(MockProvider::new());
        let store = Arc::new(MockStore::with_record(record));
        let service =
            ConsentServiceOrchestrator::new(provider, store.clone(), 300, Arc::new(Metrics::new()));

        let result = service.revoke_consent("c-1").await;
        assert!(
            result.is_ok(),
            "revoke should succeed for non-Authorized states"
        );

        let stored = store.record.lock().expect("lock poisoned").clone().unwrap();
        assert_eq!(stored.status(), ConsentRecordStatus::Revoked);
    }

    #[tokio::test]
    async fn test_revoke_consent_already_revoked_is_noop() {
        let record = make_record(ConsentRecordStatus::Revoked);
        let provider = Arc::new(MockProvider::new());
        let store = Arc::new(MockStore::with_record(record));
        let service =
            ConsentServiceOrchestrator::new(provider, store, 300, Arc::new(Metrics::new()));

        let result = service.revoke_consent("c-1").await;
        assert!(
            result.is_ok(),
            "revoking an already-revoked consent should succeed"
        );
    }

    #[tokio::test]
    async fn test_revoke_consent_missing() {
        let provider = Arc::new(MockProvider::new());
        let store = Arc::new(MockStore::empty());
        let service =
            ConsentServiceOrchestrator::new(provider, store, 300, Arc::new(Metrics::new()));

        let err = service.revoke_consent("c-missing").await.unwrap_err();
        assert!(
            matches!(err, DomainError::ConsentNotFound { .. }),
            "Expected ConsentNotFound, got: {:?}",
            err,
        );
    }

    // ── delete_consent tests ────────────────────────────────────────────

    #[tokio::test]
    async fn test_delete_consent_revoked() {
        let record = make_record(ConsentRecordStatus::Revoked);
        let store = Arc::new(MockStore::with_record(record));
        let service = ConsentServiceOrchestrator::new(
            Arc::new(mock_provider_for_delete()),
            Arc::clone(&store),
            300,
            Arc::new(Metrics::new()),
        );

        let result = service.delete_consent("c-1").await.unwrap();
        assert_eq!(result, "c-1");

        let stored = store.get_by_id("c-1").await.unwrap();
        assert!(stored.is_none(), "Record should be deleted from store");
    }

    #[tokio::test]
    async fn test_delete_consent_expired() {
        let record = make_record(ConsentRecordStatus::Expired);
        let store = Arc::new(MockStore::with_record(record));
        let service = ConsentServiceOrchestrator::new(
            Arc::new(mock_provider_for_delete()),
            Arc::clone(&store),
            300,
            Arc::new(Metrics::new()),
        );

        let result = service.delete_consent("c-1").await.unwrap();
        assert_eq!(result, "c-1");

        let stored = store.get_by_id("c-1").await.unwrap();
        assert!(stored.is_none(), "Record should be deleted from store");
    }

    #[tokio::test]
    async fn test_delete_consent_error() {
        let record = make_record(ConsentRecordStatus::Error);
        let store = Arc::new(MockStore::with_record(record));
        let service = ConsentServiceOrchestrator::new(
            Arc::new(mock_provider_for_delete()),
            Arc::clone(&store),
            300,
            Arc::new(Metrics::new()),
        );

        let result = service.delete_consent("c-1").await.unwrap();
        assert_eq!(result, "c-1");

        let stored = store.get_by_id("c-1").await.unwrap();
        assert!(stored.is_none(), "Record should be deleted from store");
    }

    #[tokio::test]
    async fn test_delete_consent_awaiting_authorization() {
        let record = make_record(ConsentRecordStatus::AwaitingAuthorization);
        let store = Arc::new(MockStore::with_record(record));
        let service = ConsentServiceOrchestrator::new(
            Arc::new(mock_provider_for_delete()),
            Arc::clone(&store),
            300,
            Arc::new(Metrics::new()),
        );

        let result = service.delete_consent("c-1").await.unwrap();
        assert_eq!(result, "c-1");

        let stored = store.get_by_id("c-1").await.unwrap();
        assert!(stored.is_none(), "Record should be deleted from store");
    }

    #[tokio::test]
    async fn test_delete_consent_non_revoked_rejected() {
        let record = make_record(ConsentRecordStatus::Authorized);
        let provider = Arc::new(MockProvider::new());
        let store = Arc::new(MockStore::with_record(record));
        let service =
            ConsentServiceOrchestrator::new(provider, store, 300, Arc::new(Metrics::new()));

        let err = service.delete_consent("c-1").await.unwrap_err();
        assert!(
            matches!(err, DomainError::InvalidConsentStatus { .. }),
            "Expected InvalidConsentStatus, got: {:?}",
            err,
        );
    }

    #[tokio::test]
    async fn test_delete_consent_missing() {
        let provider = Arc::new(MockProvider::new());
        let store = Arc::new(MockStore::empty());
        let service =
            ConsentServiceOrchestrator::new(provider, store, 300, Arc::new(Metrics::new()));

        let err = service.delete_consent("c-missing").await.unwrap_err();
        assert!(
            matches!(err, DomainError::ConsentNotFound { .. }),
            "Expected ConsentNotFound, got: {:?}",
            err,
        );
    }

    // ── Retention and erasure (RFC-0014) ────────────────────────────────

    mod retention {
        use super::*;
        use bdp_integration::consent::{
            AuthorizedConsentState, AwaitingAuthorizationConsentState, ConsentRecordState,
            RevokedConsentState,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Mutex as StdMutex;

        /// A provider whose revoke and delete succeed, counting the deletes;
        /// nothing else is needed by the retention path.
        #[derive(Default)]
        struct RetentionProvider {
            deletes: AtomicUsize,
        }
        impl ConsentIntegration for RetentionProvider {
            type ProviderData = TestProviderData;
            fn initialize(
                &self,
                _institution_id: &str,
                _country_code: &str,
                _installation_id: &str,
                _redirect_url: &str,
                _locale: &str,
            ) -> impl Future<Output = Result<(ConsentInitResult, TestProviderData), DomainError>> + Send
            {
                std::future::ready(Err(DomainError::Internal {
                    message: "not used".into(),
                }))
            }
            fn refresh_consent_status(
                &self,
                _provider_data: &TestProviderData,
            ) -> impl Future<Output = Result<ConsentRefreshResult<TestProviderData>, DomainError>> + Send
            {
                std::future::ready(Err(DomainError::Internal {
                    message: "not used".into(),
                }))
            }
            fn revoke(
                &self,
                _provider_data: &TestProviderData,
            ) -> impl Future<Output = Result<(), DomainError>> + Send {
                std::future::ready(Ok(()))
            }
            fn recover(
                &self,
                _provider_data: &TestProviderData,
                _locale: &str,
            ) -> impl Future<Output = Result<(ConsentRecoverResult, TestProviderData), DomainError>> + Send
            {
                std::future::ready(Err(DomainError::Internal {
                    message: "not used".into(),
                }))
            }
            fn consent_access_token(&self, _provider_data: &TestProviderData) -> Option<String> {
                None
            }
            fn delete(
                &self,
                _provider_data: &TestProviderData,
            ) -> impl Future<Output = Result<(), DomainError>> + Send {
                self.deletes.fetch_add(1, Ordering::Relaxed);
                std::future::ready(Ok(()))
            }
        }

        /// Records the ids it was asked to erase. A `refusing` one answers
        /// what a live account lease produces (RFC-0012).
        struct CountingEraser {
            seen: StdMutex<Vec<String>>,
            refuse: bool,
        }

        impl CountingEraser {
            fn new() -> Self {
                Self {
                    seen: StdMutex::new(Vec::new()),
                    refuse: false,
                }
            }

            fn refusing() -> Self {
                Self {
                    seen: StdMutex::new(Vec::new()),
                    refuse: true,
                }
            }

            fn seen(&self) -> Vec<String> {
                self.seen.lock().unwrap().clone()
            }
        }

        impl ConsentStateEraser for CountingEraser {
            fn erase_consent<'a>(
                &'a self,
                consent_id: &'a str,
            ) -> std::pin::Pin<
                Box<dyn Future<Output = Result<ErasureReport, DomainError>> + Send + 'a>,
            > {
                Box::pin(async move {
                    self.seen.lock().unwrap().push(consent_id.to_string());
                    if self.refuse {
                        return Err(DomainError::SyncInProgress {
                            consent_id: consent_id.to_string(),
                            account_id: "a1".to_string(),
                            retry_after_secs: 30,
                        });
                    }
                    Ok(ErasureReport {
                        snapshots: 2,
                        sync_states: 2,
                        sync_heads: 1,
                        extra: 1,
                    })
                })
            }
        }

        fn record(
            id: &str,
            state: ConsentRecordState,
            age: chrono::Duration,
        ) -> ConsentRecord<TestProviderData> {
            let then = Utc::now() - age;
            ConsentRecord {
                consent_id: id.to_string(),
                institution_id: "bank".into(),
                installation_id: "app".into(),
                created_at: then,
                updated_at: then,
                processing_version: Default::default(),
                bank_identifiers: Default::default(),
                bank_identifier_scheme: BankIdentifierScheme::Bic,
                redirect_url: "https://example.com/cb".parse().unwrap(),
                features: vec![],
                provider_data: TestProviderData { token: None },
                state,
            }
        }

        fn revoked(age_days: i64) -> ConsentRecordState {
            ConsentRecordState::Revoked(RevokedConsentState {
                revoked_at: Utc::now() - chrono::Duration::days(age_days),
                was_active_for: chrono::Duration::zero(),
            })
        }

        /// A service over `records` with `eraser`, returning the provider so
        /// a test can assert whether the provider-side delete was reached.
        async fn service_with_eraser(
            records: Vec<ConsentRecord<TestProviderData>>,
            eraser: Arc<CountingEraser>,
        ) -> (
            Arc<ConsentServiceOrchestrator<RetentionProvider, InMemoryConsentStore>>,
            Arc<InMemoryConsentStore>,
            Arc<RetentionProvider>,
        ) {
            let store = Arc::new(InMemoryConsentStore::new());
            for r in records {
                store.seed(r).await;
            }
            let provider = Arc::new(RetentionProvider::default());
            let service = Arc::new(
                ConsentServiceOrchestrator::new(
                    Arc::clone(&provider),
                    Arc::clone(&store),
                    300,
                    Arc::new(Metrics::new()),
                )
                .with_eraser(eraser),
            );
            (service, store, provider)
        }

        async fn service_with(
            records: Vec<ConsentRecord<TestProviderData>>,
        ) -> (
            Arc<ConsentServiceOrchestrator<RetentionProvider, InMemoryConsentStore>>,
            Arc<InMemoryConsentStore>,
            Arc<CountingEraser>,
        ) {
            let eraser = Arc::new(CountingEraser::new());
            let (service, store, _provider) =
                service_with_eraser(records, Arc::clone(&eraser)).await;
            (service, store, eraser)
        }

        #[tokio::test]
        async fn test_delete_consent_cascades_to_the_eraser() {
            let (service, store, eraser) = service_with(vec![record(
                "c-revoked",
                revoked(1),
                chrono::Duration::days(1),
            )])
            .await;
            ConsentOperations::delete_consent(service.as_ref(), "c-revoked")
                .await
                .unwrap();
            assert_eq!(eraser.seen(), ["c-revoked"]);
            assert!(store.get_by_id("c-revoked").await.unwrap().is_none());
        }

        /// AR-2: every binary validates the policy at startup, so the
        /// horizons that would delete on the first sweep are refused there.
        #[test]
        fn test_retention_policy_validate_refuses_deleting_horizons() {
            let default = RetentionPolicy::default();
            assert_eq!(default.validate(), Ok(()));

            let zero_horizon = RetentionPolicy {
                terminal_days: 0,
                ..default
            };
            assert!(zero_horizon
                .validate()
                .unwrap_err()
                .contains("terminal_days"));

            let zero_pending = RetentionPolicy {
                pending_hours: 0,
                ..default
            };
            assert!(zero_pending
                .validate()
                .unwrap_err()
                .contains("pending_hours"));

            for interval in [0, 1, 59] {
                let too_often = RetentionPolicy {
                    sweep_interval_secs: interval,
                    ..default
                };
                assert!(
                    too_often.validate().unwrap_err().contains("at least 60"),
                    "sweep_interval_secs {interval} must be refused"
                );
            }
            assert_eq!(
                RetentionPolicy {
                    sweep_interval_secs: 60,
                    ..default
                }
                .validate(),
                Ok(())
            );
        }

        const GONE_ID: &str = "6f1d6d43-3b5c-4f0e-9a51-2a4e3c1b7d90";

        #[tokio::test]
        async fn test_delete_consent_erases_nothing_for_an_id_that_is_not_a_consent_id() {
            let (service, _store, eraser) = service_with(vec![]).await;
            let crafted = format!("{GONE_ID}:acc_1");

            let err = ConsentOperations::delete_consent(service.as_ref(), &crafted)
                .await
                .unwrap_err();

            assert!(
                matches!(err, DomainError::ConsentNotFound { .. }),
                "{err:?}"
            );
            assert!(
                eraser.seen().is_empty(),
                "a prefix of another consent's keys must not be erased"
            );
        }

        #[tokio::test]
        async fn test_delete_consent_erases_the_leftovers_of_a_record_that_reads_as_absent() {
            let (service, store, eraser) =
                service_with(vec![record(GONE_ID, revoked(1), chrono::Duration::days(1))]).await;
            // Deleted by another instance between two calls: the record
            // reads as absent while its sync heads, which have no TTL, remain.
            store.hide(GONE_ID).await;

            let err = ConsentOperations::delete_consent(service.as_ref(), GONE_ID)
                .await
                .unwrap_err();

            assert!(
                matches!(err, DomainError::ConsentNotFound { .. }),
                "the client is told the truth: {err:?}"
            );
            assert_eq!(
                eraser.seen(),
                [GONE_ID],
                "the leftovers go even though the record is unreadable"
            );
        }

        #[tokio::test]
        async fn test_delete_consent_refused_by_a_lease_leaves_the_provider_alone() {
            let eraser = Arc::new(CountingEraser::refusing());
            let (service, store, provider) = service_with_eraser(
                vec![record("c-syncing", revoked(1), chrono::Duration::days(1))],
                Arc::clone(&eraser),
            )
            .await;

            let err = ConsentOperations::delete_consent(service.as_ref(), "c-syncing")
                .await
                .unwrap_err();

            assert!(matches!(err, DomainError::SyncInProgress { .. }), "{err:?}");
            assert_eq!(
                provider.deletes.load(Ordering::Relaxed),
                0,
                "the provider item must survive for the retry"
            );
            assert!(store.get_by_id("c-syncing").await.unwrap().is_some());
        }

        /// Retention ages a consent from `updated_at`: a terminal consent whose
        /// delete failed stays due, so the next sweep retries it.
        #[tokio::test]
        async fn test_failed_delete_of_a_terminal_consent_leaves_updated_at_unchanged() {
            let old = record("c-old", revoked(40), chrono::Duration::days(40));
            let read_at = old.updated_at;
            let (service, store, _provider) =
                service_with_eraser(vec![old], Arc::new(CountingEraser::refusing())).await;

            let err = ConsentOperations::delete_consent(service.as_ref(), "c-old")
                .await
                .expect_err("the eraser refuses");

            assert!(matches!(err, DomainError::SyncInProgress { .. }), "{err:?}");
            let stored = store
                .get_by_id("c-old")
                .await
                .expect("store read")
                .expect("consent kept");
            assert_eq!(stored.updated_at, read_at);
        }

        /// A callback that read a pending consent before a delete started must
        /// lose its write, even when the delete then fails.
        #[tokio::test]
        async fn test_failed_delete_of_a_pending_consent_restamps_it() {
            let pending = record(
                "c-pending",
                ConsentRecordState::AwaitingAuthorization(AwaitingAuthorizationConsentState {
                    provider_ref: String::new(),
                    authorization_url_expires_at: Utc::now(),
                }),
                chrono::Duration::hours(30),
            );
            let read_at = pending.updated_at;
            let (service, store, _provider) =
                service_with_eraser(vec![pending], Arc::new(CountingEraser::refusing())).await;

            let err = ConsentOperations::delete_consent(service.as_ref(), "c-pending")
                .await
                .expect_err("the eraser refuses");

            assert!(matches!(err, DomainError::SyncInProgress { .. }), "{err:?}");
            let stored = store
                .get_by_id("c-pending")
                .await
                .expect("store read")
                .expect("consent kept");
            assert!(stored.updated_at > read_at, "{stored:?}");
        }

        #[tokio::test]
        async fn test_retention_sweep_tolerates_a_consent_that_is_already_gone() {
            let (service, store, eraser) = service_with(vec![record(
                GONE_ID,
                revoked(40),
                chrono::Duration::days(40),
            )])
            .await;
            // Listed by the scan, absent by the time the delete reads it.
            store.hide(GONE_ID).await;

            let sweep = service
                .sweep_retention(&RetentionPolicy::default(), Utc::now())
                .await
                .unwrap();

            assert_eq!(sweep.scanned, 1);
            assert!(
                sweep.deleted.is_empty() && sweep.failed.is_empty(),
                "a consent already gone is not a failure: {sweep:?}"
            );
            assert_eq!(eraser.seen(), [GONE_ID], "its leftovers are erased even so");
        }

        #[tokio::test]
        async fn test_retention_sweep_deletes_only_what_is_past_the_horizon() {
            let now = Utc::now();
            let authorized = ConsentRecordState::Authorized(AuthorizedConsentState {
                authorized_at: now - chrono::Duration::days(400),
                expires_at: now + chrono::Duration::days(90),
            });
            let pending = |hours: i64| {
                ConsentRecordState::AwaitingAuthorization(AwaitingAuthorizationConsentState {
                    provider_ref: String::new(),
                    authorization_url_expires_at: now - chrono::Duration::hours(hours),
                })
            };
            // A 90-day-old consent that a user is re-authorizing: RecoverConsent
            // moved it back to pending an hour ago.
            let mut recovered = record("recovered-pending", pending(1), chrono::Duration::hours(1));
            recovered.created_at = now - chrono::Duration::days(90);
            let (service, store, eraser) = service_with(vec![
                record("old-revoked", revoked(40), chrono::Duration::days(40)),
                record("fresh-revoked", revoked(2), chrono::Duration::days(2)),
                record("old-authorized", authorized, chrono::Duration::days(400)),
                record("stale-pending", pending(30), chrono::Duration::hours(30)),
                record("fresh-pending", pending(1), chrono::Duration::hours(1)),
                recovered,
            ])
            .await;
            let sweep = service
                .sweep_retention(&RetentionPolicy::default(), now)
                .await
                .unwrap();
            assert_eq!(sweep.scanned, 6);
            let mut deleted: Vec<&str> = sweep.deleted.iter().map(|(id, _)| id.as_str()).collect();
            deleted.sort_unstable();
            assert_eq!(deleted, ["old-revoked", "stale-pending"]);
            assert!(sweep.failed.is_empty());
            assert_eq!(store.list_all().await.unwrap().len(), 4);
            assert!(store.get_by_id("old-authorized").await.unwrap().is_some());
            assert!(
                store
                    .get_by_id("recovered-pending")
                    .await
                    .unwrap()
                    .is_some(),
                "a consent re-entering the pending state gets a fresh window"
            );
            let mut erased = eraser.seen();
            erased.sort_unstable();
            assert_eq!(erased, ["old-revoked", "stale-pending"]);
        }
    }
}
