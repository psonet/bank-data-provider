//! The fingerprint-service client.
//!
//! One call per page: the service evaluates a whole batch in a single committee
//! round, so per-record calls would multiply the expensive part.
//!
//! # What this client does not do
//!
//! It does **not** blind the records it sends. The service's front door takes raw
//! record data because it also enforces the deployment's accepted identifier
//! schemes and owns canonicalization; handing it blinded points would move both
//! into the party whose output is being checked.
//!
//! It also cannot verify that an evaluation was performed correctly — the response
//! carries the fingerprint and nothing to check it against. That verification
//! happens inside the service today and is not exportable.

use std::collections::HashMap;
use std::time::Duration;

use chrono::{DateTime, Utc};
use tracing::debug;
use volo::net::tls::{ClientTlsConfig, TlsConnector};

use crate::config::{FingerprintConfig, TlsConfig};
use crate::eligibility::{self, Ineligible, Window};
use crate::error::FingerprintError;
use crate::net::pso::transaction_fingerprinting::common::v1::{Currency, Money};
use crate::net::pso::transaction_fingerprinting::fingerprint::v2::{
    compute_batch_fingerprint_request::Item, ComputeBatchFingerprintRequest, DedupStatus,
    Direction, FingerprintServiceClient, FingerprintServiceClientBuilder,
    TransactionFingerprintData,
};

/// A record's fingerprint: the 32-byte field element the service returned.
///
/// Carried and compared as opaque bytes — it is already the canonical big-endian
/// encoding that downstream consumers expect as a record identifier, so it is never
/// re-encoded here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RecordFingerprint([u8; 32]);

impl RecordFingerprint {
    /// The raw 32 bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Consume into the raw 32 bytes.
    pub fn into_bytes(self) -> [u8; 32] {
        self.0
    }
}

/// Why a record cannot be sent to the service.
///
/// Both reasons are *filters*, not failures: the caller drops the record and
/// sends the rest of the page. Sending one anyway would cost every record on
/// that page its fingerprint, which is why neither condition is reachable —
/// see [`FingerprintRequestItem::new`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsendable {
    /// Outside the settlement window the service serves.
    Ineligible(Ineligible),
    /// The currency is not an ISO-4217 code the service's enum knows. It is part
    /// of the fingerprint preimage, so it can be neither defaulted nor dropped:
    /// an unrecognised code would silently fork the fingerprint.
    UnsupportedCurrency {
        /// The numeric code that was not recognised.
        code: i32,
    },
}

impl Unsendable {
    /// A short stable label, for metric dimensions and log fields.
    pub fn label(&self) -> &'static str {
        match self {
            // The window reasons keep their own labels, so `too_old` (permanent)
            // stays distinguishable from `not_settled` (resolves on its own).
            Self::Ineligible(reason) => reason.label(),
            Self::UnsupportedCurrency { .. } => "unsupported_currency",
        }
    }
}

/// One record to fingerprint.
///
/// # An unsendable item cannot exist
///
/// The service rejects a claim batch **whole** when any record in it names an
/// epoch outside the served window, so one stale record costs an entire page
/// its fingerprints. The fields are therefore private and
/// [`new`](Self::new) is the only way to obtain one: it applies the window and
/// currency checks, so by the time a caller holds an item, the reasons a page
/// could be refused for its contents are already ruled out.
///
/// That is why nothing re-checks these conditions later. A boundary assertion
/// in [`compute_batch`](FingerprintClient::compute_batch) could only fail a
/// page the service would likely have accepted — its true window is wider than
/// the conservative one applied here — which is the loss the checks exist to
/// prevent.
///
/// The mapping from a provider record to these fields is the part that must
/// match every other producer byte for byte, so it stays in the pipeline stage
/// where it can be tested against that contract.
#[derive(Debug, Clone)]
pub struct FingerprintRequestItem {
    /// Correlates the response back to the record. The provider's transaction id.
    item_id: String,
    /// Scheme-prefixed bank identifier, forwarded verbatim — the service owns
    /// scheme validation and rejects anything outside its configured set.
    bank_identifier: String,
    /// Validated at construction, never a raw code: `From<i32>` would accept an
    /// unknown one and put it on the wire.
    currency: Currency,
    /// Whole currency units.
    base: u64,
    /// Fractional atto (10^-18) units.
    atto: u64,
    /// Settlement instant as Unix seconds, at full precision — never the
    /// initiation instant, or cross-provider deduplication forks.
    settlement_secs: u64,
}

impl FingerprintRequestItem {
    /// Build an item for one record, or say why the record cannot be sent.
    ///
    /// `now` is passed in rather than read here so a whole page is judged
    /// against a single instant: the settlement window is time-dependent, and a
    /// page evaluated across a day boundary would otherwise apply two different
    /// cut-offs.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        item_id: impl Into<String>,
        bank_identifier: impl Into<String>,
        currency_iso_numeric: i32,
        base: u64,
        atto: u64,
        settlement: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
        window: Window,
    ) -> Result<Self, Unsendable> {
        let currency = Currency::try_from_i32(currency_iso_numeric).ok_or(
            Unsendable::UnsupportedCurrency {
                code: currency_iso_numeric,
            },
        )?;

        // Yields the settlement instant in the form the wire wants.
        let settlement_secs =
            eligibility::check(settlement, now, window).map_err(Unsendable::Ineligible)?;

        Ok(Self {
            item_id: item_id.into(),
            bank_identifier: bank_identifier.into(),
            currency,
            base,
            atto,
            settlement_secs,
        })
    }

    /// The provider's transaction id, which correlates the response back.
    pub fn item_id(&self) -> &str {
        &self.item_id
    }
}

/// One record's outcome.
#[derive(Debug, Clone, Copy)]
pub struct FingerprintOutcome {
    /// The fingerprint.
    pub fingerprint: RecordFingerprint,
    /// The service's first/duplicate verdict for this record.
    ///
    /// **Log and measure only.** The deduplication plane is not yet authoritative,
    /// and this client is not the only party claiming fingerprints; branching on
    /// this value would act on a verdict that is still being validated against
    /// on-chain ground truth.
    pub dedup: DedupVerdict,
}

/// The service's deduplication verdict, narrowed to the cases it documents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DedupVerdict {
    /// Deduplication did not run.
    NotRun,
    /// First claim of this fingerprint in this epoch — recorded.
    First,
    /// Already claimed under a different batch context.
    Duplicate,
    /// Re-claimed under the same context, i.e. a retry.
    Idempotent,
    /// A status this client does not know. Forward-compatibility: the service may
    /// add verdicts, and an unrecognised one must not be mistaken for `NotRun`.
    Unknown(i32),
}

impl DedupVerdict {
    fn from_wire(status: DedupStatus) -> Self {
        match status {
            DedupStatus::DEDUP_STATUS_UNSPECIFIED => Self::NotRun,
            DedupStatus::DEDUP_STATUS_FIRST => Self::First,
            DedupStatus::DEDUP_STATUS_DUPLICATE => Self::Duplicate,
            DedupStatus::DEDUP_STATUS_IDEMPOTENT => Self::Idempotent,
            other => Self::Unknown(other.inner()),
        }
    }

    /// Whether this verdict means the record entered *this* batch's claim pool.
    ///
    /// Only these records are the batch's own: they are what the seal's `count`
    /// and `f_fold` range over, and therefore what a settled total may include.
    /// A [`Duplicate`](Self::Duplicate) belongs to another SRA's batch, and a
    /// verdict of [`NotRun`](Self::NotRun) or one this client does not know
    /// cannot be assumed to have been recorded at all.
    pub fn is_claimed(&self) -> bool {
        matches!(self, Self::First | Self::Idempotent)
    }

    /// A short stable label, for metric dimensions.
    pub fn label(&self) -> &'static str {
        match self {
            Self::NotRun => "not_run",
            Self::First => "first",
            Self::Duplicate => "duplicate",
            Self::Idempotent => "idempotent",
            Self::Unknown(_) => "unknown",
        }
    }
}

/// A client of the fingerprint service's v2 surface.
#[derive(Clone)]
pub struct FingerprintClient {
    inner: FingerprintServiceClient,
    timeout: Duration,
    timeout_secs: u64,
}

impl std::fmt::Debug for FingerprintClient {
    // The generated client is not `Debug`; the timeout is the only state worth showing.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FingerprintClient")
            .field("timeout_secs", &self.timeout_secs)
            .finish_non_exhaustive()
    }
}

impl FingerprintClient {
    /// Build a client for the configured endpoint.
    ///
    /// Constructs the client only; nothing is resolved or connected here, so a
    /// service that is down — or a name that does not resolve — at startup does
    /// not prevent the process from starting. Both surface per call, where a
    /// retryable failure fails the sync request so the caller can retry it.
    ///
    /// # Why the endpoint is the service name
    ///
    /// `host:port` is passed as volo's *service name* and no address is set:
    /// volo's default client discover is a DNS resolver keyed on exactly that
    /// value. Setting an address instead would take precedence over discovery
    /// and require the endpoint to already be an IP — which the service, being
    /// addressed by domain name, is not.
    ///
    /// # Why the endpoint also ends up as the `:authority`
    ///
    /// Released volo-grpc derives the HTTP/2 `:authority` from the *resolved*
    /// peer address, so a service fronted by a host-routed gateway is asked for
    /// `10.42.3.17:8443` and the gateway, matching on virtual host, has no route
    /// by that name. It cannot be corrected with a `host` header — HTTP/2 takes
    /// `:authority` solely from the request URI. The patched volo-grpc pinned in
    /// the workspace `[patch.crates-io]` sends the TLS server name (plus the
    /// dialled port unless it is 443) when TLS is on, and the service name — this
    /// `host:port` — otherwise; an endpoint that is already an `ip:port` is
    /// unaffected.
    ///
    /// # Errors
    ///
    /// Only a TLS configuration that cannot be honoured: a CA file that is
    /// missing, unreadable or not a certificate, or `tls` settings supplied
    /// without `tls_enabled`. Both are deployment faults worth failing at
    /// startup for — the alternatives are a provider that starts and cannot
    /// reach the service at all, and one that reads as secured while speaking
    /// plaintext.
    pub fn new(config: &FingerprintConfig) -> Result<Self, FingerprintError> {
        let endpoint = &config.endpoint;
        let mut builder = FingerprintServiceClientBuilder::new(endpoint);

        if !config.uses_tls() && config.tls.is_some() {
            return Err(FingerprintError::TlsSettingsWithoutTls);
        }

        if config.uses_tls() {
            let server_name = config
                .tls_server_name()
                .expect("a TLS connection always yields a server name")
                .to_string();
            let connector = tls_connector(config.tls.as_ref())?;
            builder = builder.tls_config(ClientTlsConfig::new(server_name.clone(), connector));
            debug!(endpoint = %endpoint, %server_name, "fingerprint client will use TLS");
        }

        debug!(endpoint = %endpoint, timeout_secs = config.timeout_secs, "fingerprint client built");

        Ok(Self {
            inner: builder.build(),
            timeout: Duration::from_secs(config.timeout_secs),
            timeout_secs: config.timeout_secs,
        })
    }

    /// Fingerprint one page of records under a batch context.
    ///
    /// `ctx` is the 32-byte batch cursor every record on this page is claimed
    /// under. It spans the whole batch, not this page: a batch is every record in
    /// the requested window, which pages many times, and all of those pages share
    /// one context.
    ///
    /// # Errors
    ///
    /// Nothing here checks whether an item may be sent: the service rejects a
    /// claim batch whole on epoch grounds, and
    /// [`FingerprintRequestItem::new`] is what makes such an item impossible to
    /// hold in the first place.
    ///
    /// Every error means the page has no fingerprints. None is fatal to a sync:
    /// the fingerprint is an optional enrichment, and a consumer that does not
    /// receive one computes its own.
    pub async fn compute_batch(
        &self,
        ctx: &[u8; 32],
        items: &[FingerprintRequestItem],
    ) -> Result<HashMap<String, FingerprintOutcome>, FingerprintError> {
        if items.is_empty() {
            return Ok(HashMap::new());
        }

        let request = ComputeBatchFingerprintRequest {
            transaction_batch: items.iter().map(build_item).collect(),
            loader_context: ctx.to_vec().into(),
            // Identity fields: the wire carries them and the service does not
            // verify them yet. `attester_sig`/`attester` are the organisation's
            // attester-key signature over the page and its address (checked by
            // the service against the L2 AttesterRegistry, never an enclave key);
            // this client holds no attester key, so they stay empty until the
            // page canonicalisation is pinned with the service.
            attester_sig: Default::default(),
            attester: Default::default(),
            page_sig: Default::default(),
            _unknown_fields: Default::default(),
        };

        let response =
            match tokio::time::timeout(self.timeout, self.inner.compute_batch_fingerprint(request))
                .await
            {
                Ok(Ok(response)) => response.into_inner(),
                Ok(Err(status)) => {
                    return Err(FingerprintError::Status {
                        code: status_label(&status),
                        message: status.message().to_string(),
                    })
                }
                Err(_elapsed) => {
                    return Err(FingerprintError::Timeout {
                        timeout_secs: self.timeout_secs,
                    })
                }
            };

        // Results are explicitly unordered, so correlate by id rather than position.
        let mut by_id: HashMap<&str, _> = HashMap::with_capacity(response.results.len());
        for result in &response.results {
            by_id.insert(result.item_id.as_ref(), result);
        }

        let mut outcomes = HashMap::with_capacity(items.len());
        for item in items {
            let result = by_id.get(item.item_id.as_str()).ok_or_else(|| {
                FingerprintError::MissingResult {
                    item_id: item.item_id.clone(),
                }
            })?;

            let bytes = result
                .fingerprint
                .as_ref()
                .map(|f| f.fingerprint.as_ref())
                .unwrap_or_default();
            let fingerprint: [u8; 32] =
                bytes
                    .try_into()
                    .map_err(|_| FingerprintError::MalformedFingerprint {
                        item_id: item.item_id.clone(),
                        len: bytes.len(),
                    })?;

            outcomes.insert(
                item.item_id.clone(),
                FingerprintOutcome {
                    fingerprint: RecordFingerprint(fingerprint),
                    dedup: DedupVerdict::from_wire(result.dedup_status),
                },
            );
        }

        Ok(outcomes)
    }
}

/// Map one record onto the wire message.
///
/// `direction` is always debit. The canonical-transaction spec makes direction
/// intrinsic to the record — debit is money out, credit is money in — and keeps
/// it separate from spending classification, which it expresses by *batch
/// inclusion* instead. This provider's domain amount is unsigned and its only
/// direction signal is the consumption flag, so it includes consumption records
/// and no others, and every record it includes is money out. Sending anything
/// else here would produce a different fingerprint for the same transaction and
/// fork deduplication.
fn build_item(item: &FingerprintRequestItem) -> Item {
    Item {
        item_id: item.item_id.clone().into(),
        transaction_data: Some(TransactionFingerprintData {
            bank_identifier: item.bank_identifier.clone().into(),
            amount: Some(Money {
                currency: item.currency,
                units: item.base,
                atto: item.atto,
                _unknown_fields: Default::default(),
            }),
            settlement_date: item.settlement_secs,
            direction: Direction::DIRECTION_DEBIT,
            _unknown_fields: Default::default(),
        }),
    }
}

/// Build the TLS connector, with or without extra settings.
///
/// `None` — the usual case — verifies the service against the platform's root
/// certificates, which is all a publicly issued certificate needs. Two things
/// here are not defaults and would fail silently or obscurely if left out:
///
/// - **ALPN `h2`.** volo advertises no protocols unless told to, and a gRPC
///   server behind TLS negotiates HTTP/2 through ALPN. Without it the handshake
///   either fails or downgrades to something that cannot carry gRPC.
/// - **Keeping the platform roots.** A configured CA is *added* to the trust
///   set rather than replacing it, so a service that later moves to a publicly
///   issued certificate keeps working.
fn tls_connector(tls: Option<&TlsConfig>) -> Result<TlsConnector, FingerprintError> {
    let mut builder = TlsConnector::builder().with_alpn_protocols(["h2"]);

    if let Some(path) = tls.and_then(|tls| tls.ca_certificate.as_ref()) {
        builder = builder
            .add_pem_from_file(path)
            .map_err(|source| FingerprintError::Tls {
                message: format!("reading CA certificate {path:?}"),
                source,
            })?;
    }

    builder.build().map_err(|source| FingerprintError::Tls {
        message: "building the TLS connector".to_string(),
        source,
    })
}

/// A stable lowercase label for a gRPC status code, for metrics and error text.
fn status_label(status: &volo_grpc::Status) -> &'static str {
    use volo_grpc::Code;
    match status.code() {
        Code::Ok => "ok",
        Code::Cancelled => "cancelled",
        Code::Unknown => "unknown",
        Code::InvalidArgument => "invalid_argument",
        Code::DeadlineExceeded => "deadline_exceeded",
        Code::NotFound => "not_found",
        Code::AlreadyExists => "already_exists",
        Code::PermissionDenied => "permission_denied",
        Code::ResourceExhausted => "resource_exhausted",
        Code::FailedPrecondition => "failed_precondition",
        Code::Aborted => "aborted",
        Code::OutOfRange => "out_of_range",
        Code::Unimplemented => "unimplemented",
        Code::Internal => "internal",
        Code::Unavailable => "unavailable",
        Code::DataLoss => "data_loss",
        Code::Unauthenticated => "unauthenticated",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A settled-two-days-ago GBP record, built the only way one can be.
    fn item() -> FingerprintRequestItem {
        let now = DateTime::from_timestamp(1_800_000_000, 0).expect("valid timestamp");
        FingerprintRequestItem::new(
            "tx-1",
            "dbc:GB:NWBK",
            826,
            12,
            340_000_000_000_000_000,
            Some(now - chrono::Duration::days(2)),
            now,
            Window::default(),
        )
        .expect("inside the window, in a known currency")
    }

    #[test]
    fn a_record_maps_onto_the_wire_unchanged() {
        let wire = build_item(&item());
        assert_eq!(wire.item_id.as_str(), "tx-1");

        let data = wire
            .transaction_data
            .expect("transaction data is always set");
        // Forwarded verbatim — no normalization on this side.
        assert_eq!(data.bank_identifier.as_str(), "dbc:GB:NWBK");
        assert_eq!(
            data.settlement_date,
            1_800_000_000 - 2 * 86_400,
            "the settlement instant, at full precision",
        );

        let amount = data.amount.expect("amount is always set");
        assert_eq!(amount.currency.inner(), 826);
        assert_eq!(amount.units, 12);
        assert_eq!(amount.atto, 340_000_000_000_000_000);
    }

    #[test]
    fn direction_is_always_debit() {
        // Only consumption records are fingerprinted, and the consuming processor
        // sends debit unconditionally. Any divergence here forks the fingerprint.
        let data = build_item(&item()).transaction_data.expect("set");
        assert_eq!(data.direction, Direction::DIRECTION_DEBIT);
    }

    #[test]
    fn unrecognised_dedup_verdicts_are_preserved_not_flattened() {
        assert_eq!(
            DedupVerdict::from_wire(DedupStatus::DEDUP_STATUS_FIRST),
            DedupVerdict::First
        );
        assert_eq!(
            DedupVerdict::from_wire(DedupStatus::DEDUP_STATUS_UNSPECIFIED),
            DedupVerdict::NotRun
        );
        // A verdict added upstream must not read as "dedup did not run".
        assert_eq!(
            DedupVerdict::from_wire(DedupStatus::from(99)),
            DedupVerdict::Unknown(99)
        );
    }

    #[test]
    fn an_item_outside_the_window_cannot_be_built() {
        // The reason nothing re-checks this later: it cannot reach the wire,
        // so a page can never be refused for containing one.
        let now = DateTime::from_timestamp(1_800_000_000, 0).expect("valid timestamp");
        let reason = FingerprintRequestItem::new(
            "tx-1",
            "dbc:GB:NWBK",
            826,
            12,
            0,
            Some(now - chrono::Duration::days(30)),
            now,
            Window::default(),
        )
        .expect_err("30 days is past every epoch's window");
        assert_eq!(reason.label(), "too_old");
        assert!(matches!(reason, Unsendable::Ineligible(_)));
    }

    #[test]
    fn an_item_in_an_unknown_currency_cannot_be_built() {
        // The currency is in the fingerprint preimage, so an unrecognised code
        // would silently fork the fingerprint rather than fail loudly.
        let now = DateTime::from_timestamp(1_800_000_000, 0).expect("valid timestamp");
        let reason = FingerprintRequestItem::new(
            "tx-1",
            "dbc:GB:NWBK",
            9_999,
            12,
            0,
            Some(now),
            now,
            Window::default(),
        )
        .expect_err("9999 is not an ISO-4217 code the service knows");
        assert_eq!(reason.label(), "unsupported_currency");
        assert_eq!(reason, Unsendable::UnsupportedCurrency { code: 9_999 });
    }

    #[test]
    fn a_pending_record_cannot_be_built() {
        let now = DateTime::from_timestamp(1_800_000_000, 0).expect("valid timestamp");
        let reason = FingerprintRequestItem::new(
            "tx-1",
            "dbc:GB:NWBK",
            826,
            12,
            0,
            None,
            now,
            Window::default(),
        )
        .expect_err("a pending record has no settlement date");
        assert_eq!(reason.label(), "not_settled");
    }

    #[test]
    fn only_claimed_verdicts_count_as_this_batch_s_own() {
        assert!(DedupVerdict::First.is_claimed());
        assert!(
            DedupVerdict::Idempotent.is_claimed(),
            "a re-claim under our own context is still ours, counted once",
        );
        assert!(
            !DedupVerdict::Duplicate.is_claimed(),
            "another SRA holds this record; settling it would double-settle",
        );
        assert!(!DedupVerdict::NotRun.is_claimed());
        assert!(
            !DedupVerdict::Unknown(99).is_claimed(),
            "an unrecognised verdict must not be assumed to be a claim",
        );
    }

    #[test]
    fn a_domain_name_endpoint_builds_without_resolving() {
        // The deployed service is addressed by name, and nothing resolves or
        // connects at construction: an unresolvable name must not stop startup.
        // The name is also what volo-grpc sends as `:authority`, so a host-routed
        // gateway sees it rather than a resolved IP — see `FingerprintClient::new`.
        let client = FingerprintClient::new(&FingerprintConfig::new("fingerprint.invalid:9090"))
            .expect("plaintext needs no TLS setup");
        assert_eq!(client.timeout_secs, 10);
    }

    #[test]
    fn the_flag_alone_is_the_whole_tls_configuration() {
        // What a service behind an ingress needs: nothing but the flag.
        let secured = FingerprintConfig {
            tls_enabled: true,
            ..FingerprintConfig::new("fingerprint.example:8443")
        };
        assert!(secured.tls.is_none(), "no certificate settings required");
        assert_eq!(
            secured.tls_server_name(),
            Some("fingerprint.example"),
            "verified against the host being dialled, as a browser would",
        );
        assert!(FingerprintClient::new(&secured).is_ok());

        let plaintext = FingerprintConfig::new("fingerprint.example:8443");
        assert!(!plaintext.uses_tls(), "plaintext unless asked for");
        assert_eq!(plaintext.tls_server_name(), None);
        assert!(FingerprintClient::new(&plaintext).is_ok());
    }

    #[test]
    fn a_certificate_may_name_something_other_than_the_address_dialled() {
        let renamed = FingerprintConfig {
            tls_enabled: true,
            tls: Some(TlsConfig {
                server_name: Some("fingerprint.internal".to_string()),
                ..TlsConfig::default()
            }),
            ..FingerprintConfig::new("10.0.0.7:8443")
        };
        assert_eq!(renamed.tls_server_name(), Some("fingerprint.internal"));
        assert!(FingerprintClient::new(&renamed).is_ok());
    }

    #[test]
    fn tls_settings_without_the_flag_are_refused() {
        // Reading as secured while speaking plaintext is the failure worth
        // refusing to start over.
        let contradictory = FingerprintConfig {
            tls_enabled: false,
            tls: Some(TlsConfig {
                ca_certificate: Some("/etc/ssl/fingerprint-ca.pem".to_string()),
                ..TlsConfig::default()
            }),
            ..FingerprintConfig::new("fingerprint.example:8443")
        };
        let err = FingerprintClient::new(&contradictory).expect_err("a contradiction");
        assert_eq!(err.label(), "tls_settings_without_tls");
        assert!(!err.is_retryable());
    }

    #[test]
    fn an_unreadable_ca_certificate_is_a_startup_fault() {
        // Better to refuse to start than to start and never reach the service.
        let config = FingerprintConfig {
            tls_enabled: true,
            tls: Some(TlsConfig {
                ca_certificate: Some("/nonexistent/ca.pem".to_string()),
                ..TlsConfig::default()
            }),
            ..FingerprintConfig::new("fingerprint.example:8443")
        };
        let err = FingerprintClient::new(&config).expect_err("the CA file does not exist");
        assert_eq!(err.label(), "tls");
        assert!(
            !err.is_retryable(),
            "a misconfiguration does not fix itself"
        );
    }

    #[tokio::test]
    async fn an_empty_page_makes_no_call() {
        let config = FingerprintConfig::new("127.0.0.1:9090");
        let client = FingerprintClient::new(&config).expect("plaintext needs no TLS setup");
        // Nothing is listening, so a call would fail; an empty page must not make one.
        let outcomes = client
            .compute_batch(&[0u8; 32], &[])
            .await
            .expect("no call attempted");
        assert!(outcomes.is_empty());
    }
}
