//! Prometheus metrics collection for the BDP pipeline.
//!
//! This module defines the [`Metrics`] struct which aggregates all metrics
//! across the pipeline stages, provider integrations, and runtime health.
//!
//! Metrics are collected at each pipeline stage and exposed via the
//! management HTTP interface (`/metrics` endpoint) in OpenMetrics format.

use std::time::Instant;

use prometheus_client::encoding::EncodeLabelSet;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::histogram::{exponential_buckets, Histogram};
use prometheus_client::registry::Registry;

// ── Label Types ──────────────────────────────────────────────────────────

/// Label for change type metrics.
#[derive(Clone, Debug, Eq, Hash, PartialEq, EncodeLabelSet)]
pub struct ChangeTypeLabel {
    pub change_type: String,
}

/// Label for outcome (success/failure) metrics.
#[derive(Clone, Debug, Eq, Hash, PartialEq, EncodeLabelSet)]
pub struct OutcomeLabel {
    pub outcome: String,
}

/// Label for provider operation metrics.
#[derive(Clone, Debug, Eq, Hash, PartialEq, EncodeLabelSet)]
pub struct ProviderOpLabel {
    pub provider: String,
    pub operation: String,
}

/// Label for provider failure reason metrics.
#[derive(Clone, Debug, Eq, Hash, PartialEq, EncodeLabelSet)]
pub struct ProviderReasonLabel {
    pub provider: String,
    pub reason: String,
}

/// Label for provider account metrics, broken down by account type.
#[derive(Clone, Debug, Eq, Hash, PartialEq, EncodeLabelSet)]
pub struct ProviderAccountTypeLabel {
    pub provider: String,
    /// Provider account type code (e.g. Yapily `"LOAN"`, `"CURRENT"`), or
    /// `"UNKNOWN"` when the provider did not report one.
    pub account_type: String,
}

/// Label for provider API error metrics, classified by HTTP status class.
#[derive(Clone, Debug, Eq, Hash, PartialEq, EncodeLabelSet)]
pub struct ProviderErrorLabel {
    pub provider: String,
    pub operation: String,
    /// HTTP status class: `"4xx"` or `"5xx"`.
    pub status_class: String,
}

/// Label for failure reason in consent operations.
#[derive(Clone, Debug, Eq, Hash, PartialEq, EncodeLabelSet)]
pub struct ReasonLabel {
    pub reason: String,
}

/// Label for a checked currency pair and the length of the route its
/// reference was computed over (RFC-0018).
#[derive(Clone, Debug, Eq, Hash, PartialEq, EncodeLabelSet)]
pub struct PairRouteLabel {
    /// `EUR/USD`: the record's currency, then the settlement currency.
    pub pair: String,
    /// Published rows the route chained.
    pub route_len: u32,
}

/// Label for a checked currency pair under the deployment's breach mode.
#[derive(Clone, Debug, Eq, Hash, PartialEq, EncodeLabelSet)]
pub struct PairModeLabel {
    pub pair: String,
    /// `warn` or `refuse`.
    pub mode: String,
}

/// Label for a central-bank reference source (`ECB`, `FED`, ...).
#[derive(Clone, Debug, Eq, Hash, PartialEq, EncodeLabelSet)]
pub struct SourceLabel {
    pub source: String,
}

/// Label for a reference source and the outcome of a fetch from it.
#[derive(Clone, Debug, Eq, Hash, PartialEq, EncodeLabelSet)]
pub struct SourceOutcomeLabel {
    pub source: String,
    /// `ok`, `error` or `timeout`.
    pub outcome: String,
}

// ── Metrics Struct ────────────────────────────────────────────────────────

/// Aggregated metrics for the BDP pipeline.
///
/// All metrics are collected when the management interface is enabled.
/// The struct is wrapped in `Arc<Metrics>` and passed to each pipeline
/// stage for metric collection.
///
/// Metrics are grouped by origin:
/// - **Pipeline stage metrics**: adapter, commitment, prover, orchestrator
/// - **Provider metrics**: Yapily, Plaid, Fake API operations
/// - **Runtime metrics**: memory, threads, uptime, file descriptors, CPU
pub struct Metrics {
    registry: Registry,

    // ── Adapter Stage ────────────────────────────────────────────────────
    /// Total batches processed by snapshot adapter
    pub adapter_batches_total: Counter,
    /// Changes by type (added, modified, removed)
    pub adapter_changes_total: Family<ChangeTypeLabel, Counter>,
    /// Duration to load and diff each batch (seconds)
    pub adapter_load_duration_seconds: Histogram,

    // ── Commitment Stage ─────────────────────────────────────────────────
    /// Total batches with commitment proofs
    pub commitment_batches_total: Counter,
    /// Commitment root state transitions (prev → curr)
    pub commitment_roots_transitions_total: Counter,
    /// Duration to load tree and apply changes (seconds)
    pub commitment_load_duration_seconds: Histogram,
    /// Current leaf count in commitment tree
    pub commitment_tree_size: Gauge,

    // ── Prover Stage ────────────────────────────────────────────────────
    /// Ed25519 signatures generated
    pub prover_signatures_total: Counter,
    /// Per-signature generation time (seconds)
    pub prover_signature_duration_seconds: Histogram,
    /// Attestation report outcomes (success/failure)
    pub prover_attestations_total: Family<OutcomeLabel, Counter>,
    /// Attestation report generation time (seconds)
    pub prover_attestation_duration_seconds: Histogram,
    /// Batch seal outcomes per claimed batch (RFC-0015): `sealed`,
    /// `unavailable` (the sync failed for a retry), `invalid_amount`,
    /// `handle_invalid`, `epoch_entry_invalid`, `committee_error`.
    pub prover_seals_total: Family<OutcomeLabel, Counter>,
    /// Attester signatures asked of a remote signer, by outcome: `ok`, or
    /// `error` for a request that produced no usable signature.
    pub attester_signer_requests_total: Family<OutcomeLabel, Counter>,
    /// Round-trip time of one remote attester signature (seconds), failures
    /// included, so a signer sliding into its timeout shows here first.
    pub attester_signer_duration_seconds: Histogram,

    // ── Fingerprint Stage ───────────────────────────────────────────────
    /// Page-level fingerprinting outcomes: `ok`, or the failure's label.
    ///
    /// A retryable failure, or a record refused as in a key epoch ahead of
    /// the service's (`refused_epoch_ahead`, RFC-0019), fails the sync for a
    /// retry; any other failure costs the page its fingerprints but not the
    /// sync.
    pub fingerprint_pages_total: Family<OutcomeLabel, Counter>,
    /// Per-record fingerprinting outcomes: `delivered`, or why not.
    ///
    /// The `delivered` share against the total is the fingerprint-coverage
    /// ratio. `too_old` is a record the service refused as settled in a key
    /// epoch it has already erased (`EPOCH_REFUSAL_EXPIRED`, RFC-0019).
    ///
    /// This is also where the reasons a record carried no fingerprint stay
    /// distinguishable — the wire does not distinguish them. `duplicate` in
    /// particular means another party claimed the record first, which is a
    /// business signal rather than a fault; `not_settleable` is a record
    /// the exchange-rate stage left without a settlement amount under a
    /// settlement currency, so it was not claimed (RFC-0017) — the
    /// `exchange_rate_records_total` outcome says why.
    pub fingerprint_records_total: Family<OutcomeLabel, Counter>,
    /// Fingerprint-service call time, per evaluation or claim (seconds)
    pub fingerprint_call_duration_seconds: Histogram,
    /// Per-record verdicts the service reported: `first`, `duplicate`,
    /// `idempotent`, `not_run`, `unknown`, or a refusal
    /// (`refused_epoch_expired`, `refused_epoch_ahead`, `refused_unknown`).
    ///
    /// Counted before the stage acts on them: a `refused_epoch_ahead`
    /// verdict fails the sync for a retry (RFC-0019); every other verdict
    /// decides only what its own record carries.
    pub fingerprint_dedup_verdicts_total: Family<OutcomeLabel, Counter>,

    // ── Exchange-Rate Stage ─────────────────────────────────────────────
    /// Exchange-rate lookups by outcome: `ok` or the failure's label for a
    /// call made (single or batch), `cache_hit` for a query answered from the
    /// sync session's cache without a call.
    pub exchange_rate_calls_total: Family<OutcomeLabel, Counter>,
    /// Per-call exchange-rate service time (seconds), single or batch.
    pub exchange_rate_call_duration_seconds: Histogram,
    /// Queries per `BatchGetExchangeRates` call.
    pub exchange_rate_batch_size: Histogram,
    /// Batch items answered with an `ItemStatus` this client does not know
    /// (treated as no rate for the query).
    pub exchange_rate_batch_unknown_status_total: Counter,
    /// Per-record conversion outcomes: `converted`, `same_currency`, or why
    /// the record carries no settlement amount (the wire's skip reasons;
    /// `rate_out_of_tolerance` and `rate_unchecked` are the reference check
    /// withholding the amount under `refuse` mode, RFC-0018).
    pub exchange_rate_records_total: Family<OutcomeLabel, Counter>,

    // ── Reference Check (RFC-0018) ──────────────────────────────────────
    /// Deviation of each checked rate from its central-bank reference, in
    /// basis points, by pair and route length.
    pub exchange_rate_reference_deviation_bps: Family<PairRouteLabel, Histogram>,
    /// Checks over the tolerance, by pair and the mode they were judged
    /// under (`warn` applied the rate anyway; `refuse` withheld the amount
    /// and the record was not claimed).
    pub exchange_rate_reference_breaches_total: Family<PairModeLabel, Counter>,
    /// Records without a reference, by skip reason (the wire's names).
    /// Under `refuse` every skip but `same_currency` withholds the amount
    /// (`rate_unchecked` on `exchange_rate_records_total`).
    pub exchange_rate_reference_skipped_total: Family<ReasonLabel, Counter>,
    /// Published rows resident per source.
    pub exchange_rate_reference_cache_rows: Family<SourceLabel, Gauge>,
    /// Days since the newest value date held per source; `-1` while a
    /// source holds nothing.
    pub exchange_rate_reference_cache_age_days: Family<SourceLabel, Gauge>,
    /// Warm-start and refresh fetches per source, by outcome.
    pub exchange_rate_reference_fetches_total: Family<SourceOutcomeLabel, Counter>,

    // ── Orchestrator Stage ──────────────────────────────────────────────
    /// Total sync sessions initiated
    pub orchestrator_syncs_total: Counter,
    /// Total transaction changes streamed
    pub orchestrator_transactions_total: Counter,
    /// Auth resolution outcomes (success/failure)
    pub orchestrator_auth_total: Family<OutcomeLabel, Counter>,
    /// Full session duration (seconds)
    pub orchestrator_sync_duration_seconds: Histogram,

    // ── Raw Read (RFC-0021) ─────────────────────────────────────────────
    /// Raw reads by outcome: `ok`, `cancelled` when the reader dropped the
    /// stream, or the kind of error that ended it. A request refused before
    /// the read starts (missing or reversed bounds, a quarantined instance)
    /// is not counted.
    pub raw_transactions_requests_total: Family<OutcomeLabel, Counter>,
    /// Transactions streamed by raw reads.
    pub raw_transactions_returned_total: Counter,
    /// Provider pages read by raw reads.
    pub raw_transactions_provider_pages_total: Counter,

    // ── Provider Metrics ────────────────────────────────────────────────
    /// API calls by provider and operation
    pub provider_api_calls_total: Family<ProviderOpLabel, Counter>,
    /// API call latencies by provider and operation (seconds)
    pub provider_api_latency_seconds: Family<ProviderOpLabel, Histogram>,
    /// Auth failures by provider and reason
    pub provider_auth_failures_total: Family<ProviderReasonLabel, Counter>,
    /// Provider API errors by status class (4xx, 5xx)
    pub provider_api_errors_total: Family<ProviderErrorLabel, Counter>,
    /// Accounts filtered out at list time by provider and account type
    /// (configured unsupported types that carry no transactions).
    pub provider_accounts_filtered_total: Family<ProviderAccountTypeLabel, Counter>,
    /// Unsupported-account errors hit while loading transactions, by
    /// provider and account type — an account type NOT in the configured
    /// denylist that the institution still cannot serve. Alert on this.
    pub provider_unsupported_account_total: Family<ProviderAccountTypeLabel, Counter>,
    /// Cursor state transitions
    pub provider_cursor_transitions_total: Counter,
    /// Plaid `/transactions/sync` pages drained (RFC-0020).
    pub plaid_sync_pages_total: Counter,
    /// Plaid drains restarted after the Item changed mid-pagination.
    pub plaid_sync_mutation_restarts_total: Counter,
    /// Held Plaid changes by what each sync did with them (`released`,
    /// `removed`, `held`, ...): one held over three syncs counts three times.
    pub plaid_sync_changes_total: Family<OutcomeLabel, Counter>,

    // ── Consent Service Metrics ──────────────────────────────────────────
    /// Total extend consent attempts (success + failure)
    pub consent_extend_total: Counter,
    /// Time to complete extend consent operation
    pub consent_extend_duration_seconds: Histogram,
    /// Extend consent failures by reason
    pub consent_extend_failures_total: Family<ReasonLabel, Counter>,

    // ── Runtime Metrics ────────────────────────────────────────────────
    /// Process resident memory (bytes)
    pub process_resident_memory_bytes: Gauge,
    /// Process virtual memory (bytes)
    pub process_virtual_memory_bytes: Gauge,
    /// Number of OS threads
    pub process_num_threads: Gauge,
    /// Process uptime in seconds (updated on each /metrics scrape)
    pub process_uptime_seconds: Counter,
    /// Open file descriptors
    pub process_open_fds: Gauge,
    /// CPU time consumed (user + system) in seconds
    pub process_cpu_seconds_total: Counter,

    // ── Internal (not exported as metrics) ────────────────────────────
    /// Monotonic start time of the process, used to compute uptime.
    start_time: Instant,
}

impl Metrics {
    /// Create a new Metrics registry with all metrics initialized.
    pub fn new() -> Self {
        let mut registry = Registry::default();

        // Adapter stage
        let adapter_batches_total = Counter::default();
        registry.register(
            "adapter_batches",
            "Total batches processed by snapshot adapter",
            adapter_batches_total.clone(),
        );

        let adapter_changes_total = Family::<ChangeTypeLabel, Counter>::default();
        registry.register(
            "adapter_changes",
            "Total changes processed, broken down by type",
            adapter_changes_total.clone(),
        );

        let adapter_load_duration_seconds = Histogram::new(exponential_buckets(0.001, 2.0, 14));
        registry.register(
            "adapter_load_duration_seconds",
            "Time to load and diff each batch",
            adapter_load_duration_seconds.clone(),
        );

        // Commitment stage
        let commitment_batches_total = Counter::default();
        registry.register(
            "commitment_batches",
            "Total batches with commitment proofs",
            commitment_batches_total.clone(),
        );

        let commitment_roots_transitions_total = Counter::default();
        registry.register(
            "commitment_roots_transitions",
            "Commitment root state transitions",
            commitment_roots_transitions_total.clone(),
        );

        let commitment_load_duration_seconds = Histogram::new(exponential_buckets(0.001, 2.0, 14));
        registry.register(
            "commitment_load_duration_seconds",
            "Time to load tree and apply changes",
            commitment_load_duration_seconds.clone(),
        );

        let commitment_tree_size: Gauge = Gauge::default();
        registry.register(
            "commitment_tree_size",
            "Current leaf count in commitment tree",
            commitment_tree_size.clone(),
        );

        // Prover stage
        let prover_signatures_total = Counter::default();
        registry.register(
            "prover_signatures",
            "Ed25519 signatures generated",
            prover_signatures_total.clone(),
        );

        let prover_signature_duration_seconds =
            Histogram::new(exponential_buckets(0.000001, 5.0, 10));
        registry.register(
            "prover_signature_duration_seconds",
            "Per-signature generation time",
            prover_signature_duration_seconds.clone(),
        );

        let prover_attestations_total = Family::<OutcomeLabel, Counter>::default();
        registry.register(
            "prover_attestations",
            "Attestation report outcomes",
            prover_attestations_total.clone(),
        );

        let prover_seals_total = Family::<OutcomeLabel, Counter>::default();
        registry.register(
            "prover_seals",
            "Batch seal outcomes per claimed batch (RFC-0015)",
            prover_seals_total.clone(),
        );

        let attester_signer_requests_total = Family::<OutcomeLabel, Counter>::default();
        registry.register(
            "attester_signer_requests",
            "Attester signatures asked of a remote signer, by outcome",
            attester_signer_requests_total.clone(),
        );

        let attester_signer_duration_seconds = Histogram::new(exponential_buckets(0.01, 2.0, 12));
        registry.register(
            "attester_signer_duration_seconds",
            "Round-trip time of one remote attester signature",
            attester_signer_duration_seconds.clone(),
        );

        let prover_attestation_duration_seconds =
            Histogram::new(exponential_buckets(0.01, 2.0, 10));
        registry.register(
            "prover_attestation_duration_seconds",
            "Attestation report generation time",
            prover_attestation_duration_seconds.clone(),
        );

        // Fingerprint stage
        let fingerprint_pages_total = Family::<OutcomeLabel, Counter>::default();
        registry.register(
            "fingerprint_pages",
            "Page-level fingerprinting outcomes",
            fingerprint_pages_total.clone(),
        );

        let fingerprint_records_total = Family::<OutcomeLabel, Counter>::default();
        registry.register(
            "fingerprint_records",
            "Per-record fingerprinting outcomes",
            fingerprint_records_total.clone(),
        );

        let fingerprint_call_duration_seconds = Histogram::new(exponential_buckets(0.01, 2.0, 12));
        registry.register(
            "fingerprint_call_duration_seconds",
            "Fingerprint service call time, per evaluation or claim",
            fingerprint_call_duration_seconds.clone(),
        );

        let fingerprint_dedup_verdicts_total = Family::<OutcomeLabel, Counter>::default();
        registry.register(
            "fingerprint_dedup_verdicts",
            "Deduplication verdicts reported by the fingerprint service",
            fingerprint_dedup_verdicts_total.clone(),
        );

        // Exchange-rate stage
        let exchange_rate_calls_total = Family::<OutcomeLabel, Counter>::default();
        registry.register(
            "exchange_rate_calls",
            "Exchange-rate service call outcomes",
            exchange_rate_calls_total.clone(),
        );

        let exchange_rate_call_duration_seconds =
            Histogram::new(exponential_buckets(0.005, 2.0, 12));
        registry.register(
            "exchange_rate_call_duration_seconds",
            "Per-call exchange-rate service time",
            exchange_rate_call_duration_seconds.clone(),
        );

        // Batch sizes run 1..=256: powers of two from 1 up to 256.
        let exchange_rate_batch_size = Histogram::new(exponential_buckets(1.0, 2.0, 9));
        registry.register(
            "exchange_rate_batch_size",
            "Queries per BatchGetExchangeRates call",
            exchange_rate_batch_size.clone(),
        );

        let exchange_rate_batch_unknown_status_total = Counter::default();
        registry.register(
            "exchange_rate_batch_unknown_status",
            "Batch items answered with an ItemStatus this client does not know",
            exchange_rate_batch_unknown_status_total.clone(),
        );

        let exchange_rate_records_total = Family::<OutcomeLabel, Counter>::default();
        registry.register(
            "exchange_rate_records",
            "Per-record settlement-amount conversion outcomes",
            exchange_rate_records_total.clone(),
        );

        // Reference check (RFC-0018). Deviations of interest run from a
        // basis point to a few thousand: one bucket per doubling from 1 bps
        // to 4096 bps, with +Inf catching anything wilder.
        let exchange_rate_reference_deviation_bps =
            Family::<PairRouteLabel, Histogram>::new_with_constructor(|| {
                Histogram::new(exponential_buckets(1.0, 2.0, 13))
            });
        registry.register(
            "exchange_rate_reference_deviation_bps",
            "Deviation of each checked rate from its central-bank reference, in basis points",
            exchange_rate_reference_deviation_bps.clone(),
        );

        let exchange_rate_reference_breaches_total = Family::<PairModeLabel, Counter>::default();
        registry.register(
            "exchange_rate_reference_breaches",
            "Reference checks over the configured tolerance",
            exchange_rate_reference_breaches_total.clone(),
        );

        let exchange_rate_reference_skipped_total = Family::<ReasonLabel, Counter>::default();
        registry.register(
            "exchange_rate_reference_skipped",
            "Records without a central-bank reference, by skip reason",
            exchange_rate_reference_skipped_total.clone(),
        );

        let exchange_rate_reference_cache_rows = Family::<SourceLabel, Gauge>::default();
        registry.register(
            "exchange_rate_reference_cache_rows",
            "Central-bank rows resident per reference source",
            exchange_rate_reference_cache_rows.clone(),
        );

        let exchange_rate_reference_cache_age_days = Family::<SourceLabel, Gauge>::default();
        registry.register(
            "exchange_rate_reference_cache_age_days",
            "Days since the newest value date held per reference source",
            exchange_rate_reference_cache_age_days.clone(),
        );

        let exchange_rate_reference_fetches_total =
            Family::<SourceOutcomeLabel, Counter>::default();
        registry.register(
            "exchange_rate_reference_fetches",
            "Warm-start and refresh fetches per reference source, by outcome",
            exchange_rate_reference_fetches_total.clone(),
        );

        // Orchestrator stage
        let orchestrator_syncs_total = Counter::default();
        registry.register(
            "orchestrator_syncs",
            "Total sync sessions initiated",
            orchestrator_syncs_total.clone(),
        );

        let orchestrator_transactions_total = Counter::default();
        registry.register(
            "orchestrator_transactions",
            "Total transaction changes streamed",
            orchestrator_transactions_total.clone(),
        );

        let orchestrator_auth_total = Family::<OutcomeLabel, Counter>::default();
        registry.register(
            "orchestrator_auth",
            "Auth resolution outcomes",
            orchestrator_auth_total.clone(),
        );

        let orchestrator_sync_duration_seconds = Histogram::new(exponential_buckets(0.1, 2.0, 12));
        registry.register(
            "orchestrator_sync_duration_seconds",
            "Full session duration",
            orchestrator_sync_duration_seconds.clone(),
        );

        // Raw read (RFC-0021)
        let raw_transactions_requests_total = Family::<OutcomeLabel, Counter>::default();
        registry.register(
            "raw_transactions_requests",
            "Raw transaction reads by outcome",
            raw_transactions_requests_total.clone(),
        );

        let raw_transactions_returned_total = Counter::default();
        registry.register(
            "raw_transactions_returned",
            "Transactions streamed by raw reads",
            raw_transactions_returned_total.clone(),
        );

        let raw_transactions_provider_pages_total = Counter::default();
        registry.register(
            "raw_transactions_provider_pages",
            "Provider pages read by raw reads",
            raw_transactions_provider_pages_total.clone(),
        );

        // Provider metrics
        let provider_api_calls_total = Family::<ProviderOpLabel, Counter>::default();
        registry.register(
            "provider_api_calls",
            "API calls by provider and operation",
            provider_api_calls_total.clone(),
        );

        let provider_api_latency_seconds =
            Family::<ProviderOpLabel, Histogram>::new_with_constructor(|| {
                Histogram::new(exponential_buckets(0.01, 2.0, 12))
            });
        registry.register(
            "provider_api_latency_seconds",
            "API call latencies by provider and operation",
            provider_api_latency_seconds.clone(),
        );

        let provider_auth_failures_total = Family::<ProviderReasonLabel, Counter>::default();
        registry.register(
            "provider_auth_failures",
            "Auth failures by provider and reason",
            provider_auth_failures_total.clone(),
        );

        let provider_api_errors_total = Family::<ProviderErrorLabel, Counter>::default();
        registry.register(
            "provider_api_errors",
            "Provider API errors by status class",
            provider_api_errors_total.clone(),
        );

        let provider_accounts_filtered_total =
            Family::<ProviderAccountTypeLabel, Counter>::default();
        registry.register(
            "provider_accounts_filtered",
            "Accounts filtered out at list time by provider and account type",
            provider_accounts_filtered_total.clone(),
        );

        let provider_unsupported_account_total =
            Family::<ProviderAccountTypeLabel, Counter>::default();
        registry.register(
            "provider_unsupported_account",
            "Unsupported-account errors during transaction loading by provider and account type",
            provider_unsupported_account_total.clone(),
        );

        let provider_cursor_transitions_total = Counter::default();
        registry.register(
            "provider_cursor_transitions",
            "Cursor state transitions",
            provider_cursor_transitions_total.clone(),
        );

        let plaid_sync_pages_total = Counter::default();
        registry.register(
            "plaid_sync_pages",
            "Plaid /transactions/sync pages drained",
            plaid_sync_pages_total.clone(),
        );

        let plaid_sync_mutation_restarts_total = Counter::default();
        registry.register(
            "plaid_sync_mutation_restarts",
            "Plaid drains restarted after the Item changed mid-pagination",
            plaid_sync_mutation_restarts_total.clone(),
        );

        let plaid_sync_changes_total = Family::<OutcomeLabel, Counter>::default();
        registry.register(
            "plaid_sync_changes",
            "Held Plaid changes by what each sync did with them",
            plaid_sync_changes_total.clone(),
        );

        // Consent service metrics
        let consent_extend_total = Counter::default();
        registry.register(
            "consent_extend",
            "Total extend consent attempts",
            consent_extend_total.clone(),
        );

        let consent_extend_duration_seconds = Histogram::new(exponential_buckets(0.01, 2.0, 12));
        registry.register(
            "consent_extend_duration_seconds",
            "Time to complete extend consent operation",
            consent_extend_duration_seconds.clone(),
        );

        let consent_extend_failures_total = Family::<ReasonLabel, Counter>::default();
        registry.register(
            "consent_extend_failures",
            "Failures in extend consent operation by reason",
            consent_extend_failures_total.clone(),
        );

        // Runtime metrics
        let process_resident_memory_bytes: Gauge = Gauge::default();
        registry.register(
            "process_resident_memory_bytes",
            "Process resident memory in bytes",
            process_resident_memory_bytes.clone(),
        );

        let process_virtual_memory_bytes: Gauge = Gauge::default();
        registry.register(
            "process_virtual_memory_bytes",
            "Process virtual memory in bytes",
            process_virtual_memory_bytes.clone(),
        );

        let process_num_threads: Gauge = Gauge::default();
        registry.register(
            "process_num_threads",
            "Number of OS threads",
            process_num_threads.clone(),
        );

        let process_uptime_seconds = Counter::default();
        registry.register(
            "process_uptime_seconds",
            "Process uptime in seconds",
            process_uptime_seconds.clone(),
        );

        let process_open_fds: Gauge = Gauge::default();
        registry.register(
            "process_open_fds",
            "Open file descriptors",
            process_open_fds.clone(),
        );

        let process_cpu_seconds_total = Counter::default();
        registry.register(
            "process_cpu_seconds",
            "CPU time consumed by process in seconds",
            process_cpu_seconds_total.clone(),
        );

        Self {
            registry,
            adapter_batches_total,
            adapter_changes_total,
            adapter_load_duration_seconds,
            commitment_batches_total,
            commitment_roots_transitions_total,
            commitment_load_duration_seconds,
            commitment_tree_size,
            prover_signatures_total,
            prover_signature_duration_seconds,
            prover_attestations_total,
            prover_seals_total,
            attester_signer_requests_total,
            attester_signer_duration_seconds,
            prover_attestation_duration_seconds,
            fingerprint_pages_total,
            fingerprint_records_total,
            fingerprint_call_duration_seconds,
            fingerprint_dedup_verdicts_total,
            exchange_rate_calls_total,
            exchange_rate_call_duration_seconds,
            exchange_rate_batch_size,
            exchange_rate_batch_unknown_status_total,
            exchange_rate_records_total,
            exchange_rate_reference_deviation_bps,
            exchange_rate_reference_breaches_total,
            exchange_rate_reference_skipped_total,
            exchange_rate_reference_cache_rows,
            exchange_rate_reference_cache_age_days,
            exchange_rate_reference_fetches_total,
            orchestrator_syncs_total,
            orchestrator_transactions_total,
            orchestrator_auth_total,
            orchestrator_sync_duration_seconds,
            raw_transactions_requests_total,
            raw_transactions_returned_total,
            raw_transactions_provider_pages_total,
            provider_api_calls_total,
            provider_api_latency_seconds,
            provider_auth_failures_total,
            provider_api_errors_total,
            provider_accounts_filtered_total,
            provider_unsupported_account_total,
            provider_cursor_transitions_total,
            plaid_sync_pages_total,
            plaid_sync_mutation_restarts_total,
            plaid_sync_changes_total,
            consent_extend_total,
            consent_extend_duration_seconds,
            consent_extend_failures_total,
            process_resident_memory_bytes,
            process_virtual_memory_bytes,
            process_num_threads,
            process_uptime_seconds,
            process_open_fds,
            process_cpu_seconds_total,
            start_time: Instant::now(),
        }
    }

    /// Get a reference to the underlying Prometheus registry.
    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// Returns the number of seconds since this `Metrics` instance was created.
    pub fn uptime_seconds(&self) -> u64 {
        self.start_time.elapsed().as_secs()
    }

    /// Update runtime metrics from process state.
    ///
    /// This should be called before encoding metrics for the /metrics endpoint.
    /// It collects current memory, thread count, file descriptor usage,
    /// uptime, and CPU time.
    pub fn update_runtime_metrics(&self) {
        // Uptime — diff between monotonic counter value and actual elapsed
        let uptime = self.start_time.elapsed().as_secs();
        let current = self.process_uptime_seconds.get();
        if uptime > current {
            self.process_uptime_seconds.inc_by(uptime - current);
        }

        update_runtime_metrics_impl(self);
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

// ── Runtime Metrics Collection ───────────────────────────────────────────

#[cfg(target_os = "linux")]
fn update_runtime_metrics_impl(metrics: &Metrics) {
    use procfs::process::Process;

    if let Ok(me) = Process::myself() {
        if let Ok(stat) = me.stat() {
            let page_size = 4096i64;
            #[allow(clippy::cast_possible_wrap)]
            metrics
                .process_resident_memory_bytes
                .set(stat.rss as i64 * page_size);
            metrics.process_num_threads.set(stat.num_threads);

            // CPU time (user + system) in clock ticks → seconds
            let ticks_per_sec = procfs::ticks_per_second().unwrap_or(100) as u64;
            let cpu_secs = (stat.utime + stat.stime) / ticks_per_sec;
            let current_cpu = metrics.process_cpu_seconds_total.get();
            if cpu_secs > current_cpu {
                metrics
                    .process_cpu_seconds_total
                    .inc_by(cpu_secs - current_cpu);
            }
        }

        if let Ok(fds) = me.fd_count() {
            #[allow(clippy::cast_possible_wrap)]
            metrics.process_open_fds.set(fds as i64);
        }
    }

    // Thread count via num_threads as backup
    if let Some(threads) = num_threads::num_threads() {
        #[allow(clippy::cast_possible_wrap)]
        metrics.process_num_threads.set(threads.get() as i64);
    }
}

#[cfg(not(target_os = "linux"))]
fn update_runtime_metrics_impl(metrics: &Metrics) {
    // Fallback for non-Linux: only thread count
    if let Some(threads) = num_threads::num_threads() {
        #[allow(clippy::cast_possible_wrap)]
        metrics.process_num_threads.set(threads.get() as i64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_metrics_new_initializes_all_fields() {
        let metrics = Metrics::new();

        // Verify counter fields start at zero
        assert_eq!(metrics.adapter_batches_total.get(), 0);
        assert_eq!(metrics.commitment_batches_total.get(), 0);
        assert_eq!(metrics.prover_signatures_total.get(), 0);
        assert_eq!(metrics.orchestrator_syncs_total.get(), 0);
    }

    #[test]
    fn test_metrics_default() {
        let m1 = Metrics::new();
        let m2 = Metrics::default();

        assert_eq!(
            m1.adapter_batches_total.get(),
            m2.adapter_batches_total.get()
        );
    }

    #[test]
    fn test_update_runtime_metrics_no_panic() {
        let metrics = Metrics::new();
        // Should not panic on any platform
        metrics.update_runtime_metrics();
    }

    #[test]
    fn test_counter_increment() {
        let metrics = Metrics::new();
        metrics.adapter_batches_total.inc();
        assert_eq!(metrics.adapter_batches_total.get(), 1);
        metrics.adapter_batches_total.inc();
        assert_eq!(metrics.adapter_batches_total.get(), 2);
    }

    #[test]
    fn test_family_label_increment() {
        let metrics = Metrics::new();
        metrics
            .adapter_changes_total
            .get_or_create(&ChangeTypeLabel {
                change_type: "added".to_string(),
            })
            .inc();
        assert_eq!(
            metrics
                .adapter_changes_total
                .get_or_create(&ChangeTypeLabel {
                    change_type: "added".to_string(),
                })
                .get(),
            1
        );
    }

    #[test]
    fn test_histogram_observe() {
        let metrics = Metrics::new();
        metrics.adapter_load_duration_seconds.observe(0.05);
        metrics.adapter_load_duration_seconds.observe(0.1);
        // No panic means success — histogram internals are opaque
    }

    #[test]
    fn test_gauge_set() {
        let metrics = Metrics::new();
        metrics.commitment_tree_size.set(42);
        assert_eq!(metrics.commitment_tree_size.get(), 42);
    }

    #[test]
    fn test_encode_registry() {
        let metrics = Metrics::new();
        metrics.adapter_batches_total.inc();

        let mut buf = String::new();
        prometheus_client::encoding::text::encode(&mut buf, metrics.registry())
            .expect("encode should succeed");

        assert!(buf.contains("adapter_batches_total"));
        assert!(
            !buf.contains("_total_total"),
            "counter names must not have duplicated _total suffix"
        );
    }

    // ── Phase 1 Tests: Consent Extend Metrics ────────────────────────────

    #[test]
    fn test_consent_extend_metrics_registered() {
        let metrics = Metrics::new();
        // Verify all three metrics are created and accessible
        assert_eq!(metrics.consent_extend_total.get(), 0);
        // histogram and family are harder to test directly, but should not panic
    }

    #[test]
    fn test_consent_extend_total_increment() {
        let metrics = Metrics::new();
        assert_eq!(metrics.consent_extend_total.get(), 0);
        metrics.consent_extend_total.inc();
        assert_eq!(metrics.consent_extend_total.get(), 1);
        metrics.consent_extend_total.inc();
        assert_eq!(metrics.consent_extend_total.get(), 2);
    }

    #[test]
    fn test_consent_extend_duration_observe() {
        let metrics = Metrics::new();
        metrics.consent_extend_duration_seconds.observe(0.05);
        metrics.consent_extend_duration_seconds.observe(0.1);
        // No panic means success
    }

    #[test]
    fn test_consent_extend_failures_reason_label() {
        let metrics = Metrics::new();
        let label = ReasonLabel {
            reason: "not_found".to_string(),
        };
        metrics
            .consent_extend_failures_total
            .get_or_create(&label)
            .inc();
        assert_eq!(
            metrics
                .consent_extend_failures_total
                .get_or_create(&label)
                .get(),
            1
        );
        metrics
            .consent_extend_failures_total
            .get_or_create(&label)
            .inc();
        assert_eq!(
            metrics
                .consent_extend_failures_total
                .get_or_create(&label)
                .get(),
            2
        );
    }

    #[test]
    fn test_consent_extend_failures_multiple_reasons() {
        let metrics = Metrics::new();

        let label1 = ReasonLabel {
            reason: "not_found".to_string(),
        };
        let label2 = ReasonLabel {
            reason: "invalid_status".to_string(),
        };
        let label3 = ReasonLabel {
            reason: "feature_not_supported".to_string(),
        };

        metrics
            .consent_extend_failures_total
            .get_or_create(&label1)
            .inc();
        metrics
            .consent_extend_failures_total
            .get_or_create(&label1)
            .inc();
        metrics
            .consent_extend_failures_total
            .get_or_create(&label1)
            .inc();

        metrics
            .consent_extend_failures_total
            .get_or_create(&label2)
            .inc();
        metrics
            .consent_extend_failures_total
            .get_or_create(&label2)
            .inc();

        metrics
            .consent_extend_failures_total
            .get_or_create(&label3)
            .inc();

        assert_eq!(
            metrics
                .consent_extend_failures_total
                .get_or_create(&label1)
                .get(),
            3
        );
        assert_eq!(
            metrics
                .consent_extend_failures_total
                .get_or_create(&label2)
                .get(),
            2
        );
        assert_eq!(
            metrics
                .consent_extend_failures_total
                .get_or_create(&label3)
                .get(),
            1
        );
    }

    // ── Provider API Error Metrics ───────────────────────────────────────

    #[test]
    fn test_provider_api_errors_by_status_class() {
        let metrics = Metrics::new();

        let label_4xx = ProviderErrorLabel {
            provider: "yapily".to_string(),
            operation: "load_batch".to_string(),
            status_class: "4xx".to_string(),
        };
        let label_5xx = ProviderErrorLabel {
            provider: "yapily".to_string(),
            operation: "load_batch".to_string(),
            status_class: "5xx".to_string(),
        };

        metrics
            .provider_api_errors_total
            .get_or_create(&label_4xx)
            .inc();
        metrics
            .provider_api_errors_total
            .get_or_create(&label_5xx)
            .inc();
        metrics
            .provider_api_errors_total
            .get_or_create(&label_5xx)
            .inc();

        assert_eq!(
            metrics
                .provider_api_errors_total
                .get_or_create(&label_4xx)
                .get(),
            1
        );
        assert_eq!(
            metrics
                .provider_api_errors_total
                .get_or_create(&label_5xx)
                .get(),
            2
        );
    }

    #[test]
    fn test_provider_account_type_metrics_by_label() {
        let metrics = Metrics::new();

        let loan = ProviderAccountTypeLabel {
            provider: "yapily".to_string(),
            account_type: "LOAN".to_string(),
        };
        let savings = ProviderAccountTypeLabel {
            provider: "yapily".to_string(),
            account_type: "SAVINGS".to_string(),
        };

        metrics
            .provider_accounts_filtered_total
            .get_or_create(&loan)
            .inc();
        metrics
            .provider_accounts_filtered_total
            .get_or_create(&loan)
            .inc();
        metrics
            .provider_unsupported_account_total
            .get_or_create(&savings)
            .inc();

        assert_eq!(
            metrics
                .provider_accounts_filtered_total
                .get_or_create(&loan)
                .get(),
            2
        );
        assert_eq!(
            metrics
                .provider_unsupported_account_total
                .get_or_create(&savings)
                .get(),
            1
        );
    }

    #[test]
    fn test_provider_api_errors_in_registry() {
        let metrics = Metrics::new();
        metrics
            .provider_api_errors_total
            .get_or_create(&ProviderErrorLabel {
                provider: "plaid".to_string(),
                operation: "list_accounts".to_string(),
                status_class: "5xx".to_string(),
            })
            .inc();

        let mut buf = String::new();
        prometheus_client::encoding::text::encode(&mut buf, metrics.registry())
            .expect("encode should succeed");

        assert!(buf.contains("provider_api_errors_total"));
    }

    #[test]
    fn test_plaid_sync_metrics_in_registry() {
        let metrics = Metrics::new();
        metrics.plaid_sync_pages_total.inc();
        metrics.plaid_sync_mutation_restarts_total.inc();
        metrics
            .plaid_sync_changes_total
            .get_or_create(&OutcomeLabel {
                outcome: "held".to_string(),
            })
            .inc();

        let mut buf = String::new();
        prometheus_client::encoding::text::encode(&mut buf, metrics.registry())
            .expect("encode should succeed");

        assert!(buf.contains("plaid_sync_pages_total 1"));
        assert!(buf.contains("plaid_sync_mutation_restarts_total 1"));
        assert!(buf.contains(r#"plaid_sync_changes_total{outcome="held"} 1"#));
    }
}
