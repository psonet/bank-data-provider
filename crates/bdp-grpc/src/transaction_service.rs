//! Generic gRPC TransactionService implementation.
//!
//! Wraps a [`TransactionSyncOrchestrator`] to implement the generated
//! `net::pso::sra::provider::transaction::v1::TransactionService` gRPC trait,
//! serving `ListTransactions` as a server-side streaming RPC.
//!
//! Each streamed change includes sync commitment proofs (RFC-0003) and
//! an enclave signature (RFC-0004).  The stream ends with an attested
//! `SyncCommitment` carrying the TEE attestation report.
//!
//! `ListRawTransactions` (RFC-0021) is served beside it from a
//! [`RawTransactionOrchestrator`]: a date-range read that touches none of
//! the sync pipeline and signs nothing.

use std::sync::Arc;

use pilota::Bytes;

use crate::error;
use crate::google::protobuf::Timestamp;
use crate::net::pso::common::v1::{Currency as ProtoCurrency, Money as ProtoMoney};
use crate::net::pso::sra::provider::attestation::v1::{
    AttestationReport as ProtoAttestationReport,
    DeploymentRegistration as ProtoDeploymentRegistration,
    ReferenceSourceEntry as ProtoReferenceSourceEntry, RuntimeManifest as ProtoRuntimeManifest,
    TcbComponent as ProtoTcbComponent, TeePlatform as ProtoTeePlatform,
};
use crate::net::pso::sra::provider::transaction::v1::list_transactions_request::After;
use crate::net::pso::sra::provider::transaction::v1::{
    list_transactions_response_item, BatchSeal as ProtoBatchSeal,
    BatchSettlement as ProtoBatchSettlement, ChangeType as ProtoChangeType,
    CommitmentProof as ProtoCommitmentProof, ExchangeRate as ProtoExchangeRate,
    FingerprintSkipReason as ProtoFingerprintSkipReason, ListRawTransactionsRequest,
    ListTransactionsRequest, ListTransactionsResponseItem, RawTransaction as ProtoRawTransaction,
    ReferenceEvidence as ProtoReferenceEvidence, ReferenceSkipReason as ProtoReferenceSkipReason,
    SettlementAmountSkipReason as ProtoSettlementAmountSkipReason,
    SyncCommitment as ProtoSyncCommitment, Transaction as ProtoTransaction,
    TransactionChange as ProtoTransactionChange, TransactionDirection as ProtoDirection,
    TransactionStatus as ProtoTransactionStatus,
};
use bdp_core::integration::error::DomainError;
use bdp_core::integration::instance::Quarantine;
use bdp_core::integration::transaction::{
    Transaction as DomainTransaction, TransactionChange as DomainTransactionChange,
    TransactionStatus as DomainTransactionStatus,
};
use bdp_core::integration::types::{Currency as DomainCurrency, Money as DomainMoney};
use bdp_core::integration::worldwide_day;
use bdp_core::integration::{Direction, RawTransactionIntegration, TransactionSyncIntegration};
use bdp_core::RawTransactionOrchestrator;
use bdp_core::{consent::ConsentOperations, integration::transaction::After as DAfter};
use bdp_exchange_rate::ExchangeRateSource;
use bdp_sync_adapter::TransactionSyncOrchestrator;
use bdp_sync_commitment::commitment::TransactionSyncCommitment;
use bdp_sync_commitment::{
    BatchCommitment, CommitmentChange, CommitmentSupport, SyncCommitment, SyncCommitmentState,
};
use bdp_sync_exchange_rate::{NotConverted, ReferenceSkip, TransactionSyncExchangeRate};
use bdp_sync_fingerprint::{NotFingerprinted, TransactionSyncFingerprinter};
use bdp_sync_prover::{
    EnclaveOperations, ReferenceEvidence, TeePlatform, TransactionSyncProver,
    MANIFEST_SCHEMA_VERSION,
};
use chrono::{DateTime, Duration, MappedLocalTime, TimeZone, Utc};
use tracing::{info, warn};
use volo_grpc::codegen::{mpsc, ReceiverStream};
use volo_grpc::{BoxStream, Request, Response, Status};

/// gRPC implementation of the Transaction Service.
///
/// Delegates to a [`TransactionSyncOrchestrator`] which runs the full
/// pipeline (adapter → commitment → exchange-rate → fingerprint → prover)
/// and streams changes through a channel. The orchestrator's completion
/// handle yields the pipeline's `Summary` type directly — no separate
/// commitment reference or oneshot channel needed.
/// The composed sync pipeline this service serves from, outermost stage first:
/// prover over fingerprinter over exchange-rate over commitment (RFC-0017: a
/// record is claimed only once it is settled).
type SyncPipeline<B, SS, T, HS, X, E> = TransactionSyncProver<
    TransactionSyncFingerprinter<
        TransactionSyncExchangeRate<TransactionSyncCommitment<B, SS, T, HS>, X>,
    >,
    E,
>;

/// The orchestrator this API wraps. Written out twice below otherwise, and
/// long enough that the seven type parameters hide the shape.
type WrappedOrchestrator<C, B, SS, T, HS, X, E> =
    Arc<TransactionSyncOrchestrator<C, SyncPipeline<B, SS, T, HS, X, E>>>;

/// How far a request's `end_timestamp` may lie after this provider's clock
/// (RFC-0019 B5) when the deployment configures nothing else: one hour, for
/// a submitter that starts a day shortly before the last time zone ends it.
pub const DEFAULT_END_TIMESTAMP_TOLERANCE_SECS: u32 = 3_600;

pub struct TransactionGrpcApi<C, B, SS, T, HS, X, E, R>
where
    T: SyncCommitment + SyncCommitmentState,
    E: EnclaveOperations,
{
    orchestrator: WrappedOrchestrator<C, B, SS, T, HS, X, E>,
    /// RFC-0021: the date-range read served beside the sync.
    raw: Arc<RawTransactionOrchestrator<C, R>>,
    /// RFC-0012: set by the instance heartbeat; syncs and raw reads are
    /// refused while set.
    quarantine: Quarantine,
    /// RFC-0019 B5: how far `end_timestamp` may lie after this provider's
    /// clock.
    end_tolerance: Duration,
}

impl<C, B, SS, T, HS, X, E, R> TransactionGrpcApi<C, B, SS, T, HS, X, E, R>
where
    T: SyncCommitment + SyncCommitmentState,
    E: EnclaveOperations,
{
    pub fn new(
        orchestrator: WrappedOrchestrator<C, B, SS, T, HS, X, E>,
        raw: Arc<RawTransactionOrchestrator<C, R>>,
    ) -> Self {
        Self {
            orchestrator,
            raw,
            quarantine: Quarantine::new(),
            end_tolerance: Duration::seconds(i64::from(DEFAULT_END_TIMESTAMP_TOLERANCE_SECS)),
        }
    }

    /// Refuse syncs and raw reads while `quarantine` is set (RFC-0012
    /// stage 3, RFC-0021).
    pub fn with_quarantine(mut self, quarantine: Quarantine) -> Self {
        self.quarantine = quarantine;
        self
    }

    /// Refuse a request whose `end_timestamp` lies more than `secs` after
    /// this provider's clock (RFC-0019 B5; the default is
    /// [`DEFAULT_END_TIMESTAMP_TOLERANCE_SECS`]).
    pub fn with_end_timestamp_tolerance_secs(mut self, secs: u32) -> Self {
        self.end_tolerance = Duration::seconds(i64::from(secs));
        self
    }
}

/// Check a request's window against the day it names (RFC-0019 B1, B2, B5).
///
/// - **B1.** `worldwide_day` is a `YYYYMMDD` calendar date.
/// - **B2.** `end_timestamp` is `(D+1) 00:00` in some UTC offset between
///   −12:00 and +14:00, so it lies in `[D 10:00Z, (D+1) 12:00Z]`, and a first
///   sync's start is exactly 24 hours before it: the window is local day D.
/// - **B5.** `end_timestamp` is not more than `tolerance` after `now`: a day
///   that has not ended is refused. `now` is the host's clock, so this is a
///   sanity check only; nothing else rests on it.
///
/// The cursor's day (B3) is the adapter's to check: only it can read and
/// authenticate its cursor.
///
/// # Errors
///
/// `INVALID_ARGUMENT` (`InvalidRequestError`) for B1 and B2,
/// `FAILED_PRECONDITION` (`DayNotEndedError`, retryable) for B5.
#[expect(
    clippy::result_large_err,
    reason = "volo_grpc::Status is the transport's own error type; \
              boxing it here would only unbox at the `?`"
)]
fn check_day_window(
    day: u64,
    after: &DAfter,
    end_timestamp: DateTime<Utc>,
    now: DateTime<Utc>,
    tolerance: Duration,
) -> Result<(), Status> {
    if day == 0 {
        return Err(error::invalid_request("worldwide_day is required"));
    }
    let Some((first_end, last_end)) = worldwide_day::local_day_ends(day) else {
        return Err(error::invalid_request(format!(
            "worldwide_day {day} is not a YYYYMMDD calendar date"
        )));
    };
    if end_timestamp < first_end || end_timestamp > last_end {
        return Err(error::invalid_request(format!(
            "end_timestamp {} does not end local day {day} in any UTC offset from -12:00 to \
             +14:00: it must lie in [{}, {}]",
            end_timestamp.to_rfc3339(),
            first_end.to_rfc3339(),
            last_end.to_rfc3339(),
        )));
    }
    if let DAfter::StartDate(start) = after {
        if *start != end_timestamp - Duration::hours(24) {
            return Err(error::invalid_request(format!(
                "a first sync reads one day: start_timestamp must be end_timestamp - 24h ({}), \
                 not {}",
                (end_timestamp - Duration::hours(24)).to_rfc3339(),
                start.to_rfc3339(),
            )));
        }
    }
    if end_timestamp > now + tolerance {
        // B1 passed: a calendar date fits a `u32`.
        let worldwide_day = u32::try_from(day).unwrap_or(u32::MAX);
        return Err(error::domain_error_to_status(DomainError::DayNotEnded {
            worldwide_day,
            end_timestamp,
            provider_time: now,
            tolerance_secs: tolerance.num_seconds(),
        }));
    }
    Ok(())
}

/// Convert the reason a record carries no fingerprint onto the wire.
///
/// `None` means the record has one, which is what UNSPECIFIED says here.
fn skip_reason_to_proto(reason: Option<NotFingerprinted>) -> ProtoFingerprintSkipReason {
    match reason {
        None => ProtoFingerprintSkipReason::FINGERPRINT_SKIP_REASON_UNSPECIFIED,
        Some(NotFingerprinted::NoRecord) => {
            ProtoFingerprintSkipReason::FINGERPRINT_SKIP_REASON_NO_RECORD
        }
        Some(NotFingerprinted::NotConsumption) => {
            ProtoFingerprintSkipReason::FINGERPRINT_SKIP_REASON_NOT_CONSUMPTION
        }
        Some(NotFingerprinted::Cancelled) => {
            ProtoFingerprintSkipReason::FINGERPRINT_SKIP_REASON_CANCELLED
        }
        Some(NotFingerprinted::ZeroAmount) => {
            ProtoFingerprintSkipReason::FINGERPRINT_SKIP_REASON_ZERO_AMOUNT
        }
        Some(NotFingerprinted::NotSettled) => {
            ProtoFingerprintSkipReason::FINGERPRINT_SKIP_REASON_NOT_SETTLED
        }
        Some(NotFingerprinted::FutureDated) => {
            ProtoFingerprintSkipReason::FINGERPRINT_SKIP_REASON_FUTURE_DATED
        }
        Some(NotFingerprinted::SettledTooLongAgo) => {
            ProtoFingerprintSkipReason::FINGERPRINT_SKIP_REASON_SETTLED_TOO_LONG_AGO
        }
        Some(NotFingerprinted::UnsupportedCurrency) => {
            ProtoFingerprintSkipReason::FINGERPRINT_SKIP_REASON_UNSUPPORTED_CURRENCY
        }
        Some(NotFingerprinted::UnsupportedBankIdentifier) => {
            ProtoFingerprintSkipReason::FINGERPRINT_SKIP_REASON_UNSUPPORTED_BANK_IDENTIFIER
        }
        Some(NotFingerprinted::ClaimedElsewhere) => {
            ProtoFingerprintSkipReason::FINGERPRINT_SKIP_REASON_CLAIMED_ELSEWHERE
        }
        Some(NotFingerprinted::ServiceError) => {
            ProtoFingerprintSkipReason::FINGERPRINT_SKIP_REASON_SERVICE_ERROR
        }
        Some(NotFingerprinted::NotSettleable) => {
            ProtoFingerprintSkipReason::FINGERPRINT_SKIP_REASON_NOT_SETTLEABLE
        }
    }
}

/// The request's settlement currency (RFC-0017). Every request names one: a
/// record is fingerprinted and claimed only once it is settled in it, so
/// without one nothing could be claimed. Unset (`UNSPECIFIED`) is a request
/// error, like a value that is not an ISO 4217 code.
#[expect(
    clippy::result_large_err,
    reason = "volo_grpc::Status is the transport's own error type; \
              boxing it here would only unbox at the `?`"
)]
fn settlement_currency_of(code: i32) -> Result<DomainCurrency, Status> {
    if code == 0 {
        return Err(error::invalid_request("settlement_currency is required"));
    }
    u16::try_from(code)
        .ok()
        .and_then(|code| DomainCurrency::from_u16(code).ok())
        .ok_or_else(|| error::invalid_request("settlement_currency is not an ISO 4217 currency"))
}

/// The request's referrer (RFC-0023): 20 bytes, or empty for none.
#[expect(
    clippy::result_large_err,
    reason = "volo_grpc::Status is the transport's own error type; \
              boxing it here would only unbox at the `?`"
)]
fn referrer_of(bytes: &[u8]) -> Result<Option<[u8; 20]>, Status> {
    if bytes.is_empty() {
        return Ok(None);
    }
    <[u8; 20]>::try_from(bytes)
        .map(Some)
        .map_err(|_| error::invalid_request("referrer must be 20 bytes or empty"))
}

/// Convert the reason a record carries no settlement amount onto the wire.
///
/// `None` means the record has one, which is what UNSPECIFIED says here.
fn settlement_skip_reason_to_proto(
    reason: Option<NotConverted>,
) -> ProtoSettlementAmountSkipReason {
    use ProtoSettlementAmountSkipReason as P;
    match reason {
        None => P::SETTLEMENT_AMOUNT_SKIP_REASON_UNSPECIFIED,
        Some(NotConverted::NoRecord) => P::SETTLEMENT_AMOUNT_SKIP_REASON_NO_RECORD,
        Some(NotConverted::NotConsumption) => P::SETTLEMENT_AMOUNT_SKIP_REASON_NOT_CONSUMPTION,
        Some(NotConverted::NotSettled) => P::SETTLEMENT_AMOUNT_SKIP_REASON_NOT_SETTLED,
        Some(NotConverted::NoQuoteInstant) => P::SETTLEMENT_AMOUNT_SKIP_REASON_NO_QUOTE_INSTANT,
        Some(NotConverted::UnsupportedPair) => P::SETTLEMENT_AMOUNT_SKIP_REASON_UNSUPPORTED_PAIR,
        Some(NotConverted::RateUnavailable) => P::SETTLEMENT_AMOUNT_SKIP_REASON_RATE_UNAVAILABLE,
        Some(NotConverted::ServiceError) => P::SETTLEMENT_AMOUNT_SKIP_REASON_SERVICE_ERROR,
        Some(NotConverted::AmountOverflow) => P::SETTLEMENT_AMOUNT_SKIP_REASON_AMOUNT_OVERFLOW,
        Some(NotConverted::RateOutOfTolerance) => {
            P::SETTLEMENT_AMOUNT_SKIP_REASON_RATE_OUT_OF_TOLERANCE
        }
        Some(NotConverted::RateUnchecked) => P::SETTLEMENT_AMOUNT_SKIP_REASON_RATE_UNCHECKED,
    }
}

/// Convert the reason a rate carries no central-bank reference onto the
/// wire (RFC-0018). `None` means a reference was computed and
/// `reference_route` names it, which is what UNSPECIFIED says here.
fn reference_skip_reason_to_proto(reason: Option<ReferenceSkip>) -> ProtoReferenceSkipReason {
    use ProtoReferenceSkipReason as P;
    match reason {
        None => P::REFERENCE_SKIP_REASON_UNSPECIFIED,
        Some(ReferenceSkip::Disabled) => P::REFERENCE_SKIP_REASON_DISABLED,
        Some(ReferenceSkip::NoRoute) => P::REFERENCE_SKIP_REASON_NO_ROUTE,
        Some(ReferenceSkip::Unavailable | ReferenceSkip::Pending | ReferenceSkip::Inconsistent) => {
            P::REFERENCE_SKIP_REASON_UNAVAILABLE
        }
        Some(ReferenceSkip::SameCurrency) => P::REFERENCE_SKIP_REASON_SAME_CURRENCY,
        Some(ReferenceSkip::OutsideWindow) => P::REFERENCE_SKIP_REASON_OUTSIDE_WINDOW,
    }
}

/// Convert a domain Money to a proto Money.
fn money_to_proto(money: &DomainMoney) -> ProtoMoney {
    ProtoMoney {
        currency: ProtoCurrency::from(i32::from(money.currency as u16)),
        units: money.base,
        atto: money.atto,
        _unknown_fields: Default::default(),
    }
}

/// Convert a domain Transaction to a proto Transaction.
fn domain_tx_to_proto(tx: &DomainTransaction) -> ProtoTransaction {
    let status = match tx.status {
        DomainTransactionStatus::TransactionStatusPending => {
            ProtoTransactionStatus::TRANSACTION_STATUS_PENDING
        }
        DomainTransactionStatus::TransactionStatusPosted => {
            ProtoTransactionStatus::TRANSACTION_STATUS_POSTED
        }
        DomainTransactionStatus::TransactionStatusCancelled => {
            ProtoTransactionStatus::TRANSACTION_STATUS_CANCELLED
        }
        DomainTransactionStatus::TransactionStatusUnspecified => {
            ProtoTransactionStatus::TRANSACTION_STATUS_UNSPECIFIED
        }
    };

    let amount = Some(money_to_proto(&tx.amount));

    let initialization_timestamp = tx.initiation_date.map(|dt| Timestamp {
        seconds: dt.timestamp(),
        nanos: 0,
        _unknown_fields: Default::default(),
    });

    let settlement_timestamp = tx.settlement_date.map(|dt| Timestamp {
        seconds: dt.timestamp(),
        nanos: 0,
        _unknown_fields: Default::default(),
    });

    ProtoTransaction {
        id: tx.id.clone().into(),
        bank_identifier: tx.bank_identifier.clone().into(),
        name: tx.name.clone().into(),
        initialization_timestamp,
        settlement_timestamp,
        status,
        amount,
        is_consumption: tx.is_spending,
        _unknown_fields: Default::default(),
    }
}

/// Convert a raw record's direction onto the wire (RFC-0021).
fn direction_to_proto(direction: Direction) -> ProtoDirection {
    match direction {
        Direction::Unspecified => ProtoDirection::TRANSACTION_DIRECTION_UNSPECIFIED,
        Direction::Outflow => ProtoDirection::TRANSACTION_DIRECTION_OUTFLOW,
        Direction::Inflow => ProtoDirection::TRANSACTION_DIRECTION_INFLOW,
    }
}

/// A required request timestamp, to the second as the sync reads its own.
#[expect(
    clippy::result_large_err,
    reason = "volo_grpc::Status is the transport's own error type; \
              boxing it here would only unbox at the `?`"
)]
fn required_timestamp(field: &str, value: Option<Timestamp>) -> Result<DateTime<Utc>, Status> {
    let Some(ts) = value else {
        return Err(error::invalid_request(format!("{field} is required")));
    };
    // To the second, like every timestamp this service writes.
    match Utc.timestamp_opt(ts.seconds, 0) {
        MappedLocalTime::Single(ts) => Ok(ts),
        _ => Err(error::invalid_request(format!("{field} is invalid"))),
    }
}

/// Why a quarantined instance serves no transaction data (RFC-0012).
fn quarantined() -> Status {
    error::domain_error_to_status(DomainError::Quarantined {
        reason: "this instance's heartbeat found its instance id written by another \
                 instance or its record gone; an operator must restart it"
            .into(),
    })
}

/// Map a domain `TeePlatform` to its proto representation.
fn domain_platform_to_proto(platform: TeePlatform) -> ProtoTeePlatform {
    match platform {
        TeePlatform::AwsNitro => ProtoTeePlatform::TEE_PLATFORM_AWS_NITRO,
        TeePlatform::IntelTdx => ProtoTeePlatform::TEE_PLATFORM_INTEL_TDX,
        TeePlatform::IntelSgx => ProtoTeePlatform::TEE_PLATFORM_INTEL_SGX,
        TeePlatform::AmdSevSnp => ProtoTeePlatform::TEE_PLATFORM_AMD_SEV_SNP,
        TeePlatform::Local => ProtoTeePlatform::TEE_PLATFORM_LOCAL,
    }
}

impl<C, B, SS, T, HS, X, E, R> crate::net::pso::sra::provider::transaction::v1::TransactionService
    for TransactionGrpcApi<C, B, SS, T, HS, X, E, R>
where
    C: ConsentOperations + 'static,
    R: RawTransactionIntegration + 'static,
    B: TransactionSyncIntegration<Change = DomainTransactionChange> + 'static,
    SS: bdp_sync_commitment::SyncCommitmentStore<T::State> + 'static,
    HS: bdp_sync_commitment::SyncHeadStore + 'static,
    T: SyncCommitment + SyncCommitmentState + 'static,
    X: ExchangeRateSource + 'static,
    E: EnclaveOperations + 'static,
    DomainTransactionChange: CommitmentSupport<T::F>,
    TransactionSyncCommitment<B, SS, T, HS>: TransactionSyncIntegration<
        Change = CommitmentChange<DomainTransactionChange>,
        Summary = BatchCommitment<T::Commitment>,
    >,
{
    async fn list_transactions(
        &self,
        req: Request<ListTransactionsRequest>,
    ) -> Result<Response<BoxStream<'static, Result<ListTransactionsResponseItem, Status>>>, Status>
    {
        let req = req.into_inner();

        let consent_id: &str = req.consent_id.as_ref();
        let account_id: &str = req.account_id.as_ref();
        if self.quarantine.is_quarantined() {
            return Err(quarantined());
        }

        error::require_consent_id(consent_id)?;
        error::require_account_id(account_id)?;
        info!(consent_id, account_id, "gRPC ListTransactions");

        if req.end_timestamp.is_none() {
            return Err(error::invalid_request("end_timestamp is required"));
        }

        if req.after.is_none() {
            return Err(error::invalid_request("after is required"));
        }

        let after = match req.after {
            None => return Err(error::invalid_request("after is required")),
            Some(After::Cursor(cursor)) => DAfter::Cursor(cursor.to_string()),
            Some(After::StartTimestamp(ts)) => match Utc.timestamp_opt(ts.seconds, 0) {
                MappedLocalTime::Single(ts) => DAfter::StartDate(ts),
                _ => return Err(error::invalid_request("start_date is invalid")),
            },
        };

        let end_timestamp = match req.end_timestamp {
            None => return Err(error::invalid_request("end_timestamp is required")),
            Some(ts) => match Utc.timestamp_opt(ts.seconds, 0) {
                MappedLocalTime::Single(ts) => ts,
                _ => return Err(error::invalid_request("end_timestamp is invalid")),
            },
        };

        let settlement_currency = settlement_currency_of(req.settlement_currency.inner())?;
        let referrer = referrer_of(&req.referrer)?;

        // RFC-0019: the request names the day it settles under, and its
        // window must be that day; the adapter checks the cursor's day.
        check_day_window(
            req.worldwide_day,
            &after,
            end_timestamp,
            Utc::now(),
            self.end_tolerance,
        )?;

        let load = self
            .orchestrator
            .load_transactions(
                consent_id,
                account_id,
                after,
                end_timestamp,
                req.worldwide_day,
                settlement_currency,
                referrer,
            )
            .await
            .map_err(|e| {
                warn!(consent_id, account_id, error = %e, "ListTransactions failed");
                error::domain_error_to_status(e)
            })?;

        let mut change_rx = load.changes;
        let completion = load.completion;
        let (consent_id, account_id) = (consent_id.to_string(), account_id.to_string());

        let (stream_tx, stream_rx) =
            mpsc::channel::<Result<ListTransactionsResponseItem, Status>>(16);

        tokio::spawn(async move {
            // Stream signed proved changes to the client.
            while let Some(signed_change) = change_rx.recv().await {
                let fingerprinted = &signed_change.change;
                let converted = &fingerprinted.change;
                let proved = &converted.change;

                let (change_type, proto_tx) = match &proved.change {
                    DomainTransactionChange::Added(tx) => {
                        (ProtoChangeType::CHANGE_TYPE_ADDED, domain_tx_to_proto(tx))
                    }
                    DomainTransactionChange::Modified(tx) => (
                        ProtoChangeType::CHANGE_TYPE_MODIFIED,
                        domain_tx_to_proto(tx),
                    ),
                    DomainTransactionChange::Removed { id, .. } => {
                        let removed_tx = ProtoTransaction {
                            id: id.clone().into(),
                            ..Default::default()
                        };
                        (ProtoChangeType::CHANGE_TYPE_REMOVED, removed_tx)
                    }
                };

                let prev_proof = proved.prev_proof.as_ref().map(|p| ProtoCommitmentProof {
                    proof_data: p.proof_data.clone().into(),
                    _unknown_fields: Default::default(),
                });

                let curr_proof = Some(ProtoCommitmentProof {
                    proof_data: proved.curr_proof.proof_data.clone().into(),
                    _unknown_fields: Default::default(),
                });

                let item = ListTransactionsResponseItem {
                    result: Some(list_transactions_response_item::Result::Change(
                        ProtoTransactionChange {
                            change_type,
                            transaction: Some(proto_tx),
                            prev_proof,
                            curr_proof,
                            signature: signed_change.signature.into(),
                            // Present only for records this sync claimed — see
                            // `bdp_sync_fingerprint`. Absence is routine, and it
                            // travels with the reason for it.
                            fingerprint: fingerprinted
                                .claim
                                .as_ref()
                                .map(|c| Bytes::from(c.fingerprint.into_bytes().to_vec()))
                                .unwrap_or_default(),
                            fingerprint_skip_reason: skip_reason_to_proto(
                                fingerprinted.claim.as_ref().err().copied(),
                            ),
                            // The pool the record was claimed into, which
                            // names the seal that settles it; 0 beside no
                            // fingerprint.
                            claim_pool_epoch: fingerprinted
                                .claim
                                .as_ref()
                                .map(|c| c.fingerprint.pool_epoch())
                                .unwrap_or_default(),
                            prev_value: proved.prev_value.clone().unwrap_or_default().into(),
                            // RFC-0017: the amount in the request's settlement
                            // currency and the rate it got there by, or why
                            // the record has neither. Derived values beside
                            // the change, like the fingerprint.
                            settlement_amount: converted
                                .settlement
                                .as_ref()
                                .ok()
                                .map(|s| money_to_proto(&s.amount)),
                            // The quoted rate travels whenever one was
                            // obtained — also for a rate refused under
                            // RFC-0018's `refuse` mode — with the reference
                            // route it was judged by, or why it had none.
                            exchange_rate: converted.quoted.as_ref().map(|q| ProtoExchangeRate {
                                source: ProtoCurrency::from(i32::from(q.source as u16)),
                                rate: Some(ProtoMoney {
                                    currency: ProtoCurrency::from(i32::from(q.rate.quote as u16)),
                                    units: q.rate.units,
                                    atto: q.rate.atto,
                                    _unknown_fields: Default::default(),
                                }),
                                quoted_at: Some(Timestamp {
                                    seconds: q.rate.quoted_at.timestamp(),
                                    nanos: 0,
                                    _unknown_fields: Default::default(),
                                }),
                                reference_route: q
                                    .reference
                                    .as_ref()
                                    .ok()
                                    .map(|route| route.0.clone())
                                    .unwrap_or_default(),
                                reference_skip_reason: reference_skip_reason_to_proto(
                                    q.reference.as_ref().err().copied(),
                                ),
                                _unknown_fields: Default::default(),
                            }),
                            settlement_amount_skip_reason: settlement_skip_reason_to_proto(
                                converted.settlement.as_ref().err().copied(),
                            ),
                            _unknown_fields: Default::default(),
                        },
                    )),
                    _unknown_fields: Default::default(),
                };
                if stream_tx.send(Ok(item)).await.is_err() {
                    return;
                }
            }

            // Await the pipeline summary directly from the completion handle.
            match completion.await {
                Ok(Ok(summary)) => {
                    let attestation = &summary.attestation;
                    // The wire carries the native document and its certificate
                    // chain only; verifiers re-derive measurement, policy bits,
                    // TCB and REPORT_DATA from the document (RFC-0008).
                    let proto_attestation = Some(ProtoAttestationReport {
                        platform: domain_platform_to_proto(attestation.platform),
                        report: attestation.report.clone().into(),
                        enclave_type_id: attestation.enclave_type.id.clone().into(),
                        enclave_type_version: attestation.enclave_type.version.clone().into(),
                        cert_chain: attestation
                            .cert_chain
                            .iter()
                            .map(|c| Bytes::from(c.clone()))
                            .collect(),
                        _unknown_fields: Default::default(),
                    });

                    let sync_timestamp = Some(Timestamp {
                        seconds: summary.sync_timestamp.timestamp(),
                        nanos: 0,
                        _unknown_fields: Default::default(),
                    });

                    let proto_commitment = ProtoSyncCommitment {
                        next_cursor: summary.batch.next_cursor.into(),
                        commitment_root: summary.batch.commitment_root.as_ref().to_vec().into(),
                        prev_commitment_root: summary
                            .batch
                            .prev_commitment_root
                            .as_ref()
                            .to_vec()
                            .into(),
                        transaction_count: summary.batch.transaction_count,
                        sequence: summary.batch.sequence,
                        attestation: proto_attestation,
                        enclave_public_key: summary.enclave_public_key.to_vec().into(),
                        sync_timestamp,
                        // RFC-0015: one seal per sealed claim pool, and one
                        // settlement over them; both empty where the
                        // deployment proposes no seals or none was sealed.
                        settlement: summary.settlement.as_ref().map(|settlement| {
                            ProtoBatchSettlement {
                                context: settlement.context.to_vec().into(),
                                settlement_id: settlement.settlement_id.to_vec().into(),
                                certified_total: Some(ProtoMoney {
                                    currency: ProtoCurrency::from(i32::from(settlement.currency)),
                                    units: settlement.units,
                                    atto: settlement.atto,
                                    _unknown_fields: Default::default(),
                                }),
                                worldwide_day: settlement.worldwide_day,
                                count: settlement.count,
                                f_fold: settlement.f_fold.to_vec().into(),
                                settle_sig: settlement.settle_sig.clone().into(),
                                referrer: settlement
                                    .referrer
                                    .map_or_else(Vec::new, Vec::from)
                                    .into(),
                                claim_sig: settlement.claim_sig.clone().into(),
                                _unknown_fields: Default::default(),
                            }
                        }),
                        seals: summary
                            .seals
                            .iter()
                            .map(|seal| ProtoBatchSeal {
                                seal_id: seal.seal_id.clone().into(),
                                // RFC-0019: the claim pool, and the epoch whose
                                // committee key certified it.
                                pool_epoch: seal.pool_epoch,
                                // RFC-0015: the committee key and tag the
                                // enclave verified the handle under, as the
                                // fingerprint service delivered them.
                                fs_group_key: seal.fs_group_key.clone().into(),
                                handle_dst: seal.handle_dst.clone().into(),
                                // What the pool claimed, as the committee
                                // certified it.
                                count: seal.count,
                                f_fold: seal.f_fold.to_vec().into(),
                                // The pool epoch's directory entry, as the
                                // enclave checked it; empty when the service
                                // delivered none.
                                epoch_entry_canonical: seal
                                    .epoch_entry
                                    .as_ref()
                                    .map(|e| e.canonical.clone())
                                    .unwrap_or_default()
                                    .into(),
                                epoch_entry_sig_prev: seal
                                    .epoch_entry
                                    .as_ref()
                                    .map(|e| e.sig_prev.clone())
                                    .unwrap_or_default()
                                    .into(),
                                _unknown_fields: Default::default(),
                            })
                            .collect(),
                        commitment_signature: summary.commitment_signature.into(),
                        runtime_manifest: Some(ProtoRuntimeManifest {
                            schema_version: u32::from(MANIFEST_SCHEMA_VERSION),
                            provider: summary.runtime_manifest.provider.into(),
                            build_profile: summary.runtime_manifest.build_profile.as_str().into(),
                            effective_base_url: summary.runtime_manifest.effective_base_url.into(),
                            provider_environment: summary
                                .runtime_manifest
                                .provider_environment
                                .into(),
                            bank_identifier_scheme: summary
                                .runtime_manifest
                                .bank_identifier_scheme
                                .into(),
                            credential_id: summary.runtime_manifest.credential_id.into(),
                            sealing_key_is_zero: summary.runtime_manifest.sealing_key_is_zero,
                            peer_measurements: summary
                                .runtime_manifest
                                .peer_measurements
                                .into_iter()
                                .map(Bytes::from)
                                .collect(),
                            srs_digest: summary.runtime_manifest.srs_digest.to_vec().into(),
                            jurisdiction: summary.runtime_manifest.jurisdiction.into(),
                            upstream_pins: summary
                                .runtime_manifest
                                .upstream_pins
                                .into_iter()
                                .map(|p| Bytes::from(p.to_vec()))
                                .collect(),
                            // RFC-0018 (schema 7): the rate service and the
                            // reference policy the enclave ran under.
                            exchange_rate_endpoint: summary
                                .runtime_manifest
                                .exchange_rate_endpoint
                                .into(),
                            exchange_rate_pins: summary
                                .runtime_manifest
                                .exchange_rate_pins
                                .into_iter()
                                .map(|p| Bytes::from(p.to_vec()))
                                .collect(),
                            reference_sources: summary
                                .runtime_manifest
                                .reference_sources
                                .into_iter()
                                .map(|(key, host)| ProtoReferenceSourceEntry {
                                    source_key: key.into(),
                                    host: host.into(),
                                    _unknown_fields: Default::default(),
                                })
                                .collect(),
                            max_deviation_bps: summary.runtime_manifest.max_deviation_bps,
                            reference_mode: u32::from(
                                summary.runtime_manifest.reference_mode.as_byte(),
                            ),
                            lookback_days: summary.runtime_manifest.lookback_days,
                            // RFC-0020 (schema 8): the fingerprint epoch
                            // calendar.
                            fingerprint_genesis_secs: summary
                                .runtime_manifest
                                .fingerprint_genesis_secs,
                            fingerprint_day_secs: summary.runtime_manifest.fingerprint_day_secs,
                            _unknown_fields: Default::default(),
                        }),
                        // RFC-0018: what the session's reference checks used,
                        // in canonical order; its digest is under the
                        // commitment signature.
                        reference_evidence: summary
                            .reference_evidence
                            .as_ref()
                            .map(proto_reference_evidence),
                        deployment_registration: summary.deployment_registration.map(|reg| {
                            // `enclave_public_key` and `rm_digest` of the payload are
                            // the commitment's own; the verifier rebuilds the payload
                            // from them. `attester_public_key` goes out as the 33-byte
                            // compressed secp256k1 point and `signature` as the 65-byte
                            // recoverable `r ‖ s ‖ v` (RFC-0008).
                            ProtoDeploymentRegistration {
                                measurements: reg
                                    .payload
                                    .measurements
                                    .into_iter()
                                    .map(Bytes::from)
                                    .collect(),
                                platform_tcb: reg
                                    .payload
                                    .platform_tcb
                                    .into_iter()
                                    .map(|c| ProtoTcbComponent {
                                        name: c.name.into(),
                                        version: c.version,
                                        _unknown_fields: Default::default(),
                                    })
                                    .collect(),
                                attester_public_key: reg
                                    .payload
                                    .attester_public_key
                                    .to_vec()
                                    .into(),
                                signature: reg.signature.into(),
                                enclave_attester_sig: reg
                                    .payload
                                    .enclave_attester_sig
                                    .map(|s| s.to_vec())
                                    .unwrap_or_default()
                                    .into(),
                                _unknown_fields: Default::default(),
                            }
                        }),
                        _unknown_fields: Default::default(),
                    };

                    let item = ListTransactionsResponseItem {
                        result: Some(list_transactions_response_item::Result::Commitment(
                            proto_commitment,
                        )),
                        _unknown_fields: Default::default(),
                    };
                    let _ = stream_tx.send(Ok(item)).await;
                }
                Ok(Err(e)) => {
                    warn!(%consent_id, %account_id, error = %e, "ListTransactions failed mid-stream");
                    let _ = stream_tx.send(Err(error::domain_error_to_status(e))).await;
                }
                Err(e) => {
                    warn!(%consent_id, %account_id, error = %e, "ListTransactions pipeline task panicked");
                    let _ = stream_tx
                        .send(Err(error::internal_error("Internal error")))
                        .await;
                }
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(stream_rx))))
    }

    async fn list_raw_transactions(
        &self,
        req: Request<ListRawTransactionsRequest>,
    ) -> Result<Response<BoxStream<'static, Result<ProtoRawTransaction, Status>>>, Status> {
        let req = req.into_inner();

        let consent_id: &str = req.consent_id.as_ref();
        let account_id: &str = req.account_id.as_ref();

        // The read touches no state the quarantine protects, but a
        // quarantined instance reports this service NOT_SERVING, and serving
        // one of its methods would contradict that (RFC-0021).
        if self.quarantine.is_quarantined() {
            return Err(quarantined());
        }

        error::require_consent_id(consent_id)?;
        error::require_account_id(account_id)?;
        info!(consent_id, account_id, "gRPC ListRawTransactions");

        let start_timestamp = required_timestamp("start_timestamp", req.start_timestamp)?;
        let end_timestamp = required_timestamp("end_timestamp", req.end_timestamp)?;
        if start_timestamp >= end_timestamp {
            return Err(error::invalid_request(
                "start_timestamp must be earlier than end_timestamp",
            ));
        }

        let read = self
            .raw
            .load_raw_transactions(consent_id, account_id, start_timestamp, end_timestamp)
            .await
            .map_err(|e| {
                warn!(consent_id, account_id, error = %e, "ListRawTransactions failed");
                error::domain_error_to_status(e)
            })?;

        let mut records = read.records;
        let completion = read.completion;
        let (consent_id, account_id) = (consent_id.to_string(), account_id.to_string());

        let (stream_tx, stream_rx) = mpsc::channel::<Result<ProtoRawTransaction, Status>>(16);

        tokio::spawn(async move {
            while let Some(record) = records.recv().await {
                let item = ProtoRawTransaction {
                    transaction: Some(domain_tx_to_proto(&record.transaction)),
                    direction: direction_to_proto(record.direction),
                    _unknown_fields: Default::default(),
                };
                if stream_tx.send(Ok(item)).await.is_err() {
                    return;
                }
            }

            // No terminal message: a stream that ends without an error is
            // complete.
            match completion.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    warn!(%consent_id, %account_id, error = %e, "ListRawTransactions failed mid-stream");
                    let _ = stream_tx.send(Err(error::domain_error_to_status(e))).await;
                }
                Err(e) => {
                    warn!(%consent_id, %account_id, error = %e, "ListRawTransactions task panicked");
                    let _ = stream_tx
                        .send(Err(error::internal_error("Internal error")))
                        .await;
                }
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(stream_rx))))
    }
}

/// The wire form of a sync's reference evidence (RFC-0018), both lists in
/// the canonical order the evidence type keeps them in, so the indices a
/// change's `reference_route` carries resolve on the reader's side.
fn proto_reference_evidence(evidence: &ReferenceEvidence) -> ProtoReferenceEvidence {
    use crate::net::pso::sra::provider::transaction::v1::reference_evidence::{
        Row as ProtoRow, Source as ProtoSource,
    };
    ProtoReferenceEvidence {
        sources: evidence
            .sources()
            .iter()
            .map(|s| ProtoSource {
                source_key: s.source_key.clone().into(),
                host: s.host.clone().into(),
                observed_at: Some(Timestamp {
                    seconds: s.observed_at_secs,
                    nanos: 0,
                    _unknown_fields: Default::default(),
                }),
                leaf_sha256: s.leaf_sha256.to_vec().into(),
            })
            .collect(),
        rows: evidence
            .rows()
            .iter()
            .map(|r| ProtoRow {
                source_key: r.source_key.clone().into(),
                base: ProtoCurrency::from(i32::from(r.base)),
                quote: ProtoCurrency::from(i32::from(r.quote)),
                value_date: r.value_date.format("%Y-%m-%d").to_string().into(),
                rate: r.rate_string().into(),
            })
            .collect(),
        _unknown_fields: Default::default(),
    }
}

#[cfg(test)]
#[expect(
    clippy::result_large_err,
    reason = "the checks under test return volo_grpc::Status, the transport's own error type"
)]
mod tests {
    use super::*;
    use crate::error::ProtoTypeUrl;
    use crate::net::pso::sra::provider::common::v1::{DayNotEndedError, InvalidRequestError};
    use pilota::pb::Message;

    fn at(rfc3339: &str) -> DateTime<Utc> {
        rfc3339.parse().expect("a valid instant")
    }

    const DAY: u64 = 20_260_910;

    /// A cursor sync of `DAY` in UTC, checked at `now`.
    fn check_at(end: &str, now: &str) -> Result<(), Status> {
        check_day_window(
            DAY,
            &DAfter::Cursor("c".into()),
            at(end),
            at(now),
            Duration::hours(1),
        )
    }

    /// RFC-0021: a raw read's bounds are both required.
    #[test]
    fn a_raw_read_bound_is_required_and_read_to_the_second() {
        let status = required_timestamp("start_timestamp", None).expect_err("missing");
        assert_eq!(status.code(), volo_grpc::Code::InvalidArgument);
        assert!(status.message().contains("start_timestamp is required"));

        let parsed = required_timestamp(
            "end_timestamp",
            Some(Timestamp {
                seconds: at("2026-09-11T00:00:00Z").timestamp(),
                nanos: 999,
                _unknown_fields: Default::default(),
            }),
        )
        .expect("a valid instant");
        assert_eq!(parsed, at("2026-09-11T00:00:00Z"));

        let status = required_timestamp(
            "end_timestamp",
            Some(Timestamp {
                seconds: i64::MAX,
                nanos: 0,
                _unknown_fields: Default::default(),
            }),
        )
        .expect_err("out of range");
        assert_eq!(status.code(), volo_grpc::Code::InvalidArgument);
    }

    #[test]
    fn a_raw_direction_keeps_its_meaning_on_the_wire() {
        assert_eq!(
            direction_to_proto(Direction::Unspecified),
            ProtoDirection::TRANSACTION_DIRECTION_UNSPECIFIED
        );
        assert_eq!(
            direction_to_proto(Direction::Outflow),
            ProtoDirection::TRANSACTION_DIRECTION_OUTFLOW
        );
        assert_eq!(
            direction_to_proto(Direction::Inflow),
            ProtoDirection::TRANSACTION_DIRECTION_INFLOW
        );
    }

    /// RFC-0012, RFC-0021: a quarantined instance refuses with UNAVAILABLE.
    #[test]
    fn a_quarantined_instance_is_unavailable() {
        assert_eq!(quarantined().code(), volo_grpc::Code::Unavailable);
    }

    #[test]
    fn a_window_that_is_local_day_d_in_any_offset_passes() {
        // UTC+14 finishes the day first, UTC−12 last, UTC in between.
        for end in [
            "2026-09-10T10:00:00Z",
            "2026-09-11T00:00:00Z",
            "2026-09-11T05:45:00Z",
            "2026-09-11T12:00:00Z",
        ] {
            assert!(check_at(end, "2026-09-12T00:00:00Z").is_ok(), "{end}");
        }
    }

    #[test]
    fn a_window_that_is_not_day_d_is_an_invalid_argument() {
        for end in ["2026-09-10T09:59:59Z", "2026-09-11T12:00:01Z"] {
            let status = check_at(end, "2026-09-12T00:00:00Z").expect_err(end);
            assert_eq!(status.code(), volo_grpc::Code::InvalidArgument, "{end}");
        }
        for day in [0, 20_331, 20_260_931] {
            let status = check_day_window(
                day,
                &DAfter::Cursor("c".into()),
                at("2026-09-11T00:00:00Z"),
                at("2026-09-12T00:00:00Z"),
                Duration::hours(1),
            )
            .expect_err("not a day");
            assert_eq!(status.code(), volo_grpc::Code::InvalidArgument, "{day}");
        }
    }

    #[test]
    fn a_first_sync_reads_exactly_one_day() {
        let end = at("2026-09-11T00:00:00Z");
        let now = at("2026-09-12T00:00:00Z");
        let first = |start: &str| {
            check_day_window(
                DAY,
                &DAfter::StartDate(at(start)),
                end,
                now,
                Duration::hours(1),
            )
        };
        assert!(first("2026-09-10T00:00:00Z").is_ok());
        for start in ["2026-08-11T00:00:00Z", "2026-09-10T00:00:01Z"] {
            let status = first(start).expect_err(start);
            assert_eq!(status.code(), volo_grpc::Code::InvalidArgument, "{start}");
        }
    }

    #[test]
    fn a_day_that_has_not_ended_is_a_failed_precondition() {
        let end = "2026-09-11T00:00:00Z";
        // Within the tolerance of the provider's clock: a submitter starting
        // the day shortly before the last zone ends it.
        assert!(check_at(end, "2026-09-10T23:00:00Z").is_ok());
        let status = check_at(end, "2026-09-10T22:59:59Z").expect_err("not ended");
        assert_eq!(status.code(), volo_grpc::Code::FailedPrecondition);
        let any = error::status_detail(&status).expect("a typed detail");
        assert_eq!(any.type_url, DayNotEndedError::type_url());
        let detail = DayNotEndedError::decode(Bytes::from(any.value)).expect("detail decodes");
        assert_eq!(detail.worldwide_day, 20_260_910);
        assert_eq!(
            detail.end_timestamp.map(|t| t.seconds),
            Some(at(end).timestamp())
        );
        assert_eq!(
            detail.provider_time.map(|t| t.seconds),
            Some(at("2026-09-10T22:59:59Z").timestamp())
        );
    }

    /// B2 stays a generic request error: only B3 and B5 are typed.
    #[test]
    fn a_window_that_is_not_day_d_carries_an_invalid_request_detail() {
        let status = check_at("2026-09-11T12:00:01Z", "2026-09-12T00:00:00Z").expect_err("not D");
        let any = error::status_detail(&status).expect("a typed detail");
        assert_eq!(any.type_url, InvalidRequestError::type_url());
    }

    #[test]
    fn a_request_must_name_a_known_settlement_currency() {
        assert_eq!(
            settlement_currency_of(978).expect("EUR"),
            DomainCurrency::Euro
        );
        for (code, why) in [
            (0, "settlement_currency is required"),
            (999_999, "settlement_currency is not an ISO 4217 currency"),
            (-1, "settlement_currency is not an ISO 4217 currency"),
        ] {
            let status = settlement_currency_of(code).expect_err("rejected");
            assert_eq!(status.code(), volo_grpc::Code::InvalidArgument, "{code}");
            assert!(
                status.message().contains(why),
                "{code}: {}",
                status.message()
            );
        }
    }

    #[test]
    fn a_referrer_is_twenty_bytes_or_none() {
        assert_eq!(referrer_of(&[]).expect("none"), None);
        assert_eq!(
            referrer_of(&[0xAB; 20]).expect("an address"),
            Some([0xAB; 20])
        );
        for len in [1, 19, 21, 32] {
            let status = referrer_of(&vec![0xAB; len]).expect_err("rejected");
            assert_eq!(status.code(), volo_grpc::Code::InvalidArgument, "{len}");
            assert!(status
                .message()
                .contains("referrer must be 20 bytes or empty"));
        }
    }
}
