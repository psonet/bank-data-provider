//! Client errors.
//!
//! Every variant means the same thing to the pipeline: this record has no
//! rate. The distinctions decide two things — whether the whole request
//! should fail so a retry can recover the rate, and which reason the record
//! carries on the wire when it should not.

use std::sync::Arc;

use thiserror::Error;
use volo_grpc::Code;

/// A failed rate lookup.
///
/// `Clone`, because one answer serves every query that asked for the same
/// pair and instant, and a failed answer is handed to each of them.
#[derive(Debug, Clone, Error)]
pub enum ExchangeRateError {
    /// TLS settings were configured without turning TLS on. A startup fault,
    /// refused rather than ignored: a config that names a CA reads as a
    /// secured connection.
    #[error(
        "exchange-rate service has `tls` settings but `tls_enabled` is false; \
         set `tls_enabled = true`, or remove the `tls` section"
    )]
    TlsSettingsWithoutTls,

    /// The configured TLS settings could not be honoured. A startup fault.
    #[error("exchange-rate service TLS configuration failed: {message}: {source}")]
    Tls {
        /// What was being attempted.
        message: String,
        /// The underlying I/O or certificate failure.
        #[source]
        source: Arc<std::io::Error>,
    },

    /// The record's currency has no value in the contract's `Currency` enum,
    /// so the request cannot even be formed. A property of the record, never
    /// of the service.
    #[error("currency with ISO 4217 numeric code {code} is not representable on the wire")]
    UnrepresentableCurrency {
        /// The numeric code with no enum value.
        code: u16,
    },

    /// The call did not complete within the configured deadline.
    #[error("exchange-rate service call timed out after {timeout_secs}s")]
    Timeout {
        /// The deadline that elapsed.
        timeout_secs: u64,
    },

    /// The service does not know the currency at all
    /// (`UnknownCurrencyError`, `INVALID_ARGUMENT`).
    #[error("exchange-rate service does not know currency {code}")]
    UnknownCurrency {
        /// ISO 4217 numeric code the service refused.
        code: u16,
    },

    /// The service does not quote into the requested settlement currency
    /// (`UnsupportedSettlementCurrencyError`, `INVALID_ARGUMENT`).
    #[error("exchange-rate service does not quote into settlement currency {code}")]
    UnsupportedSettlementCurrency {
        /// ISO 4217 numeric code of the refused settlement currency.
        code: u16,
    },

    /// The service holds no rate for the pair at the instant: `NOT_FOUND`,
    /// with the contract's `ExchangeRateNotFoundError` detail or without it.
    /// The pair is the one this client asked for.
    #[error("exchange-rate service holds no {from}→{to} rate for the requested instant")]
    RateNotFound {
        /// ISO 4217 numeric code of the record's currency.
        from: u16,
        /// ISO 4217 numeric code of the settlement currency.
        to: u16,
    },

    /// The service rejected the request as malformed without saying which
    /// part: a bare `INVALID_ARGUMENT`. Repeating it cannot help; the
    /// pipeline treats it like a pair the service does not quote.
    #[error("exchange-rate service refused the request: {message}")]
    Refused {
        /// The status message.
        message: String,
    },

    /// A gRPC status this client reads by code alone, once the codes with a
    /// domain meaning are taken out: the service is unavailable, overloaded,
    /// slow, or broke. [`is_retryable`](Self::is_retryable) is the only
    /// question the pipeline asks of it; the code itself stays here, as the
    /// metric label and the word in the message.
    #[error("exchange-rate service returned {}: {message}", status_label(*code))]
    Status {
        /// The gRPC status code.
        code: Code,
        /// The status message.
        message: String,
    },

    /// A rate that is not usable for its query: in a currency other than
    /// the settlement currency asked for, zero, or with an `atto` outside its
    /// range. Permanent for the query: a historical instant answers the
    /// same on every call, so asking again gets the same rate.
    #[error("exchange-rate service answer is malformed: {what}")]
    MalformedResponse {
        /// What was wrong with it.
        what: String,
    },

    /// An answer that cannot be read as the answer to what was asked: a
    /// batch whose `ref`s do not match the queries, or an OK answer with no
    /// rate in it. Retryable: the mark of a service mid-deploy or broken,
    /// not of the query.
    #[error("exchange-rate service answer is incomplete: {what}")]
    IncompleteResponse {
        /// What was missing or did not match.
        what: String,
    },

    /// The service refused a batch as too large (`BatchTooLargeError`,
    /// `INVALID_ARGUMENT`). The bound is the contract's 256, the same for
    /// every implementation, and the client never sends more, so this is a
    /// service that violates the contract. Permanent for the call: the client
    /// neither repeats nor re-chunks the batch. The detail carries nothing:
    /// the bound is fixed and the client knows how many queries it sent.
    #[error(
        "exchange-rate service refused a batch the contract requires it to accept (at most 256 queries)"
    )]
    BatchTooLarge,

    /// The rate strayed from its central-bank reference by more than the
    /// deployment tolerates, under `exchange_rate.reference.mode = "refuse"`
    /// (RFC-0018). Permanent for this query: the reference is a function of
    /// published rows and the same rate would be refused again. The stage
    /// delivers the record without a settlement amount, with skip reason
    /// `RATE_OUT_OF_TOLERANCE`.
    #[error(
        "rate deviates {deviation_bps} bps from the central-bank reference; the deployment tolerates {max_bps}"
    )]
    RateOutOfTolerance {
        /// The deviation measured, in basis points.
        deviation_bps: u32,
        /// The configured tolerance, in basis points.
        max_bps: u32,
    },

    /// The rate could not be checked against a central-bank reference —
    /// no route, a bank whose fetch failed, an instant outside the window,
    /// the check disabled — and
    /// the deployment runs
    /// `exchange_rate.reference.mode = "refuse"`, which settles only
    /// checked rates (RFC-0018). Permanent for this query: the reference
    /// is a function of the rows the deployment holds for the quote day,
    /// and this delivery has no other. The stage delivers the record
    /// without a settlement amount, with skip reason `RATE_UNCHECKED`, and
    /// the reference skip reason on the rate says why the check did not
    /// run.
    #[error(
        "rate was not checked against the central-bank reference ({reason}); the deployment settles checked rates only"
    )]
    RateUnchecked {
        /// The reference skip reason's label (`no_route`, `unavailable`,
        /// `inconsistent`, `outside_window`, `disabled`).
        reason: &'static str,
    },

    /// The rate could not be checked yet: a bank that could supply its
    /// reference has not finished its first fetch, and the deployment runs
    /// `exchange_rate.reference.mode = "refuse"` (RFC-0018). Retryable,
    /// unlike [`RateUnchecked`](Self::RateUnchecked): the next refresh can
    /// bring the rows, while an unchecked delivery leaves the record
    /// unclaimed for good.
    #[error(
        "the central-bank reference for the rate is not available yet; the deployment settles checked rates only"
    )]
    ReferenceUnavailable,

    /// A batch item came back with an `ItemStatus` this client does not know
    /// (or `UNSPECIFIED`, which a conforming service never sends). The
    /// contract asks a consumer to treat it as "no rate for this query" and
    /// to keep the rest of the batch.
    #[error("exchange-rate service answered a batch item with unknown status {status}")]
    UnknownItemStatus {
        /// The wire value.
        status: i32,
    },
}

impl ExchangeRateError {
    /// A short stable label, for metric dimensions.
    pub fn label(&self) -> &'static str {
        match self {
            Self::TlsSettingsWithoutTls => "tls_settings_without_tls",
            Self::Tls { .. } => "tls",
            Self::UnrepresentableCurrency { .. } => "unrepresentable_currency",
            Self::Timeout { .. } => "timeout",
            Self::UnknownCurrency { .. } => "unknown_currency",
            Self::UnsupportedSettlementCurrency { .. } => "unsupported_settlement_currency",
            Self::RateNotFound { .. } => "rate_not_found",
            Self::Refused { .. } => "refused",
            Self::Status { code, .. } => status_label(*code),
            Self::MalformedResponse { .. } => "malformed_response",
            Self::IncompleteResponse { .. } => "incomplete_response",
            Self::BatchTooLarge => "batch_too_large",
            Self::RateOutOfTolerance { .. } => "rate_out_of_tolerance",
            Self::RateUnchecked { .. } => "rate_unchecked",
            Self::ReferenceUnavailable => "reference_unavailable",
            Self::UnknownItemStatus { .. } => "unknown_item_status",
        }
    }

    /// Whether retrying the same lookup later could plausibly succeed.
    ///
    /// The default is **retryable**, as for the fingerprint client and for the
    /// same reason: a retryable verdict costs a failed request the caller
    /// repeats, while a wrong non-retryable verdict serves a page whose
    /// records carry no settlement amount for good. Only failures retrying
    /// demonstrably cannot fix are excluded — the service's considered
    /// refusals (a typed detail, or a status code that means "your request"
    /// rather than "my condition"), a record whose currency cannot be put on
    /// the wire, a reference check that ran and said no, and a TLS
    /// configuration the deployment got wrong — and every per-query answer
    /// that is a function of the query (an unusable rate, an unknown item
    /// status), since retrying those would stall the account for good.
    ///
    /// `INTERNAL`, `UNKNOWN` and an incomplete answer are retried although
    /// they may be bugs: the transport folds a refused connection into
    /// `UNKNOWN`, a service that broke mid-deploy answers `INTERNAL` or
    /// garbage, and a bug costs a bounded number of retries before it
    /// surfaces, where a permanent verdict leaves the page's records
    /// unsettled and unclaimed for good.
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Timeout { .. } | Self::IncompleteResponse { .. } | Self::ReferenceUnavailable => {
                true
            }
            Self::Status { code, .. } => !matches!(
                code,
                Code::InvalidArgument
                    | Code::NotFound
                    | Code::AlreadyExists
                    | Code::PermissionDenied
                    | Code::FailedPrecondition
                    | Code::OutOfRange
                    | Code::Unimplemented
                    | Code::Unauthenticated
            ),
            Self::TlsSettingsWithoutTls
            | Self::Tls { .. }
            | Self::UnrepresentableCurrency { .. }
            | Self::UnknownCurrency { .. }
            | Self::UnsupportedSettlementCurrency { .. }
            | Self::RateNotFound { .. }
            | Self::Refused { .. }
            | Self::MalformedResponse { .. }
            | Self::BatchTooLarge
            | Self::RateOutOfTolerance { .. }
            | Self::RateUnchecked { .. }
            | Self::UnknownItemStatus { .. } => false,
        }
    }
}

/// A stable lowercase label for a gRPC status code: the metric dimension and
/// the word in the error message.
pub(crate) fn status_label(code: Code) -> &'static str {
    match code {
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

    #[test]
    fn transport_trouble_is_retryable_and_refusals_are_not() {
        assert!(ExchangeRateError::Timeout { timeout_secs: 5 }.is_retryable());
        for code in [
            Code::Unavailable,
            Code::ResourceExhausted,
            Code::DeadlineExceeded,
            Code::Unknown,
            Code::Internal,
        ] {
            assert!(
                ExchangeRateError::Status {
                    code,
                    message: String::new()
                }
                .is_retryable(),
                "{code:?} should be retried"
            );
        }
        for code in [Code::InvalidArgument, Code::NotFound] {
            assert!(
                !ExchangeRateError::Status {
                    code,
                    message: String::new()
                }
                .is_retryable(),
                "{code:?} should not be retried"
            );
        }
        assert!(!ExchangeRateError::RateNotFound { from: 978, to: 840 }.is_retryable());
        assert!(!ExchangeRateError::MalformedResponse {
            what: "zero rate".into()
        }
        .is_retryable());
        assert!(ExchangeRateError::IncompleteResponse {
            what: "batch answered ref 1 twice".into()
        }
        .is_retryable());
        assert!(!ExchangeRateError::BatchTooLarge.is_retryable());
        assert!(!ExchangeRateError::UnknownItemStatus { status: 9 }.is_retryable());
        assert!(ExchangeRateError::ReferenceUnavailable.is_retryable());
        assert!(!ExchangeRateError::RateOutOfTolerance {
            deviation_bps: 800,
            max_bps: 500
        }
        .is_retryable());
        assert!(
            !ExchangeRateError::RateUnchecked { reason: "no_route" }.is_retryable(),
            "the reference is a function of the rows held for the day; a retry sees the same"
        );
    }
}
