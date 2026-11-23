//! Client errors.
//!
//! Every variant here means the same thing to the sync pipeline: the records
//! of the failed request have no fingerprints. [`FingerprintError::is_retryable`] decides whether the sync
//! fails for a retry or serves the page without them; the other distinctions
//! exist for metrics and for telling an operator whether to look at the
//! service, the network, or this code.

use thiserror::Error;

/// A failed call to the fingerprint service.
///
/// Every variant is a failure of the call itself. What a record may *not* be
/// fingerprinted for is not represented here: [`Unsendable`](crate::Unsendable) covers
/// that, at construction, so it can never reach the wire.
#[derive(Debug, Error)]
pub enum FingerprintError {
    /// TLS settings were configured without turning TLS on. A startup fault.
    ///
    /// Refused rather than ignored: a config that names a CA or a server name
    /// reads as a secured connection, and silently making it a plaintext one is
    /// the kind of difference nobody notices until it matters.
    #[error(
        "fingerprint service has `tls` settings but `tls_enabled` is false; \
         set `tls_enabled = true`, or remove the `tls` section"
    )]
    TlsSettingsWithoutTls,

    /// The configured TLS settings could not be honoured. A startup fault.
    #[error("fingerprint service TLS configuration failed: {message}: {source}")]
    Tls {
        /// What was being attempted.
        message: String,
        /// The underlying I/O or certificate failure.
        #[source]
        source: std::io::Error,
    },

    /// The call did not complete within the configured deadline.
    #[error("fingerprint service call timed out after {timeout_secs}s")]
    Timeout {
        /// The deadline that elapsed.
        timeout_secs: u64,
    },

    /// The service returned a gRPC error status.
    #[error("fingerprint service returned {code}: {}", service_text(.message))]
    Status {
        /// The gRPC status code, as a stable label.
        code: &'static str,
        /// The status message.
        message: String,
    },

    /// The response omitted a record that was requested: an evaluation
    /// shorter than the page, or a claim answer without an item's result.
    #[error("fingerprint service response is missing request item {index} of {of}")]
    MissingResult {
        /// The record's position among the request's items; its id is the
        /// provider's transaction id, which stays out of logs.
        index: usize,
        /// How many items the request carried.
        of: usize,
    },

    /// The response holds more results than the request has items: an
    /// evaluation longer than the page, or a claim answer naming an item
    /// twice.
    #[error("fingerprint service response holds {got} results for {of} request items")]
    SurplusResult {
        /// How many results the response carried.
        got: usize,
        /// How many items the request carried.
        of: usize,
    },

    /// An evaluated point cannot be unblinded: it is not a compressed point
    /// of the prime-order subgroup, or it is the identity. The point's bytes
    /// are not repeated here.
    #[error("evaluation of request item {index} of {of} is not a point of the group")]
    MalformedEvaluation {
        /// The record's position among the request's items.
        index: usize,
        /// How many items the request carried.
        of: usize,
    },

    /// A seal proposal did not authenticate as an active enclave of the
    /// attester it declares (`EnclaveRejectedError`): its signature did not
    /// verify under `enclave_pk`, L2 holds no deployment for that key, the
    /// deployment is not active, or it is registered under another attester.
    ///
    /// `reason` is the service's own wording, which names which of those it
    /// was. It carries no request bytes — a key and an address are public and
    /// a signature travelled on the wire, but none belongs in a log line this
    /// deployment writes.
    #[error("fingerprint service rejected the enclave: {}", service_text(.reason))]
    EnclaveRejected {
        /// Why the service refused the identity, in its own terms.
        reason: String,
    },

    /// A seal proposal was refused on its merits (`DedupRejectedError`, or a
    /// response reporting the batch unsealed): the count or the fold does not
    /// match the claim pool the service finalized for the context, the same
    /// `seal_id` was already proposed with other contents or by another
    /// attester, or settlement has already chosen another attempt.
    #[error("fingerprint service refused the seal: {}", service_text(.reason))]
    SealRejected {
        /// Why the service refused the batch, in its own terms.
        reason: String,
    },
}

/// Longest service-supplied text an error repeats, in characters.
const MAX_SERVICE_TEXT: usize = 512;

/// `text` cut to [`MAX_SERVICE_TEXT`] and Debug-escaped, so what the service
/// says can neither flood a log line nor forge one with a line break.
fn service_text(text: &str) -> String {
    let cut: String = text.chars().take(MAX_SERVICE_TEXT).collect();
    format!("{cut:?}")
}

impl FingerprintError {
    /// The position among the request's items of the record this error is
    /// about, if it is about one.
    pub fn request_item(&self) -> Option<usize> {
        match self {
            Self::MissingResult { index, .. } | Self::MalformedEvaluation { index, .. } => {
                Some(*index)
            }
            _ => None,
        }
    }

    /// Whether the service answered, but not with one usable result per
    /// request item. Such an answer may be a service that broke mid-answer,
    /// so the caller asks again a bounded number of times before it fails
    /// the sync.
    pub fn is_incomplete_answer(&self) -> bool {
        matches!(
            self,
            Self::MissingResult { .. }
                | Self::SurplusResult { .. }
                | Self::MalformedEvaluation { .. }
        )
    }

    /// A short stable label, for metric dimensions.
    pub fn label(&self) -> &'static str {
        match self {
            Self::TlsSettingsWithoutTls => "tls_settings_without_tls",
            Self::Tls { .. } => "tls",
            Self::Timeout { .. } => "timeout",
            Self::Status { code, .. } => code,
            Self::MissingResult { .. } => "missing_result",
            Self::SurplusResult { .. } => "surplus_result",
            Self::MalformedEvaluation { .. } => "malformed_evaluation",
            Self::EnclaveRejected { .. } => "enclave_rejected",
            Self::SealRejected { .. } => "seal_rejected",
        }
    }

    /// Whether retrying the same request later could plausibly succeed.
    ///
    /// The default is **retryable**, and only failures retrying demonstrably
    /// cannot fix are excluded. That asymmetry is deliberate, because the two
    /// mistakes do not cost the same.
    ///
    /// A retryable verdict costs a failed request the caller repeats. A
    /// non-retryable one costs the page's records their fingerprints for good:
    /// the pipeline serves the page, a consumer skips the unfingerprinted
    /// records and advances its cursor past them, and a batch's claims are
    /// keyed to the cursor it started from — so nothing can claim those records
    /// again. Guessing "not retryable" about a service that was merely
    /// restarting therefore spends records permanently, while guessing
    /// "retryable" about a genuine bug costs a bounded number of retries and
    /// then surfaces the fault, which is what a bug should do.
    ///
    /// The transport folds a refused connection, a DNS failure and a dropped
    /// stream into [`Code::Unknown`](volo_grpc::Code::Unknown), so a status
    /// code cannot separate "the service is down" from "the service is broken".
    /// That is the case this default exists for.
    pub fn is_retryable(&self) -> bool {
        match self {
            // A result left out, repeated or unusable may be a service that
            // broke mid-answer; served, the page would lose every record of
            // the request.
            Self::Timeout { .. }
            | Self::MissingResult { .. }
            | Self::SurplusResult { .. }
            | Self::MalformedEvaluation { .. } => true,
            // The service considered the request and refused it on its merits.
            // An identical request gets an identical answer, so repeating it
            // only spends the caller's retry budget.
            //
            // `unimplemented` is not among them: it is a service of an older
            // release that does not serve the call, not a verdict on the
            // request. Served, a page would lose its records to a deployment
            // order; retried, the same request succeeds once the service is
            // upgraded.
            Self::Status { code, .. } => !matches!(
                *code,
                "invalid_argument"
                    | "not_found"
                    | "already_exists"
                    | "permission_denied"
                    | "failed_precondition"
                    | "out_of_range"
                    | "unauthenticated"
            ),
            // A TLS configuration the deployment got wrong will not fix
            // itself.
            //
            // A refused seal is the service's considered answer about a batch
            // it holds and this one does not: the same proposal proposed again
            // is refused again, and the disagreement is resolved by re-reading
            // the batch, not by waiting.
            Self::TlsSettingsWithoutTls
            | Self::Tls { .. }
            | Self::EnclaveRejected { .. }
            | Self::SealRejected { .. } => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_text_is_escaped_and_bounded() {
        let forged = FingerprintError::Status {
            code: "internal",
            message: "boom\nWARN forged entry".into(),
        };
        assert_eq!(
            forged.to_string(),
            r#"fingerprint service returned internal: "boom\nWARN forged entry""#
        );

        let flood = FingerprintError::SealRejected {
            reason: "x".repeat(600),
        };
        assert_eq!(
            flood.to_string(),
            format!(
                "fingerprint service refused the seal: \"{}\"",
                "x".repeat(512)
            )
        );
    }

    #[test]
    fn a_service_that_does_not_serve_the_call_is_retried() {
        // An older service answers `unimplemented` to an RPC it does not
        // have; that says nothing about the records, so they are not spent.
        let older = FingerprintError::Status {
            code: "unimplemented",
            message: "unknown method EvaluateBlinded".into(),
        };
        assert_eq!(older.label(), "unimplemented");
        assert!(older.is_retryable());
        assert!(!older.is_incomplete_answer(), "not asked again inline");

        for refused in ["invalid_argument", "permission_denied", "unauthenticated"] {
            let err = FingerprintError::Status {
                code: refused,
                message: String::new(),
            };
            assert!(!err.is_retryable(), "{refused}");
        }
    }

    #[test]
    fn a_record_is_named_by_its_place_in_the_request() {
        assert_eq!(
            FingerprintError::MissingResult { index: 3, of: 5 }.to_string(),
            "fingerprint service response is missing request item 3 of 5"
        );
        assert_eq!(
            FingerprintError::MalformedEvaluation { index: 3, of: 5 }.to_string(),
            "evaluation of request item 3 of 5 is not a point of the group"
        );
    }
}
