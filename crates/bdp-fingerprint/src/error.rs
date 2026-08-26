//! Client errors.
//!
//! Every variant here means the same thing to the sync pipeline: this page has no
//! fingerprints. The distinctions exist for metrics and for telling an operator
//! whether to look at the service, the network, or this code.

use thiserror::Error;

/// A failed fingerprint computation.
///
/// Every variant is a failure of the call itself. What a record may *not* be
/// sent for is not represented here: [`Unsendable`](crate::Unsendable) covers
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
    #[error("fingerprint service returned {code}: {message}")]
    Status {
        /// The gRPC status code, as a stable label.
        code: &'static str,
        /// The status message.
        message: String,
    },

    /// The response omitted a record that was requested.
    #[error("fingerprint service response is missing item {item_id:?}")]
    MissingResult {
        /// The record with no result.
        item_id: String,
    },

    /// A returned fingerprint was not a 32-byte field element.
    #[error("fingerprint for item {item_id:?} is {len} bytes, expected 32")]
    MalformedFingerprint {
        /// The record whose fingerprint was malformed.
        item_id: String,
        /// The length actually received.
        len: usize,
    },
}

impl FingerprintError {
    /// A short stable label, for metric dimensions.
    pub fn label(&self) -> &'static str {
        match self {
            Self::TlsSettingsWithoutTls => "tls_settings_without_tls",
            Self::Tls { .. } => "tls",
            Self::Timeout { .. } => "timeout",
            Self::Status { code, .. } => code,
            Self::MissingResult { .. } => "missing_result",
            Self::MalformedFingerprint { .. } => "malformed_fingerprint",
        }
    }

    /// Whether retrying the same page later could plausibly succeed.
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
            Self::Timeout { .. } => true,
            // The service considered the request and refused it on its merits.
            // An identical request gets an identical answer, so repeating it
            // only spends the caller's retry budget.
            Self::Status { code, .. } => !matches!(
                *code,
                "invalid_argument"
                    | "not_found"
                    | "already_exists"
                    | "permission_denied"
                    | "failed_precondition"
                    | "out_of_range"
                    | "unimplemented"
                    | "unauthenticated"
            ),
            // A malformed or incomplete response is a bug on one side or the
            // other and will not fix itself. Neither does a TLS configuration
            // the deployment got wrong.
            Self::TlsSettingsWithoutTls
            | Self::Tls { .. }
            | Self::MissingResult { .. }
            | Self::MalformedFingerprint { .. } => false,
        }
    }
}
