//! Why the reference check could not be set up.

use pso_cbr_providers::tls_evidence::TlsEvidenceError;
use thiserror::Error;

/// A startup fault of the reference check: the configuration names what
/// this build cannot provide, or the recording client cannot be built.
#[derive(Debug, Error)]
pub enum ReferenceError {
    /// The section's keys contradict each other: `mode = "refuse"` with
    /// `enabled = false` ([`ReferenceConfig::validate`](bdp_exchange_rate::ReferenceConfig::validate)).
    #[error("{0}")]
    Config(String),

    /// `exchange_rate.reference.sources` names a key no compiled-in source
    /// carries.
    #[error("exchange_rate.reference.sources names unknown source {0:?}")]
    UnknownSource(String),

    /// A configured source needs a credential the environment does not
    /// supply.
    #[error("reference source {source_key} needs credential {name} ({source_key}_{name} in the environment)")]
    MissingCredentials {
        /// The source key.
        source_key: String,
        /// The credential name the source declares.
        name: String,
    },

    /// The configuration resolves to no source at all.
    #[error("exchange_rate.reference is enabled but resolves to no source")]
    NoSources,

    /// The recording HTTP client could not be built.
    #[error("cannot build the recording client for the reference sources: {0}")]
    Tls(#[from] TlsEvidenceError),
}
