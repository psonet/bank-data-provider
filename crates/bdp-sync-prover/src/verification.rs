//! Attestation verification (RFC-0004).
//!
//! Provides the [`EnclaveVerifier`] trait for platform-specific
//! attestation validation and the [`EnclaveVerifierRegistry`] for
//! dispatching verification to the correct implementation based on the
//! `(platform, enclave_type_id)` pair.
//!
//! The registry enables a verifying server to accept attestations from
//! multiple enclave implementations simultaneously, each with its own
//! expected measurements and verification logic.

use std::collections::HashMap;

use crate::attestation::{AttestationReport, TeePlatform};

// ── EnclaveVerificationError ─────────────────────────────────────────────

/// Errors produced during attestation verification.
#[derive(Debug, thiserror::Error)]
pub enum EnclaveVerificationError {
    /// No verifier registered for the given `(platform, enclave_type_id)`.
    #[error("Unknown enclave type: platform={platform:?}, enclave_type_id={enclave_type_id}")]
    UnknownEnclaveType {
        platform: TeePlatform,
        enclave_type_id: String,
    },

    /// The measurement in the attestation report does not match any
    /// accepted measurement for the enclave type.
    #[error(
        "Measurement mismatch: actual={actual}, accepted={accepted:?}",
        actual = hex::encode(.actual),
        accepted = .accepted.iter().map(hex::encode).collect::<Vec<_>>(),
    )]
    MeasurementMismatch {
        accepted: Vec<Vec<u8>>,
        actual: Vec<u8>,
    },

    /// The report_data field does not pass integrity checks.
    #[error("Report data integrity check failed: {0}")]
    ReportDataMismatch(String),

    /// Platform-specific report validation failed.
    #[error("Report validation failed: {0}")]
    ReportValidation(String),
}

// ── AcceptedMeasurement ──────────────────────────────────────────────────

/// A known-good measurement for a specific enclave version.
#[derive(Debug, Clone)]
pub struct AcceptedMeasurement {
    /// Semantic version of the enclave (e.g. `"0.1.0"`).
    pub version: String,
    /// Expected launch measurement for this version.
    pub measurement: Vec<u8>,
}

// ── EnclaveVerificationPolicy ────────────────────────────────────────────

/// Verification policy for a single enclave type.
///
/// Collects the set of accepted measurements (one per version) for
/// an enclave identified by `(platform, enclave_type_id)`.
#[derive(Debug, Clone)]
pub struct EnclaveVerificationPolicy {
    /// Platform this policy applies to.
    pub platform: TeePlatform,
    /// Enclave type ID (e.g. `"bdp-sync-prover-local"`).
    pub enclave_type_id: String,
    /// Set of accepted measurements, keyed by version.
    ///
    /// Old versions can be removed to enforce upgrades.
    pub accepted_measurements: Vec<AcceptedMeasurement>,
}

impl EnclaveVerificationPolicy {
    /// Check whether the given measurement is in the accepted set.
    pub fn accepts_measurement(&self, measurement: &[u8]) -> bool {
        self.accepted_measurements
            .iter()
            .any(|am| am.measurement.as_slice() == measurement)
    }

    /// Return all accepted measurement hashes.
    pub fn accepted_measurement_values(&self) -> Vec<Vec<u8>> {
        self.accepted_measurements
            .iter()
            .map(|am| am.measurement.clone())
            .collect()
    }
}

// ── EnclaveVerifier trait ────────────────────────────────────────────────

/// Platform-specific attestation verification.
///
/// Implementations perform the actual cryptographic validation of an
/// attestation report: checking the signature chain, verifying the
/// measurement against expected values, validating `report_data`
/// integrity, etc.
///
/// Each implementation handles a specific `(platform, enclave_type_id)`
/// combination and is registered with the [`EnclaveVerifierRegistry`].
pub trait EnclaveVerifier: Send + Sync {
    /// Verify an attestation report.
    ///
    /// Returns `Ok(())` if the attestation is valid, or an error
    /// describing why verification failed.
    ///
    /// Implementations should at minimum:
    /// 1. Validate the platform-specific report format and signature.
    /// 2. Check the measurement against expected values.
    /// 3. Verify `report_data` integrity.
    fn verify(&self, report: &AttestationReport) -> Result<(), EnclaveVerificationError>;
}

// ── EnclaveVerifierRegistry ──────────────────────────────────────────────

/// Registry of attestation verifiers keyed by `(platform, enclave_type_id)`.
///
/// Dispatches attestation verification to the correct [`EnclaveVerifier`]
/// based on the identity declared in the [`AttestationReport`].  Supports
/// multiple concurrent enclave types, enabling a verifying server to
/// accept attestations from different enclave implementations.
///
/// # Example
///
/// ```
/// use bdp_sync_prover::verification::{
///     EnclaveVerifier, EnclaveVerifierRegistry, EnclaveVerificationError,
///     EnclaveVerificationPolicy, AcceptedMeasurement,
/// };
/// use bdp_sync_prover::attestation::{AttestationReport, TeePlatform};
///
/// // A minimal verifier that accepts everything.
/// struct AcceptAll;
/// impl EnclaveVerifier for AcceptAll {
///     fn verify(&self, _report: &AttestationReport) -> Result<(), EnclaveVerificationError> {
///         Ok(())
///     }
/// }
///
/// let mut registry = EnclaveVerifierRegistry::new();
/// registry.register(
///     TeePlatform::Local,
///     "bdp-sync-prover-local".into(),
///     Box::new(AcceptAll),
/// );
///
/// assert_eq!(registry.len(), 1);
/// ```
pub struct EnclaveVerifierRegistry {
    verifiers: HashMap<(TeePlatform, String), Box<dyn EnclaveVerifier>>,
}

impl EnclaveVerifierRegistry {
    /// Create an empty registry.
    pub fn new() -> Self {
        Self {
            verifiers: HashMap::new(),
        }
    }

    /// Register a verifier for the given `(platform, enclave_type_id)`.
    ///
    /// Replaces any previously registered verifier for the same key.
    pub fn register(
        &mut self,
        platform: TeePlatform,
        enclave_type_id: String,
        verifier: Box<dyn EnclaveVerifier>,
    ) {
        self.verifiers.insert((platform, enclave_type_id), verifier);
    }

    /// Look up and invoke the verifier for the attestation report's
    /// declared `(platform, enclave_type_id)`.
    ///
    /// Returns [`EnclaveVerificationError::UnknownEnclaveType`] if no
    /// verifier is registered for the combination.
    pub fn verify(&self, report: &AttestationReport) -> Result<(), EnclaveVerificationError> {
        let key = (report.platform, report.enclave_type.id.clone());
        let verifier =
            self.verifiers
                .get(&key)
                .ok_or(EnclaveVerificationError::UnknownEnclaveType {
                    platform: report.platform,
                    enclave_type_id: report.enclave_type.id.clone(),
                })?;
        verifier.verify(report)
    }

    /// Return the number of registered verifiers.
    pub fn len(&self) -> usize {
        self.verifiers.len()
    }

    /// Return `true` if no verifiers are registered.
    pub fn is_empty(&self) -> bool {
        self.verifiers.is_empty()
    }

    /// Return the registered `(platform, enclave_type_id)` keys.
    pub fn registered_types(&self) -> Vec<(TeePlatform, &str)> {
        self.verifiers
            .keys()
            .map(|(p, id)| (*p, id.as_str()))
            .collect()
    }
}

impl Default for EnclaveVerifierRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attestation::{EnclaveType, PolicyFlags};

    /// Stub verifier that always succeeds.
    struct AcceptAllVerifier;
    impl EnclaveVerifier for AcceptAllVerifier {
        fn verify(&self, _report: &AttestationReport) -> Result<(), EnclaveVerificationError> {
            Ok(())
        }
    }

    /// Stub verifier that always rejects.
    struct RejectAllVerifier;
    impl EnclaveVerifier for RejectAllVerifier {
        fn verify(&self, _report: &AttestationReport) -> Result<(), EnclaveVerificationError> {
            Err(EnclaveVerificationError::ReportValidation(
                "rejected".into(),
            ))
        }
    }

    /// Verifier that checks measurement against a policy.
    struct PolicyVerifier {
        policy: EnclaveVerificationPolicy,
    }
    impl EnclaveVerifier for PolicyVerifier {
        fn verify(&self, report: &AttestationReport) -> Result<(), EnclaveVerificationError> {
            if self.policy.accepts_measurement(&report.measurement) {
                Ok(())
            } else {
                Err(EnclaveVerificationError::MeasurementMismatch {
                    accepted: self.policy.accepted_measurement_values(),
                    actual: report.measurement.clone(),
                })
            }
        }
    }

    fn make_report(platform: TeePlatform, enclave_id: &str, version: &str) -> AttestationReport {
        AttestationReport {
            platform,
            enclave_type: EnclaveType {
                id: enclave_id.to_string(),
                version: version.to_string(),
            },
            report: vec![],
            measurement: vec![0xAA; 32],
            platform_tcb: vec![],
            policy_bits: PolicyFlags::LOCAL_DEVELOPMENT,
            report_data: [0u8; 64],
            cert_chain: vec![],
        }
    }

    #[test]
    fn registry_dispatches_to_correct_verifier() {
        let mut registry = EnclaveVerifierRegistry::new();
        registry.register(
            TeePlatform::Local,
            "local-accept".into(),
            Box::new(AcceptAllVerifier),
        );
        registry.register(
            TeePlatform::Local,
            "local-reject".into(),
            Box::new(RejectAllVerifier),
        );

        let accept_report = make_report(TeePlatform::Local, "local-accept", "0.1.0");
        let reject_report = make_report(TeePlatform::Local, "local-reject", "0.1.0");

        assert!(registry.verify(&accept_report).is_ok());
        assert!(registry.verify(&reject_report).is_err());
    }

    #[test]
    fn unknown_enclave_type_returns_error() {
        let registry = EnclaveVerifierRegistry::new();
        let report = make_report(TeePlatform::AwsNitro, "unknown-enclave", "1.0.0");

        match registry.verify(&report) {
            Err(EnclaveVerificationError::UnknownEnclaveType {
                platform,
                enclave_type_id,
            }) => {
                assert_eq!(platform, TeePlatform::AwsNitro);
                assert_eq!(enclave_type_id, "unknown-enclave");
            }
            other => panic!("expected UnknownEnclaveType, got {other:?}"),
        }
    }

    #[test]
    fn same_id_different_platforms_are_distinct() {
        let mut registry = EnclaveVerifierRegistry::new();
        registry.register(
            TeePlatform::Local,
            "my-enclave".into(),
            Box::new(AcceptAllVerifier),
        );
        registry.register(
            TeePlatform::AwsNitro,
            "my-enclave".into(),
            Box::new(RejectAllVerifier),
        );

        let local_report = make_report(TeePlatform::Local, "my-enclave", "0.1.0");
        let nitro_report = make_report(TeePlatform::AwsNitro, "my-enclave", "0.1.0");

        assert!(registry.verify(&local_report).is_ok());
        assert!(registry.verify(&nitro_report).is_err());
    }

    #[test]
    fn policy_verifier_accepts_known_measurement() {
        let policy = EnclaveVerificationPolicy {
            platform: TeePlatform::Local,
            enclave_type_id: "test".into(),
            accepted_measurements: vec![
                AcceptedMeasurement {
                    version: "0.1.0".into(),
                    measurement: vec![0xAA; 32],
                },
                AcceptedMeasurement {
                    version: "0.2.0".into(),
                    measurement: vec![0xBB; 32],
                },
            ],
        };

        let mut registry = EnclaveVerifierRegistry::new();
        registry.register(
            TeePlatform::Local,
            "test".into(),
            Box::new(PolicyVerifier { policy }),
        );

        // Matches first accepted measurement
        let report_v1 = make_report(TeePlatform::Local, "test", "0.1.0");
        assert!(registry.verify(&report_v1).is_ok());

        // Unknown measurement
        let mut report_bad = make_report(TeePlatform::Local, "test", "0.3.0");
        report_bad.measurement = vec![0xCC; 32];
        match registry.verify(&report_bad) {
            Err(EnclaveVerificationError::MeasurementMismatch { actual, .. }) => {
                assert_eq!(actual, vec![0xCC; 32]);
            }
            other => panic!("expected MeasurementMismatch, got {other:?}"),
        }
    }
}
