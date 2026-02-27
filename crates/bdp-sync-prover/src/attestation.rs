//! TEE attestation types (RFC-0004).
//!
//! Domain-level attestation types used throughout the prover pipeline.
//! These are independent of any specific TEE platform — the platform-
//! specific encoding (e.g. Nitro COSE_Sign1) lives in the raw `report`
//! bytes.

use std::fmt::Debug;

use bdp_sync_commitment::BatchCommitment;
use chrono::{DateTime, Utc};

// ── TeePlatform ──────────────────────────────────────────────────────────

/// TEE platform that produced an attestation report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TeePlatform {
    AwsNitro = 1,
    IntelTdx = 2,
    IntelSgx = 3,
    AmdSevSnp = 4,
    /// Local/development mode — self-signed, no hardware root of trust.
    Local = 255,
}

// ── EnclaveType ──────────────────────────────────────────────────────────

/// Identifies the software implementation running inside a TEE.
///
/// While [`TeePlatform`] identifies the *hardware* (AWS Nitro, Intel TDX,
/// etc.), `EnclaveType` identifies the *software* — which binary, at
/// which version, produced this attestation.  A verifier uses the
/// `(platform, enclave_type)` pair to dispatch verification logic and
/// look up expected measurements.
///
/// # Convention
///
/// - `id` — the crate name, e.g. `"bdp-sync-prover-local"`.
///   Must be stable across releases (rename = new type).
/// - `version` — semantic version of the enclave crate, e.g. `"0.1.0"`.
///   The verifier can use this to select the expected measurement,
///   since the measurement changes with each release.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EnclaveType {
    /// Unique identifier for this enclave implementation.
    pub id: String,
    /// Semantic version of the enclave implementation.
    pub version: String,
}

impl std::fmt::Display for EnclaveType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}@{}", self.id, self.version)
    }
}

// ── AttestationReport ────────────────────────────────────────────────────

/// Hardware-backed attestation report (or local simulation thereof).
///
/// The `report` field contains the raw platform-specific attestation
/// document.  For AWS Nitro this is a CBOR-encoded COSE_Sign1 structure.
/// The remaining fields are convenience extractions.
#[derive(Debug, Clone)]
pub struct AttestationReport {
    /// Platform that produced this report.
    pub platform: TeePlatform,
    /// Software implementation that produced this report.
    pub enclave_type: EnclaveType,
    /// Raw platform-specific attestation document.
    pub report: Vec<u8>,
    /// Binary measurement hash (SHA-256 of the enclave image).
    pub measurement: [u8; 32],
    /// Enclave-chosen data bound into the attestation report.
    ///
    /// Layout (64 bytes):
    /// - `[0..32)`  SHA-256(commitment_root)
    /// - `[32..64)` Ed25519 verifying key
    pub report_data: [u8; 64],
}

// ── AttestedBatchCommitment ──────────────────────────────────────────────

/// Batch commitment enriched with TEE attestation (RFC-0004).
///
/// Wraps the commitment summary from the tree layer and adds the
/// attestation report, the enclave's Ed25519 public key, and the
/// sync timestamp.  This is the `Summary` type produced by the
/// prover pipeline stage.
#[derive(Debug, Clone)]
pub struct AttestedBatchCommitment<R: AsRef<[u8]> + Clone + Debug + Send + Sync> {
    /// Inner batch commitment (cursor, roots, transaction count).
    pub batch: BatchCommitment<R>,
    /// TEE attestation report binding the commitment root and public
    /// key to the measured binary.
    pub attestation: AttestationReport,
    /// Ed25519 public key of the enclave signing key.
    pub enclave_public_key: [u8; 32],
    /// Timestamp when the sync session completed.
    pub sync_timestamp: DateTime<Utc>,
}
