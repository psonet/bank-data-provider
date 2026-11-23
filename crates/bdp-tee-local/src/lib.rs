//! Local enclave implementation for development (RFC-0004, RFC-0008).
//!
//! Generates the one-per-boot IDENTITY attestation document in the AWS
//! Nitro Enclave format (CBOR-encoded COSE_Sign1) without requiring actual
//! TEE hardware. The attestation is self-signed with a locally derived
//! P-384 key and carries a `Local` platform marker so verifiers can
//! distinguish it from production hardware attestations.
//!
//! The report is taken at construction with `user_data` set to the
//! IDENTITY binding `SHA-512(DST ‖ 0x01 ‖ enclave_pk ‖ rm_digest)` and is
//! returned unchanged for every sync (design §4.2).
//!
//! # Key derivation
//!
//! All keys are derived deterministically from a 32-byte *sealing key*
//! ([`SealingKey`], parsed from the `tee` section by `bdp-tee-boot`) via
//! HKDF-SHA256:
//!
//! - **Ed25519 signing key** — used for per-change signatures.
//!   Derived with info `b"bdp-enclave-ed25519-v1"`.
//! - **P-384 attestation key** — used to sign the COSE_Sign1
//!   attestation document (matching the Nitro hardware attestation
//!   key role).  Derived with info `b"bdp-enclave-p384-attestation-v1"`.
//!
//! # Nitro attestation document format
//!
//! The attestation document is a COSE_Sign1 (RFC 9052) structure:
//!
//! ```text
//! COSE_Sign1 = #6.18([
//!   protected:   bstr,    // CBOR {1: -35}  (ES384)
//!   unprotected: {},
//!   payload:     bstr,    // CBOR attestation document map
//!   signature:   bstr,    // ECDSA-P384 signature (96 bytes)
//! ])
//! ```
//!
//! The payload is a CBOR map matching the Nitro attestation document
//! schema: `module_id`, `digest`, `timestamp`, `pcrs`, `certificate`,
//! `cabundle`, `public_key`, `user_data`, `nonce`.
//!
//! # Sealing-key policy (RFC-0008 Stage 1)
//!
//! The all-zero sealing key that ships in embedded defaults derives a
//! world-known identity. [`LocalEnclave::new`] refuses it;
//! [`LocalEnclave::new_insecure`] accepts it for development and tests;
//! `bdp-tee-boot` applies the operator's `allow_insecure_sealing_key`
//! choice.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use ciborium::Value;
use ed25519_dalek::{Signer, SigningKey};
use hkdf::Hkdf;
use p384::ecdsa::{Signature as P384Signature, SigningKey as P384SigningKey};
use sha2::{Digest, Sha256, Sha384};
use tracing::warn;

use bdp_sync_prover::attestation::{AttestationReport, EnclaveType, PolicyFlags, TeePlatform};
use bdp_sync_prover::enclave::{EnclaveError, EnclaveOperations};
use bdp_sync_prover::identity::identity_report_data;
use bdp_sync_prover::manifest::RuntimeManifest;

// ── Constants ────────────────────────────────────────────────────────────

/// Stable enclave type identifier (the crate name; rename = new type).
pub const ENCLAVE_TYPE_ID: &str = "bdp-tee-local";

/// Enclave version reported in [`EnclaveType`] and folded into the
/// measurement, so the two can never drift apart (design OQ-A3).
pub const ENCLAVE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// HKDF info string for the Ed25519 signing key (REQ-SEC2).
const HKDF_INFO_ED25519: &[u8] = b"bdp-enclave-ed25519-v1";

/// HKDF info string for the P-384 attestation key (REQ-SEC2).
const HKDF_INFO_P384: &[u8] = b"bdp-enclave-p384-attestation-v1";

/// Byte length of the sealing key.
pub const SEALING_KEY_LEN: usize = 32;

// ── SealingKey ───────────────────────────────────────────────────────────

/// 32-byte root secret of the local enclave's key hierarchy.
///
/// Every enclave key (Ed25519 signing, P-384 attestation) is HKDF-derived
/// from it, so it is treated as secret material: `Debug` prints only a
/// redaction marker and the raw bytes are reachable solely through
/// [`SealingKey::as_bytes`] / [`SealingKey::into_bytes`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SealingKey([u8; SEALING_KEY_LEN]);

impl SealingKey {
    /// Wrap raw key bytes.
    pub fn new(bytes: [u8; SEALING_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Whether this is the all-zero placeholder key.
    pub fn is_zero(&self) -> bool {
        self.0.iter().all(|b| *b == 0)
    }

    /// Borrow the raw key bytes.
    pub fn as_bytes(&self) -> &[u8; SEALING_KEY_LEN] {
        &self.0
    }

    /// Consume the wrapper and return the raw key bytes.
    pub fn into_bytes(self) -> [u8; SEALING_KEY_LEN] {
        self.0
    }
}

impl From<[u8; SEALING_KEY_LEN]> for SealingKey {
    fn from(bytes: [u8; SEALING_KEY_LEN]) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for SealingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SealingKey([REDACTED])")
    }
}

// ── LocalEnclave ─────────────────────────────────────────────────────────

/// Development enclave that generates Nitro-format attestation locally.
///
/// All cryptographic operations are real (Ed25519 signing, ECDSA-P384
/// attestation signing, HKDF key derivation) — only the hardware root
/// of trust is absent.  The `TeePlatform::Local` marker in the
/// attestation report signals this to verifiers.
pub struct LocalEnclave {
    /// Ed25519 signing key for per-change signatures.
    signing_key: SigningKey,
    /// ECDSA P-384 key for signing the COSE_Sign1 attestation document.
    attestation_key: P384SigningKey,
    /// Binary measurement: SHA-256 of the "enclave image".
    measurement: [u8; 32],
    /// PCR0 value: SHA-384 of the enclave image (Nitro uses 48-byte PCRs).
    pcr0: [u8; 48],
    /// The runtime manifest this enclave booted with.
    manifest: RuntimeManifest,
    /// Digest of the runtime manifest bound into the identity report.
    rm_digest: [u8; 32],
    /// The one IDENTITY report of this boot.
    identity: AttestationReport,
}

impl LocalEnclave {
    /// Create a `LocalEnclave` from a sealing key, refusing the all-zero key.
    ///
    /// The sealing key simulates the TEE's per-measurement sealing key.
    /// All signing keys are derived from it deterministically via
    /// HKDF-SHA256, so the same sealing key always produces the same
    /// enclave identity. The all-zero key is refused with
    /// [`EnclaveError::InsecureSealingKey`]; see [`Self::new_insecure`].
    ///
    /// `manifest` is the runtime manifest of design §4.5; its digest is
    /// bound into the boot report and the manifest is disclosed with every
    /// commitment.
    pub fn new(sealing_key: SealingKey, manifest: RuntimeManifest) -> Result<Self, EnclaveError> {
        if sealing_key.is_zero() {
            return Err(EnclaveError::InsecureSealingKey);
        }
        Self::derive(sealing_key, manifest)
    }

    /// Create a `LocalEnclave` from a sealing key, accepting the all-zero key.
    ///
    /// Development and tests only: the resulting identity is derivable by
    /// anyone. Production binaries reach this only through
    /// `bdp-tee-boot` with `tee.allow_insecure_sealing_key = true`.
    pub fn new_insecure(
        sealing_key: SealingKey,
        manifest: RuntimeManifest,
    ) -> Result<Self, EnclaveError> {
        if sealing_key.is_zero() {
            warn!(
                enclave_type = ENCLAVE_TYPE_ID,
                "LocalEnclave built from the all-zero sealing key: enclave identity is world-known"
            );
        }
        Self::derive(sealing_key, manifest)
    }

    /// A self-signed attestation document carrying an arbitrary 64-byte
    /// binding — what the Local profile has instead of a hardware report.
    ///
    /// Used for the RA-TLS certificate binding (RFC-0009); the boot
    /// identity report is taken at construction.
    pub fn attestation_document(&self, report_data: &[u8; 64]) -> Result<Vec<u8>, EnclaveError> {
        self.build_cose_sign1(report_data)
    }

    /// Measurement the enclave reports: `SHA-256("{id}-v{version}")`.
    ///
    /// A verifier without the binary recomputes this from the enclave type
    /// carried in the report (`bdp-sync-validator` does exactly that).
    pub fn expected_measurement() -> [u8; 32] {
        Sha256::digest(Self::image_identifier().as_bytes()).into()
    }

    fn image_identifier() -> String {
        format!("{ENCLAVE_TYPE_ID}-v{ENCLAVE_VERSION}")
    }

    fn derive(sealing_key: SealingKey, manifest: RuntimeManifest) -> Result<Self, EnclaveError> {
        let rm_digest = manifest.digest();
        let hk = Hkdf::<Sha256>::new(None, sealing_key.as_bytes());

        // Derive Ed25519 signing key (32-byte seed).
        let mut ed25519_seed = [0u8; 32];
        hk.expand(HKDF_INFO_ED25519, &mut ed25519_seed)
            .map_err(|e| EnclaveError::KeyDerivation(e.to_string()))?;
        let signing_key = SigningKey::from_bytes(&ed25519_seed);

        // Derive P-384 attestation key (48-byte scalar).
        let mut p384_seed = [0u8; 48];
        hk.expand(HKDF_INFO_P384, &mut p384_seed)
            .map_err(|e| EnclaveError::KeyDerivation(e.to_string()))?;
        let attestation_key = P384SigningKey::from_slice(&p384_seed)
            .map_err(|e| EnclaveError::KeyDerivation(format!("P-384 key: {e}")))?;

        // Measurement: SHA-256 of the versioned image identifier.
        let measurement = Self::expected_measurement();

        // PCR0: SHA-384 of the same identifier (Nitro PCRs are 48 bytes).
        let pcr0: [u8; 48] = Sha384::digest(Self::image_identifier().as_bytes()).into();

        let mut enclave = Self {
            signing_key,
            attestation_key,
            measurement,
            pcr0,
            manifest,
            rm_digest,
            // Placeholder until the boot report below is taken.
            identity: AttestationReport {
                platform: TeePlatform::Local,
                enclave_type: Self::enclave_type_static(),
                report: Vec::new(),
                measurement: measurement.to_vec(),
                platform_tcb: Vec::new(),
                policy_bits: PolicyFlags::LOCAL_DEVELOPMENT,
                report_data: [0u8; 64],
                cert_chain: Vec::new(),
            },
        };

        // The one report per boot (design §4.2): bind the derived public key
        // and the manifest digest.
        let public_key = enclave.signing_key.verifying_key().to_bytes();
        let report_data = identity_report_data(&public_key, &rm_digest);
        enclave.identity.report = enclave.build_cose_sign1(&report_data)?;
        enclave.identity.report_data = report_data;

        Ok(enclave)
    }

    fn enclave_type_static() -> EnclaveType {
        EnclaveType {
            id: ENCLAVE_TYPE_ID.to_string(),
            version: ENCLAVE_VERSION.to_string(),
        }
    }

    /// Build a CBOR-encoded Nitro attestation document (the COSE_Sign1
    /// payload).
    fn build_attestation_payload(&self, report_data: &[u8; 64]) -> Result<Vec<u8>, EnclaveError> {
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);

        // PCR map (indices 0..2 populated, rest zero-filled).
        let zero_pcr = vec![0u8; 48];
        let pcrs = Value::Map(vec![
            (Value::Integer(0.into()), Value::Bytes(self.pcr0.to_vec())),
            (Value::Integer(1.into()), Value::Bytes(zero_pcr.clone())),
            (Value::Integer(2.into()), Value::Bytes(zero_pcr)),
        ]);

        // Attestation public key — the P-384 verifying key (uncompressed).
        let attestation_pubkey = self.attestation_key.verifying_key().to_encoded_point(false);
        let attestation_pubkey_bytes = attestation_pubkey.as_bytes().to_vec();

        let doc = Value::Map(vec![
            (
                Value::Text("module_id".into()),
                Value::Text(ENCLAVE_TYPE_ID.into()),
            ),
            (Value::Text("digest".into()), Value::Text("SHA384".into())),
            (
                Value::Text("timestamp".into()),
                Value::Integer(timestamp_ms.into()),
            ),
            (Value::Text("pcrs".into()), pcrs),
            (
                Value::Text("certificate".into()),
                Value::Bytes(attestation_pubkey_bytes),
            ),
            (Value::Text("cabundle".into()), Value::Array(vec![])),
            (Value::Text("public_key".into()), Value::Null),
            (
                Value::Text("user_data".into()),
                Value::Bytes(report_data.to_vec()),
            ),
            (Value::Text("nonce".into()), Value::Null),
        ]);

        let mut payload = Vec::new();
        ciborium::into_writer(&doc, &mut payload)
            .map_err(|e| EnclaveError::Encoding(format!("attestation payload: {e}")))?;

        Ok(payload)
    }

    /// Build a complete COSE_Sign1 structure and sign it with the P-384
    /// attestation key.
    fn build_cose_sign1(&self, report_data: &[u8; 64]) -> Result<Vec<u8>, EnclaveError> {
        let payload = self.build_attestation_payload(report_data)?;

        // Protected header: {1: -35}  (algorithm = ES384)
        let protected_header = Value::Map(vec![(
            Value::Integer(1.into()),
            Value::Integer((-35i64).into()),
        )]);
        let mut protected_bytes = Vec::new();
        ciborium::into_writer(&protected_header, &mut protected_bytes)
            .map_err(|e| EnclaveError::Encoding(format!("protected header: {e}")))?;

        // Sig_structure: ["Signature1", protected, external_aad, payload]
        let sig_structure = Value::Array(vec![
            Value::Text("Signature1".into()),
            Value::Bytes(protected_bytes.clone()),
            Value::Bytes(vec![]), // external_aad (empty)
            Value::Bytes(payload.clone()),
        ]);
        let mut sig_input = Vec::new();
        ciborium::into_writer(&sig_structure, &mut sig_input)
            .map_err(|e| EnclaveError::Encoding(format!("sig_structure: {e}")))?;

        // Sign with P-384 (produces 96-byte raw signature: r || s).
        let signature: P384Signature = self.attestation_key.sign(&sig_input);
        let sig_bytes = signature.to_bytes().to_vec();

        // COSE_Sign1 = #6.18([protected, unprotected, payload, signature])
        let cose = Value::Tag(
            18,
            Box::new(Value::Array(vec![
                Value::Bytes(protected_bytes),
                Value::Map(vec![]), // unprotected header (empty)
                Value::Bytes(payload),
                Value::Bytes(sig_bytes),
            ])),
        );

        let mut cose_bytes = Vec::new();
        ciborium::into_writer(&cose, &mut cose_bytes)
            .map_err(|e| EnclaveError::Encoding(format!("COSE_Sign1: {e}")))?;

        Ok(cose_bytes)
    }
}

impl bdp_ra_tls::Attester for LocalEnclave {
    fn manifest(&self) -> &RuntimeManifest {
        &self.manifest
    }

    fn evidence(
        &self,
        report_data: &[u8; 64],
    ) -> Result<bdp_ra_tls::Evidence, bdp_ra_tls::RaTlsError> {
        let report = self
            .attestation_document(report_data)
            .map_err(|e| bdp_ra_tls::RaTlsError::Attester(e.to_string()))?;
        Ok(bdp_ra_tls::Evidence {
            platform: TeePlatform::Local,
            enclave_type: Self::enclave_type_static(),
            report,
            cert_chain: Vec::new(),
            manifest: self.manifest.clone(),
        })
    }
}

impl EnclaveOperations for LocalEnclave {
    fn enclave_type(&self) -> EnclaveType {
        Self::enclave_type_static()
    }

    fn identity_report(&self) -> &AttestationReport {
        &self.identity
    }

    fn runtime_manifest(&self) -> &RuntimeManifest {
        &self.manifest
    }

    fn rm_digest(&self) -> &[u8; 32] {
        &self.rm_digest
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, EnclaveError> {
        let signature = self.signing_key.sign(message);
        Ok(signature.to_bytes().to_vec())
    }

    fn public_key(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    fn derive_key(&self, label: &[u8]) -> Result<[u8; 32], EnclaveError> {
        bdp_sync_prover::enclave::derive_key_from_seed(&self.signing_key.to_bytes(), label)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::VerifyingKey;

    use bdp_sync_prover::manifest::BuildProfile;

    fn manifest() -> RuntimeManifest {
        RuntimeManifest {
            provider: "test".into(),
            build_profile: BuildProfile::Release,
            effective_base_url: "https://example.test".into(),
            provider_environment: "production".into(),
            bank_identifier_scheme: "bic".into(),
            credential_id: "cred".into(),
            sealing_key_is_zero: false,
            peer_measurements: Vec::new(),
            srs_digest: [0u8; 32],
            jurisdiction: String::new(),
            upstream_pins: Vec::new(),
            exchange_rate_endpoint: String::new(),
            exchange_rate_pins: Vec::new(),
            reference_sources: Vec::new(),
            max_deviation_bps: 500,
            reference_mode: bdp_sync_prover::manifest::ReferenceMode::Warn,
            lookback_days: 10,
            fingerprint_genesis_secs: 1_767_225_600,
            fingerprint_day_secs: 86_400,
        }
    }

    fn other_manifest() -> RuntimeManifest {
        RuntimeManifest {
            provider_environment: "sandbox".into(),
            ..manifest()
        }
    }

    fn key(byte: u8) -> SealingKey {
        SealingKey::new([byte; 32])
    }

    #[test]
    fn deterministic_key_derivation() {
        let e1 = LocalEnclave::new(key(42), manifest()).unwrap();
        let e2 = LocalEnclave::new(key(42), manifest()).unwrap();

        assert_eq!(e1.public_key(), e2.public_key());
        assert_eq!(e1.measurement, e2.measurement);
        assert_eq!(e1.identity_report().measurement, e1.measurement.to_vec());
    }

    #[test]
    fn different_sealing_keys_produce_different_identities() {
        let e1 = LocalEnclave::new(key(1), manifest()).unwrap();
        let e2 = LocalEnclave::new(key(2), manifest()).unwrap();

        assert_ne!(e1.public_key(), e2.public_key());
    }

    #[test]
    fn test_new_refuses_all_zero_sealing_key() {
        let err = LocalEnclave::new(key(0), manifest())
            .err()
            .expect("zero key must be refused");
        assert!(matches!(err, EnclaveError::InsecureSealingKey));
    }

    #[test]
    fn test_new_insecure_accepts_all_zero_sealing_key() {
        let enclave = LocalEnclave::new_insecure(key(0), manifest()).expect("explicitly insecure");
        // Same identity `new` would have derived, had it not refused.
        let reference = LocalEnclave::derive(key(0), manifest()).expect("derive");
        assert_eq!(enclave.public_key(), reference.public_key());
    }

    /// One report per boot: it binds `enclave_pk ‖ rm_digest` and is the
    /// same object on every call.
    #[test]
    fn test_identity_report_binds_public_key_and_manifest_digest() {
        let enclave = LocalEnclave::new(key(9), manifest()).unwrap();
        let report = enclave.identity_report();
        assert_eq!(report.platform, TeePlatform::Local);
        assert_eq!(
            report.report_data,
            identity_report_data(&enclave.public_key(), &manifest().digest())
        );
        assert_eq!(*enclave.rm_digest(), manifest().digest());
        assert_eq!(*enclave.runtime_manifest(), manifest());
        assert!(report.platform_tcb.is_empty());
        assert!(report.cert_chain.is_empty());
        assert_eq!(report.policy_bits, PolicyFlags::LOCAL_DEVELOPMENT);
        assert!(std::ptr::eq(report, enclave.identity_report()));

        // A different manifest changes the binding, not the key.
        let other = LocalEnclave::new(key(9), other_manifest()).unwrap();
        assert_eq!(other.public_key(), enclave.public_key());
        assert_ne!(
            other.identity_report().report_data,
            enclave.identity_report().report_data
        );
    }

    #[test]
    fn test_measurement_tracks_crate_version() {
        let enclave = LocalEnclave::new(key(7), manifest()).unwrap();
        let expected: [u8; 32] =
            Sha256::digest(format!("bdp-tee-local-v{}", env!("CARGO_PKG_VERSION"))).into();
        assert_eq!(enclave.measurement, expected);
        assert_eq!(LocalEnclave::expected_measurement(), expected);
    }

    #[test]
    fn sign_and_verify() {
        let enclave = LocalEnclave::new(key(99), manifest()).unwrap();
        let message = b"hello world";
        let sig_bytes = enclave.sign(message).unwrap();

        // Verify with ed25519-dalek
        let verifying_key = VerifyingKey::from_bytes(&enclave.public_key()).unwrap();
        let signature = ed25519_dalek::Signature::from_slice(&sig_bytes).unwrap();
        assert!(verifying_key.verify_strict(message, &signature).is_ok());
    }

    #[test]
    fn enclave_type_identity() {
        let enclave = LocalEnclave::new(key(42), manifest()).unwrap();
        let et = enclave.enclave_type();
        assert_eq!(et.id, "bdp-tee-local");
        assert_eq!(et.version, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn attestation_report_structure() {
        let enclave = LocalEnclave::new(key(7), manifest()).unwrap();
        let report = enclave.identity_report();

        assert_eq!(report.platform, TeePlatform::Local);
        assert_eq!(report.enclave_type.id, "bdp-tee-local");
        assert_eq!(report.enclave_type.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(
            report.report_data,
            identity_report_data(&enclave.public_key(), &manifest().digest())
        );
        assert_eq!(report.measurement, enclave.measurement.to_vec());
        // Report should be valid CBOR (COSE_Sign1 tag 18)
        assert!(!report.report.is_empty());

        // Decode and verify the COSE structure
        let cose: Value = ciborium::from_reader(&report.report[..]).unwrap();
        match cose {
            Value::Tag(18, inner) => match *inner {
                Value::Array(ref items) => assert_eq!(items.len(), 4),
                _ => panic!("expected COSE_Sign1 array"),
            },
            _ => panic!("expected CBOR tag 18"),
        }
    }

    #[test]
    fn attestation_contains_user_data() {
        let enclave = LocalEnclave::new(key(5), manifest()).unwrap();
        let report = enclave.identity_report();
        let report_data = report.report_data;

        // Decode COSE_Sign1 → extract payload → decode attestation doc
        let cose: Value = ciborium::from_reader(&report.report[..]).unwrap();
        let payload_bytes = match cose {
            Value::Tag(18, inner) => match *inner {
                Value::Array(items) => match &items[2] {
                    Value::Bytes(b) => b.clone(),
                    _ => panic!("expected payload bytes"),
                },
                _ => panic!("expected array"),
            },
            _ => panic!("expected tag 18"),
        };

        let doc: Value = ciborium::from_reader(&payload_bytes[..]).unwrap();
        match doc {
            Value::Map(entries) => {
                let user_data = entries
                    .iter()
                    .find(|(k, _)| k == &Value::Text("user_data".into()))
                    .map(|(_, v)| v)
                    .expect("user_data missing");
                match user_data {
                    Value::Bytes(b) => assert_eq!(b.as_slice(), &report_data[..]),
                    _ => panic!("user_data should be bytes"),
                }
            }
            _ => panic!("expected map"),
        }
    }
}
