//! Attestation report verification (RFC-0004, RFC-0008).
//!
//! Verifies the enclave's boot IDENTITY report, which binds the enclave
//! public key and the runtime-manifest digest to the enclave measurement.
//!
//! Two levels of verification are provided:
//!
//! 1. **Identity binding** ([`verify_identity_binding`]) — checks that
//!    `report_data == SHA-512(DST ‖ 0x01 ‖ enclave_public_key ‖ rm_digest)`.
//!    Platform-independent; every profile carries this binding.
//!
//! 2. **Local TEE attestation** ([`verify_local_attestation`]) — full
//!    COSE_Sign1 (RFC 9052) verification for the development `Local`
//!    platform: decodes the CBOR envelope, extracts the P-384 signing
//!    key from the payload, verifies the ECDSA-P384 signature, checks
//!    the measurement, and verifies the identity binding.
//!
//! Because the report is taken once per boot, a consumer may cache a
//! successful verification per `(enclave_public_key, rm_digest)`.

use ciborium::Value;
use p384::ecdsa::signature::Verifier;
use p384::ecdsa::{Signature as P384Signature, VerifyingKey as P384VerifyingKey};
use sha2::{Digest, Sha256, Sha512};

use crate::domain::{tagged_message, TAG_IDENTITY};
use crate::error::AttestationVerificationError;

// ── Identity binding ────────────────────────────────────────────────────

/// Recompute the IDENTITY `report_data` (RFC-0008):
/// `SHA-512(DST ‖ 0x01 ‖ enclave_public_key ‖ rm_digest)`.
pub fn identity_report_data(enclave_public_key: &[u8; 32], rm_digest: &[u8; 32]) -> [u8; 64] {
    let mut body = [0u8; 64];
    body[..32].copy_from_slice(enclave_public_key);
    body[32..].copy_from_slice(rm_digest);
    Sha512::digest(tagged_message(TAG_IDENTITY, &body)).into()
}

/// Verify the identity binding (platform-independent).
///
/// Checks that the 64-byte `report_data` embedded in the attestation
/// report is the IDENTITY binding of the presented `enclave_public_key`
/// and `rm_digest`. On success the verifier knows the hardware report
/// vouches for exactly this signing key and exactly this manifest digest.
pub fn verify_identity_binding(
    enclave_public_key: &[u8; 32],
    rm_digest: &[u8; 32],
    report_data: &[u8; 64],
) -> Result<(), AttestationVerificationError> {
    let expected = identity_report_data(enclave_public_key, rm_digest);
    if expected != *report_data {
        return Err(AttestationVerificationError::IdentityBindingMismatch {
            expected: Box::new(expected),
            actual: Box::new(*report_data),
        });
    }
    Ok(())
}

// ── Local TEE attestation ───────────────────────────────────────────────

/// Verify a Local TEE attestation report (full chain).
///
/// Performs the complete verification sequence for the development
/// `Local` platform:
///
/// 1. Decode the COSE_Sign1 envelope from `report_bytes`.
/// 2. Extract the P-384 public key from the payload's `"certificate"`
///    field.
/// 3. Reconstruct the COSE `Sig_structure` and verify the ECDSA-P384
///    signature.
/// 4. Check the payload's `user_data` equals `report_data`.
/// 5. Verify the measurement matches the expected value for the enclave
///    version: `SHA-256("bdp-sync-prover-local-v{version}")`.
/// 6. Verify the identity binding.
///
/// A Local report is self-signed: passing proves only that *some* holder
/// of the sealing key produced it, never that approved code ran on
/// approved hardware. Production consumers must require a hardware
/// profile.
///
/// # Arguments
///
/// * `report_bytes` — raw COSE_Sign1 bytes from
///   `AttestationReport.report`.
/// * `measurement` — `AttestationReport.measurement` (32 bytes for Local).
/// * `report_data` — `AttestationReport.report_data` (64 bytes).
/// * `enclave_type_version` — semantic version string from the report
///   (e.g. `"0.1.0"`).
/// * `enclave_public_key` — the 32-byte Ed25519 key from the commitment.
/// * `rm_digest` — the 32-byte manifest digest from the commitment.
pub fn verify_local_attestation(
    report_bytes: &[u8],
    measurement: &[u8],
    report_data: &[u8; 64],
    enclave_type_version: &str,
    enclave_public_key: &[u8; 32],
    rm_digest: &[u8; 32],
) -> Result<(), AttestationVerificationError> {
    // 1. Decode COSE_Sign1 envelope.
    let (protected_bytes, payload_bytes, sig_bytes) = decode_cose_sign1(report_bytes)?;

    // 2. Extract P-384 public key from payload.
    let p384_pubkey_bytes = extract_bytes_field(&payload_bytes, "certificate")?;
    let p384_verifying_key =
        P384VerifyingKey::from_sec1_bytes(&p384_pubkey_bytes).map_err(|e| {
            AttestationVerificationError::InvalidPayload(format!(
                "invalid P-384 public key in certificate: {e}"
            ))
        })?;

    // 3. Reconstruct Sig_structure and verify ECDSA-P384 signature.
    let sig_input = build_sig_structure(&protected_bytes, &payload_bytes)?;
    let signature = P384Signature::from_slice(&sig_bytes).map_err(|e| {
        AttestationVerificationError::SignatureInvalid(format!(
            "invalid P-384 signature bytes: {e}"
        ))
    })?;
    p384_verifying_key
        .verify(&sig_input, &signature)
        .map_err(|e| {
            AttestationVerificationError::SignatureInvalid(format!(
                "ECDSA-P384 verification failed: {e}"
            ))
        })?;

    // 4. Verify user_data in payload matches report_data.
    let user_data = extract_bytes_field(&payload_bytes, "user_data")?;
    if user_data.as_slice() != report_data.as_slice() {
        return Err(AttestationVerificationError::InvalidPayload(
            "user_data in attestation document does not match report_data".into(),
        ));
    }

    // 5. Verify measurement.
    let expected_measurement: [u8; 32] =
        Sha256::digest(format!("bdp-sync-prover-local-v{enclave_type_version}").as_bytes()).into();
    if measurement != expected_measurement {
        return Err(AttestationVerificationError::MeasurementMismatch {
            expected: expected_measurement.to_vec(),
            actual: measurement.to_vec(),
        });
    }

    // 6. Verify the identity binding.
    verify_identity_binding(enclave_public_key, rm_digest, report_data)
}

// ── COSE_Sign1 decoding helpers ─────────────────────────────────────────

/// Decode a COSE_Sign1 envelope (CBOR tag 18) into its components.
///
/// Returns `(protected_bytes, payload_bytes, signature_bytes)`.
fn decode_cose_sign1(
    report_bytes: &[u8],
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>), AttestationVerificationError> {
    let cose: Value = ciborium::from_reader(report_bytes).map_err(|e| {
        AttestationVerificationError::CoseDecodingFailed(format!("CBOR decode: {e}"))
    })?;

    let items = match cose {
        Value::Tag(18, inner) => match *inner {
            Value::Array(items) if items.len() == 4 => items,
            _ => {
                return Err(AttestationVerificationError::CoseDecodingFailed(
                    "COSE_Sign1 inner value must be a 4-element array".into(),
                ))
            }
        },
        _ => {
            return Err(AttestationVerificationError::CoseDecodingFailed(
                "expected CBOR tag 18 (COSE_Sign1)".into(),
            ))
        }
    };

    let bstr = |v: &Value, what: &str| match v {
        Value::Bytes(b) => Ok(b.clone()),
        _ => Err(AttestationVerificationError::CoseDecodingFailed(format!(
            "{what} must be bstr"
        ))),
    };

    Ok((
        bstr(&items[0], "protected header")?,
        bstr(&items[2], "payload")?,
        bstr(&items[3], "signature")?,
    ))
}

/// Build the COSE `Sig_structure` for verification.
///
/// ```text
/// Sig_structure = ["Signature1", protected, external_aad, payload]
/// ```
///
/// Returns the CBOR-encoded `Sig_structure` bytes.
fn build_sig_structure(
    protected_bytes: &[u8],
    payload_bytes: &[u8],
) -> Result<Vec<u8>, AttestationVerificationError> {
    let sig_structure = Value::Array(vec![
        Value::Text("Signature1".into()),
        Value::Bytes(protected_bytes.to_vec()),
        Value::Bytes(vec![]), // external_aad (empty)
        Value::Bytes(payload_bytes.to_vec()),
    ]);

    let mut sig_input = Vec::new();
    ciborium::into_writer(&sig_structure, &mut sig_input).map_err(|e| {
        AttestationVerificationError::CoseDecodingFailed(format!("Sig_structure CBOR encode: {e}"))
    })?;

    Ok(sig_input)
}

/// Extract a `bytes`-valued field from the attestation document payload.
fn extract_bytes_field(
    payload_bytes: &[u8],
    field: &str,
) -> Result<Vec<u8>, AttestationVerificationError> {
    let doc: Value = ciborium::from_reader(payload_bytes).map_err(|e| {
        AttestationVerificationError::InvalidPayload(format!("payload CBOR decode: {e}"))
    })?;

    let Value::Map(entries) = doc else {
        return Err(AttestationVerificationError::InvalidPayload(
            "attestation document must be a CBOR map".into(),
        ));
    };

    let value = entries
        .iter()
        .find(|(k, _)| k == &Value::Text(field.into()))
        .map(|(_, v)| v)
        .ok_or_else(|| {
            AttestationVerificationError::InvalidPayload(format!("missing '{field}' field"))
        })?;

    match value {
        Value::Bytes(b) => Ok(b.clone()),
        _ => Err(AttestationVerificationError::InvalidPayload(format!(
            "'{field}' field must be bytes"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bdp_sync_prover::enclave::EnclaveOperations;
    use bdp_sync_prover::manifest::{BuildProfile, RuntimeManifest};
    use bdp_sync_prover_local::LocalEnclave;

    fn manifest() -> RuntimeManifest {
        RuntimeManifest {
            provider: "test".into(),
            build_profile: BuildProfile::Release,
            effective_base_url: "https://example.test".into(),
            provider_environment: "production".into(),
            bank_identifier_scheme: "bic".into(),
            credential_id: "cred".into(),
            sealing_key_is_zero: false,
        }
    }

    fn make_enclave(byte: u8) -> LocalEnclave {
        LocalEnclave::new([byte; 32].into(), manifest()).expect("enclave creation")
    }

    const RM: [u8; 32] = [0x5A; 32];

    #[test]
    fn test_identity_report_data_matches_prover_crate() {
        let pk = [0x11; 32];
        assert_eq!(
            identity_report_data(&pk, &RM),
            bdp_sync_prover::identity_report_data(&pk, &RM)
        );
    }

    #[test]
    fn test_verify_identity_binding_valid() {
        let pk = [0xBB; 32];
        let report_data = identity_report_data(&pk, &RM);
        assert!(verify_identity_binding(&pk, &RM, &report_data).is_ok());
    }

    #[test]
    fn test_verify_identity_binding_wrong_key_or_digest() {
        let pk = [0xBB; 32];
        let report_data = identity_report_data(&pk, &RM);

        assert!(matches!(
            verify_identity_binding(&[0xCC; 32], &RM, &report_data),
            Err(AttestationVerificationError::IdentityBindingMismatch { .. })
        ));
        assert!(matches!(
            verify_identity_binding(&pk, &[0x00; 32], &report_data),
            Err(AttestationVerificationError::IdentityBindingMismatch { .. })
        ));
    }

    /// The legacy `SHA-256(root) ‖ pk` layout must not be accepted as an
    /// identity binding.
    #[test]
    fn test_verify_identity_binding_rejects_legacy_layout() {
        let pk = [0xBB; 32];
        let mut legacy = [0u8; 64];
        legacy[..32].copy_from_slice(&Sha256::digest([0xAA; 48]));
        legacy[32..].copy_from_slice(&pk);
        assert!(verify_identity_binding(&pk, &RM, &legacy).is_err());
    }

    #[test]
    fn test_verify_local_attestation_valid() {
        let enclave = make_enclave(42);
        let report = enclave.identity_report();

        let result = verify_local_attestation(
            &report.report,
            &report.measurement,
            &report.report_data,
            &enclave.enclave_type().version,
            &enclave.public_key(),
            &manifest().digest(),
        );
        assert!(result.is_ok(), "verification failed: {result:?}");
    }

    #[test]
    fn test_verify_local_attestation_wrong_measurement() {
        let enclave = make_enclave(42);
        let report = enclave.identity_report();

        let result = verify_local_attestation(
            &report.report,
            &[0xFF; 32],
            &report.report_data,
            &enclave.enclave_type().version,
            &enclave.public_key(),
            &manifest().digest(),
        );
        assert!(matches!(
            result,
            Err(AttestationVerificationError::MeasurementMismatch { .. })
        ));
    }

    /// A report from one boot presented with another boot's manifest digest
    /// or another enclave's key fails at the binding step.
    #[test]
    fn test_verify_local_attestation_rejects_foreign_key_or_digest() {
        let enclave = make_enclave(42);
        let report = enclave.identity_report();
        let version = enclave.enclave_type().version;

        let other = make_enclave(43);
        assert!(matches!(
            verify_local_attestation(
                &report.report,
                &report.measurement,
                &report.report_data,
                &version,
                &other.public_key(),
                &manifest().digest(),
            ),
            Err(AttestationVerificationError::IdentityBindingMismatch { .. })
        ));
        assert!(matches!(
            verify_local_attestation(
                &report.report,
                &report.measurement,
                &report.report_data,
                &version,
                &enclave.public_key(),
                &[0x00; 32],
            ),
            Err(AttestationVerificationError::IdentityBindingMismatch { .. })
        ));
    }

    /// Swapping in a `report_data` that matches the presented key but not
    /// the signed document fails the `user_data` check before the binding.
    #[test]
    fn test_verify_local_attestation_rejects_report_data_not_in_document() {
        let enclave = make_enclave(42);
        let report = enclave.identity_report();
        let forged = identity_report_data(&enclave.public_key(), &[0x01; 32]);

        let result = verify_local_attestation(
            &report.report,
            &report.measurement,
            &forged,
            &enclave.enclave_type().version,
            &enclave.public_key(),
            &[0x01; 32],
        );
        assert!(matches!(
            result,
            Err(AttestationVerificationError::InvalidPayload(_))
        ));
    }
}
