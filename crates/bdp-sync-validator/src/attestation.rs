//! Attestation report verification (RFC-0004).
//!
//! Verifies the TEE attestation report that binds the commitment root
//! and enclave public key to the enclave measurement.
//!
//! Two levels of verification are provided:
//!
//! 1. **Report-data binding** ([`verify_report_data_binding`]) — checks
//!    that `report_data[0..32]` equals `SHA-256(commitment_root)` and
//!    `report_data[32..64]` equals the enclave Ed25519 public key.
//!    This is platform-independent.
//!
//! 2. **Local TEE attestation** ([`verify_local_attestation`]) — full
//!    COSE_Sign1 (RFC 9052) verification for the development `Local`
//!    platform: decodes the CBOR envelope, extracts the P-384 signing
//!    key from the payload, verifies the ECDSA-P384 signature, checks
//!    the measurement, and verifies the report-data binding.

use ciborium::Value;
use p384::ecdsa::signature::Verifier;
use p384::ecdsa::{Signature as P384Signature, VerifyingKey as P384VerifyingKey};
use sha2::{Digest, Sha256};

use crate::error::AttestationVerificationError;

// ── Report-data binding ─────────────────────────────────────────────────

/// Verify the report-data binding (platform-independent).
///
/// The 64-byte `report_data` embedded in every attestation report has a
/// fixed layout:
///
/// ```text
/// [0..32)   SHA-256(commitment_root)
/// [32..64)  Ed25519 verifying key
/// ```
///
/// This function checks that the given `commitment_root` and
/// `enclave_public_key` match the report data.
pub fn verify_report_data_binding(
    commitment_root: &[u8],
    enclave_public_key: &[u8; 32],
    report_data: &[u8; 64],
) -> Result<(), AttestationVerificationError> {
    let expected_root_hash: [u8; 32] = Sha256::digest(commitment_root).into();
    let actual_root_hash: [u8; 32] = report_data[..32]
        .try_into()
        .expect("report_data is 64 bytes");

    if expected_root_hash != actual_root_hash {
        return Err(AttestationVerificationError::RootHashMismatch {
            expected: expected_root_hash,
            actual: actual_root_hash,
        });
    }

    let actual_pubkey = &report_data[32..64];
    if actual_pubkey != enclave_public_key {
        return Err(AttestationVerificationError::PublicKeyMismatch);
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
/// 4. Verify the measurement matches the expected value for the enclave
///    version: `SHA-256("bdp-sync-prover-local-v{version}")`.
/// 5. Verify the report-data binding.
///
/// # Arguments
///
/// * `report_bytes` — raw COSE_Sign1 bytes from
///   `AttestationReport.report`.
/// * `measurement` — `AttestationReport.measurement` (32 bytes).
/// * `report_data` — `AttestationReport.report_data` (64 bytes).
/// * `enclave_type_version` — semantic version string from the report
///   (e.g. `"0.1.0"`).
/// * `commitment_root` — the commitment root bytes from the batch.
/// * `enclave_public_key` — the 32-byte Ed25519 key from the batch.
pub fn verify_local_attestation(
    report_bytes: &[u8],
    measurement: &[u8; 32],
    report_data: &[u8; 64],
    enclave_type_version: &str,
    commitment_root: &[u8],
    enclave_public_key: &[u8; 32],
) -> Result<(), AttestationVerificationError> {
    // 1. Decode COSE_Sign1 envelope.
    let (protected_bytes, payload_bytes, sig_bytes) = decode_cose_sign1(report_bytes)?;

    // 2. Extract P-384 public key from payload.
    let p384_pubkey_bytes = extract_certificate(&payload_bytes)?;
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
    let user_data = extract_user_data(&payload_bytes)?;
    if user_data.as_slice() != report_data.as_slice() {
        return Err(AttestationVerificationError::InvalidPayload(
            "user_data in attestation document does not match report_data".into(),
        ));
    }

    // 5. Verify measurement.
    let expected_measurement: [u8; 32] =
        Sha256::digest(format!("bdp-sync-prover-local-v{enclave_type_version}").as_bytes()).into();
    if *measurement != expected_measurement {
        return Err(AttestationVerificationError::MeasurementMismatch {
            expected: expected_measurement,
            actual: *measurement,
        });
    }

    // 6. Verify report-data binding.
    verify_report_data_binding(commitment_root, enclave_public_key, report_data)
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

    let protected_bytes = match &items[0] {
        Value::Bytes(b) => b.clone(),
        _ => {
            return Err(AttestationVerificationError::CoseDecodingFailed(
                "protected header must be bstr".into(),
            ))
        }
    };

    let payload_bytes = match &items[2] {
        Value::Bytes(b) => b.clone(),
        _ => {
            return Err(AttestationVerificationError::CoseDecodingFailed(
                "payload must be bstr".into(),
            ))
        }
    };

    let sig_bytes = match &items[3] {
        Value::Bytes(b) => b.clone(),
        _ => {
            return Err(AttestationVerificationError::CoseDecodingFailed(
                "signature must be bstr".into(),
            ))
        }
    };

    Ok((protected_bytes, payload_bytes, sig_bytes))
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

/// Extract the `"certificate"` field (P-384 public key bytes) from the
/// attestation document payload.
fn extract_certificate(payload_bytes: &[u8]) -> Result<Vec<u8>, AttestationVerificationError> {
    let doc: Value = ciborium::from_reader(payload_bytes).map_err(|e| {
        AttestationVerificationError::InvalidPayload(format!("payload CBOR decode: {e}"))
    })?;

    let Value::Map(entries) = doc else {
        return Err(AttestationVerificationError::InvalidPayload(
            "attestation document must be a CBOR map".into(),
        ));
    };

    let cert_value = entries
        .iter()
        .find(|(k, _)| k == &Value::Text("certificate".into()))
        .map(|(_, v)| v)
        .ok_or_else(|| {
            AttestationVerificationError::InvalidPayload("missing 'certificate' field".into())
        })?;

    match cert_value {
        Value::Bytes(b) => Ok(b.clone()),
        _ => Err(AttestationVerificationError::InvalidPayload(
            "'certificate' field must be bytes".into(),
        )),
    }
}

/// Extract the `"user_data"` field from the attestation document payload.
fn extract_user_data(payload_bytes: &[u8]) -> Result<Vec<u8>, AttestationVerificationError> {
    let doc: Value = ciborium::from_reader(payload_bytes).map_err(|e| {
        AttestationVerificationError::InvalidPayload(format!("payload CBOR decode: {e}"))
    })?;

    let Value::Map(entries) = doc else {
        return Err(AttestationVerificationError::InvalidPayload(
            "attestation document must be a CBOR map".into(),
        ));
    };

    let user_data_value = entries
        .iter()
        .find(|(k, _)| k == &Value::Text("user_data".into()))
        .map(|(_, v)| v)
        .ok_or_else(|| {
            AttestationVerificationError::InvalidPayload("missing 'user_data' field".into())
        })?;

    match user_data_value {
        Value::Bytes(b) => Ok(b.clone()),
        _ => Err(AttestationVerificationError::InvalidPayload(
            "'user_data' field must be bytes".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verify_report_data_binding_valid() {
        let commitment_root = vec![0xAA; 48]; // 48-byte Verkle root
        let pubkey = [0xBB; 32];

        let root_hash: [u8; 32] = Sha256::digest(&commitment_root).into();
        let mut report_data = [0u8; 64];
        report_data[..32].copy_from_slice(&root_hash);
        report_data[32..].copy_from_slice(&pubkey);

        let result = verify_report_data_binding(&commitment_root, &pubkey, &report_data);
        assert!(result.is_ok());
    }

    #[test]
    fn test_verify_report_data_binding_wrong_root() {
        let commitment_root = vec![0xAA; 48];
        let pubkey = [0xBB; 32];

        let mut report_data = [0u8; 64];
        report_data[..32].copy_from_slice(&[0xFF; 32]); // wrong root hash
        report_data[32..].copy_from_slice(&pubkey);

        let result = verify_report_data_binding(&commitment_root, &pubkey, &report_data);
        assert!(matches!(
            result,
            Err(AttestationVerificationError::RootHashMismatch { .. })
        ));
    }

    #[test]
    fn test_verify_report_data_binding_wrong_pubkey() {
        let commitment_root = vec![0xAA; 48];
        let pubkey = [0xBB; 32];

        let root_hash: [u8; 32] = Sha256::digest(&commitment_root).into();
        let mut report_data = [0u8; 64];
        report_data[..32].copy_from_slice(&root_hash);
        report_data[32..].copy_from_slice(&[0xCC; 32]); // wrong pubkey

        let result = verify_report_data_binding(&commitment_root, &pubkey, &report_data);
        assert!(matches!(
            result,
            Err(AttestationVerificationError::PublicKeyMismatch)
        ));
    }

    #[test]
    fn test_verify_local_attestation_valid() {
        use bdp_sync_prover::enclave::EnclaveOperations;
        use bdp_sync_prover_local::LocalEnclave;

        let enclave = LocalEnclave::new([42u8; 32].into()).expect("enclave creation");
        let commitment_root = vec![0xAA; 48];
        let enclave_public_key = enclave.public_key();

        // Build report_data the same way the prover does.
        let mut report_data = [0u8; 64];
        let root_hash: [u8; 32] = Sha256::digest(&commitment_root).into();
        report_data[..32].copy_from_slice(&root_hash);
        report_data[32..].copy_from_slice(&enclave_public_key);

        let attestation = enclave
            .generate_attestation(&report_data)
            .expect("attestation generation");

        let result = verify_local_attestation(
            &attestation.report,
            &attestation.measurement,
            &attestation.report_data,
            &enclave.enclave_type().version,
            &commitment_root,
            &enclave_public_key,
        );
        assert!(result.is_ok(), "verification failed: {result:?}");
    }

    #[test]
    fn test_verify_local_attestation_wrong_measurement() {
        use bdp_sync_prover::enclave::EnclaveOperations;
        use bdp_sync_prover_local::LocalEnclave;

        let enclave = LocalEnclave::new([42u8; 32].into()).expect("enclave creation");
        let commitment_root = vec![0xAA; 48];
        let enclave_public_key = enclave.public_key();

        let mut report_data = [0u8; 64];
        let root_hash: [u8; 32] = Sha256::digest(&commitment_root).into();
        report_data[..32].copy_from_slice(&root_hash);
        report_data[32..].copy_from_slice(&enclave_public_key);

        let attestation = enclave
            .generate_attestation(&report_data)
            .expect("attestation generation");

        // Tamper with measurement
        let bad_measurement = [0xFF; 32];

        let result = verify_local_attestation(
            &attestation.report,
            &bad_measurement,
            &attestation.report_data,
            &enclave.enclave_type().version,
            &commitment_root,
            &enclave_public_key,
        );
        assert!(matches!(
            result,
            Err(AttestationVerificationError::MeasurementMismatch { .. })
        ));
    }
}
