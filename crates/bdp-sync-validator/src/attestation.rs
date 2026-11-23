//! Attestation report verification (RFC-0004, RFC-0008).
//!
//! Verifies the enclave's boot IDENTITY report, which binds the enclave
//! public key and the runtime-manifest digest to the enclave measurement.
//!
//! Two levels of verification are provided:
//!
//! 1. **Identity binding** ([`verify_identity_binding`]) — checks that a
//!    `report_data` extracted from a verified report equals
//!    `SHA-512(DST ‖ 0x01 ‖ enclave_public_key ‖ rm_digest)`.
//!    Platform-independent; every profile carries this binding.
//!
//! 2. **Local TEE attestation** ([`verify_local_attestation`]) — full
//!    COSE_Sign1 (RFC 9052) verification for the development `Local`
//!    platform: decodes the CBOR envelope, extracts the P-384 signing key
//!    from the payload, verifies the ECDSA-P384 signature, checks the
//!    measured image identifier in `pcrs[0]`, and verifies the identity
//!    binding of the `user_data`.
//!
//! Everything a verifier needs is taken from the signed document itself.
//! The wire deliberately carries no convenience copies of `measurement` or
//! `report_data`: a copy the prover wrote is not evidence until the
//! verifier has re-derived it, and carrying both invites trusting the
//! wrong one.
//!
//! Because the report is taken once per boot, a consumer may cache a
//! successful verification per `(enclave_public_key, rm_digest)`.

use ciborium::Value;
use p384::ecdsa::signature::Verifier;
use p384::ecdsa::{Signature as P384Signature, VerifyingKey as P384VerifyingKey};
use sha2::{Digest, Sha256, Sha384, Sha512};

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
/// Checks that the 64-byte `report_data` carried by a verified attestation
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

/// What a verified Local report says, extracted from the signed document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalAttestationSummary {
    /// The measurement the enclave type implies: `SHA-256("{id}-v{version}")`,
    /// whose SHA-384 counterpart the document commits to in `pcrs[0]`.
    pub measurement: Vec<u8>,
    /// The `user_data` of the document — the verified IDENTITY binding.
    pub report_data: [u8; 64],
    /// The P-384 key (SEC1 bytes, as carried in the document) that signed
    /// it: what a verifier pins under `local_attestation_keys` (RFC-0016).
    pub signing_key: Vec<u8>,
}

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
/// 4. Check the document's `pcrs[0]` equals
///    `SHA-384("bdp-tee-local-v{version}")` — the measured image
///    identifier for the enclave version the report claims.
/// 5. Read the 64-byte `user_data` and verify it is the identity binding
///    of `enclave_public_key` and `rm_digest`.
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
/// * `enclave_type_version` — semantic version string from the report
///   (e.g. `"0.1.0"`).
/// * `enclave_public_key` — the 32-byte Ed25519 key from the commitment.
/// * `rm_digest` — the digest of the disclosed runtime manifest.
pub fn verify_local_attestation(
    report_bytes: &[u8],
    enclave_type_version: &str,
    enclave_public_key: &[u8; 32],
    rm_digest: &[u8; 32],
) -> Result<LocalAttestationSummary, AttestationVerificationError> {
    let summary = verify_local_document(report_bytes, enclave_type_version)?;
    verify_identity_binding(enclave_public_key, rm_digest, &summary.report_data)?;
    Ok(summary)
}

/// Steps 1–5 of [`verify_local_attestation`] without the identity binding:
/// the document is genuine for the claimed enclave version, and here is
/// what it says.
///
/// For callers that bind something other than the enclave key (RA-TLS
/// binds a TLS key, RFC-0009) and check `report_data` themselves.
pub fn verify_local_document(
    report_bytes: &[u8],
    enclave_type_version: &str,
) -> Result<LocalAttestationSummary, AttestationVerificationError> {
    // 1. Decode COSE_Sign1 envelope.
    let (protected_bytes, payload_bytes, sig_bytes) = decode_cose_sign1(report_bytes)?;
    let doc = decode_document(&payload_bytes)?;

    // 2. Extract P-384 public key from payload.
    let p384_pubkey_bytes = bytes_field(&doc, "certificate")?;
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

    // 4. The measured image identifier: pcrs[0] must be the SHA-384 of the
    //    identifier the claimed enclave version implies.
    let image_identifier = format!("bdp-tee-local-v{enclave_type_version}");
    let expected_pcr0: [u8; 48] = Sha384::digest(image_identifier.as_bytes()).into();
    let pcr0 = pcr_field(&doc, 0)?;
    if pcr0.as_slice() != expected_pcr0.as_slice() {
        return Err(AttestationVerificationError::MeasurementMismatch {
            expected: expected_pcr0.to_vec(),
            actual: pcr0,
        });
    }
    let measurement: Vec<u8> = Sha256::digest(image_identifier.as_bytes()).to_vec();

    // 5. The binding lives in user_data.
    let user_data = bytes_field(&doc, "user_data")?;
    let report_data: [u8; 64] = user_data.as_slice().try_into().map_err(|_| {
        AttestationVerificationError::InvalidPayload(format!(
            "user_data must be 64 bytes, got {}",
            user_data.len()
        ))
    })?;

    Ok(LocalAttestationSummary {
        measurement,
        report_data,
        signing_key: p384_pubkey_bytes,
    })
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

/// Decode the attestation document (the COSE payload) as a CBOR map.
fn decode_document(
    payload_bytes: &[u8],
) -> Result<Vec<(Value, Value)>, AttestationVerificationError> {
    let doc: Value = ciborium::from_reader(payload_bytes).map_err(|e| {
        AttestationVerificationError::InvalidPayload(format!("payload CBOR decode: {e}"))
    })?;
    match doc {
        Value::Map(entries) => Ok(entries),
        _ => Err(AttestationVerificationError::InvalidPayload(
            "attestation document must be a CBOR map".into(),
        )),
    }
}

fn field<'a>(
    doc: &'a [(Value, Value)],
    name: &str,
) -> Result<&'a Value, AttestationVerificationError> {
    doc.iter()
        .find(|(k, _)| k == &Value::Text(name.into()))
        .map(|(_, v)| v)
        .ok_or_else(|| {
            AttestationVerificationError::InvalidPayload(format!("missing '{name}' field"))
        })
}

/// A `bytes`-valued field of the document.
fn bytes_field(
    doc: &[(Value, Value)],
    name: &str,
) -> Result<Vec<u8>, AttestationVerificationError> {
    match field(doc, name)? {
        Value::Bytes(b) => Ok(b.clone()),
        _ => Err(AttestationVerificationError::InvalidPayload(format!(
            "'{name}' field must be bytes"
        ))),
    }
}

/// One PCR from the document's `pcrs` map.
fn pcr_field(doc: &[(Value, Value)], index: u8) -> Result<Vec<u8>, AttestationVerificationError> {
    let Value::Map(pcrs) = field(doc, "pcrs")? else {
        return Err(AttestationVerificationError::InvalidPayload(
            "'pcrs' field must be a map".into(),
        ));
    };
    let value = pcrs
        .iter()
        .find(|(k, _)| k == &Value::Integer(index.into()))
        .map(|(_, v)| v)
        .ok_or_else(|| {
            AttestationVerificationError::InvalidPayload(format!("missing pcrs[{index}]"))
        })?;
    match value {
        Value::Bytes(b) => Ok(b.clone()),
        _ => Err(AttestationVerificationError::InvalidPayload(format!(
            "pcrs[{index}] must be bytes"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bdp_sync_prover::enclave::EnclaveOperations;
    use bdp_sync_prover::manifest::{BuildProfile, RuntimeManifest};
    use bdp_tee_local::LocalEnclave;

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
    fn test_verify_local_attestation_valid_and_reports_measurement() {
        let enclave = make_enclave(42);
        let report = enclave.identity_report();

        let summary = verify_local_attestation(
            &report.report,
            &enclave.enclave_type().version,
            &enclave.public_key(),
            &manifest().digest(),
        )
        .expect("verification");
        // The measurement comes from the verified document, and equals what
        // the enclave itself reports in-process.
        assert_eq!(summary.measurement, report.measurement);
        assert_eq!(summary.report_data, report.report_data);
    }

    /// Claiming another enclave version moves the expected pcr0; the signed
    /// document does not follow, so the measurement check fails.
    #[test]
    fn test_verify_local_attestation_wrong_version_fails_measurement() {
        let enclave = make_enclave(42);
        let report = enclave.identity_report();

        let result = verify_local_attestation(
            &report.report,
            "99.0.0",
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
                &version,
                &other.public_key(),
                &manifest().digest(),
            ),
            Err(AttestationVerificationError::IdentityBindingMismatch { .. })
        ));
        assert!(matches!(
            verify_local_attestation(&report.report, &version, &enclave.public_key(), &[0x00; 32],),
            Err(AttestationVerificationError::IdentityBindingMismatch { .. })
        ));
    }

    #[test]
    fn test_verify_local_attestation_rejects_tampered_document() {
        let enclave = make_enclave(42);
        let mut bytes = enclave.identity_report().report.clone();
        // Somewhere inside the signed payload.
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0x01;
        let result = verify_local_attestation(
            &bytes,
            &enclave.enclave_type().version,
            &enclave.public_key(),
            &manifest().digest(),
        );
        assert!(result.is_err());
    }
}
