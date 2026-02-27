//! Local enclave implementation for development (RFC-0004).
//!
//! Generates attestation documents in the AWS Nitro Enclave format
//! (CBOR-encoded COSE_Sign1) without requiring actual TEE hardware.
//! The attestation is self-signed with a locally derived P-384 key
//! and carries a `Local` platform marker so verifiers can distinguish
//! it from production hardware attestations.
//!
//! # Key derivation
//!
//! All keys are derived deterministically from a 32-byte *sealing key*
//! via HKDF-SHA256:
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

use std::time::{SystemTime, UNIX_EPOCH};

use ciborium::Value;
use ed25519_dalek::{Signer, SigningKey};
use hkdf::Hkdf;
use p384::ecdsa::{Signature as P384Signature, SigningKey as P384SigningKey};
use sha2::{Digest, Sha256, Sha384};

use bdp_sync_prover::attestation::{AttestationReport, EnclaveType, TeePlatform};
use bdp_sync_prover::enclave::{EnclaveError, EnclaveOperations};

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
}

impl LocalEnclave {
    /// Create a new `LocalEnclave` from a deterministic sealing key.
    ///
    /// The sealing key simulates the TEE's per-measurement sealing key.
    /// All signing keys are derived from it deterministically via
    /// HKDF-SHA256, so the same sealing key always produces the same
    /// enclave identity.
    pub fn new(sealing_key: [u8; 32]) -> Result<Self, EnclaveError> {
        let hk = Hkdf::<Sha256>::new(None, &sealing_key);

        // Derive Ed25519 signing key (32-byte seed).
        let mut ed25519_seed = [0u8; 32];
        hk.expand(b"bdp-enclave-ed25519-v1", &mut ed25519_seed)
            .map_err(|e| EnclaveError::KeyDerivation(e.to_string()))?;
        let signing_key = SigningKey::from_bytes(&ed25519_seed);

        // Derive P-384 attestation key (48-byte scalar).
        let mut p384_seed = [0u8; 48];
        hk.expand(b"bdp-enclave-p384-attestation-v1", &mut p384_seed)
            .map_err(|e| EnclaveError::KeyDerivation(e.to_string()))?;
        let attestation_key = P384SigningKey::from_slice(&p384_seed)
            .map_err(|e| EnclaveError::KeyDerivation(format!("P-384 key: {e}")))?;

        // Measurement: SHA-256 of a fixed "binary" identifier.
        let measurement: [u8; 32] = Sha256::digest(b"bdp-sync-prover-local-v0.1.0").into();

        // PCR0: SHA-384 of the same identifier (Nitro PCRs are 48 bytes).
        let pcr0: [u8; 48] = Sha384::digest(b"bdp-sync-prover-local-v0.1.0").into();

        Ok(Self {
            signing_key,
            attestation_key,
            measurement,
            pcr0,
        })
    }

    /// Build a CBOR-encoded Nitro attestation document (the COSE_Sign1
    /// payload).
    fn build_attestation_payload(&self, report_data: &[u8; 64]) -> Result<Vec<u8>, EnclaveError> {
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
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
                Value::Text("bdp-sync-prover-local".into()),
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

impl EnclaveOperations for LocalEnclave {
    fn enclave_type(&self) -> EnclaveType {
        EnclaveType {
            id: "bdp-sync-prover-local".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }

    fn generate_attestation(
        &self,
        report_data: &[u8; 64],
    ) -> Result<AttestationReport, EnclaveError> {
        let report = self.build_cose_sign1(report_data)?;

        Ok(AttestationReport {
            platform: TeePlatform::Local,
            enclave_type: self.enclave_type(),
            report,
            measurement: self.measurement,
            report_data: *report_data,
        })
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, EnclaveError> {
        let signature = self.signing_key.sign(message);
        Ok(signature.to_bytes().to_vec())
    }

    fn public_key(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::VerifyingKey;

    #[test]
    fn deterministic_key_derivation() {
        let sealing_key = [42u8; 32];
        let e1 = LocalEnclave::new(sealing_key).unwrap();
        let e2 = LocalEnclave::new(sealing_key).unwrap();

        assert_eq!(e1.public_key(), e2.public_key());
        assert_eq!(e1.measurement, e2.measurement);
    }

    #[test]
    fn different_sealing_keys_produce_different_identities() {
        let e1 = LocalEnclave::new([1u8; 32]).unwrap();
        let e2 = LocalEnclave::new([2u8; 32]).unwrap();

        assert_ne!(e1.public_key(), e2.public_key());
    }

    #[test]
    fn sign_and_verify() {
        let enclave = LocalEnclave::new([99u8; 32]).unwrap();
        let message = b"hello world";
        let sig_bytes = enclave.sign(message).unwrap();

        // Verify with ed25519-dalek
        let verifying_key = VerifyingKey::from_bytes(&enclave.public_key()).unwrap();
        let signature = ed25519_dalek::Signature::from_slice(&sig_bytes).unwrap();
        assert!(verifying_key.verify_strict(message, &signature).is_ok());
    }

    #[test]
    fn enclave_type_identity() {
        let enclave = LocalEnclave::new([42u8; 32]).unwrap();
        let et = enclave.enclave_type();
        assert_eq!(et.id, "bdp-sync-prover-local");
        assert_eq!(et.version, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn attestation_report_structure() {
        let enclave = LocalEnclave::new([7u8; 32]).unwrap();
        let mut report_data = [0u8; 64];
        report_data[..32].copy_from_slice(&[0xAA; 32]);
        report_data[32..].copy_from_slice(&enclave.public_key());

        let report = enclave.generate_attestation(&report_data).unwrap();

        assert_eq!(report.platform, TeePlatform::Local);
        assert_eq!(report.enclave_type.id, "bdp-sync-prover-local");
        assert_eq!(report.enclave_type.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(report.report_data, report_data);
        assert_eq!(report.measurement, enclave.measurement);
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
        let enclave = LocalEnclave::new([5u8; 32]).unwrap();
        let mut report_data = [0u8; 64];
        report_data[..32].copy_from_slice(&[0xBB; 32]);
        report_data[32..].copy_from_slice(&enclave.public_key());

        let report = enclave.generate_attestation(&report_data).unwrap();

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
