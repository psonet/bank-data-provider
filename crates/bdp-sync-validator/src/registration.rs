//! Deployment registration verification (design §2.2, §10.1 step 6,
//! RFC-0008 Stage 5).
//!
//! A registration is the operator's attester root certifying the enclave
//! key. The verifier checks:
//!
//! 1. the Ed25519 signature under the embedded attester public key;
//! 2. that the registration certifies **this** enclave: the presented
//!    `enclave_public_key`, the report's measurement, and `rm_digest`;
//! 3. that the attester address is one the consumer trusts (its registry
//!    of operators — design's L2 registry, or a local list).
//!
//! Re-implemented from wire fields without depending on
//! `bdp-sync-prover`; tests cross-check the byte layout against it.
//!
//! ```text
//! attester_address = SHA-256(attester_pk)[..20]
//! payload = 0x01 ‖ enclave_pk ‖ rm_digest
//!         ‖ u32le(n) ‖ [u32le(len) ‖ measurement]*
//!         ‖ u32le(n) ‖ [u32le(len) ‖ name ‖ u32le(version)]*
//!         ‖ attester_pk
//! signature = Ed25519_attester(DST ‖ 0x21 ‖ payload)
//! ```

use std::fmt;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::domain::{push_len_prefixed, tagged_message, TAG_DEPLOYMENT_REGISTRATION};

// ── Constants ────────────────────────────────────────────────────────────

/// Serialization version of the registration payload this verifier knows.
pub const REGISTRATION_VERSION: u8 = 1;

/// Length of an attester address in bytes.
pub const ATTESTER_ADDRESS_LEN: usize = 20;

// ── RegistrationFields ───────────────────────────────────────────────────

/// A disclosed registration, as read from the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationFields<'a> {
    /// The certified enclave signing key.
    pub enclave_public_key: &'a [u8; 32],
    /// Accepted launch measurements.
    pub measurements: &'a [Vec<u8>],
    /// `(name, version)` TCB components recorded at registration.
    pub platform_tcb: &'a [(String, u32)],
    /// Digest of the runtime manifest bound at registration.
    pub rm_digest: &'a [u8; 32],
    /// The attester's Ed25519 public key.
    pub attester_public_key: &'a [u8; 32],
    /// Ed25519 signature over the payload.
    pub signature: &'a [u8],
}

impl RegistrationFields<'_> {
    /// Canonical payload bytes.
    pub fn payload_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.push(REGISTRATION_VERSION);
        out.extend_from_slice(self.enclave_public_key);
        out.extend_from_slice(self.rm_digest);
        push_u32(&mut out, self.measurements.len());
        for m in self.measurements {
            push_len_prefixed(&mut out, m);
        }
        push_u32(&mut out, self.platform_tcb.len());
        for (name, version) in self.platform_tcb {
            push_len_prefixed(&mut out, name.as_bytes());
            out.extend_from_slice(&version.to_le_bytes());
        }
        out.extend_from_slice(self.attester_public_key);
        out
    }

    /// The bytes the attester signed.
    pub fn signing_message(&self) -> Vec<u8> {
        tagged_message(TAG_DEPLOYMENT_REGISTRATION, &self.payload_bytes())
    }

    /// The operator identity behind this registration.
    pub fn attester_address(&self) -> AttesterAddress {
        AttesterAddress::of(self.attester_public_key)
    }
}

// ── AttesterAddress ──────────────────────────────────────────────────────

/// `SHA-256(attester_pk)[..20]`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AttesterAddress([u8; ATTESTER_ADDRESS_LEN]);

impl AttesterAddress {
    /// Derive the address of an attester public key.
    pub fn of(attester_public_key: &[u8; 32]) -> Self {
        let digest = Sha256::digest(attester_public_key);
        let mut out = [0u8; ATTESTER_ADDRESS_LEN];
        out.copy_from_slice(&digest[..ATTESTER_ADDRESS_LEN]);
        Self(out)
    }

    /// Parse `0x`-prefixed or bare hex.
    pub fn parse(text: &str) -> Result<Self, RegistrationVerificationError> {
        let hex_part = text.trim().trim_start_matches("0x");
        let bytes = hex::decode(hex_part)
            .map_err(|e| RegistrationVerificationError::Malformed(format!("address hex: {e}")))?;
        let arr: [u8; ATTESTER_ADDRESS_LEN] = bytes.try_into().map_err(|v: Vec<u8>| {
            RegistrationVerificationError::Malformed(format!(
                "address must be {ATTESTER_ADDRESS_LEN} bytes, got {}",
                v.len()
            ))
        })?;
        Ok(Self(arr))
    }

    /// The raw address bytes.
    pub fn as_bytes(&self) -> &[u8; ATTESTER_ADDRESS_LEN] {
        &self.0
    }
}

impl fmt::Debug for AttesterAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AttesterAddress(0x{})", hex::encode(self.0))
    }
}

impl fmt::Display for AttesterAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{}", hex::encode(self.0))
    }
}

// ── Errors ───────────────────────────────────────────────────────────────

/// Why a registration was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RegistrationVerificationError {
    /// A field could not be decoded.
    #[error("malformed registration: {0}")]
    Malformed(String),
    /// The attester public key is not a valid Ed25519 point.
    #[error("invalid attester public key")]
    InvalidAttesterKey,
    /// The signature does not verify under the attester key.
    #[error("registration signature does not verify under the attester key")]
    BadSignature,
    /// The registration certifies a different enclave key.
    #[error("registration certifies a different enclave key")]
    EnclaveKeyMismatch,
    /// The report's measurement is not in the registered set.
    #[error("registration does not list the report's measurement")]
    MeasurementNotRegistered,
    /// The registration binds a different runtime manifest.
    #[error("registration binds a different runtime manifest digest")]
    ManifestMismatch,
    /// The attester is not in the consumer's trusted set.
    #[error("attester {0} is not a trusted operator")]
    UntrustedAttester(AttesterAddress),
}

// ── Verification ─────────────────────────────────────────────────────────

/// Checks 1 and 2: the signature, and that the registration certifies the
/// presented enclave key, measurement and manifest digest.
///
/// Returns the attester address for the caller's registry lookup.
pub fn verify_registration(
    reg: &RegistrationFields<'_>,
    enclave_public_key: &[u8; 32],
    measurement: &[u8],
    rm_digest: &[u8; 32],
) -> Result<AttesterAddress, RegistrationVerificationError> {
    let key = VerifyingKey::from_bytes(reg.attester_public_key)
        .map_err(|_| RegistrationVerificationError::InvalidAttesterKey)?;
    let sig: [u8; 64] = reg
        .signature
        .try_into()
        .map_err(|_| RegistrationVerificationError::BadSignature)?;
    key.verify_strict(&reg.signing_message(), &Signature::from_bytes(&sig))
        .map_err(|_| RegistrationVerificationError::BadSignature)?;

    if reg.enclave_public_key != enclave_public_key {
        return Err(RegistrationVerificationError::EnclaveKeyMismatch);
    }
    if !reg.measurements.iter().any(|m| m.as_slice() == measurement) {
        return Err(RegistrationVerificationError::MeasurementNotRegistered);
    }
    if reg.rm_digest != rm_digest {
        return Err(RegistrationVerificationError::ManifestMismatch);
    }
    Ok(reg.attester_address())
}

/// Checks 1–3: [`verify_registration`] plus membership of the attester in
/// `trusted_attesters`.
pub fn verify_registration_trusted(
    reg: &RegistrationFields<'_>,
    enclave_public_key: &[u8; 32],
    measurement: &[u8],
    rm_digest: &[u8; 32],
    trusted_attesters: &[AttesterAddress],
) -> Result<AttesterAddress, RegistrationVerificationError> {
    let address = verify_registration(reg, enclave_public_key, measurement, rm_digest)?;
    if !trusted_attesters.contains(&address) {
        return Err(RegistrationVerificationError::UntrustedAttester(address));
    }
    Ok(address)
}

fn push_u32(out: &mut Vec<u8>, n: usize) {
    #[allow(clippy::cast_possible_truncation)] // counts of a handful of items
    let n = n as u32;
    out.extend_from_slice(&n.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use bdp_sync_prover::attestation::TcbComponent;
    use bdp_sync_prover::registration::{AttesterKey, RegistrationPayload};

    const ENCLAVE_PK: [u8; 32] = [0x42; 32];
    const RM: [u8; 32] = [0x5A; 32];

    fn signed() -> (
        AttesterKey,
        bdp_sync_prover::registration::DeploymentRegistration,
    ) {
        let key = AttesterKey::from_seed([9; 32]);
        let reg = key.sign(RegistrationPayload {
            enclave_public_key: ENCLAVE_PK,
            measurements: vec![vec![0x4D; 48]],
            platform_tcb: vec![TcbComponent {
                name: "snp".into(),
                version: 21,
            }],
            rm_digest: RM,
            attester_public_key: [0; 32],
        });
        (key, reg)
    }

    fn fields<'a>(
        reg: &'a bdp_sync_prover::registration::DeploymentRegistration,
        tcb: &'a [(String, u32)],
    ) -> RegistrationFields<'a> {
        RegistrationFields {
            enclave_public_key: &reg.payload.enclave_public_key,
            measurements: &reg.payload.measurements,
            platform_tcb: tcb,
            rm_digest: &reg.payload.rm_digest,
            attester_public_key: &reg.payload.attester_public_key,
            signature: &reg.signature,
        }
    }

    fn tcb() -> Vec<(String, u32)> {
        vec![("snp".to_string(), 21)]
    }

    #[test]
    fn test_payload_matches_prover_crate() {
        let (_, reg) = signed();
        let tcb = tcb();
        let f = fields(&reg, &tcb);
        assert_eq!(f.payload_bytes(), reg.payload.to_bytes());
        assert_eq!(f.signing_message(), reg.payload.signing_message());
        assert_eq!(
            f.attester_address().as_bytes(),
            reg.attester_address().as_bytes()
        );
    }

    #[test]
    fn test_verify_registration_accepts_and_returns_address() {
        let (key, reg) = signed();
        let tcb = tcb();
        let address =
            verify_registration(&fields(&reg, &tcb), &ENCLAVE_PK, &[0x4D; 48], &RM).expect("valid");
        assert_eq!(address.as_bytes(), key.address().as_bytes());
        assert_eq!(
            AttesterAddress::parse(&address.to_string()).expect("parse"),
            address
        );
    }

    #[test]
    fn test_each_check_fails_distinctly() {
        let (key, reg) = signed();
        let tcb = tcb();
        let f = fields(&reg, &tcb);

        assert_eq!(
            verify_registration(&f, &[0x43; 32], &[0x4D; 48], &RM),
            Err(RegistrationVerificationError::EnclaveKeyMismatch)
        );
        assert_eq!(
            verify_registration(&f, &ENCLAVE_PK, &[0x00; 48], &RM),
            Err(RegistrationVerificationError::MeasurementNotRegistered)
        );
        assert_eq!(
            verify_registration(&f, &ENCLAVE_PK, &[0x4D; 48], &[0; 32]),
            Err(RegistrationVerificationError::ManifestMismatch)
        );

        let mut bad_sig = reg.clone();
        bad_sig.signature[0] ^= 1;
        assert_eq!(
            verify_registration(&fields(&bad_sig, &tcb), &ENCLAVE_PK, &[0x4D; 48], &RM),
            Err(RegistrationVerificationError::BadSignature)
        );

        // Rotated enclave key without re-signing: the payload changed, so
        // the old signature no longer verifies.
        let mut rotated = reg.clone();
        rotated.payload.enclave_public_key = [0x99; 32];
        assert_eq!(
            verify_registration(&fields(&rotated, &tcb), &[0x99; 32], &[0x4D; 48], &RM),
            Err(RegistrationVerificationError::BadSignature)
        );

        let other = AttesterKey::from_seed([1; 32]).address();
        let other = AttesterAddress::parse(&other.to_string()).expect("addr");
        assert!(matches!(
            verify_registration_trusted(&f, &ENCLAVE_PK, &[0x4D; 48], &RM, &[other]),
            Err(RegistrationVerificationError::UntrustedAttester(_))
        ));
        let mine = AttesterAddress::parse(&key.address().to_string()).expect("addr");
        assert!(
            verify_registration_trusted(&f, &ENCLAVE_PK, &[0x4D; 48], &RM, &[other, mine]).is_ok()
        );
    }
}
