//! Deployment registration verification (design §2.2, §10.1 step 6,
//! RFC-0008 Stage 5).
//!
//! A registration is the SRA's attester key certifying the enclave key. The
//! attester key is the organisation's secp256k1 wallet key and its Ethereum
//! address is the SRA's identity in L2's `AttestersRegistry`. The verifier
//! checks:
//!
//! 1. the recoverable secp256k1 signature: it must verify under the
//!    embedded compressed public key **and** recover to that key's address;
//! 2. that the registration certifies **this** enclave: the presented
//!    `enclave_public_key`, the report's measurement, and `rm_digest`;
//! 2b. for a version-2 payload, the enclave's own signature over the attester
//!    address: `Ed25519(DST ‖ 0x15 ‖ attester_address)` under the certified
//!    enclave key. Check 1 proves the attester certifies the enclave; this is
//!    the only thing that proves the reverse, so a stream whose registration
//!    carries it cannot be re-claimed by another attester;
//! 3. that the attester address is one the consumer trusts (its registry
//!    of operators — the design's L2 registry, or a local list).
//!
//! Re-implemented from wire fields without depending on
//! `bdp-sync-prover`; tests cross-check the byte layout against it.
//!
//! ```text
//! attester_address = keccak256( uncompressed attester_pk without the
//!                               0x04 prefix, 64 bytes )[12..32]
//! payload = version ‖ enclave_pk ‖ rm_digest
//!         ‖ u32le(n) ‖ [u32le(len) ‖ measurement]*
//!         ‖ u32le(n) ‖ [u32le(len) ‖ name ‖ u32le(version)]*
//!         ‖ attester_pk (33, compressed secp256k1)
//!         ‖ enclave_attester_sig (64, version 2 only)
//! signature = secp256k1 recoverable ECDSA over
//!             keccak256(DST ‖ 0x21 ‖ payload), r(32) ‖ s(32) ‖ v(1)
//! ```
//!
//! Nothing wraps the message in an EIP-191 envelope: the domain tag
//! separates it, and L2 verifies the same keccak-then-`ecrecover` way.

use std::fmt;

use ed25519_dalek::{
    Signature as Ed25519Signature, Verifier as _, VerifyingKey as Ed25519VerifyingKey,
};
use k256::ecdsa::signature::hazmat::PrehashVerifier;
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use sha3::{Digest, Keccak256};

use bdp_seal_codec::wire::push_u32;

pub use bdp_seal_codec::address::{AttesterAddress, ATTESTER_ADDRESS_LEN};

use crate::domain::{
    push_len_prefixed, tagged_message, TAG_ATTESTER_BINDING, TAG_DEPLOYMENT_REGISTRATION,
};

// ── Constants ────────────────────────────────────────────────────────────

/// Serialization version of a payload with no enclave binding.
pub const REGISTRATION_VERSION: u8 = 1;

/// Serialization version of a payload whose tail is the enclave's signature
/// over the attester address.
pub const REGISTRATION_VERSION_BOUND: u8 = 2;

/// Length of that signature.
pub const ENCLAVE_SIG_LEN: usize = 64;

/// Length of a compressed secp256k1 public key.
pub const ATTESTER_PUBLIC_KEY_LEN: usize = 33;

/// Length of a recoverable ECDSA signature: `r(32) ‖ s(32) ‖ v(1)`.
pub const SIGNATURE_LEN: usize = 65;

/// What a recovery id is offset by to become the `v` byte: `v ∈ {27, 28}`.
const V_OFFSET: u8 = 27;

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
    /// The attester's secp256k1 public key, compressed. A slice, not a
    /// fixed array: a wire key of the wrong length is a rejection with a
    /// reason, not something the caller has to pre-validate.
    pub attester_public_key: &'a [u8],
    /// Recoverable secp256k1 signature over the payload, `r ‖ s ‖ v`.
    pub signature: &'a [u8],
    /// The enclave's `Ed25519(DST ‖ 0x15 ‖ attester_address)` over the
    /// attester address, when the stream carries one (payload version 2). An
    /// empty slice is the version-1 shape.
    pub enclave_attester_sig: &'a [u8],
}

impl RegistrationFields<'_> {
    /// Canonical payload bytes.
    pub fn payload_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.push(self.version());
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
        out.extend_from_slice(self.enclave_attester_sig);
        out
    }

    /// The version these fields serialize as: 2 when the enclave binding is
    /// present, 1 when it is not.
    pub fn version(&self) -> u8 {
        if self.enclave_attester_sig.is_empty() {
            REGISTRATION_VERSION
        } else {
            REGISTRATION_VERSION_BOUND
        }
    }

    /// The bytes the attester signed.
    pub fn signing_message(&self) -> Vec<u8> {
        tagged_message(TAG_DEPLOYMENT_REGISTRATION, &self.payload_bytes())
    }

    /// The SRA identity claimed by the embedded public key.
    ///
    /// The claim is only sound once [`verify_registration`] has passed; a
    /// key that is not a compressed point is an error, not an address.
    pub fn attester_address(&self) -> Result<AttesterAddress, RegistrationVerificationError> {
        Ok(AttesterAddress::of(&attester_key(
            self.attester_public_key,
        )?))
    }
}

// ── Errors ───────────────────────────────────────────────────────────────

/// Why a registration was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RegistrationVerificationError {
    /// A field could not be decoded.
    #[error("malformed registration: {0}")]
    Malformed(String),
    /// The attester public key is not a 33-byte compressed secp256k1
    /// point.
    #[error("invalid attester public key")]
    InvalidAttesterKey,
    /// The signature is malformed, does not verify under the attester key,
    /// or recovers a different address.
    #[error("registration signature does not verify under the attester key")]
    BadSignature,
    /// The registration certifies a different enclave key.
    #[error("registration certifies a different enclave key")]
    EnclaveKeyMismatch,
    /// The enclave's signature over the attester address is not valid under
    /// the certified enclave key, or names another address: this enclave did
    /// not consent to this attester.
    #[error("the enclave did not sign this attester's address")]
    EnclaveBindingInvalid,
    /// The report's measurement is not in the registered set.
    #[error("registration does not list the report's measurement")]
    MeasurementNotRegistered,
    /// The registration binds a different runtime manifest.
    #[error("registration binds a different runtime manifest digest")]
    ManifestMismatch,
}

// ── Verification ─────────────────────────────────────────────────────────

/// The signature, and that the registration certifies the presented
/// enclave key, measurement and manifest digest.
///
/// Returns the attester address. Whether that attester is *registered* is
/// not decided here: an infrastructure runs one attester, its registry is
/// L2's `AttestersRegistry`, and a verifier that wants membership asks the
/// chain (the transaction processor does); this crate only establishes
/// which attester signed.
///
/// The signature is checked both ways round — recovered against the
/// embedded compressed key, and verified under it. Recovery is what L2
/// does (`ecrecover`); verifying under the disclosed key is what a verifier
/// with no recovery code can do on its own. Requiring both means the two
/// can never disagree about who signed.
pub fn verify_registration(
    reg: &RegistrationFields<'_>,
    enclave_public_key: &[u8; 32],
    measurement: &[u8],
    rm_digest: &[u8; 32],
) -> Result<AttesterAddress, RegistrationVerificationError> {
    let claimed = attester_key(reg.attester_public_key)?;
    let (signature, recovery_id) = split_signature(reg.signature)?;
    let prehash = Keccak256::digest(reg.signing_message());
    claimed
        .verify_prehash(&prehash, &signature)
        .map_err(|_| RegistrationVerificationError::BadSignature)?;
    let recovered = VerifyingKey::recover_from_prehash(&prehash, &signature, recovery_id)
        .map_err(|_| RegistrationVerificationError::BadSignature)?;
    let address = AttesterAddress::of(&recovered);
    if address != AttesterAddress::of(&claimed) {
        return Err(RegistrationVerificationError::BadSignature);
    }

    if reg.enclave_public_key != enclave_public_key {
        return Err(RegistrationVerificationError::EnclaveKeyMismatch);
    }
    if !reg.measurements.iter().any(|m| m.as_slice() == measurement) {
        return Err(RegistrationVerificationError::MeasurementNotRegistered);
    }
    if reg.rm_digest != rm_digest {
        return Err(RegistrationVerificationError::ManifestMismatch);
    }
    verify_enclave_binding(reg, enclave_public_key, &address)?;
    Ok(address)
}

/// The enclave's consent to the attester that certified it, when the stream
/// carries one. A version-1 registration carries none, which is not an error
/// here: L2's registration floor is what makes it one.
fn verify_enclave_binding(
    reg: &RegistrationFields<'_>,
    enclave_public_key: &[u8; 32],
    attester: &AttesterAddress,
) -> Result<(), RegistrationVerificationError> {
    if reg.enclave_attester_sig.is_empty() {
        return Ok(());
    }
    let sig: [u8; ENCLAVE_SIG_LEN] = reg
        .enclave_attester_sig
        .try_into()
        .map_err(|_| RegistrationVerificationError::EnclaveBindingInvalid)?;
    let key = Ed25519VerifyingKey::from_bytes(enclave_public_key)
        .map_err(|_| RegistrationVerificationError::EnclaveBindingInvalid)?;
    key.verify_strict(
        &tagged_message(TAG_ATTESTER_BINDING, attester.as_bytes()),
        &Ed25519Signature::from_bytes(&sig),
    )
    .map_err(|_| RegistrationVerificationError::EnclaveBindingInvalid)
}

/// Parse the disclosed compressed public key.
fn attester_key(bytes: &[u8]) -> Result<VerifyingKey, RegistrationVerificationError> {
    if bytes.len() != ATTESTER_PUBLIC_KEY_LEN {
        return Err(RegistrationVerificationError::InvalidAttesterKey);
    }
    VerifyingKey::from_sec1_bytes(bytes)
        .map_err(|_| RegistrationVerificationError::InvalidAttesterKey)
}

/// Split `r(32) ‖ s(32) ‖ v(1)` into what the curve needs.
///
/// `v` must be 27 or 28 and `s` must be in the lower half of the group
/// order: the malleable twin `(r, n - s, v ^ 1)` of a valid signature must
/// not verify, or the same registration would have two encodings.
fn split_signature(
    signature: &[u8],
) -> Result<(Signature, RecoveryId), RegistrationVerificationError> {
    let bytes: &[u8; SIGNATURE_LEN] = signature
        .try_into()
        .map_err(|_| RegistrationVerificationError::BadSignature)?;
    let recovery_id = bytes[SIGNATURE_LEN - 1]
        .checked_sub(V_OFFSET)
        .filter(|id| *id <= 1)
        .and_then(RecoveryId::from_byte)
        .ok_or(RegistrationVerificationError::BadSignature)?;
    let signature = Signature::from_slice(&bytes[..SIGNATURE_LEN - 1])
        .map_err(|_| RegistrationVerificationError::BadSignature)?;
    if signature.normalize_s().is_some() {
        return Err(RegistrationVerificationError::BadSignature);
    }
    Ok((signature, recovery_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bdp_sync_prover::attestation::TcbComponent;
    use bdp_sync_prover::registration::{
        AttesterKey, RegistrationPayload, ATTESTER_PUBLIC_KEY_LEN as PROVER_PK_LEN,
    };

    const ENCLAVE_PK: [u8; 32] = [0x42; 32];
    const RM: [u8; 32] = [0x5A; 32];

    fn signed() -> (
        AttesterKey,
        bdp_sync_prover::registration::DeploymentRegistration,
    ) {
        let key = AttesterKey::from_seed([9; 32]).expect("valid secp256k1 scalar");
        let reg = key.sign(RegistrationPayload {
            enclave_public_key: ENCLAVE_PK,
            measurements: vec![vec![0x4D; 48]],
            platform_tcb: vec![TcbComponent {
                name: "snp".into(),
                version: 21,
            }],
            rm_digest: RM,
            attester_public_key: [0; PROVER_PK_LEN],
            enclave_attester_sig: None,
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
            enclave_attester_sig: reg
                .payload
                .enclave_attester_sig
                .as_ref()
                .map_or(&[][..], |s| &s[..]),
        }
    }

    fn tcb() -> Vec<(String, u32)> {
        vec![("snp".to_string(), 21)]
    }

    /// The consumer-side half of the binding: the byte layout matches the
    /// prover's version-2 payload, a genuine binding verifies, and a stream
    /// whose registration was re-signed by another attester is refused —
    /// without waiting for L2 to say so.
    #[test]
    fn test_enclave_binding_is_checked_on_the_wire() {
        use ed25519_dalek::{Signer as _, SigningKey};

        let enclave = SigningKey::from_bytes(&[7u8; 32]);
        let enclave_pk = enclave.verifying_key().to_bytes();
        let key = AttesterKey::from_seed([9; 32]).expect("valid secp256k1 scalar");
        let other = AttesterKey::from_seed([11; 32]).expect("valid secp256k1 scalar");

        let signed_for = |addr: &AttesterAddress, signer: &AttesterKey| {
            let sig = enclave
                .sign(&tagged_message(TAG_ATTESTER_BINDING, addr.as_bytes()))
                .to_bytes();
            signer.sign(RegistrationPayload {
                enclave_public_key: enclave_pk,
                measurements: vec![vec![0x4D; 48]],
                platform_tcb: vec![TcbComponent {
                    name: "snp".into(),
                    version: 21,
                }],
                rm_digest: RM,
                attester_public_key: [0; PROVER_PK_LEN],
                enclave_attester_sig: Some(sig),
            })
        };

        let tcb = tcb();
        let reg = signed_for(&key.address(), &key);
        let f = fields(&reg, &tcb);
        assert_eq!(f.version(), REGISTRATION_VERSION_BOUND);
        assert_eq!(f.payload_bytes(), reg.payload.to_bytes());
        assert_eq!(
            verify_registration(&f, &enclave_pk, &[0x4D; 48], &RM).expect("bound"),
            key.address()
        );

        // The enclave consented to `key`; `other` re-signs the same payload.
        let squat = signed_for(&key.address(), &other);
        assert!(matches!(
            verify_registration(&fields(&squat, &tcb), &enclave_pk, &[0x4D; 48], &RM),
            Err(RegistrationVerificationError::EnclaveBindingInvalid)
        ));
    }

    #[test]
    fn test_payload_matches_prover_crate() {
        let (key, reg) = signed();
        let tcb = tcb();
        let f = fields(&reg, &tcb);
        assert_eq!(f.payload_bytes(), reg.payload.to_bytes());
        assert_eq!(f.signing_message(), reg.payload.signing_message());
        assert_eq!(
            f.attester_address().expect("valid key").as_bytes(),
            key.address().as_bytes()
        );
    }

    #[test]
    fn test_wire_lengths_are_the_secp256k1_ones() {
        let (_, reg) = signed();
        assert_eq!(
            reg.payload.attester_public_key.len(),
            ATTESTER_PUBLIC_KEY_LEN
        );
        assert_eq!(reg.signature.len(), SIGNATURE_LEN);
        // Compressed SEC1: an even/odd-y tag over a 32-byte x.
        assert!(matches!(reg.payload.attester_public_key[0], 0x02 | 0x03));
        assert!(matches!(reg.signature[SIGNATURE_LEN - 1], 27 | 28));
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
        // Any case, with or without the prefix, is the same address.
        let bare = hex::encode(address.as_bytes());
        assert_eq!(AttesterAddress::parse(&bare).expect("bare"), address);
        assert_eq!(
            AttesterAddress::parse(&format!("0x{}", bare.to_uppercase())).expect("upper"),
            address
        );
    }

    #[test]
    fn test_each_check_fails_distinctly() {
        let (_key, reg) = signed();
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
    }

    #[test]
    fn test_a_key_of_the_wrong_length_or_off_the_curve_is_refused() {
        let (_key, reg) = signed();
        let tcb = tcb();

        for key in [
            vec![0u8; 32],
            vec![0u8; 64],
            Vec::new(),
            // A compressed tag over an x that is not a field element.
            {
                let mut off_curve = vec![0xff; ATTESTER_PUBLIC_KEY_LEN];
                off_curve[0] = 0x02;
                off_curve
            },
        ] {
            let mut f = fields(&reg, &tcb);
            f.attester_public_key = &key;
            assert_eq!(
                verify_registration(&f, &ENCLAVE_PK, &[0x4D; 48], &RM),
                Err(RegistrationVerificationError::InvalidAttesterKey),
                "key of {} bytes must be refused",
                key.len()
            );
            assert_eq!(
                f.attester_address(),
                Err(RegistrationVerificationError::InvalidAttesterKey)
            );
        }
    }

    #[test]
    fn test_signature_shape_is_enforced() {
        let (_key, reg) = signed();
        let tcb = tcb();

        // Wrong length.
        for len in [64usize, 66] {
            let mut wrong = reg.clone();
            wrong.signature.resize(len, 0);
            assert_eq!(
                verify_registration(&fields(&wrong, &tcb), &ENCLAVE_PK, &[0x4D; 48], &RM),
                Err(RegistrationVerificationError::BadSignature)
            );
        }

        // `v` outside {27, 28}.
        for v in [0u8, 1, 26, 29] {
            let mut wrong_v = reg.clone();
            wrong_v.signature[SIGNATURE_LEN - 1] = v;
            assert_eq!(
                verify_registration(&fields(&wrong_v, &tcb), &ENCLAVE_PK, &[0x4D; 48], &RM),
                Err(RegistrationVerificationError::BadSignature),
                "v = {v} must be refused"
            );
        }

        // The malleable twin (r, n - s, v ^ 1): a valid ECDSA signature for
        // the same key and message, refused so there is one encoding only.
        use k256::elliptic_curve::PrimeField;
        let (signature, recovery_id) = split_signature(&reg.signature).expect("well formed");
        let (r, s) = signature.split_scalars();
        let high = Signature::from_scalars(r.to_repr(), (-*s).to_repr()).expect("scalars");
        let mut malleable = reg.clone();
        malleable.signature[..SIGNATURE_LEN - 1].copy_from_slice(&high.to_bytes());
        malleable.signature[SIGNATURE_LEN - 1] = (recovery_id.to_byte() ^ 1) + V_OFFSET;
        assert_eq!(
            verify_registration(&fields(&malleable, &tcb), &ENCLAVE_PK, &[0x4D; 48], &RM),
            Err(RegistrationVerificationError::BadSignature)
        );
    }

    #[test]
    fn test_a_signature_under_another_key_is_refused() {
        // The signature verifies, but is presented under a different
        // attester's public key: recovery and the disclosed key disagree.
        let (_key, reg) = signed();
        let tcb = tcb();
        let other = AttesterKey::from_seed([11; 32]).expect("valid secp256k1 scalar");
        let other_pk = other.public_key();
        let mut f = fields(&reg, &tcb);
        f.attester_public_key = &other_pk;
        assert_eq!(
            verify_registration(&f, &ENCLAVE_PK, &[0x4D; 48], &RM),
            Err(RegistrationVerificationError::BadSignature)
        );
    }
}
