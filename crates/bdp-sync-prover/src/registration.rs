//! Deployment registration: the attester root certifies the enclave key
//! (design §2.2, §10.3; RFC-0008 Stage 5).
//!
//! Identity is a two-level delegation. The **attester key** is the
//! operator's long-lived root, held off the hot path and never inside an
//! enclave; its address is the operator identity. The **enclave key** is
//! derived in-TEE and report-bound. A [`DeploymentRegistration`] is the
//! attester's signature over `(enclave_pk, measurement set, platform_tcb,
//! rm_digest)`, so a verifier can answer "which operator stands behind
//! this enclave?" and notice a silent re-genesis (threat A7): a payload
//! under an enclave key nobody certified is rejected.
//!
//! ```text
//! attester_address = SHA-256(attester_pk)[..20]
//!
//! payload = 0x01 (version)
//!         ‖ enclave_pk (32) ‖ rm_digest (32)
//!         ‖ u32le(n) ‖ [ u32le(len) ‖ measurement ]*
//!         ‖ u32le(n) ‖ [ u32le(len) ‖ name ‖ u32le(version) ]*
//!         ‖ attester_pk (32)
//!
//! signature = Ed25519_attester( DST ‖ 0x21 ‖ payload )
//!
//! registration bytes = payload ‖ signature (64)
//! ```
//!
//! The registration carries no secrets and is disclosed in every
//! `SyncCommitment`. `bdp-sync-validator` re-implements the layout from wire
//! fields; its tests cross-check against this module.

use std::fmt;
use std::sync::{Arc, RwLock};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use zeroize::Zeroize as _;

use crate::attestation::TcbComponent;
use crate::enclave::EnclaveOperations;
use crate::identity::{tagged_message, SigningTag};

// ── Constants ────────────────────────────────────────────────────────────

/// Serialization version of the registration payload.
pub const REGISTRATION_VERSION: u8 = 1;

/// Length of an attester address in bytes.
pub const ATTESTER_ADDRESS_LEN: usize = 20;

/// Length of an Ed25519 signature.
const SIGNATURE_LEN: usize = 64;

// ── AttesterAddress ──────────────────────────────────────────────────────

/// The operator identity: `SHA-256(attester_pk)[..20]`.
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

    /// Wrap raw address bytes.
    pub fn from_bytes(bytes: [u8; ATTESTER_ADDRESS_LEN]) -> Self {
        Self(bytes)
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

// ── RegistrationError ────────────────────────────────────────────────────

/// Why a registration is unusable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RegistrationError {
    /// The bytes are not a registration this version understands.
    #[error("malformed deployment registration: {0}")]
    Malformed(String),
    /// The attester public key is not a valid Ed25519 point.
    #[error("invalid attester public key")]
    InvalidAttesterKey,
    /// The signature does not verify under the attester key.
    #[error("registration signature does not verify under the attester key")]
    BadSignature,
    /// The registration certifies a different enclave key.
    #[error("registration certifies enclave key {registered}, this enclave is {actual}")]
    EnclaveKeyMismatch { registered: String, actual: String },
    /// The registration's measurement set does not include this measurement.
    #[error("registration does not list measurement {0}")]
    MeasurementNotRegistered(String),
    /// The registration binds a different runtime manifest.
    #[error("registration binds rm_digest {registered}, this enclave booted with {actual}")]
    ManifestMismatch { registered: String, actual: String },
}

// ── RegistrationPayload ──────────────────────────────────────────────────

/// What the attester signs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationPayload {
    /// The in-TEE enclave signing key being certified.
    pub enclave_public_key: [u8; 32],
    /// Accepted launch measurements — more than one allows a rolling
    /// upgrade under mixed measurements (design §9.2).
    pub measurements: Vec<Vec<u8>>,
    /// TCB level recorded from the IDENTITY report at registration.
    pub platform_tcb: Vec<TcbComponent>,
    /// Digest of the runtime manifest the enclave booted with.
    pub rm_digest: [u8; 32],
    /// The attester's Ed25519 public key.
    pub attester_public_key: [u8; 32],
}

impl RegistrationPayload {
    /// Canonical bytes (see module docs).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.push(REGISTRATION_VERSION);
        out.extend_from_slice(&self.enclave_public_key);
        out.extend_from_slice(&self.rm_digest);
        push_u32(&mut out, self.measurements.len());
        for m in &self.measurements {
            push_len_prefixed(&mut out, m);
        }
        push_u32(&mut out, self.platform_tcb.len());
        for c in &self.platform_tcb {
            push_len_prefixed(&mut out, c.name.as_bytes());
            out.extend_from_slice(&c.version.to_le_bytes());
        }
        out.extend_from_slice(&self.attester_public_key);
        out
    }

    /// Parse canonical bytes; returns the payload and the bytes consumed.
    pub fn from_bytes(bytes: &[u8]) -> Result<(Self, usize), RegistrationError> {
        let mut r = Reader { bytes, pos: 0 };
        let version = r.u8()?;
        if version != REGISTRATION_VERSION {
            return Err(RegistrationError::Malformed(format!(
                "unsupported registration version {version}"
            )));
        }
        let enclave_public_key = r.array::<32>()?;
        let rm_digest = r.array::<32>()?;
        let n = r.u32()?;
        let mut measurements = Vec::with_capacity(n);
        for _ in 0..n {
            measurements.push(r.len_prefixed()?.to_vec());
        }
        let n = r.u32()?;
        let mut platform_tcb = Vec::with_capacity(n);
        for _ in 0..n {
            let name = String::from_utf8(r.len_prefixed()?.to_vec())
                .map_err(|e| RegistrationError::Malformed(format!("tcb name: {e}")))?;
            let version = u32::from_le_bytes(r.array::<4>()?);
            platform_tcb.push(TcbComponent { name, version });
        }
        let attester_public_key = r.array::<32>()?;
        Ok((
            Self {
                enclave_public_key,
                measurements,
                platform_tcb,
                rm_digest,
                attester_public_key,
            },
            r.pos,
        ))
    }

    /// The bytes the attester signs: `DST ‖ 0x21 ‖ payload`.
    pub fn signing_message(&self) -> Vec<u8> {
        tagged_message(SigningTag::DeploymentRegistration, &self.to_bytes())
    }
}

// ── DeploymentRegistration ───────────────────────────────────────────────

/// A signed registration: payload plus the attester's signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeploymentRegistration {
    /// What was certified.
    pub payload: RegistrationPayload,
    /// Ed25519 signature under `payload.attester_public_key`.
    pub signature: Vec<u8>,
}

impl DeploymentRegistration {
    /// The operator identity that issued this registration.
    pub fn attester_address(&self) -> AttesterAddress {
        AttesterAddress::of(&self.payload.attester_public_key)
    }

    /// Check the signature under the embedded attester key.
    ///
    /// This proves the registration is *some* attester's; whether that
    /// attester is trusted is the verifier's registry decision.
    pub fn verify_signature(&self) -> Result<(), RegistrationError> {
        let key = VerifyingKey::from_bytes(&self.payload.attester_public_key)
            .map_err(|_| RegistrationError::InvalidAttesterKey)?;
        let sig: [u8; SIGNATURE_LEN] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| RegistrationError::BadSignature)?;
        key.verify_strict(
            &self.payload.signing_message(),
            &Signature::from_bytes(&sig),
        )
        .map_err(|_| RegistrationError::BadSignature)
    }

    /// Check that this registration certifies exactly this enclave: its
    /// key, one of its measurements, and its manifest digest.
    pub fn certifies(
        &self,
        enclave_public_key: &[u8; 32],
        measurement: &[u8],
        rm_digest: &[u8; 32],
    ) -> Result<(), RegistrationError> {
        if self.payload.enclave_public_key != *enclave_public_key {
            return Err(RegistrationError::EnclaveKeyMismatch {
                registered: hex::encode(self.payload.enclave_public_key),
                actual: hex::encode(enclave_public_key),
            });
        }
        if !self
            .payload
            .measurements
            .iter()
            .any(|m| m.as_slice() == measurement)
        {
            return Err(RegistrationError::MeasurementNotRegistered(hex::encode(
                measurement,
            )));
        }
        if self.payload.rm_digest != *rm_digest {
            return Err(RegistrationError::ManifestMismatch {
                registered: hex::encode(self.payload.rm_digest),
                actual: hex::encode(rm_digest),
            });
        }
        Ok(())
    }

    /// Signature check plus [`Self::certifies`] against a live enclave.
    pub fn verify_for_enclave(
        &self,
        enclave: &dyn EnclaveOperations,
    ) -> Result<(), RegistrationError> {
        self.verify_signature()?;
        self.certifies(
            &enclave.public_key(),
            &enclave.identity_report().measurement,
            enclave.rm_digest(),
        )
    }

    /// `payload ‖ signature`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.payload.to_bytes();
        out.extend_from_slice(&self.signature);
        out
    }

    /// Parse `payload ‖ signature`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RegistrationError> {
        let (payload, consumed) = RegistrationPayload::from_bytes(bytes)?;
        let signature = &bytes[consumed..];
        if signature.len() != SIGNATURE_LEN {
            return Err(RegistrationError::Malformed(format!(
                "expected {SIGNATURE_LEN}-byte signature, found {} trailing bytes",
                signature.len()
            )));
        }
        Ok(Self {
            payload,
            signature: signature.to_vec(),
        })
    }

    /// Hex of [`Self::to_bytes`] — the on-disk format.
    pub fn to_hex(&self) -> String {
        hex::encode(self.to_bytes())
    }

    /// Parse the on-disk hex format (surrounding whitespace tolerated).
    pub fn from_hex(text: &str) -> Result<Self, RegistrationError> {
        let bytes = hex::decode(text.trim())
            .map_err(|e| RegistrationError::Malformed(format!("hex: {e}")))?;
        Self::from_bytes(&bytes)
    }
}

// ── AttesterKey ──────────────────────────────────────────────────────────

/// The organisation's attester key (RFC-0015): the credential every system
/// that speaks for the SRA holds — the BDP included, for authenticating to
/// the deduplication committee and L2 — and the key that signs deployment
/// registrations. A registration is only as good as the attestation
/// behind it: `cli attester sign` verifies the enclave's identity report
/// before signing, so holding this key does not let a host certify an
/// enclave key that no measured enclave produced.
pub struct AttesterKey(SigningKey);

impl fmt::Debug for AttesterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AttesterKey({})", self.address())
    }
}

impl AttesterKey {
    /// Generate a fresh attester key.
    pub fn generate() -> Self {
        Self(SigningKey::generate(&mut OsRng))
    }

    /// Load from the 32-byte seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self(SigningKey::from_bytes(&seed))
    }

    /// Load from a file holding the 32-byte seed as hex.
    ///
    /// The file contents, the decoded bytes and the seed are zeroized as
    /// soon as the key is built, so the secret is left in one place — the
    /// returned key — instead of in whatever the reader allocated. The
    /// error never carries the material it failed to parse.
    pub fn from_seed_file(path: impl AsRef<std::path::Path>) -> Result<Self, RegistrationError> {
        let path = path.as_ref();
        let mut text = std::fs::read_to_string(path).map_err(|e| {
            RegistrationError::Malformed(format!("attester key file {}: {e}", path.display()))
        })?;
        let decoded = hex::decode(text.trim());
        text.zeroize();
        let mut decoded = decoded.map_err(|_| {
            RegistrationError::Malformed(format!(
                "attester key file {} must hold 32 hex bytes",
                path.display()
            ))
        })?;
        let mut seed = [0u8; 32];
        if decoded.len() != seed.len() {
            let found = decoded.len();
            decoded.zeroize();
            return Err(RegistrationError::Malformed(format!(
                "attester key file {} holds {found} bytes, a seed is 32",
                path.display()
            )));
        }
        seed.copy_from_slice(&decoded);
        decoded.zeroize();
        let key = Self::from_seed(seed);
        seed.zeroize();
        Ok(key)
    }

    /// The 32-byte seed — secret material for the operator's custody.
    pub fn seed(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// The attester public key.
    pub fn public_key(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    /// The operator identity.
    pub fn address(&self) -> AttesterAddress {
        AttesterAddress::of(&self.public_key())
    }

    /// Certify an enclave: sign the payload with `attester_public_key` set
    /// to this key.
    pub fn sign(&self, mut payload: RegistrationPayload) -> DeploymentRegistration {
        payload.attester_public_key = self.public_key();
        let signature = self.0.sign(&payload.signing_message()).to_bytes().to_vec();
        DeploymentRegistration { payload, signature }
    }
}

// ── RegistrationSlot ─────────────────────────────────────────────────────

/// The registration a running deployment presents, if any.
///
/// Loaded at boot from configuration for the Local profile (whose key is
/// deterministic) and, for per-boot keys, installed after boot once the
/// attester has signed the identity request. Shared between the startup
/// code and the prover, which discloses the current value in every
/// `SyncCommitment`.
#[derive(Debug, Clone, Default)]
pub struct RegistrationSlot {
    inner: Arc<RwLock<Option<DeploymentRegistration>>>,
}

impl RegistrationSlot {
    /// An empty slot: an unregistered deployment.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Install `registration` after checking it certifies `enclave`.
    pub fn install(
        &self,
        registration: DeploymentRegistration,
        enclave: &dyn EnclaveOperations,
    ) -> Result<AttesterAddress, RegistrationError> {
        registration.verify_for_enclave(enclave)?;
        let address = registration.attester_address();
        *self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(registration);
        Ok(address)
    }

    /// The current registration, if one is installed.
    pub fn current(&self) -> Option<DeploymentRegistration> {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

// ── Byte helpers ─────────────────────────────────────────────────────────

fn push_u32(out: &mut Vec<u8>, n: usize) {
    let n = u32::try_from(n).expect("registration field count exceeds u32");
    out.extend_from_slice(&n.to_le_bytes());
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    push_u32(out, bytes.len());
    out.extend_from_slice(bytes);
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], RegistrationError> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| RegistrationError::Malformed("truncated".into()))?;
        let out = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, RegistrationError> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<usize, RegistrationError> {
        let b = self.array::<4>()?;
        usize::try_from(u32::from_le_bytes(b))
            .map_err(|_| RegistrationError::Malformed("count".into()))
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], RegistrationError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn len_prefixed(&mut self) -> Result<&[u8], RegistrationError> {
        let len = self.u32()?;
        self.take(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload() -> RegistrationPayload {
        RegistrationPayload {
            enclave_public_key: [0x42; 32],
            measurements: vec![vec![0x4D; 48], vec![0x4E; 48]],
            platform_tcb: vec![
                TcbComponent {
                    name: "snp".into(),
                    version: 21,
                },
                TcbComponent {
                    name: "microcode".into(),
                    version: 209,
                },
            ],
            rm_digest: [0x5A; 32],
            attester_public_key: [0; 32],
        }
    }

    #[test]
    fn test_payload_layout_is_pinned_and_round_trips() {
        let p = payload();
        let bytes = p.to_bytes();
        let mut expected = vec![0x01];
        expected.extend_from_slice(&[0x42; 32]);
        expected.extend_from_slice(&[0x5A; 32]);
        expected.extend_from_slice(&2u32.to_le_bytes());
        for m in [[0x4D; 48], [0x4E; 48]] {
            expected.extend_from_slice(&48u32.to_le_bytes());
            expected.extend_from_slice(&m);
        }
        expected.extend_from_slice(&2u32.to_le_bytes());
        expected.extend_from_slice(&3u32.to_le_bytes());
        expected.extend_from_slice(b"snp");
        expected.extend_from_slice(&21u32.to_le_bytes());
        expected.extend_from_slice(&9u32.to_le_bytes());
        expected.extend_from_slice(b"microcode");
        expected.extend_from_slice(&209u32.to_le_bytes());
        expected.extend_from_slice(&[0; 32]);
        assert_eq!(bytes, expected);

        let (parsed, consumed) = RegistrationPayload::from_bytes(&bytes).expect("parse");
        assert_eq!(parsed, p);
        assert_eq!(consumed, bytes.len());
        assert_eq!(p.signing_message()[14], 0x21);
    }

    #[test]
    fn test_sign_verify_and_round_trip_hex() {
        let key = AttesterKey::generate();
        let reg = key.sign(payload());
        assert_eq!(reg.payload.attester_public_key, key.public_key());
        assert_eq!(reg.attester_address(), key.address());
        reg.verify_signature().expect("valid");

        let again = DeploymentRegistration::from_hex(&reg.to_hex()).expect("hex");
        assert_eq!(again, reg);
        again.verify_signature().expect("valid after round trip");
    }

    #[test]
    fn test_tampering_breaks_the_signature() {
        let key = AttesterKey::generate();
        let mut reg = key.sign(payload());
        reg.payload.rm_digest = [0x00; 32];
        assert_eq!(reg.verify_signature(), Err(RegistrationError::BadSignature));

        // Re-signed by another attester: valid signature, different identity.
        let other = AttesterKey::generate();
        let forged = other.sign(payload());
        forged
            .verify_signature()
            .expect("other attester's own signature");
        assert_ne!(forged.attester_address(), key.address());
    }

    /// The seed file is the operator's credential: it loads to the same key
    /// as the seed, and a file that is not one is refused without echoing
    /// what it held.
    #[test]
    fn test_attester_key_from_seed_file() {
        let dir = std::env::temp_dir().join(format!("bdp-attester-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let seed = [7u8; 32];
        let good = dir.join("attester.seed");
        std::fs::write(&good, format!("{}\n", hex::encode(seed))).expect("write");
        assert_eq!(
            AttesterKey::from_seed_file(&good).expect("loads").address(),
            AttesterKey::from_seed(seed).address()
        );

        let short = dir.join("short.seed");
        std::fs::write(&short, hex::encode([7u8; 16])).expect("write");
        let err = AttesterKey::from_seed_file(&short).unwrap_err().to_string();
        assert!(err.contains("16 bytes"), "{err}");

        let not_hex = dir.join("not-hex.seed");
        std::fs::write(&not_hex, "not a seed at all").expect("write");
        let err = AttesterKey::from_seed_file(&not_hex)
            .unwrap_err()
            .to_string();
        assert!(err.contains("32 hex bytes"), "{err}");
        assert!(
            !err.contains("not a seed"),
            "the error echoes the file: {err}"
        );

        let err = AttesterKey::from_seed_file(dir.join("missing.seed"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("missing.seed"), "{err}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn test_certifies_checks_key_measurement_and_manifest() {
        let reg = AttesterKey::generate().sign(payload());
        assert!(reg.certifies(&[0x42; 32], &[0x4E; 48], &[0x5A; 32]).is_ok());
        assert!(matches!(
            reg.certifies(&[0x43; 32], &[0x4E; 48], &[0x5A; 32]),
            Err(RegistrationError::EnclaveKeyMismatch { .. })
        ));
        assert!(matches!(
            reg.certifies(&[0x42; 32], &[0x00; 48], &[0x5A; 32]),
            Err(RegistrationError::MeasurementNotRegistered(_))
        ));
        assert!(matches!(
            reg.certifies(&[0x42; 32], &[0x4E; 48], &[0x00; 32]),
            Err(RegistrationError::ManifestMismatch { .. })
        ));
    }

    #[test]
    fn test_malformed_inputs_are_rejected() {
        assert!(matches!(
            DeploymentRegistration::from_bytes(&[]),
            Err(RegistrationError::Malformed(_))
        ));
        let mut bytes = AttesterKey::generate().sign(payload()).to_bytes();
        bytes[0] = 0x02;
        assert!(matches!(
            DeploymentRegistration::from_bytes(&bytes),
            Err(RegistrationError::Malformed(_))
        ));
        let mut short = AttesterKey::generate().sign(payload()).to_bytes();
        short.truncate(short.len() - 1);
        assert!(matches!(
            DeploymentRegistration::from_bytes(&short),
            Err(RegistrationError::Malformed(_))
        ));
        assert!(DeploymentRegistration::from_hex("zz").is_err());
    }

    #[test]
    fn test_attester_address_is_first_20_bytes_of_sha256() {
        let key = AttesterKey::from_seed([7; 32]);
        let digest = Sha256::digest(key.public_key());
        assert_eq!(key.address().as_bytes()[..], digest[..20]);
        assert_eq!(key.address().to_string().len(), 2 + 40);
        assert!(!format!("{key:?}").contains("07070707"));
    }
}
