//! Deployment registration: the attester key certifies the enclave key
//! (design §2.2, §10.3; RFC-0008 Stage 5).
//!
//! Identity is a two-level delegation. The **attester key** is the
//! organisation's long-lived secp256k1 wallet key, whose Ethereum address
//! is the SRA's identity in L2's `AttesterRegistry`; it signs deployment
//! registrations and the requests this provider makes to the fingerprint
//! service. The **enclave key** is an Ed25519 key derived in-TEE and
//! report-bound. A [`DeploymentRegistration`] is the attester's signature
//! over `(enclave_pk, measurement set, platform_tcb, rm_digest)`, so a
//! verifier can answer "which SRA stands behind this enclave?" and notice a
//! silent re-genesis (threat A7): a payload under an enclave key nobody
//! certified is rejected.
//!
//! ```text
//! attester_address = keccak256( uncompressed attester_pk without the
//!                               0x04 prefix, 64 bytes )[12..32]
//!
//! payload = 0x01 (version)
//!         ‖ enclave_pk (32) ‖ rm_digest (32)
//!         ‖ u32le(n) ‖ [ u32le(len) ‖ measurement ]*
//!         ‖ u32le(n) ‖ [ u32le(len) ‖ name ‖ u32le(version) ]*
//!         ‖ attester_pk (33, compressed secp256k1)
//!
//! message   = DST ‖ 0x21 ‖ payload
//! signature = secp256k1 recoverable ECDSA over keccak256(message),
//!             encoded r(32) ‖ s(32) ‖ v(1), v ∈ {27, 28}, s low
//!
//! registration bytes = payload ‖ signature (65)
//! ```
//!
//! **No EIP-191 prefix.** The message is not wrapped in
//! `"\x19Ethereum Signed Message:\n"`: the domain tag `DST ‖ 0x21` already
//! separates this artefact from every other thing the key signs, and L2
//! verifies the registration the same way this module does — hash the
//! canonical bytes with Keccak-256 and `ecrecover` the signer.
//!
//! The attester's Ed25519 *consensus* key that L2 lists next to the address
//! is the attester node's own L2 identity and plays no part here.
//!
//! The registration carries no secrets and is disclosed in every
//! `SyncCommitment`. `bdp-sync-validator` re-implements the layout from wire
//! fields; its tests cross-check against this module.

use std::fmt;
use std::path::Path;
use std::sync::{Arc, RwLock};

use k256::ecdsa::signature::hazmat::PrehashVerifier;
use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use k256::elliptic_curve::zeroize::Zeroizing;
use rand_core::OsRng;
use sha3::{Digest, Keccak256};
use zeroize::Zeroize as _;

use crate::attestation::TcbComponent;
use crate::enclave::EnclaveOperations;
use crate::identity::{tagged_message, SigningTag};

// ── Constants ────────────────────────────────────────────────────────────

/// Serialization version of the registration payload.
pub const REGISTRATION_VERSION: u8 = 1;

/// Length of an attester address in bytes.
pub const ATTESTER_ADDRESS_LEN: usize = 20;

/// Length of a compressed secp256k1 public key.
pub const ATTESTER_PUBLIC_KEY_LEN: usize = 33;

/// Length of a recoverable ECDSA signature: `r(32) ‖ s(32) ‖ v(1)`.
pub const SIGNATURE_LEN: usize = 65;

/// What a recovery id is offset by to become the `v` byte, as Ethereum
/// encodes it: `v ∈ {27, 28}`.
const V_OFFSET: u8 = 27;

/// Length of the attester seed: a 32-byte secp256k1 scalar.
const SEED_LEN: usize = 32;

// ── AttesterAddress ──────────────────────────────────────────────────────

/// The SRA's identity: the Ethereum address of its attester wallet key,
/// `keccak256(uncompressed_pk[1..])[12..32]`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AttesterAddress([u8; ATTESTER_ADDRESS_LEN]);

impl AttesterAddress {
    /// Derive the address of an attester public key.
    ///
    /// The standard Ethereum derivation: Keccak-256 of the 64 bytes of the
    /// uncompressed point (the `0x04` SEC1 tag dropped), last 20 bytes.
    pub fn of(attester_public_key: &VerifyingKey) -> Self {
        let point = attester_public_key.to_encoded_point(false);
        // `as_bytes()` is `0x04 ‖ X(32) ‖ Y(32)`; the tag is not hashed.
        let digest = Keccak256::digest(&point.as_bytes()[1..]);
        let mut out = [0u8; ATTESTER_ADDRESS_LEN];
        out.copy_from_slice(&digest[digest.len() - ATTESTER_ADDRESS_LEN..]);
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

    /// The address in EIP-55 checksummed form, `0x` prefixed.
    ///
    /// The mixed case is a typo check, not a different value: a consumer
    /// that lower-cases it gets [`Display`](fmt::Display) back.
    pub fn to_checksum(&self) -> String {
        let lower = hex::encode(self.0);
        let hash = Keccak256::digest(lower.as_bytes());
        let mut out = String::with_capacity(2 + lower.len());
        out.push_str("0x");
        for (i, c) in lower.char_indices() {
            // EIP-55: upper-case a hex letter when the matching nibble of
            // keccak256(lowercase address) is >= 8.
            let nibble = if i % 2 == 0 {
                hash[i / 2] >> 4
            } else {
                hash[i / 2] & 0x0f
            };
            if nibble >= 8 {
                out.extend(c.to_uppercase());
            } else {
                out.push(c);
            }
        }
        out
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
    /// The attester public key is not a compressed secp256k1 point.
    #[error("invalid attester public key")]
    InvalidAttesterKey,
    /// The signature is not a well-formed recoverable signature, does not
    /// verify under the attester key, or recovers a different address.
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

// ── AttesterKeyError ─────────────────────────────────────────────────────

/// Why an attester key could not be loaded.
///
/// No variant carries key material: a seed that fails to parse is described
/// by its file and its shape, never by its bytes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AttesterKeyError {
    /// The seed file could not be read.
    #[error("cannot read attester key file {path}: {reason}")]
    File { path: String, reason: String },
    /// The file does not hold 32 bytes of hex.
    #[error("attester key file {path} is not a 32-byte hex seed: {reason}")]
    Malformed { path: String, reason: String },
    /// The seed is not a usable secp256k1 scalar (zero, or >= the group
    /// order).
    #[error("attester seed is not a valid secp256k1 scalar")]
    InvalidScalar,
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
    /// The attester's secp256k1 public key, compressed (33 bytes).
    ///
    /// Carried for verifiers that have no key recovery: the address the
    /// signature recovers to must be this key's.
    pub attester_public_key: [u8; ATTESTER_PUBLIC_KEY_LEN],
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
        let attester_public_key = r.array::<ATTESTER_PUBLIC_KEY_LEN>()?;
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
    ///
    /// The signature is over `keccak256` of these bytes; nothing wraps them
    /// in an EIP-191 envelope (see the module docs).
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
    /// Recoverable secp256k1 signature, `r(32) ‖ s(32) ‖ v(1)`.
    pub signature: Vec<u8>,
}

impl DeploymentRegistration {
    /// The SRA identity that issued this registration, as claimed by the
    /// embedded public key.
    ///
    /// The claim is only sound once [`Self::verify_signature`] has passed;
    /// an unparseable key yields `None`.
    pub fn attester_address(&self) -> Option<AttesterAddress> {
        VerifyingKey::from_sec1_bytes(&self.payload.attester_public_key)
            .ok()
            .map(|key| AttesterAddress::of(&key))
    }

    /// Check the signature and return the address that signed.
    ///
    /// Both directions are checked: the signature must verify under the
    /// embedded compressed public key, **and** the address it recovers to
    /// must be that key's address. The recovery is what L2 does
    /// (`ecrecover`); the check under the embedded key is what a verifier
    /// without recovery code can do on its own. Requiring both means the
    /// two can never disagree about who signed.
    ///
    /// This proves the registration is *some* attester's; whether that
    /// attester is registered is L2's `AttesterRegistry`'s question.
    pub fn verify_signature(&self) -> Result<AttesterAddress, RegistrationError> {
        let claimed = VerifyingKey::from_sec1_bytes(&self.payload.attester_public_key)
            .map_err(|_| RegistrationError::InvalidAttesterKey)?;
        verify_recoverable(&self.payload.signing_message(), &self.signature, &claimed)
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
    ) -> Result<AttesterAddress, RegistrationError> {
        let address = self.verify_signature()?;
        self.certifies(
            &enclave.public_key(),
            &enclave.identity_report().measurement,
            enclave.rm_digest(),
        )?;
        Ok(address)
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

// ── Recoverable signatures ───────────────────────────────────────────────

/// Split `r(32) ‖ s(32) ‖ v(1)` into what the curve needs.
///
/// A signature is refused unless `v ∈ {27, 28}` and `s` is in the lower
/// half of the group order: the malleable twin `(r, n - s, v ^ 1)` of a
/// valid signature must not verify, or the same registration would have two
/// distinct encodings.
fn split_signature(signature: &[u8]) -> Result<(Signature, RecoveryId), RegistrationError> {
    let bytes: &[u8; SIGNATURE_LEN] = signature
        .try_into()
        .map_err(|_| RegistrationError::BadSignature)?;
    let recovery_id = bytes[SIGNATURE_LEN - 1]
        .checked_sub(V_OFFSET)
        // Only the two parity ids are encodable; `RecoveryId` would also
        // take 2 and 3 (the x >= n cases), which no signer here produces.
        .filter(|id| *id <= 1)
        .and_then(RecoveryId::from_byte)
        .ok_or(RegistrationError::BadSignature)?;
    let sig = Signature::from_slice(&bytes[..SIGNATURE_LEN - 1])
        .map_err(|_| RegistrationError::BadSignature)?;
    if sig.normalize_s().is_some() {
        return Err(RegistrationError::BadSignature);
    }
    Ok((sig, recovery_id))
}

/// Verify `signature` over `keccak256(message)` under `claimed`, and check
/// that recovery agrees on the signer. Returns the signer's address.
fn verify_recoverable(
    message: &[u8],
    signature: &[u8],
    claimed: &VerifyingKey,
) -> Result<AttesterAddress, RegistrationError> {
    let (sig, recovery_id) = split_signature(signature)?;
    let prehash = Keccak256::digest(message);
    claimed
        .verify_prehash(&prehash, &sig)
        .map_err(|_| RegistrationError::BadSignature)?;
    let recovered = VerifyingKey::recover_from_prehash(&prehash, &sig, recovery_id)
        .map_err(|_| RegistrationError::BadSignature)?;
    let address = AttesterAddress::of(&recovered);
    if address != AttesterAddress::of(claimed) {
        return Err(RegistrationError::BadSignature);
    }
    Ok(address)
}

// ── AttesterKey ──────────────────────────────────────────────────────────

/// The SRA's attester key: the organisation's secp256k1 wallet key.
///
/// Its Ethereum address is the SRA's identity on L2. Every system that
/// speaks for the SRA holds it — it signs deployment registrations here and
/// the provider's requests to the fingerprint service — so it is a
/// deployment secret, not an offline-only root.
///
/// A registration is only as good as the attestation behind it:
/// `cli attester sign` verifies the enclave's identity report before
/// signing, so holding this key does not let a host certify an enclave key
/// that no measured enclave produced.
pub struct AttesterKey(SigningKey);

impl fmt::Debug for AttesterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AttesterKey({})", self.address())
    }
}

impl AttesterKey {
    /// Generate a fresh attester key.
    pub fn generate() -> Self {
        Self(SigningKey::random(&mut OsRng))
    }

    /// Load from the 32-byte secp256k1 scalar.
    pub fn from_seed(seed: [u8; SEED_LEN]) -> Result<Self, AttesterKeyError> {
        SigningKey::from_bytes(&seed.into())
            .map(Self)
            .map_err(|_| AttesterKeyError::InvalidScalar)
    }

    /// Load from a file holding the scalar as hex (whitespace tolerated).
    ///
    /// The file's contents and the decoded seed are zeroized as they leave
    /// scope; the key itself zeroizes its scalar on drop.
    pub fn from_seed_file(path: impl AsRef<Path>) -> Result<Self, AttesterKeyError> {
        let path = path.as_ref();
        let shown = path.display().to_string();
        let text =
            Zeroizing::new(
                std::fs::read_to_string(path).map_err(|e| AttesterKeyError::File {
                    path: shown.clone(),
                    reason: e.to_string(),
                })?,
            );
        let bytes =
            Zeroizing::new(
                hex::decode(text.trim()).map_err(|e| AttesterKeyError::Malformed {
                    path: shown.clone(),
                    reason: e.to_string(),
                })?,
            );
        let seed: [u8; SEED_LEN] =
            (*bytes)
                .as_slice()
                .try_into()
                .map_err(|_| AttesterKeyError::Malformed {
                    path: shown,
                    reason: format!("expected {SEED_LEN} bytes, got {}", bytes.len()),
                })?;
        Self::from_seed(seed)
    }

    /// The 32-byte scalar — secret material, for writing the seed file.
    pub fn seed(&self) -> Zeroizing<[u8; SEED_LEN]> {
        let mut out = [0u8; SEED_LEN];
        out.copy_from_slice(&self.0.to_bytes());
        Zeroizing::new(out)
    }

    /// The attester public key, compressed (33 bytes).
    pub fn public_key(&self) -> [u8; ATTESTER_PUBLIC_KEY_LEN] {
        let point = self.0.verifying_key().to_encoded_point(true);
        let mut out = [0u8; ATTESTER_PUBLIC_KEY_LEN];
        out.copy_from_slice(point.as_bytes());
        out
    }

    /// The SRA identity: this key's Ethereum address.
    pub fn address(&self) -> AttesterAddress {
        AttesterAddress::of(self.0.verifying_key())
    }

    /// Sign `message` recoverably: `r(32) ‖ s(32) ‖ v(1)` over
    /// `keccak256(message)`, low-s, `v ∈ {27, 28}`.
    pub fn sign_message(&self, message: &[u8]) -> [u8; SIGNATURE_LEN] {
        let (sig, recovery_id) = self
            .0
            .sign_prehash_recoverable(&Keccak256::digest(message))
            // Signing a 32-byte prehash with a valid scalar cannot fail;
            // there is no input for a caller to get wrong.
            .expect("keccak256 digest is a valid secp256k1 prehash");
        let mut out = [0u8; SIGNATURE_LEN];
        out[..SIGNATURE_LEN - 1].copy_from_slice(&sig.to_bytes());
        out[SIGNATURE_LEN - 1] = recovery_id.to_byte() + V_OFFSET;
        out
    }

    /// Certify an enclave: sign the payload with `attester_public_key` set
    /// to this key.
    pub fn sign(&self, mut payload: RegistrationPayload) -> DeploymentRegistration {
        payload.attester_public_key = self.public_key();
        let signature = self.sign_message(&payload.signing_message()).to_vec();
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
        let address = registration.verify_for_enclave(enclave)?;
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

    /// The secp256k1 scalar 1 — the canonical known-answer key.
    const SEED_ONE: [u8; 32] = {
        let mut seed = [0u8; 32];
        seed[31] = 1;
        seed
    };

    fn key(seed: [u8; 32]) -> AttesterKey {
        AttesterKey::from_seed(seed).expect("test seed is a valid scalar")
    }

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
            attester_public_key: [0; ATTESTER_PUBLIC_KEY_LEN],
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
        expected.extend_from_slice(&[0; ATTESTER_PUBLIC_KEY_LEN]);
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
        assert_eq!(reg.signature.len(), SIGNATURE_LEN);
        assert_eq!(reg.attester_address(), Some(key.address()));
        assert_eq!(reg.verify_signature().expect("valid"), key.address());

        let again = DeploymentRegistration::from_hex(&reg.to_hex()).expect("hex");
        assert_eq!(again, reg);
        again.verify_signature().expect("valid after round trip");
    }

    #[test]
    fn test_address_of_scalar_one_is_the_known_ethereum_address() {
        // The address of secp256k1 private key 0x00…01, as every Ethereum
        // tool derives it.
        assert_eq!(
            key(SEED_ONE).address().to_string(),
            "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
        );
    }

    #[test]
    fn test_checksummed_address_is_eip55_of_the_lowercase_form() {
        let address = key(SEED_ONE).address();
        assert_eq!(
            address.to_checksum(),
            "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"
        );
        assert_eq!(address.to_checksum().to_lowercase(), address.to_string());
    }

    #[test]
    fn test_checksum_matches_the_eip55_vectors() {
        // The four test vectors of EIP-55 itself.
        for expected in [
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
            "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
            "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
        ] {
            let raw = hex::decode(&expected[2..]).expect("hex");
            let bytes: [u8; ATTESTER_ADDRESS_LEN] = raw.as_slice().try_into().expect("20 bytes");
            assert_eq!(AttesterAddress::from_bytes(bytes).to_checksum(), expected);
        }
    }

    #[test]
    fn test_signature_recovers_the_signing_address() {
        let key = key([7; 32]);
        let reg = key.sign(payload());
        let (sig, recovery_id) = split_signature(&reg.signature).expect("well formed");
        let prehash = Keccak256::digest(reg.payload.signing_message());
        let recovered =
            VerifyingKey::recover_from_prehash(&prehash, &sig, recovery_id).expect("recover");
        assert_eq!(AttesterAddress::of(&recovered), key.address());
        // The compressed key on the wire is the same key.
        assert_eq!(
            VerifyingKey::from_sec1_bytes(&reg.payload.attester_public_key).expect("point"),
            recovered
        );
    }

    #[test]
    fn test_high_s_and_wrong_v_signatures_are_refused() {
        use k256::elliptic_curve::PrimeField;

        let key = AttesterKey::generate();
        let reg = key.sign(payload());

        // The malleable twin: s' = n - s with the recovery bit flipped. It
        // is a valid ECDSA signature for the same message and key, and must
        // still be refused so a registration has one encoding only.
        let (sig, recovery_id) = split_signature(&reg.signature).expect("well formed");
        let (r, s) = sig.split_scalars();
        let high = Signature::from_scalars(r.to_repr(), (-*s).to_repr()).expect("scalars");
        let mut malleable = reg.clone();
        malleable.signature[..SIGNATURE_LEN - 1].copy_from_slice(&high.to_bytes());
        malleable.signature[SIGNATURE_LEN - 1] = (recovery_id.to_byte() ^ 1) + V_OFFSET;
        assert_eq!(
            malleable.verify_signature(),
            Err(RegistrationError::BadSignature)
        );

        // `v` outside {27, 28}: the raw recovery id, and one past the end.
        for v in [0u8, 1, 26, 29, 255] {
            let mut wrong_v = reg.clone();
            wrong_v.signature[SIGNATURE_LEN - 1] = v;
            assert_eq!(
                wrong_v.verify_signature(),
                Err(RegistrationError::BadSignature),
                "v = {v} must be refused"
            );
        }
    }

    #[test]
    fn test_tampering_breaks_the_signature() {
        let key = AttesterKey::generate();
        let mut reg = key.sign(payload());
        reg.payload.rm_digest = [0x00; 32];
        assert_eq!(reg.verify_signature(), Err(RegistrationError::BadSignature));

        // A signature that verifies, presented under someone else's key:
        // recovery and the embedded key disagree, so it is refused.
        let mut swapped = key.sign(payload());
        swapped.payload.attester_public_key = AttesterKey::generate().public_key();
        assert_eq!(
            swapped.verify_signature(),
            Err(RegistrationError::BadSignature)
        );

        // Re-signed by another attester: valid signature, different identity.
        let other = AttesterKey::generate();
        let forged = other.sign(payload());
        forged
            .verify_signature()
            .expect("other attester's own signature");
        assert_ne!(forged.attester_address(), Some(key.address()));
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
            AttesterKey::from_seed(seed).expect("seed").address()
        );

        let short = dir.join("short.seed");
        std::fs::write(&short, hex::encode([7u8; 16])).expect("write");
        let err = AttesterKey::from_seed_file(&short).unwrap_err().to_string();
        assert!(err.contains("got 16"), "{err}");

        let not_hex = dir.join("not-hex.seed");
        std::fs::write(&not_hex, "not a seed at all").expect("write");
        let err = AttesterKey::from_seed_file(&not_hex)
            .unwrap_err()
            .to_string();
        assert!(err.contains("32-byte hex seed"), "{err}");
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

        // A public key that is not a point on the curve: a well-formed
        // compressed tag over an x that is not even a field element.
        let mut bad_key = AttesterKey::generate().sign(payload());
        bad_key.payload.attester_public_key = [0xff; ATTESTER_PUBLIC_KEY_LEN];
        bad_key.payload.attester_public_key[0] = 0x02;
        assert_eq!(bad_key.attester_address(), None);
        assert_eq!(
            bad_key.verify_signature(),
            Err(RegistrationError::InvalidAttesterKey)
        );
    }

    #[test]
    fn test_seed_round_trips_and_rejects_non_scalars() {
        let key = AttesterKey::generate();
        let same = AttesterKey::from_seed(*key.seed()).expect("valid scalar");
        assert_eq!(same.address(), key.address());
        assert_eq!(same.public_key(), key.public_key());

        assert!(matches!(
            AttesterKey::from_seed([0; 32]),
            Err(AttesterKeyError::InvalidScalar)
        ));
        // The group order itself is out of range.
        let n = hex::decode("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
            .expect("hex");
        let n: [u8; 32] = n.as_slice().try_into().expect("32 bytes");
        assert!(matches!(
            AttesterKey::from_seed(n),
            Err(AttesterKeyError::InvalidScalar)
        ));
    }

    #[test]
    fn test_debug_shows_the_address_and_no_key_material() {
        let key = key([7; 32]);
        let shown = format!("{key:?}");
        assert!(shown.contains(&key.address().to_string()));
        assert!(!shown.contains("07070707"));
    }
}
