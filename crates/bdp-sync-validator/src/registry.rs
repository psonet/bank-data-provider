//! The verifier registry (RFC-0013 Stage 2): one reviewed document that
//! carries a verifier's policy instead of a set of command-line flags.
//!
//! ```json
//! {
//!   "schema_version": 1,
//!   "require_production": true,
//!   "attesters_offline": [ { "address": "0x5e4a…", "label": "Acme Bank Operations" } ],
//!   "attesters_source":  "l2:psonet-mainnet/AttesterRegistry@block 1234567",
//!   "measurements": [ { "measurement": "8c1e…", "label": "bdp v1.4.0 · 2 vCPU · EPYC-Milan · qemu", "platform": "snp" } ],
//!   "revoked_measurements": [ "3f77… (a withdrawn release, never accepted)" ],
//!   "tcb_floors":   { "snp": 21, "microcode": 209 },
//!   "srs_digests":  [ "61c0…" ],
//!   "binaries":     [ { "name": "plaid-server", "sha256": "…" } ],
//!   "upstream_pins": { "teller": [ "sha256 of the DER of the CA the deployment may trust" ] },
//!   "release_signers": [ { "public_key": "ed25519 hex", "label": "release_signer release key" } ],
//!   "signatures": [ { "signer": "ed25519 hex", "signature": "hex", "label": "release_signer release 1.4.0" } ]
//!   "fs_committees": [ { "id": "psonet-fs-mainnet", "handle_dst": "BDP-FS-HANDLE-V1-BLS12381G1_XMD:SHA-256_SSWU_RO_", "group_keys": { "1": "8f2c…" } } ]
//! }
//! ```
//!
//! A release fragment is **signed** (RFC-0016 stage 2): `signatures` carries
//! Ed25519 signatures over its `measurements` and `binaries`. Two kinds of
//! document are merged, and the distinction is the verifier's, not the
//! file's: **policy** documents are the verifier's own (they are the only
//! source of `release_signers` and of every trust-expanding list), and
//! **fragments** are what a release publishes — a fragment contributes
//! only its `measurements` and `binaries`, and only when a listed release
//! signer signed it; anything else it carries is dropped.
//!
//! `fs_committees` names the deduplication committees this verifier trusts
//! (RFC-0015). It is not just a key list: the entry carries everything the
//! prover hashes into the runtime manifest's `fs_committee` pin, so a
//! verifier recomputes that pin ([`CommitteeEntry::pin`]) and can tell
//! *which* committee a deployment seals against instead of only that it
//! pinned something. Each `group_keys` value must be a compressed
//! BLS12-381 G2 point, checked when the document loads; the shipped
//! template `deploy/verifier/registry.example.json` therefore carries the
//! G2 generator as its placeholder key — a valid point that no committee
//! uses, and which an operator replaces along with the id.
//!
//! Several registries merge (a verifier's own policy plus a release's
//! published measurements): lists union, floors take the maximum, and
//! `require_production` holds if any file sets it. From the merged
//! document the existing policy objects are derived.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use ark_bls12_381::G2Affine;
use ark_serialize::CanonicalDeserialize;
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::manifest::SourcePolicy;
use crate::policy::AttestationPolicy;
use crate::registration::AttesterAddress;

/// The registry schema this version reads and writes.
pub const REGISTRY_SCHEMA_VERSION: u32 = 1;

/// Domain of the runtime manifest's committee pin (RFC-0015). Must equal
/// the prover's `COMMITTEE_PIN_DOMAIN`; a test cross-checks the whole pin
/// against `bdp_sync_prover::seal::CommitteeKeys::pin`.
const COMMITTEE_PIN_DOMAIN: &[u8] = b"bdp-fs-committee-v1";

/// The hash-to-curve tag a committee entry means when it names none; must
/// equal the prover's `DEFAULT_HANDLE_DST`.
pub const DEFAULT_HANDLE_DST: &[u8] = b"BDP-FS-HANDLE-V1-BLS12381G1_XMD:SHA-256_SSWU_RO_";

/// A committee key is a compressed BLS12-381 G2 point.
const GROUP_KEY_LEN: usize = 96;

/// A trusted operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttesterEntry {
    /// The attester address, hex with or without `0x`.
    pub address: String,
    #[serde(default)]
    pub label: String,
}

/// An accepted launch measurement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeasurementEntry {
    /// Hex; 48 bytes for SEV-SNP, 32 for the local profile.
    pub measurement: String,
    #[serde(default)]
    pub label: String,
    /// `snp` or `local`; informational.
    #[serde(default)]
    pub platform: Option<String>,
}

/// A published release binary digest; informational for a verifier, the
/// link between a launch measurement and what runs inside (design §9.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BinaryEntry {
    pub name: String,
    pub sha256: String,
}

/// A key whose signature makes a release fragment's measurements count
/// (RFC-0016 stage 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseSignerEntry {
    /// Ed25519 public key, hex (32 bytes).
    pub public_key: String,
    #[serde(default)]
    pub label: String,
}

/// A signature over a document's `measurements` and `binaries`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseSignature {
    /// Ed25519 public key of the signer, hex (32 bytes).
    pub signer: String,
    /// Ed25519 signature, hex (64 bytes), over [`release_signing_message`].
    pub signature: String,
    #[serde(default)]
    pub label: String,
}

/// Domain label of the release signature.
pub const RELEASE_SIGNING_DOMAIN: &[u8] = b"bdp-release-registry-v1";

/// A merged set of registries, with what was left out and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergedRegistries {
    pub registry: VerifierRegistry,
    /// Fragments (by index in the fragment list) whose measurements and
    /// binaries were dropped because no accepted release signer signed them.
    pub ignored: Vec<IgnoredFragment>,
    /// Fragments (by index) that carried policy fields — attesters,
    /// signers, pins, digests, keys, floors — which were dropped because a
    /// fragment has no say over them.
    pub stripped: Vec<usize>,
    /// No release signer is listed in any policy document: fragments'
    /// measurements were accepted without a signature check.
    pub unsigned_fragments_accepted: bool,
}

/// A fragment whose measurements did not count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IgnoredFragment {
    pub index: usize,
    pub measurements: usize,
    pub binaries: usize,
    pub reason: String,
}

/// A deduplication committee this verifier trusts (RFC-0015).
///
/// The three fields are exactly what the prover hashes into the runtime
/// manifest's `fs_committee`, in that order, so [`Self::pin`] recomputes
/// the pin a stream discloses. Anything else about the committee — how it
/// is governed, where its keys come from — is outside this document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitteeEntry {
    /// The committee's identity, byte for byte as the deployment configures
    /// it (`fingerprint.committee.id`).
    pub id: String,
    /// Its hash-to-curve tag; [`DEFAULT_HANDLE_DST`] when absent, as on the
    /// prover side.
    #[serde(default)]
    pub handle_dst: Option<String>,
    /// Its threshold public key per signing epoch (hex, 96 bytes), for
    /// verifying `BatchSeal.settle_sig`.
    #[serde(default)]
    pub group_keys: BTreeMap<u32, String>,
}

impl CommitteeEntry {
    /// The tag this entry means: its own, or the default.
    pub fn dst(&self) -> &[u8] {
        self.handle_dst
            .as_ref()
            .map_or(DEFAULT_HANDLE_DST, |d| d.as_bytes())
    }

    /// `SHA-256("bdp-fs-committee-v1" ‖ lp(id) ‖ lp(dst) ‖ [u32le(epoch) ‖
    /// lp(key)]*)`: the value a deployment sealing against this committee
    /// pins in its runtime manifest (`fs_committee`).
    ///
    /// The epochs hash in ascending order, which is how the prover's
    /// `BTreeMap` yields them. Every byte matters: a key added, removed or
    /// retyped, or a different tag, is a different committee to a verifier
    /// and forces the deployment to re-register (RFC-0015).
    ///
    /// # Errors
    ///
    /// [`RegistryError::InvalidHex`] when a key is not 96 hex-encoded bytes,
    /// [`RegistryError::InvalidCommittee`] when it is not a compressed
    /// BLS12-381 G2 point.
    pub fn pin(&self) -> Result<[u8; 32], RegistryError> {
        let mut h = Sha256::new();
        h.update(COMMITTEE_PIN_DOMAIN);
        push_len_prefixed(&mut h, self.id.as_bytes());
        push_len_prefixed(&mut h, self.dst());
        for (epoch, key) in &self.group_keys {
            let key = self.decode_group_key(*epoch, key)?;
            h.update(epoch.to_le_bytes());
            push_len_prefixed(&mut h, &key);
        }
        Ok(h.finalize().into())
    }

    /// This committee's key for `epoch`, if it has a usable one.
    pub fn group_key(&self, epoch: u32) -> Option<Vec<u8>> {
        self.group_keys
            .get(&epoch)
            .and_then(|k| self.decode_group_key(epoch, k).ok())
    }

    /// The bytes of one `group_keys` entry: 96 hex-encoded bytes that
    /// deserialize as a compressed BLS12-381 G2 point.
    ///
    /// The curve check is why a mistyped key is an `InvalidCommittee` at
    /// load and not a `settle_sig FAILED` in the middle of a stream, where
    /// it would be indistinguishable from a forged seal: a key that is not
    /// a point verifies nothing, and the deployment's prover refuses the
    /// same bytes at boot (AR-2). `deserialize_compressed` is what performs
    /// the on-curve and prime-order subgroup checks.
    ///
    /// # Errors
    ///
    /// [`RegistryError::InvalidHex`] when the value is not 96 hex-encoded
    /// bytes, [`RegistryError::InvalidCommittee`] naming `epoch` when those
    /// bytes are not a compressed G2 point.
    fn decode_group_key(&self, epoch: u32, key: &str) -> Result<Vec<u8>, RegistryError> {
        let bytes = decode_hex("fs_committees.group_keys", key, Some(&[GROUP_KEY_LEN]))?;
        if let Err(e) = G2Affine::deserialize_compressed(bytes.as_slice()) {
            return Err(RegistryError::InvalidCommittee {
                id: self.id.clone(),
                reason: format!(
                    "group_keys epoch {epoch} is not a compressed BLS12-381 G2 point: {e}"
                ),
            });
        }
        Ok(bytes)
    }
}

/// The prover's length prefix: `u32le(len) ‖ bytes`.
fn push_len_prefixed(h: &mut Sha256, bytes: &[u8]) {
    #[allow(clippy::cast_possible_truncation)] // ids, tags and keys are short
    let len = bytes.len() as u32;
    h.update(len.to_le_bytes());
    h.update(bytes);
}

/// A verifier's policy as a document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifierRegistry {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Apply the production source policy and attestation baseline.
    #[serde(default)]
    pub require_production: bool,
    /// Offline mirror of the L2 `AttesterRegistry`: the attester addresses
    /// whose registrations this verifier accepts. The design's membership
    /// rule is a lookup in that contract, not a roster; this list exists
    /// only because verifiers cannot query L2 yet, so it must be copied from
    /// the contract and `attesters_source` must say from where. Under
    /// `require_production` a non-empty list without a source is refused.
    #[serde(default)]
    pub attesters_offline: Vec<AttesterEntry>,
    /// Where `attesters_offline` was copied from: chain, contract and block
    /// (free text, e.g. `l2:psonet-mainnet/AttesterRegistry@block 1234567`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attesters_source: Option<String>,
    #[serde(default)]
    pub measurements: Vec<MeasurementEntry>,
    /// Launch measurements this verifier has withdrawn (hex, same shape as
    /// `measurements`; RFC-0016). A policy field: a signed release fragment
    /// cannot be unsigned once published, so a withdrawn release is named
    /// here. Every entry is removed from the merged `measurements` whatever
    /// document carried it and whoever signed it, and is never accepted.
    #[serde(default)]
    pub revoked_measurements: Vec<String>,
    /// Minimum version per TCB component name (`bootloader`, `tee`, `snp`,
    /// `microcode`).
    #[serde(default)]
    pub tcb_floors: BTreeMap<String, u32>,
    /// Accepted KZG SRS digests (hex, 32 bytes). Empty means any SRS the
    /// source policy allows.
    #[serde(default)]
    pub srs_digests: Vec<String>,
    #[serde(default)]
    pub binaries: Vec<BinaryEntry>,
    /// The deduplication committees this verifier trusts (RFC-0015): each
    /// entry both names a committee (so its manifest pin can be recomputed)
    /// and carries its keys per signing epoch. Empty means the verifier
    /// trusts no committee, and the production source policy then rejects
    /// every stream: a production verifier must say which committee it
    /// accepts.
    #[serde(default)]
    pub fs_committees: Vec<CommitteeEntry>,
    /// Per provider, the accepted upstream CA pins (hex SHA-256 of the DER
    /// certificate; RFC-0016). A provider listed here may only be pinned
    /// to these; one not listed may be pinned to anything.
    #[serde(default)]
    pub upstream_pins: BTreeMap<String, Vec<String>>,
    /// Keys whose signature a release fragment must carry for its
    /// measurements and binaries to count (RFC-0016). Empty means any
    /// document's measurements count.
    #[serde(default)]
    pub release_signers: Vec<ReleaseSignerEntry>,
    /// Signatures over this document's `measurements` and `binaries`.
    #[serde(default)]
    pub signatures: Vec<ReleaseSignature>,
    /// Chip ids (hex, 64 bytes) this verifier no longer trusts (RFC-0016).
    #[serde(default)]
    pub revoked_chip_ids: Vec<String>,
    /// AMD certificate revocation lists, PEM (`-----BEGIN X509 CRL-----`)
    /// or base64 DER, one per product (RFC-0016). The one issued by a
    /// chain's ARK is verified under it and consulted.
    #[serde(default)]
    pub amd_crls: Vec<String>,
    /// Local-profile signing keys (P-384 SEC1, hex) this verifier accepts
    /// (RFC-0016). Empty means any.
    #[serde(default)]
    pub local_attestation_keys: Vec<String>,
}

fn default_schema_version() -> u32 {
    REGISTRY_SCHEMA_VERSION
}

impl Default for VerifierRegistry {
    fn default() -> Self {
        Self {
            schema_version: REGISTRY_SCHEMA_VERSION,
            require_production: false,
            attesters_offline: Vec::new(),
            attesters_source: None,
            measurements: Vec::new(),
            revoked_measurements: Vec::new(),
            tcb_floors: BTreeMap::new(),
            srs_digests: Vec::new(),
            binaries: Vec::new(),
            fs_committees: Vec::new(),
            upstream_pins: BTreeMap::new(),
            release_signers: Vec::new(),
            signatures: Vec::new(),
            revoked_chip_ids: Vec::new(),
            amd_crls: Vec::new(),
            local_attestation_keys: Vec::new(),
        }
    }
}

/// Why a registry could not be used.
#[derive(Debug)]
pub enum RegistryError {
    /// A production policy carries an offline mirror of governance state
    /// without saying where it was copied from.
    MissingMirrorSource(&'static str),
    Io {
        path: String,
        error: std::io::Error,
    },
    Json(serde_json::Error),
    UnsupportedSchema(u32),
    /// A hex field did not decode, or had a wrong length.
    InvalidHex {
        field: &'static str,
        value: String,
        reason: String,
    },
    InvalidAttester {
        address: String,
        reason: String,
    },
    /// A `signatures` entry does not verify over the document's
    /// measurements and binaries.
    BadReleaseSignature {
        signer: String,
    },
    /// `require_production` is set, release fragments were handed in, and
    /// no policy document lists a release signer to check them against.
    UnsignedFragmentsUnderProduction {
        fragments: usize,
    },
    /// A committee entry cannot be pinned (RFC-0015).
    InvalidCommittee {
        id: String,
        reason: String,
    },
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingMirrorSource(field) => write!(
                f,
                "registry {field} is set under require_production but attesters_source does not \
                 say which L2 AttesterRegistry state it mirrors"
            ),
            Self::Io { path, error } => write!(f, "registry {path}: {error}"),
            Self::Json(e) => write!(f, "registry is not valid JSON: {e}"),
            Self::UnsupportedSchema(v) => write!(
                f,
                "registry schema_version {v} is not supported (this build reads {REGISTRY_SCHEMA_VERSION})"
            ),
            Self::InvalidHex {
                field,
                value,
                reason,
            } => write!(f, "registry {field} '{value}': {reason}"),
            Self::InvalidAttester { address, reason } => {
                write!(f, "registry attester '{address}': {reason}")
            }
            Self::BadReleaseSignature { signer } => write!(
                f,
                "release signature by {signer} does not verify over the document's measurements and binaries"
            ),
            Self::UnsignedFragmentsUnderProduction { fragments } => write!(
                f,
                "require_production with {fragments} release fragment(s) but no release_signers \
                 in the policy: unsigned fragments are refused under production; list the \
                 release signing key under release_signers"
            ),
            Self::InvalidCommittee { id, reason } => {
                write!(f, "registry fs_committees '{id}': {reason}")
            }
        }
    }
}

impl std::error::Error for RegistryError {}

fn decode_hex(
    field: &'static str,
    value: &str,
    len: Option<&[usize]>,
) -> Result<Vec<u8>, RegistryError> {
    let bytes = hex::decode(value.trim().trim_start_matches("0x")).map_err(|e| {
        RegistryError::InvalidHex {
            field,
            value: value.to_string(),
            reason: e.to_string(),
        }
    })?;
    if let Some(lens) = len {
        if !lens.contains(&bytes.len()) {
            return Err(RegistryError::InvalidHex {
                field,
                value: value.to_string(),
                reason: format!(
                    "expected {} bytes, got {}",
                    lens.iter()
                        .map(|l| l.to_string())
                        .collect::<Vec<_>>()
                        .join(" or "),
                    bytes.len()
                ),
            });
        }
    }
    Ok(bytes)
}

impl VerifierRegistry {
    /// Parse and validate a registry document.
    pub fn from_json(text: &str) -> Result<Self, RegistryError> {
        let registry: Self = serde_json::from_str(text).map_err(RegistryError::Json)?;
        registry.validate()?;
        Ok(registry)
    }

    /// Read and validate a registry file.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, RegistryError> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path).map_err(|error| RegistryError::Io {
            path: path.display().to_string(),
            error,
        })?;
        Self::from_json(&text)
    }

    /// Serialize for publication (Stage 3 writes release fragments).
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("registry serializes")
    }

    /// Every hex field decodes with the right length and every attester
    /// address parses.
    pub fn validate(&self) -> Result<(), RegistryError> {
        if self.schema_version != REGISTRY_SCHEMA_VERSION {
            return Err(RegistryError::UnsupportedSchema(self.schema_version));
        }
        self.trusted_attesters()?;
        self.check_offline_mirrors()?;
        self.measurement_bytes()?;
        self.revoked_measurement_bytes()?;
        self.srs_digest_bytes()?;
        for b in &self.binaries {
            decode_hex("binaries.sha256", &b.sha256, Some(&[32]))?;
        }
        self.upstream_pin_bytes()?;
        self.committee_pins()?;
        for signer in &self.release_signers {
            decode_hex(
                "release_signers.public_key",
                &signer.public_key,
                Some(&[32]),
            )?;
        }
        self.verified_release_signers()?;
        self.revoked_chip_id_bytes()?;
        self.amd_crl_bytes()?;
        self.local_attestation_key_bytes()?;
        Ok(())
    }

    /// The revoked chip ids as bytes.
    pub fn revoked_chip_id_bytes(&self) -> Result<Vec<Vec<u8>>, RegistryError> {
        self.revoked_chip_ids
            .iter()
            .map(|c| decode_hex("revoked_chip_ids", c, Some(&[64])))
            .collect()
    }

    /// The AMD CRLs as DER (a PEM entry may hold several).
    pub fn amd_crl_bytes(&self) -> Result<Vec<Vec<u8>>, RegistryError> {
        use base64::Engine as _;
        let per_entry: Vec<Vec<Vec<u8>>> = self
            .amd_crls
            .iter()
            .map(|text| {
                let bytes = if text.contains("-----BEGIN") {
                    text.as_bytes().to_vec()
                } else {
                    base64::engine::general_purpose::STANDARD
                        .decode(text.trim().as_bytes())
                        .map_err(|e| RegistryError::InvalidHex {
                            field: "amd_crls",
                            value: text.chars().take(24).collect(),
                            reason: format!("neither PEM nor base64: {e}"),
                        })?
                };
                // `crl_ders` parses every result as a `CertificateList`, so
                // a file that is not a revocation list is refused here.
                let ders = crate::crl::crl_ders(&bytes).map_err(|e| RegistryError::InvalidHex {
                    field: "amd_crls",
                    value: text.chars().take(24).collect(),
                    reason: e.to_string(),
                })?;
                Ok(ders)
            })
            .collect::<Result<_, _>>()?;
        Ok(per_entry.into_iter().flatten().collect())
    }

    /// The accepted local-profile signing keys as SEC1 bytes.
    pub fn local_attestation_key_bytes(&self) -> Result<Vec<Vec<u8>>, RegistryError> {
        self.local_attestation_keys
            .iter()
            .map(|k| decode_hex("local_attestation_keys", k, Some(&[33, 49, 65, 97])))
            .collect()
    }

    /// The bytes a release signature covers: the domain label, then every
    /// measurement (bytes and platform) and every binary (name and digest)
    /// in document order, length-prefixed. Labels are not covered, so a
    /// verifier may annotate a signed fragment without breaking it.
    pub fn release_signing_message(&self) -> Result<Vec<u8>, RegistryError> {
        fn lp(out: &mut Vec<u8>, bytes: &[u8]) {
            out.extend_from_slice(&u32::try_from(bytes.len()).expect("fits").to_le_bytes());
            out.extend_from_slice(bytes);
        }
        let mut out = Vec::new();
        lp(&mut out, RELEASE_SIGNING_DOMAIN);
        out.extend_from_slice(
            &u32::try_from(self.measurements.len())
                .expect("fits")
                .to_le_bytes(),
        );
        for m in &self.measurements {
            lp(
                &mut out,
                &decode_hex("measurements.measurement", &m.measurement, Some(&[32, 48]))?,
            );
            lp(&mut out, m.platform.as_deref().unwrap_or("").as_bytes());
        }
        out.extend_from_slice(
            &u32::try_from(self.binaries.len())
                .expect("fits")
                .to_le_bytes(),
        );
        for b in &self.binaries {
            lp(&mut out, b.name.as_bytes());
            lp(
                &mut out,
                &decode_hex("binaries.sha256", &b.sha256, Some(&[32]))?,
            );
        }
        Ok(out)
    }

    /// Append a signature by `key` over this document's measurements and
    /// binaries (what a release pipeline does; RFC-0016 stage 2).
    pub fn sign_release(&mut self, key: &SigningKey, label: &str) -> Result<(), RegistryError> {
        let message = self.release_signing_message()?;
        let signature = key.sign(&message);
        self.signatures.push(ReleaseSignature {
            signer: hex::encode(key.verifying_key().as_bytes()),
            signature: hex::encode(signature.to_bytes()),
            label: label.to_string(),
        });
        Ok(())
    }

    /// The public keys whose signature verifies over this document. A
    /// signature that does not verify is an error: a tampered fragment is
    /// refused, not quietly demoted.
    pub fn verified_release_signers(&self) -> Result<Vec<[u8; 32]>, RegistryError> {
        if self.signatures.is_empty() {
            return Ok(Vec::new());
        }
        let message = self.release_signing_message()?;
        let mut signers = Vec::with_capacity(self.signatures.len());
        for s in &self.signatures {
            let pk: [u8; 32] = decode_hex("signatures.signer", &s.signer, Some(&[32]))?
                .try_into()
                .expect("length checked");
            let sig = decode_hex("signatures.signature", &s.signature, Some(&[64]))?;
            let key = VerifyingKey::from_bytes(&pk).map_err(|e| RegistryError::InvalidHex {
                field: "signatures.signer",
                value: s.signer.clone(),
                reason: e.to_string(),
            })?;
            let sig = Signature::from_slice(&sig).expect("length checked");
            if key.verify(&message, &sig).is_err() {
                return Err(RegistryError::BadReleaseSignature {
                    signer: s.signer.clone(),
                });
            }
            signers.push(pk);
        }
        Ok(signers)
    }

    /// The accepted release signers' public keys.
    pub fn release_signer_keys(&self) -> Result<Vec<[u8; 32]>, RegistryError> {
        self.release_signers
            .iter()
            .map(|e| {
                decode_hex("release_signers.public_key", &e.public_key, Some(&[32]))
                    .map(|b| b.try_into().expect("length checked"))
            })
            .collect()
    }

    /// Whether this document carries anything a fragment has no say over.
    fn carries_policy_fields(&self) -> bool {
        self.require_production
            || !self.attesters_offline.is_empty()
            || self.attesters_source.is_some()
            || !self.revoked_measurements.is_empty()
            || !self.tcb_floors.is_empty()
            || !self.srs_digests.is_empty()
            || !self.fs_committees.is_empty()
            || !self.upstream_pins.is_empty()
            || !self.release_signers.is_empty()
            || !self.revoked_chip_ids.is_empty()
            || !self.amd_crls.is_empty()
            || !self.local_attestation_keys.is_empty()
    }

    /// Merge the verifier's `policy` documents and the release `fragments`
    /// it was handed (RFC-0016 stage 2).
    ///
    /// Policy documents merge in full and are the only source of
    /// `release_signers`. A fragment contributes its `measurements` and
    /// `binaries` and nothing else; when any release signer is listed, it
    /// contributes them only if one of those keys signed it. A fragment can
    /// therefore neither name its own signer nor add an attester, a pin or
    /// a key. Signatures do not survive the merge.
    ///
    /// Under `require_production` a fragment must be checkable: with
    /// fragments handed in and no `release_signers` in the policy this
    /// returns [`RegistryError::UnsignedFragmentsUnderProduction`] instead
    /// of counting their measurements unchecked. Without
    /// `require_production` they still count, and
    /// [`MergedRegistries::unsigned_fragments_accepted`] says so.
    ///
    /// Finally every `revoked_measurements` entry of the merged policy is
    /// removed from the merged `measurements`, whichever document carried
    /// it and whoever signed it (RFC-0016: a published fragment cannot be
    /// unsigned, so a withdrawn release is named in the policy).
    pub fn merge_all(
        policy: Vec<Self>,
        fragments: Vec<Self>,
    ) -> Result<MergedRegistries, RegistryError> {
        let mut merged = Self::default();
        for mut p in policy {
            p.signatures.clear();
            merged.merge(p);
        }
        let accepted = merged.release_signer_keys()?;
        if merged.require_production && accepted.is_empty() && !fragments.is_empty() {
            return Err(RegistryError::UnsignedFragmentsUnderProduction {
                fragments: fragments.len(),
            });
        }

        let mut ignored = Vec::new();
        let mut stripped = Vec::new();
        for (index, f) in fragments.into_iter().enumerate() {
            if f.carries_policy_fields() {
                stripped.push(index);
            }
            let signed_by = f.verified_release_signers()?;
            if !accepted.is_empty() && !signed_by.iter().any(|k| accepted.contains(k)) {
                ignored.push(IgnoredFragment {
                    index,
                    measurements: f.measurements.len(),
                    binaries: f.binaries.len(),
                    reason: if signed_by.is_empty() {
                        "not signed by a release signer".to_string()
                    } else {
                        "signed, but by none of the accepted release signers".to_string()
                    },
                });
                continue;
            }
            merged.merge(Self {
                measurements: f.measurements,
                binaries: f.binaries,
                ..Self::default()
            });
        }
        merged.drop_revoked_measurements()?;
        // The production rule on offline mirrors sees the merged policy,
        // since `require_production` may come from another document.
        merged.check_offline_mirrors()?;
        Ok(MergedRegistries {
            registry: merged,
            ignored,
            stripped,
            unsigned_fragments_accepted: accepted.is_empty(),
        })
    }

    /// Drop every `measurements` entry named by `revoked_measurements`.
    fn drop_revoked_measurements(&mut self) -> Result<(), RegistryError> {
        let revoked = self.revoked_measurement_bytes()?;
        if revoked.is_empty() {
            return Ok(());
        }
        let mut kept = Vec::with_capacity(self.measurements.len());
        for m in std::mem::take(&mut self.measurements) {
            let bytes = decode_hex("measurements.measurement", &m.measurement, Some(&[32, 48]))?;
            if !revoked.contains(&bytes) {
                kept.push(m);
            }
        }
        self.measurements = kept;
        Ok(())
    }

    /// Whether this document is a release fragment rather than a verifier's
    /// own policy: it carries `signatures` over its measurements and
    /// binaries. Such a file must be handed in as a fragment, not as
    /// policy, or its trust-expanding fields would be taken at face value.
    pub fn is_fragment(&self) -> bool {
        !self.signatures.is_empty()
    }

    /// The accepted upstream CA pins per provider.
    pub fn upstream_pin_bytes(&self) -> Result<BTreeMap<String, Vec<[u8; 32]>>, RegistryError> {
        self.upstream_pins
            .iter()
            .map(|(provider, pins)| {
                let pins = pins
                    .iter()
                    .map(|p| {
                        decode_hex("upstream_pins", p, Some(&[32])).map(|b| {
                            let mut out = [0u8; 32];
                            out.copy_from_slice(&b);
                            out
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                Ok((provider.clone(), pins))
            })
            .collect()
    }

    /// The manifest pin of every committee this registry names, in document
    /// order.
    ///
    /// # Errors
    ///
    /// [`RegistryError::InvalidHex`] when a committee key is not 96
    /// hex-encoded bytes, and [`RegistryError::InvalidCommittee`] when a
    /// committee names no id, no key, a tag that is not a non-empty ASCII
    /// string (RFC 9380 forbids an empty one), or a key that is not a
    /// compressed BLS12-381 G2 point — a key no seal could ever be
    /// verified with.
    pub fn committee_pins(&self) -> Result<Vec<[u8; 32]>, RegistryError> {
        self.fs_committees
            .iter()
            .map(|c| {
                let bad = |reason: &str| RegistryError::InvalidCommittee {
                    id: c.id.clone(),
                    reason: reason.to_string(),
                };
                if c.id.is_empty() {
                    return Err(bad("a committee needs an id: it is hashed into the pin"));
                }
                if c.group_keys.is_empty() {
                    return Err(bad("a committee needs at least one signing-epoch key"));
                }
                if let Some(dst) = c.handle_dst.as_deref() {
                    if dst.is_empty() {
                        return Err(bad("handle_dst is empty; RFC 9380 forbids it"));
                    }
                    if !dst.is_ascii() {
                        return Err(bad("handle_dst is not ASCII"));
                    }
                }
                c.pin()
            })
            .collect()
    }

    /// The committee key to verify a seal's `settle_sig` with: the key for
    /// `epoch` of the committee whose recomputed pin equals `pinned`.
    ///
    /// `pinned` is the stream's `fs_committee` from its runtime manifest,
    /// and **only** the committee it names is consulted — a deployment
    /// seals against the committee it pinned, and a key from any other one
    /// would verify a seal the enclave never made under it. A stream that
    /// disclosed no manifest has no pin, hence no key here: its seals
    /// cannot be checked at all, since the manifest digest is one of the
    /// signed fields.
    pub fn committee_group_key(&self, pinned: &[u8; 32], epoch: u32) -> Option<Vec<u8>> {
        self.committee_by_pin(pinned)
            .and_then(|c| c.group_key(epoch))
    }

    /// The committee this registry knows by its manifest pin, if any.
    pub fn committee_by_pin(&self, pinned: &[u8; 32]) -> Option<&CommitteeEntry> {
        self.fs_committees
            .iter()
            .find(|c| c.pin().is_ok_and(|own| own == *pinned))
    }

    /// Fold `other` into this registry: lists union (dedup by value),
    /// floors take the maximum, `require_production` if either says so.
    pub fn merge(&mut self, other: Self) {
        self.require_production |= other.require_production;
        for a in other.attesters_offline {
            if !self
                .attesters_offline
                .iter()
                .any(|x| x.address.eq_ignore_ascii_case(&a.address))
            {
                self.attesters_offline.push(a);
            }
        }
        match (&mut self.attesters_source, other.attesters_source) {
            (Some(mine), Some(theirs)) if !theirs.is_empty() && *mine != theirs => {
                mine.push_str(" | ");
                mine.push_str(&theirs);
            }
            (mine @ None, Some(theirs)) if !theirs.is_empty() => *mine = Some(theirs),
            _ => {}
        }
        for m in other.measurements {
            if !self
                .measurements
                .iter()
                .any(|x| x.measurement.eq_ignore_ascii_case(&m.measurement))
            {
                self.measurements.push(m);
            }
        }
        for m in other.revoked_measurements {
            if !self
                .revoked_measurements
                .iter()
                .any(|x| x.eq_ignore_ascii_case(&m))
            {
                self.revoked_measurements.push(m);
            }
        }
        for (name, floor) in other.tcb_floors {
            let entry = self.tcb_floors.entry(name).or_insert(0);
            *entry = (*entry).max(floor);
        }
        for d in other.srs_digests {
            if !self.srs_digests.iter().any(|x| x.eq_ignore_ascii_case(&d)) {
                self.srs_digests.push(d);
            }
        }
        for b in other.binaries {
            if !self
                .binaries
                .iter()
                .any(|x| x.name == b.name && x.sha256.eq_ignore_ascii_case(&b.sha256))
            {
                self.binaries.push(b);
            }
        }
        // By pin, like every other list here, and whole: merging two key
        // sets for one committee would produce an entry whose pin matches
        // neither file's committee. Two entries with the same id and
        // different key sets are two committees to a verifier — a base
        // policy plus an updated one during a rotation — and both are
        // kept, which is the "two entries, two pins" recipe the operations
        // guide prescribes for verifying historical streams. The id
        // fallback covers an entry that cannot be pinned at all; loading
        // refuses those, so it is a safety net, not a path.
        for c in other.fs_committees {
            let pin = c.pin().ok();
            let known = self
                .fs_committees
                .iter()
                .any(|x| match (pin, x.pin().ok()) {
                    (Some(theirs), Some(ours)) => theirs == ours,
                    _ => x.id == c.id,
                });
            if !known {
                self.fs_committees.push(c);
            }
        }
        for (provider, pins) in other.upstream_pins {
            let mine = self.upstream_pins.entry(provider).or_default();
            for p in pins {
                if !mine.iter().any(|x| x.eq_ignore_ascii_case(&p)) {
                    mine.push(p);
                }
            }
        }
        for s in other.release_signers {
            if !self
                .release_signers
                .iter()
                .any(|x| x.public_key.eq_ignore_ascii_case(&s.public_key))
            {
                self.release_signers.push(s);
            }
        }
        for c in other.revoked_chip_ids {
            if !self
                .revoked_chip_ids
                .iter()
                .any(|x| x.eq_ignore_ascii_case(&c))
            {
                self.revoked_chip_ids.push(c);
            }
        }
        for c in other.amd_crls {
            if !self.amd_crls.contains(&c) {
                self.amd_crls.push(c);
            }
        }
        for k in other.local_attestation_keys {
            if !self
                .local_attestation_keys
                .iter()
                .any(|x| x.eq_ignore_ascii_case(&k))
            {
                self.local_attestation_keys.push(k);
            }
        }
        // Signatures cover one document's lists; they mean nothing on a
        // merged one.
        self.signatures.clear();
    }

    /// A production policy that names attesters must say where the offline
    /// mirror came from (the L2 `AttesterRegistry` is the source of truth).
    /// Called per file by [`Self::validate`] and again by the CLI on the
    /// merged policy, since `require_production` may come from another file.
    pub fn check_offline_mirrors(&self) -> Result<(), RegistryError> {
        let has_source = self
            .attesters_source
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        if self.require_production && !self.attesters_offline.is_empty() && !has_source {
            return Err(RegistryError::MissingMirrorSource("attesters_offline"));
        }
        Ok(())
    }

    /// The trusted attester addresses (the offline mirror of the L2
    /// `AttesterRegistry`; see [`Self::attesters_offline`]).
    pub fn trusted_attesters(&self) -> Result<Vec<AttesterAddress>, RegistryError> {
        self.attesters_offline
            .iter()
            .map(|a| {
                AttesterAddress::parse(&a.address).map_err(|e| RegistryError::InvalidAttester {
                    address: a.address.clone(),
                    reason: e.to_string(),
                })
            })
            .collect()
    }

    /// The accepted measurements as bytes.
    pub fn measurement_bytes(&self) -> Result<Vec<Vec<u8>>, RegistryError> {
        self.measurements
            .iter()
            .map(|m| decode_hex("measurements.measurement", &m.measurement, Some(&[32, 48])))
            .collect()
    }

    /// The withdrawn measurements as bytes (RFC-0016). Never accepted, and
    /// removed from the merged `measurements` by [`Self::merge_all`].
    pub fn revoked_measurement_bytes(&self) -> Result<Vec<Vec<u8>>, RegistryError> {
        self.revoked_measurements
            .iter()
            .map(|m| decode_hex("revoked_measurements", m, Some(&[32, 48])))
            .collect()
    }

    /// The accepted SRS digests.
    pub fn srs_digest_bytes(&self) -> Result<Vec<[u8; 32]>, RegistryError> {
        self.srs_digests
            .iter()
            .map(|d| {
                decode_hex("srs_digests", d, Some(&[32])).map(|b| {
                    let mut out = [0u8; 32];
                    out.copy_from_slice(&b);
                    out
                })
            })
            .collect()
    }

    /// The attestation policy this registry describes: the production
    /// baseline with its measurements and floors when `require_production`,
    /// otherwise the permissive policy narrowed by them. A measurement
    /// listed under `revoked_measurements` is never accepted, even when
    /// `measurements` still names it.
    pub fn attestation_policy(&self) -> Result<AttestationPolicy, RegistryError> {
        let revoked = self.revoked_measurement_bytes()?;
        let measurements: Vec<Vec<u8>> = self
            .measurement_bytes()?
            .into_iter()
            .filter(|m| !revoked.contains(m))
            .collect();
        let floors = self.tcb_floors.clone();
        let mut policy = if self.require_production {
            AttestationPolicy::production(measurements, floors)
        } else {
            AttestationPolicy {
                accepted_measurements: measurements,
                tcb_floor: floors,
                ..AttestationPolicy::permissive()
            }
        };
        policy.revoked_chip_ids = self.revoked_chip_id_bytes()?;
        policy.local_attestation_keys = self.local_attestation_key_bytes()?;
        Ok(policy)
    }

    /// The source policy this registry describes.
    pub fn source_policy(&self) -> Result<SourcePolicy, RegistryError> {
        let mut policy = if self.require_production {
            SourcePolicy::production()
        } else {
            SourcePolicy::permissive()
        };
        policy.accepted_srs_digests = self.srs_digest_bytes()?;
        policy.accepted_upstream_pins = self.upstream_pin_bytes()?;
        policy.accepted_committees = self.committee_pins()?;
        Ok(policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
      "schema_version": 1,
      "require_production": true,
      "attesters_offline": [ { "address": "0x5e4a5e4a5e4a5e4a5e4a5e4a5e4a5e4a5e4a5e4a", "label": "Acme" } ],
      "attesters_source": "l2:test/AttesterRegistry@block 1",
      "measurements": [ { "measurement": "8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c", "label": "bdp v1 · 2 vCPU", "platform": "snp" } ],
      "tcb_floors": { "snp": 21, "microcode": 209 },
      "srs_digests": [ "61c061c061c061c061c061c061c061c061c061c061c061c061c061c061c061c0" ]
    }"#;

    #[test]
    fn test_registry_derives_the_policies() {
        let reg = VerifierRegistry::from_json(SAMPLE).unwrap();
        let policy = reg.attestation_policy().unwrap();
        assert_eq!(policy.accepted_measurements, vec![vec![0x8c; 48]]);
        assert_eq!(policy.tcb_floor.get("snp"), Some(&21));
        assert!(policy.require_debug_disabled && policy.require_migration_disabled);
        let source = reg.source_policy().unwrap();
        assert!(source.forbid_dev_srs);
        let expected: [u8; 32] = [0x61u8, 0xc0].repeat(16).try_into().unwrap();
        assert_eq!(source.accepted_srs_digests, vec![expected]);
        assert_eq!(reg.trusted_attesters().unwrap().len(), 1);
        assert_eq!(
            reg.trusted_attesters().unwrap()[0],
            AttesterAddress::parse("5e4a5e4a5e4a5e4a5e4a5e4a5e4a5e4a5e4a5e4a").unwrap()
        );
    }

    #[test]
    fn test_permissive_registry_narrows_only_what_it_names() {
        let reg = VerifierRegistry::from_json(r#"{ "measurements": [ { "measurement": "aa" } ] }"#);
        assert!(matches!(
            reg,
            Err(RegistryError::InvalidHex {
                field: "measurements.measurement",
                ..
            })
        ));
        let reg = VerifierRegistry::from_json(r#"{ "tcb_floors": { "snp": 5 } }"#).unwrap();
        let policy = reg.attestation_policy().unwrap();
        assert!(policy.accepted_measurements.is_empty());
        assert!(!policy.require_debug_disabled);
        assert_eq!(policy.tcb_floor.get("snp"), Some(&5));
        assert!(!reg.source_policy().unwrap().forbid_dev_srs);
    }

    #[test]
    fn test_merge_unions_lists_and_maxes_floors() {
        let mut mine = VerifierRegistry::from_json(
            r#"{ "attesters_offline": [ { "address": "0x5e4a5e4a5e4a5e4a5e4a5e4a5e4a5e4a5e4a5e4a" } ], "tcb_floors": { "snp": 21, "tee": 1 } }"#,
        )
        .unwrap();
        let release = VerifierRegistry::from_json(SAMPLE).unwrap();
        mine.merge(release);
        assert!(mine.require_production);
        assert_eq!(mine.attesters_offline.len(), 1, "same attester once");
        assert_eq!(mine.measurements.len(), 1);
        assert_eq!(mine.tcb_floors.get("snp"), Some(&21));
        assert_eq!(mine.tcb_floors.get("tee"), Some(&1));
        assert_eq!(mine.tcb_floors.get("microcode"), Some(&209));
        assert_eq!(mine.srs_digests.len(), 1);
    }

    #[test]
    fn test_malformed_documents_name_the_field() {
        let err = VerifierRegistry::from_json(r#"{ "schema_version": 2 }"#).unwrap_err();
        assert!(matches!(err, RegistryError::UnsupportedSchema(2)));
        let err =
            VerifierRegistry::from_json(r#"{ "attesters_offline": [ { "address": "zz" } ] }"#)
                .unwrap_err();
        assert!(
            matches!(err, RegistryError::InvalidAttester { .. }),
            "{err}"
        );
        let err = VerifierRegistry::from_json(r#"{ "srs_digests": [ "abcd" ] }"#).unwrap_err();
        assert!(err.to_string().contains("srs_digests"), "{err}");
        let err = VerifierRegistry::from_json(r#"{ "unknown": 1 }"#).unwrap_err();
        assert!(matches!(err, RegistryError::Json(_)));
    }

    /// A committee key as one must be: `n · G2`, compressed, hex — 96
    /// bytes that decode as a point. `n` picks a distinct key.
    fn group_key(n: u64) -> String {
        use ark_ec::{AffineRepr, CurveGroup};
        use ark_serialize::CanonicalSerialize;

        let point =
            (ark_bls12_381::G2Affine::generator() * ark_bls12_381::Fr::from(n)).into_affine();
        let mut bytes = Vec::with_capacity(GROUP_KEY_LEN);
        point
            .serialize_compressed(&mut bytes)
            .expect("a G2 point serializes");
        hex::encode(bytes)
    }

    /// The same key as bytes, for the prover side of the pin cross-check.
    fn group_key_bytes(n: u64) -> Vec<u8> {
        hex::decode(group_key(n)).expect("the fixture is hex")
    }

    fn committees(json: &str) -> VerifierRegistry {
        VerifierRegistry::from_json(&format!(r#"{{ "fs_committees": {json} }}"#))
            .expect("a valid committee list")
    }

    #[test]
    fn test_fs_committees_parse_and_merge() {
        let mut reg = committees(&format!(
            r#"[ {{ "id": "psonet-fs-mainnet", "group_keys": {{ "7": "{}" }} }} ]"#,
            group_key(7)
        ));
        let pin = reg.fs_committees[0].pin().expect("a well-formed committee");
        assert_eq!(
            reg.committee_group_key(&pin, 7),
            Some(group_key_bytes(7)),
            "the pinned committee's key for the seal's epoch"
        );
        assert_eq!(reg.committee_group_key(&pin, 8), None);
        assert_eq!(
            reg.committee_group_key(&[0x11; 32], 7),
            None,
            "another deployment's committee is not consulted"
        );
        assert_eq!(
            reg.committee_by_pin(&pin).map(|c| c.id.as_str()),
            Some("psonet-fs-mainnet")
        );
        assert!(reg.committee_by_pin(&[0x11; 32]).is_none());

        // The same committee twice is one entry; a second committee is a
        // second entry.
        reg.merge(committees(&format!(
            r#"[ {{ "id": "psonet-fs-mainnet", "group_keys": {{ "7": "{}" }} }},
                  {{ "id": "psonet-fs-testnet", "group_keys": {{ "8": "{}" }} }} ]"#,
            group_key(7),
            group_key(8)
        )));
        assert_eq!(reg.fs_committees.len(), 2);
        assert_eq!(reg.committee_group_key(&pin, 7), Some(group_key_bytes(7)));
        assert_eq!(reg.committee_pins().expect("both pin").len(), 2);
    }

    #[test]
    fn test_merge_keeps_both_key_sets_of_one_committee() {
        // Ops section 9.3: during a rotation a verifier of historical
        // streams trusts the retired key set and the new one — two
        // entries, two pins — and the two may arrive in two files (a base
        // policy plus an updated one). Dedup is by pin, so the id they
        // share does not swallow the second.
        let mut reg = committees(&format!(
            r#"[ {{ "id": "psonet-fs-mainnet", "group_keys": {{ "7": "{}" }} }} ]"#,
            group_key(7)
        ));
        let retired = reg.fs_committees[0].pin().expect("a well-formed committee");
        reg.merge(committees(&format!(
            r#"[ {{ "id": "psonet-fs-mainnet", "group_keys": {{ "8": "{}" }} }} ]"#,
            group_key(8)
        )));
        assert_eq!(reg.fs_committees.len(), 2, "both key sets are trusted");
        let current = reg.fs_committees[1].pin().expect("a well-formed committee");
        assert_ne!(retired, current, "a different key set is a different pin");
        assert_eq!(
            reg.committee_group_key(&retired, 7),
            Some(group_key_bytes(7))
        );
        assert_eq!(
            reg.committee_group_key(&current, 8),
            Some(group_key_bytes(8))
        );
        assert_eq!(
            reg.committee_group_key(&retired, 8),
            None,
            "each pin answers only for its own key set"
        );
    }

    #[test]
    fn test_a_committee_key_that_is_not_a_g2_point_is_refused() {
        // 96 bytes of hex is not enough: a key that is not a point on the
        // curve (or not in the prime-order subgroup) verifies no seal, so
        // it is refused at load, naming the epoch — not at the first seal,
        // where it would read as a forged `settle_sig`.
        for key in [
            hex::encode([0u8; GROUP_KEY_LEN]),
            hex::encode([0xAAu8; GROUP_KEY_LEN]),
        ] {
            let err = VerifierRegistry::from_json(&format!(
                r#"{{ "fs_committees": [ {{ "id": "c", "group_keys": {{ "7": "{key}" }} }} ] }}"#
            ))
            .expect_err("96 bytes that are not a compressed G2 point");
            assert!(
                matches!(
                    &err,
                    RegistryError::InvalidCommittee { id, reason }
                        if id == "c" && reason.contains("epoch 7") && reason.contains("G2 point")
                ),
                "{err}"
            );
        }
    }

    #[test]
    fn test_committee_keys_must_be_96_bytes_and_the_entry_well_formed() {
        for bad in [r#""aabb""#, r#""cc""#, r#""zz""#] {
            let err = VerifierRegistry::from_json(&format!(
                r#"{{ "fs_committees": [ {{ "id": "c", "group_keys": {{ "1": {bad} }} }} ] }}"#
            ))
            .expect_err("a key that is not a compressed G2 point");
            assert!(
                matches!(
                    err,
                    RegistryError::InvalidHex {
                        field: "fs_committees.group_keys",
                        ..
                    }
                ),
                "{err}"
            );
        }
        for (entry, why) in [
            (r#"{ "id": "", "group_keys": {} }"#, "id"),
            (r#"{ "id": "c" }"#, "key"),
            (r#"{ "id": "c", "handle_dst": "", "group_keys": {} }"#, "id"),
        ] {
            let err =
                VerifierRegistry::from_json(&format!(r#"{{ "fs_committees": [ {entry} ] }}"#))
                    .expect_err("an incomplete committee");
            assert!(
                matches!(err, RegistryError::InvalidCommittee { .. }),
                "{why}: {err}"
            );
        }
    }

    #[test]
    fn test_committee_pin_matches_the_prover() {
        use bdp_sync_prover::seal::CommitteeKeys;

        // The pin a prover writes into its runtime manifest and the pin a
        // verifier recomputes from its registry are the same bytes, or the
        // registry entry names a committee no stream can match.
        let entry = CommitteeEntry {
            id: "psonet-fs-mainnet".to_string(),
            handle_dst: None,
            group_keys: [(1, group_key(1)), (2, group_key(2))].into_iter().collect(),
        };
        let theirs = CommitteeKeys::new(
            entry.id.clone(),
            [(1, group_key_bytes(1)), (2, group_key_bytes(2))]
                .into_iter()
                .collect(),
            None,
        )
        .expect("the default tag is valid");
        assert_eq!(entry.pin().expect("a well-formed committee"), theirs.pin());

        // And with a tag of the committee's own.
        let tagged = CommitteeEntry {
            handle_dst: Some("BDP-FS-HANDLE-V9".to_string()),
            ..entry.clone()
        };
        let theirs_tagged = CommitteeKeys::new(
            tagged.id.clone(),
            [(1, group_key_bytes(1)), (2, group_key_bytes(2))]
                .into_iter()
                .collect(),
            Some(b"BDP-FS-HANDLE-V9".to_vec()),
        )
        .expect("an ASCII tag is valid");
        assert_eq!(
            tagged.pin().expect("a well-formed committee"),
            theirs_tagged.pin()
        );
        assert_ne!(tagged.pin().ok(), entry.pin().ok());
        assert_eq!(
            DEFAULT_HANDLE_DST,
            bdp_sync_prover::seal::DEFAULT_HANDLE_DST
        );
    }

    #[test]
    fn test_the_source_policy_carries_the_committee_pins() {
        let reg = committees(&format!(
            r#"[ {{ "id": "psonet-fs-mainnet", "group_keys": {{ "1": "{}" }} }} ]"#,
            group_key(1)
        ));
        assert_eq!(
            reg.source_policy()
                .expect("a valid registry")
                .accepted_committees,
            reg.committee_pins().expect("a valid registry")
        );
    }

    #[test]
    fn test_the_shipped_template_parses() {
        // `deploy/verifier/registry.example.json` is what an operator copies;
        // a template that does not parse is worse than none. Its committee
        // key is the G2 generator, the placeholder that lets the template
        // parse now that keys are decoded as points; no committee holds it.
        let reg = VerifierRegistry::load(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deploy/verifier/registry.example.json"
        ))
        .expect("the shipped template is a valid registry");
        assert!(reg.require_production);
        assert_eq!(reg.committee_pins().expect("its committee pins").len(), 1);
        assert_eq!(
            reg.fs_committees[0].group_key(1),
            Some(group_key_bytes(1)),
            "the template's placeholder key is the G2 generator"
        );
    }

    #[test]
    fn test_upstream_pins_parse_merge_and_reach_the_policy() {
        let mut reg = VerifierRegistry::from_json(
            r#"{ "upstream_pins": { "teller": [ "caca…" ] } }"#
                .replace("caca…", &"ca".repeat(32))
                .as_str(),
        )
        .unwrap();
        reg.merge(
            VerifierRegistry::from_json(
                r#"{ "upstream_pins": { "teller": [ "CACA…", "cbcb…" ], "plaid": [ "cccc…" ] } }"#
                    .replace("CACA…", &"CA".repeat(32))
                    .replace("cbcb…", &"cb".repeat(32))
                    .replace("cccc…", &"cc".repeat(32))
                    .as_str(),
            )
            .unwrap(),
        );
        let pins = reg.upstream_pin_bytes().unwrap();
        assert_eq!(pins["teller"], vec![[0xCA; 32], [0xCB; 32]]);
        assert_eq!(pins["plaid"], vec![[0xCC; 32]]);
        assert_eq!(reg.source_policy().unwrap().accepted_upstream_pins, pins);
        assert!(
            VerifierRegistry::from_json(r#"{ "upstream_pins": { "teller": [ "abcd" ] } }"#)
                .is_err()
        );
    }

    fn release_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[test]
    fn test_release_signature_round_trip_and_tamper() {
        let mut fragment = VerifierRegistry::from_json(SAMPLE).unwrap();
        fragment.binaries.push(BinaryEntry {
            name: "teller-server".into(),
            sha256: "ab".repeat(32),
        });
        let key = release_key(7);
        fragment
            .sign_release(&key, "release_signer release 1.4.0")
            .unwrap();
        let text = fragment.to_json();
        let again = VerifierRegistry::from_json(&text).unwrap();
        assert_eq!(
            again.verified_release_signers().unwrap(),
            vec![*key.verifying_key().as_bytes()]
        );

        // Labels are not covered.
        let relabelled = text.replace("bdp v1 · 2 vCPU", "renamed by the verifier");
        assert!(VerifierRegistry::from_json(&relabelled).is_ok());

        // Measurements and binaries are.
        let tampered = text.replace("8c8c8c8c", "8c8c8c8d");
        let err = VerifierRegistry::from_json(&tampered).unwrap_err();
        assert!(
            matches!(err, RegistryError::BadReleaseSignature { .. }),
            "{err}"
        );
        let tampered = text.replace(&"ab".repeat(32), &"ac".repeat(32));
        assert!(VerifierRegistry::from_json(&tampered).is_err());
    }

    #[test]
    fn test_merge_all_counts_measurements_only_from_accepted_signers() {
        let release_signer = release_key(1);
        let stranger = release_key(2);
        let policy = VerifierRegistry::from_json(&format!(
            r#"{{ "require_production": true, "release_signers": [ {{ "public_key": "{}", "label": "release signing key" }} ] }}"#,
            hex::encode(release_signer.verifying_key().as_bytes())
        ))
        .unwrap();

        let mut signed = VerifierRegistry::from_json(SAMPLE).unwrap();
        signed.sign_release(&release_signer, "release").unwrap();
        let mut foreign = VerifierRegistry::from_json(SAMPLE).unwrap();
        foreign.measurements[0].measurement = "9d".repeat(48);
        foreign.sign_release(&stranger, "someone else").unwrap();
        let mut unsigned = VerifierRegistry::from_json(SAMPLE).unwrap();
        unsigned.measurements[0].measurement = "ae".repeat(48);
        unsigned.tcb_floors.insert("snp".into(), 30);

        let merged = VerifierRegistry::merge_all(
            vec![policy.clone()],
            vec![signed.clone(), foreign.clone(), unsigned.clone()],
        )
        .unwrap();
        assert_eq!(
            merged.registry.measurement_bytes().unwrap(),
            vec![vec![0x8c; 48]],
            "only the release-signed measurement counts"
        );
        assert!(
            !merged.registry.tcb_floors.contains_key("snp"),
            "a fragment's floors do not merge"
        );
        assert!(merged.registry.signatures.is_empty());
        assert_eq!(merged.ignored.len(), 2);
        assert_eq!(merged.ignored[0].index, 1);
        assert!(merged.ignored[0].reason.contains("none of the accepted"));
        assert_eq!(merged.ignored[1].index, 2);
        assert!(merged.ignored[1].reason.contains("not signed"));
        // SAMPLE carries attesters and floors: fragments that carry policy
        // fields are reported.
        assert_eq!(merged.stripped, vec![0, 1, 2]);
        assert!(!merged.unsigned_fragments_accepted);

        // Without release signers every fragment's measurements count, and
        // the result says so.
        let open =
            VerifierRegistry::merge_all(Vec::new(), vec![signed, foreign, unsigned]).unwrap();
        assert_eq!(open.registry.measurements.len(), 3);
        assert!(open.ignored.is_empty());
        assert!(open.unsigned_fragments_accepted);

        // A malformed signer key is refused at load.
        assert!(VerifierRegistry::from_json(
            r#"{ "release_signers": [ { "public_key": "abcd" } ] }"#
        )
        .is_err());
    }

    /// A fragment that names its own signer, or smuggles an attester, a
    /// pin or a key, gets nothing but its (signed) measurements in.
    #[test]
    fn test_a_fragment_cannot_authorize_itself_or_expand_trust() {
        let release_signer = release_key(1);
        let attacker = release_key(9);
        let policy = VerifierRegistry::from_json(&format!(
            r#"{{ "release_signers": [ {{ "public_key": "{}" }} ] }}"#,
            hex::encode(release_signer.verifying_key().as_bytes())
        ))
        .unwrap();

        // The substituted release download: lists the attacker's key as a
        // release signer, is signed by it, and adds an attester and a pin.
        let mut hostile = VerifierRegistry::from_json(&format!(
            r#"{{
                "release_signers": [ {{ "public_key": "{}" }} ],
                "measurements": [ {{ "measurement": "{}", "platform": "snp" }} ],
                "attesters_offline": [ {{ "address": "0x{}" }} ],
                "upstream_pins": {{ "teller": [ "{}" ] }},
                "local_attestation_keys": [ "04{}" ]
            }}"#,
            hex::encode(attacker.verifying_key().as_bytes()),
            "bd".repeat(48),
            "bd".repeat(20),
            "bd".repeat(32),
            "bd".repeat(96),
        ))
        .unwrap();
        hostile.sign_release(&attacker, "looks official").unwrap();

        let merged =
            VerifierRegistry::merge_all(vec![policy.clone()], vec![hostile.clone()]).unwrap();
        assert!(
            merged.registry.measurements.is_empty(),
            "self-signed fragment ignored"
        );
        assert_eq!(
            merged.registry.release_signers.len(),
            1,
            "attacker key not adopted"
        );
        assert!(merged.registry.attesters_offline.is_empty());
        assert!(merged.registry.upstream_pins.is_empty());
        assert!(merged.registry.local_attestation_keys.is_empty());
        assert_eq!(merged.ignored.len(), 1);
        assert_eq!(merged.stripped, vec![0]);

        // Even a properly signed fragment gets only measurements and
        // binaries in.
        let mut signed = hostile.clone();
        signed.signatures.clear();
        signed.release_signers.clear();
        signed.sign_release(&release_signer, "release").unwrap();
        let merged = VerifierRegistry::merge_all(vec![policy], vec![signed]).unwrap();
        assert_eq!(merged.registry.measurements.len(), 1);
        assert!(merged.registry.attesters_offline.is_empty());
        assert!(merged.registry.upstream_pins.is_empty());
        assert!(merged.ignored.is_empty());
        assert_eq!(merged.stripped, vec![0]);
    }

    #[test]
    fn test_revocation_and_local_key_fields() {
        use base64::Engine as _;
        let crl = crate::test_pki::TestPki::get().crl(&[2]);
        let pem = format!(
            "-----BEGIN X509 CRL-----\n{}\n-----END X509 CRL-----",
            base64::engine::general_purpose::STANDARD.encode(&crl)
        );
        let doc = serde_json::json!({
            "require_production": true,
            "revoked_chip_ids": [ "c1".repeat(64) ],
            "amd_crls": [ pem, base64::engine::general_purpose::STANDARD.encode(&crl) ],
            "local_attestation_keys": [ "04".to_string() + &"ab".repeat(96) ],
        });
        let reg = VerifierRegistry::from_json(&doc.to_string()).unwrap();
        assert_eq!(reg.amd_crl_bytes().unwrap(), vec![crl.clone(), crl]);
        let policy = reg.attestation_policy().unwrap();
        assert_eq!(policy.revoked_chip_ids, vec![vec![0xC1; 64]]);
        assert!(policy.require_revocation_check);
        assert_eq!(policy.local_attestation_keys.len(), 1);
        assert!(!policy.accepts_local_key(&[0x04; 97]));

        assert!(VerifierRegistry::from_json(r#"{ "revoked_chip_ids": [ "c1c1" ] }"#).is_err());
        assert!(VerifierRegistry::from_json(r#"{ "amd_crls": [ "bm90IGEgY3Js" ] }"#).is_err());
        assert!(
            VerifierRegistry::from_json(r#"{ "local_attestation_keys": [ "0402" ] }"#).is_err()
        );
    }

    /// Under `require_production` a fragment nobody can check is refused,
    /// not merged with a warning (RFC-0016 stage 2).
    #[test]
    fn test_production_refuses_fragments_without_release_signers() {
        let fragment = VerifierRegistry::from_json(SAMPLE).unwrap();
        let production = VerifierRegistry::from_json(r#"{ "require_production": true }"#).unwrap();

        let err = VerifierRegistry::merge_all(
            vec![production.clone()],
            vec![fragment.clone(), fragment.clone()],
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                RegistryError::UnsignedFragmentsUnderProduction { fragments: 2 }
            ),
            "{err}"
        );
        assert!(err.to_string().contains("release_signers"), "{err}");

        // No fragments: nothing to check, nothing to refuse.
        assert!(VerifierRegistry::merge_all(vec![production.clone()], Vec::new()).is_ok());

        // A release signer to check them against: back to the normal rules.
        let signer = release_key(1);
        let mut signed = VerifierRegistry::from_json(SAMPLE).unwrap();
        signed.sign_release(&signer, "release").unwrap();
        let policy = VerifierRegistry::from_json(&format!(
            r#"{{ "require_production": true, "release_signers": [ {{ "public_key": "{}" }} ] }}"#,
            hex::encode(signer.verifying_key().as_bytes())
        ))
        .unwrap();
        let merged = VerifierRegistry::merge_all(vec![policy], vec![signed]).unwrap();
        assert_eq!(merged.registry.measurements.len(), 1);
        assert!(!merged.unsigned_fragments_accepted);

        // Without production an unsigned fragment still counts, and the
        // result says it was not checked.
        let merged =
            VerifierRegistry::merge_all(vec![VerifierRegistry::default()], vec![fragment.clone()])
                .unwrap();
        assert_eq!(merged.registry.measurements.len(), 1);
        assert!(merged.unsigned_fragments_accepted);
        // …even when the fragment itself asks for production: a fragment's
        // policy fields are stripped, so it cannot arm the rule either.
        assert!(fragment.require_production);
        let merged = VerifierRegistry::merge_all(Vec::new(), vec![fragment]).unwrap();
        assert!(merged.unsigned_fragments_accepted);
        assert!(!merged.registry.require_production);
    }

    /// A withdrawn release is dropped from the merged registry however it
    /// arrived, and is never accepted by the derived policy (RFC-0016).
    #[test]
    fn test_revoked_measurements_are_dropped_from_the_merge() {
        let signer = release_key(1);
        let withdrawn = "8c".repeat(48);
        let current = "7b".repeat(48);

        let mut fragment = VerifierRegistry::from_json(SAMPLE).unwrap();
        assert_eq!(fragment.measurements[0].measurement, withdrawn);
        fragment.measurements.push(MeasurementEntry {
            measurement: current.clone(),
            label: "bdp v1.4.1".into(),
            platform: Some("snp".into()),
        });
        fragment.sign_release(&signer, "release").unwrap();

        let policy = VerifierRegistry::from_json(&format!(
            r#"{{
                "require_production": true,
                "release_signers": [ {{ "public_key": "{}" }} ],
                "measurements": [ {{ "measurement": "0x{}" }} ],
                "revoked_measurements": [ "0x{}" ]
            }}"#,
            hex::encode(signer.verifying_key().as_bytes()),
            withdrawn.to_uppercase(),
            withdrawn.to_uppercase(),
        ))
        .unwrap();

        let merged = VerifierRegistry::merge_all(vec![policy], vec![fragment]).unwrap();
        assert_eq!(
            merged.registry.measurement_bytes().unwrap(),
            vec![vec![0x7B; 48]],
            "the withdrawn measurement is gone, however it was written"
        );
        assert!(merged.ignored.is_empty(), "the fragment itself is fine");
        assert_eq!(
            merged
                .registry
                .attestation_policy()
                .unwrap()
                .accepted_measurements,
            vec![vec![0x7B; 48]]
        );

        // The policy never accepts a revoked measurement even when a
        // registry is used unmerged.
        let reg = VerifierRegistry::from_json(&format!(
            r#"{{ "measurements": [ {{ "measurement": "{withdrawn}" }} ],
                  "revoked_measurements": [ "{withdrawn}" ] }}"#
        ))
        .unwrap();
        assert!(reg
            .attestation_policy()
            .unwrap()
            .accepted_measurements
            .is_empty());

        // It is a policy field: a fragment carrying it is stripped and
        // reported, and cannot un-revoke anything either.
        let mut hostile = VerifierRegistry::default();
        hostile.revoked_measurements.push(current.clone());
        hostile.measurements.push(MeasurementEntry {
            measurement: current.clone(),
            label: String::new(),
            platform: None,
        });
        let merged = VerifierRegistry::merge_all(Vec::new(), vec![hostile]).unwrap();
        assert!(merged.registry.revoked_measurements.is_empty());
        assert_eq!(merged.registry.measurements.len(), 1);
        assert_eq!(merged.stripped, vec![0]);

        assert!(VerifierRegistry::from_json(r#"{ "revoked_measurements": [ "8c8c" ] }"#).is_err());
    }

    /// A release fragment handed in as `--registry` is recognisable.
    #[test]
    fn test_is_fragment_flags_a_signed_document() {
        let mut fragment = VerifierRegistry::from_json(SAMPLE).unwrap();
        assert!(!fragment.is_fragment(), "unsigned policy");
        fragment.sign_release(&release_key(1), "release").unwrap();
        assert!(fragment.is_fragment());
        let reloaded = VerifierRegistry::from_json(&fragment.to_json()).unwrap();
        assert!(reloaded.is_fragment());
        // The merge clears signatures, so a merged document is policy again.
        let merged = VerifierRegistry::merge_all(vec![reloaded], Vec::new()).unwrap();
        assert!(!merged.registry.is_fragment());
    }

    #[test]
    fn test_load_and_roundtrip() {
        let dir = std::env::temp_dir().join(format!("bdp-registry-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("policy.json");
        std::fs::write(&path, SAMPLE).unwrap();
        let reg = VerifierRegistry::load(&path).unwrap();
        let again = VerifierRegistry::from_json(&reg.to_json()).unwrap();
        assert_eq!(reg, again);
        assert!(matches!(
            VerifierRegistry::load(dir.join("missing.json")),
            Err(RegistryError::Io { .. })
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn test_production_mirror_needs_a_source() {
        let bare = r#"{ "require_production": true, "attesters_offline": [ { "address": "0x5e4a5e4a5e4a5e4a5e4a5e4a5e4a5e4a5e4a5e4a" } ] }"#;
        assert!(matches!(
            VerifierRegistry::from_json(bare).unwrap_err(),
            RegistryError::MissingMirrorSource("attesters_offline")
        ));
        let sourced = r#"{ "require_production": true, "attesters_offline": [ { "address": "0x5e4a5e4a5e4a5e4a5e4a5e4a5e4a5e4a5e4a5e4a" } ], "attesters_source": "l2:test/AttesterRegistry@block 1" }"#;
        let reg = VerifierRegistry::from_json(sourced).unwrap();
        assert_eq!(reg.trusted_attesters().unwrap().len(), 1);
        // Not production: a source is optional.
        let dev = r#"{ "attesters_offline": [ { "address": "0x5e4a5e4a5e4a5e4a5e4a5e4a5e4a5e4a5e4a5e4a" } ] }"#;
        assert!(VerifierRegistry::from_json(dev).is_ok());
        // Merging keeps both sources.
        let mut a = reg.clone();
        let mut b = reg;
        b.attesters_source = Some("l2:test/AttesterRegistry@block 2".into());
        a.merge(b);
        assert_eq!(
            a.attesters_source.as_deref(),
            Some("l2:test/AttesterRegistry@block 1 | l2:test/AttesterRegistry@block 2")
        );
    }
}
