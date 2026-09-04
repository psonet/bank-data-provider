//! The verifier registry (RFC-0013 Stage 2): one reviewed document that
//! carries a verifier's policy instead of a set of command-line flags.
//!
//! ```json
//! {
//!   "schema_version": 1,
//!   "require_production": true,
//!   "attesters":    [ { "address": "0x5e4a…", "label": "Acme Bank Operations" } ],
//!   "measurements": [ { "measurement": "8c1e…", "label": "bdp v1.4.0 · 2 vCPU · EPYC-Milan · qemu", "platform": "snp" } ],
//!   "tcb_floors":   { "snp": 21, "microcode": 209 },
//!   "srs_digests":  [ "61c0…" ],
//!   "binaries":     [ { "name": "plaid-server", "sha256": "…" } ],
//!   "fs_committees": [ { "id": "psonet-fs-mainnet", "handle_dst": "BDP-FS-HANDLE-V1-BLS12381G1_XMD:SHA-256_SSWU_RO_", "group_keys": { "1": "8f2c…" } } ]
//! }
//! ```
//!
//! `fs_committees` names the deduplication committees this verifier trusts
//! (RFC-0015). It is not just a key list: the entry carries everything the
//! prover hashes into the runtime manifest's `fs_committee` pin, so a
//! verifier recomputes that pin ([`CommitteeEntry::pin`]) and can tell
//! *which* committee a deployment seals against instead of only that it
//! pinned something.
//!
//! Several registries merge (a verifier's own policy plus a release's
//! published measurements): lists union, floors take the maximum, and
//! `require_production` holds if any file sets it. From the merged
//! document the existing policy objects are derived.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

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
    /// [`RegistryError::InvalidHex`] when a key is not 96 hex-encoded bytes.
    pub fn pin(&self) -> Result<[u8; 32], RegistryError> {
        let mut h = Sha256::new();
        h.update(COMMITTEE_PIN_DOMAIN);
        push_len_prefixed(&mut h, self.id.as_bytes());
        push_len_prefixed(&mut h, self.dst());
        for (epoch, key) in &self.group_keys {
            let key = decode_hex("fs_committees.group_keys", key, Some(&[GROUP_KEY_LEN]))?;
            h.update(epoch.to_le_bytes());
            push_len_prefixed(&mut h, &key);
        }
        Ok(h.finalize().into())
    }

    /// This committee's key for `epoch`, if it has one.
    pub fn group_key(&self, epoch: u32) -> Option<Vec<u8>> {
        self.group_keys
            .get(&epoch)
            .and_then(|k| decode_hex("fs_committees.group_keys", k, Some(&[GROUP_KEY_LEN])).ok())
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
    #[serde(default)]
    pub attesters: Vec<AttesterEntry>,
    #[serde(default)]
    pub measurements: Vec<MeasurementEntry>,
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
}

fn default_schema_version() -> u32 {
    REGISTRY_SCHEMA_VERSION
}

impl Default for VerifierRegistry {
    fn default() -> Self {
        Self {
            schema_version: REGISTRY_SCHEMA_VERSION,
            require_production: false,
            attesters: Vec::new(),
            measurements: Vec::new(),
            tcb_floors: BTreeMap::new(),
            srs_digests: Vec::new(),
            binaries: Vec::new(),
            fs_committees: Vec::new(),
        }
    }
}

/// Why a registry could not be used.
#[derive(Debug)]
pub enum RegistryError {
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
    /// A committee entry cannot be pinned (RFC-0015).
    InvalidCommittee {
        id: String,
        reason: String,
    },
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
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
        self.measurement_bytes()?;
        self.srs_digest_bytes()?;
        for b in &self.binaries {
            decode_hex("binaries.sha256", &b.sha256, Some(&[32]))?;
        }
        self.committee_pins()?;
        Ok(())
    }

    /// The manifest pin of every committee this registry names, in document
    /// order.
    ///
    /// # Errors
    ///
    /// [`RegistryError::InvalidHex`] when a committee key is not 96
    /// hex-encoded bytes, and [`RegistryError::InvalidCommittee`] when a
    /// committee names no id, no key, or a tag that is not a non-empty
    /// ASCII string (RFC 9380 forbids an empty one).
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

    /// The committee key to verify a seal's `settle_sig` with.
    ///
    /// The rule: when the stream disclosed a runtime manifest, `pinned` is
    /// its `fs_committee` and **only the committee whose recomputed pin
    /// equals it** is consulted — a deployment seals against the committee
    /// it pinned, and a key from any other one would verify a seal the
    /// enclave never made under it. `None` (no manifest disclosed, which
    /// only a permissive verifier tolerates) falls back to the first
    /// committee in the document that has a key for `epoch`.
    pub fn committee_group_key(&self, pinned: Option<&[u8; 32]>, epoch: u32) -> Option<Vec<u8>> {
        self.fs_committees
            .iter()
            .filter(|c| pinned.is_none_or(|p| c.pin().is_ok_and(|own| own == *p)))
            .find_map(|c| c.group_key(epoch))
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
        for a in other.attesters {
            if !self
                .attesters
                .iter()
                .any(|x| x.address.eq_ignore_ascii_case(&a.address))
            {
                self.attesters.push(a);
            }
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
        // By id, whole: merging two key sets for one committee would
        // produce an entry whose pin matches neither file's committee.
        for c in other.fs_committees {
            if !self.fs_committees.iter().any(|x| x.id == c.id) {
                self.fs_committees.push(c);
            }
        }
    }

    /// The trusted attester addresses.
    pub fn trusted_attesters(&self) -> Result<Vec<AttesterAddress>, RegistryError> {
        self.attesters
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
    /// otherwise the permissive policy narrowed by them.
    pub fn attestation_policy(&self) -> Result<AttestationPolicy, RegistryError> {
        let measurements = self.measurement_bytes()?;
        let floors = self.tcb_floors.clone();
        Ok(if self.require_production {
            AttestationPolicy::production(measurements, floors)
        } else {
            AttestationPolicy {
                accepted_measurements: measurements,
                tcb_floor: floors,
                ..AttestationPolicy::permissive()
            }
        })
    }

    /// The source policy this registry describes.
    pub fn source_policy(&self) -> Result<SourcePolicy, RegistryError> {
        let mut policy = if self.require_production {
            SourcePolicy::production()
        } else {
            SourcePolicy::permissive()
        };
        policy.accepted_srs_digests = self.srs_digest_bytes()?;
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
      "attesters": [ { "address": "0x5e4a5e4a5e4a5e4a5e4a5e4a5e4a5e4a5e4a5e4a", "label": "Acme" } ],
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
            r#"{ "attesters": [ { "address": "0x5e4a5e4a5e4a5e4a5e4a5e4a5e4a5e4a5e4a5e4a" } ], "tcb_floors": { "snp": 21, "tee": 1 } }"#,
        )
        .unwrap();
        let release = VerifierRegistry::from_json(SAMPLE).unwrap();
        mine.merge(release);
        assert!(mine.require_production);
        assert_eq!(mine.attesters.len(), 1, "same attester once");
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
            VerifierRegistry::from_json(r#"{ "attesters": [ { "address": "zz" } ] }"#).unwrap_err();
        assert!(
            matches!(err, RegistryError::InvalidAttester { .. }),
            "{err}"
        );
        let err = VerifierRegistry::from_json(r#"{ "srs_digests": [ "abcd" ] }"#).unwrap_err();
        assert!(err.to_string().contains("srs_digests"), "{err}");
        let err = VerifierRegistry::from_json(r#"{ "unknown": 1 }"#).unwrap_err();
        assert!(matches!(err, RegistryError::Json(_)));
    }

    /// 96 hex-encoded bytes: what a compressed BLS12-381 G2 point is.
    fn group_key(byte: u8) -> String {
        hex::encode([byte; GROUP_KEY_LEN])
    }

    fn committees(json: &str) -> VerifierRegistry {
        VerifierRegistry::from_json(&format!(r#"{{ "fs_committees": {json} }}"#))
            .expect("a valid committee list")
    }

    #[test]
    fn test_fs_committees_parse_and_merge() {
        let mut reg = committees(&format!(
            r#"[ {{ "id": "psonet-fs-mainnet", "group_keys": {{ "7": "{}" }} }} ]"#,
            group_key(0xAA)
        ));
        let pin = reg.fs_committees[0].pin().expect("a well-formed committee");
        assert_eq!(reg.committee_group_key(Some(&pin), 7), Some(vec![0xAA; 96]));
        assert_eq!(reg.committee_group_key(Some(&pin), 8), None);
        assert_eq!(
            reg.committee_group_key(Some(&[0x11; 32]), 7),
            None,
            "another deployment's committee is not consulted"
        );
        assert_eq!(
            reg.committee_group_key(None, 7),
            Some(vec![0xAA; 96]),
            "with no pin to match, any trusted committee's key is offered"
        );
        assert_eq!(
            reg.committee_by_pin(&pin).map(|c| c.id.as_str()),
            Some("psonet-fs-mainnet")
        );
        assert!(reg.committee_by_pin(&[0x11; 32]).is_none());

        // A committee already known by id is not merged into: two key sets
        // under one id would pin to neither.
        reg.merge(committees(&format!(
            r#"[ {{ "id": "psonet-fs-mainnet", "group_keys": {{ "7": "{}" }} }},
                  {{ "id": "psonet-fs-testnet", "group_keys": {{ "8": "{}" }} }} ]"#,
            group_key(0xFF),
            group_key(0xCC)
        )));
        assert_eq!(reg.fs_committees.len(), 2);
        assert_eq!(
            reg.committee_group_key(Some(&pin), 7),
            Some(vec![0xAA; 96]),
            "the first file wins"
        );
        assert_eq!(reg.committee_pins().expect("both pin").len(), 2);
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
            group_keys: [(1, group_key(0x8F)), (2, group_key(0x2C))]
                .into_iter()
                .collect(),
        };
        let theirs = CommitteeKeys::new(
            entry.id.clone(),
            [(1, vec![0x8F; 96]), (2, vec![0x2C; 96])]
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
            [(1, vec![0x8F; 96]), (2, vec![0x2C; 96])]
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
            group_key(0xAA)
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
        // a template that does not parse is worse than none.
        let reg = VerifierRegistry::load(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deploy/verifier/registry.example.json"
        ))
        .expect("the shipped template is a valid registry");
        assert!(reg.require_production);
        assert_eq!(reg.committee_pins().expect("its committee pins").len(), 1);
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
}
