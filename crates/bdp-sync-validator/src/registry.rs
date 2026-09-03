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
//!   "upstream_pins": { "teller": [ "sha256 of the DER of the CA the deployment may trust" ] }
//! }
//! ```
//!
//! Several registries merge (a verifier's own policy plus a release's
//! published measurements): lists union, floors take the maximum, and
//! `require_production` holds if any file sets it. From the merged
//! document the existing policy objects are derived.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::manifest::SourcePolicy;
use crate::policy::AttestationPolicy;
use crate::registration::AttesterAddress;

/// The registry schema this version reads and writes.
pub const REGISTRY_SCHEMA_VERSION: u32 = 1;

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
    /// The deduplication committee's threshold public key per signing
    /// epoch (hex), for verifying `BatchSeal.settle_sig` (RFC-0015).
    #[serde(default)]
    pub fs_group_keys: BTreeMap<u32, String>,
    /// Per provider, the accepted upstream CA pins (hex SHA-256 of the DER
    /// certificate; RFC-0016). A provider listed here may only be pinned
    /// to these; one not listed may be pinned to anything.
    #[serde(default)]
    pub upstream_pins: BTreeMap<String, Vec<String>>,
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
            fs_group_keys: BTreeMap::new(),
            upstream_pins: BTreeMap::new(),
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
        for k in self.fs_group_keys.values() {
            decode_hex("fs_group_keys", k, None)?;
        }
        self.upstream_pin_bytes()?;
        Ok(())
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

    /// The committee's public key for `epoch`, if this registry knows it.
    pub fn fs_group_key(&self, epoch: u32) -> Option<Vec<u8>> {
        self.fs_group_keys
            .get(&epoch)
            .and_then(|k| decode_hex("fs_group_keys", k, None).ok())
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
        for (epoch, key) in other.fs_group_keys {
            self.fs_group_keys.entry(epoch).or_insert(key);
        }
        for (provider, pins) in other.upstream_pins {
            let mine = self.upstream_pins.entry(provider).or_default();
            for p in pins {
                if !mine.iter().any(|x| x.eq_ignore_ascii_case(&p)) {
                    mine.push(p);
                }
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
        policy.accepted_upstream_pins = self.upstream_pin_bytes()?;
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

    #[test]
    fn test_fs_group_keys_parse_and_merge() {
        let mut reg =
            VerifierRegistry::from_json(r#"{ "fs_group_keys": { "7": "aabb" } }"#).unwrap();
        assert_eq!(reg.fs_group_key(7), Some(vec![0xAA, 0xBB]));
        assert_eq!(reg.fs_group_key(8), None);
        reg.merge(
            VerifierRegistry::from_json(r#"{ "fs_group_keys": { "7": "ffff", "8": "cc" } }"#)
                .unwrap(),
        );
        assert_eq!(
            reg.fs_group_key(7),
            Some(vec![0xAA, 0xBB]),
            "the first file wins"
        );
        assert_eq!(reg.fs_group_key(8), Some(vec![0xCC]));
        assert!(VerifierRegistry::from_json(r#"{ "fs_group_keys": { "1": "zz" } }"#).is_err());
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
