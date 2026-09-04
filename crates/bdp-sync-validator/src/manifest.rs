//! Runtime manifest verification and source policy (design §4.5, RFC-0008).
//!
//! The enclave discloses the runtime manifest it booted with in every
//! `SyncCommitment`; its digest is bound into the boot IDENTITY report. A
//! verifier:
//!
//! 1. recomputes `rm_digest = SHA-256(canonical(manifest))` from the
//!    disclosed fields and checks it equals the bound digest
//!    ([`verify_manifest_digest`]);
//! 2. applies a [`SourcePolicy`] to decide whether the disclosed data source
//!    is acceptable for the value at stake — production only, or sandbox /
//!    mock tolerated ([`SourcePolicy::evaluate`]).
//!
//! Because the manifest is bound and disclosed, an operator cannot present
//! one manifest to the verifier and run against another source: the two
//! would not hash-match.
//!
//! The canonical encoding is re-implemented here from wire fields, without
//! depending on `bdp-sync-prover`; tests cross-check the two byte for byte.

use std::collections::BTreeMap;
use std::fmt;

use sha2::{Digest, Sha256};

use crate::domain::push_len_prefixed;

fn push_u32(out: &mut Vec<u8>, n: usize) {
    #[allow(clippy::cast_possible_truncation)] // a handful of measurements
    let n = n as u32;
    out.extend_from_slice(&n.to_le_bytes());
}

// ── Constants ────────────────────────────────────────────────────────────

/// Version of the canonical form this verifier understands.
pub const MANIFEST_SCHEMA_VERSION: u16 = 5;

/// Provider name of the mock data source.
pub const MOCK_PROVIDER: &str = "mock";

// ── ManifestFields ───────────────────────────────────────────────────────

/// The disclosed runtime manifest, as read from the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestFields<'a> {
    /// Canonical-form version; only [`MANIFEST_SCHEMA_VERSION`] is known.
    pub schema_version: u16,
    /// Provider type: `mock`, `plaid`, `yapily`, `teller`.
    pub provider: &'a str,
    /// `release` or `devmode`.
    pub build_profile: &'a str,
    /// The upstream host in use.
    pub effective_base_url: &'a str,
    /// The provider's sandbox/production selector.
    pub provider_environment: &'a str,
    /// Effective bank identifier scheme.
    pub bank_identifier_scheme: &'a str,
    /// Public credential identity or commitment.
    pub credential_id: &'a str,
    /// Whether the enclave runs on the all-zero sealing key.
    pub sealing_key_is_zero: bool,
    /// Measurements this instance hands the enclave key to (RFC-0009).
    pub peer_measurements: &'a [Vec<u8>],
    /// Digest of the KZG SRS the proofs are made under (RFC-0010).
    pub srs_digest: &'a [u8; 32],
    /// Pin of the deduplication committee the deployment seals against
    /// (RFC-0015); all zeros when none is configured.
    pub fs_committee: &'a [u8; 32],
    /// The deployment's configured jurisdiction (RFC-0016): `US`, `GB`,
    /// `EU`, an ISO 3166-1 alpha-2 code, or `mock`.
    pub jurisdiction: &'a str,
    /// SHA-256 of each CA certificate the upstream client trusts
    /// exclusively (RFC-0016); empty means the platform root store.
    pub upstream_pins: &'a [[u8; 32]],
}

impl ManifestFields<'_> {
    /// Canonical, versioned, length-prefixed serialization (RFC-0008).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(&self.schema_version.to_le_bytes());
        for field in [
            self.provider,
            self.build_profile,
            self.effective_base_url,
            self.provider_environment,
            self.bank_identifier_scheme,
            self.credential_id,
        ] {
            push_len_prefixed(&mut out, field.as_bytes());
        }
        out.push(u8::from(self.sealing_key_is_zero));
        push_u32(&mut out, self.peer_measurements.len());
        for m in self.peer_measurements {
            push_len_prefixed(&mut out, m);
        }
        out.extend_from_slice(self.srs_digest);
        out.extend_from_slice(self.fs_committee);
        push_len_prefixed(&mut out, self.jurisdiction.as_bytes());
        push_u32(&mut out, self.upstream_pins.len());
        for pin in self.upstream_pins {
            out.extend_from_slice(pin);
        }
        out
    }

    /// `SHA-256(canonical_bytes)`.
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.canonical_bytes()).into()
    }
}

// ── ManifestVerificationError ────────────────────────────────────────────

/// Why a disclosed manifest cannot be trusted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ManifestVerificationError {
    /// The manifest uses a canonical form this verifier does not know.
    #[error(
        "Unsupported manifest schema version {version} (verifier knows {MANIFEST_SCHEMA_VERSION})"
    )]
    UnsupportedSchema { version: u16 },

    /// The recomputed digest does not match the bound `rm_digest`.
    #[error(
        "Manifest digest mismatch: disclosed manifest hashes to {}, bound rm_digest is {}",
        hex::encode(.computed),
        hex::encode(.bound),
    )]
    DigestMismatch { computed: [u8; 32], bound: [u8; 32] },
}

/// The digest of a disclosed manifest, refusing a canonical form this
/// verifier does not know.
///
/// This is the `rm_digest` a verifier feeds into the identity-binding and
/// commitment-signature checks; the wire does not carry it separately.
pub fn manifest_digest(
    manifest: &ManifestFields<'_>,
) -> Result<[u8; 32], ManifestVerificationError> {
    if manifest.schema_version != MANIFEST_SCHEMA_VERSION {
        return Err(ManifestVerificationError::UnsupportedSchema {
            version: manifest.schema_version,
        });
    }
    Ok(manifest.digest())
}

/// Check that a disclosed manifest is the one behind an `rm_digest`
/// obtained elsewhere (e.g. from a deployment registration file).
pub fn verify_manifest_digest(
    manifest: &ManifestFields<'_>,
    rm_digest: &[u8; 32],
) -> Result<(), ManifestVerificationError> {
    let computed = manifest_digest(manifest)?;
    if computed != *rm_digest {
        return Err(ManifestVerificationError::DigestMismatch {
            computed,
            bound: *rm_digest,
        });
    }
    Ok(())
}

// ── SourcePolicy ─────────────────────────────────────────────────────────

/// One reason a manifest fails a [`SourcePolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceViolation {
    /// The provider fabricates data.
    MockProvider,
    /// The binary was built with `devmode` (runtime-overridable upstream).
    DevmodeBuild,
    /// The build profile string is not one this verifier knows.
    UnknownBuildProfile(String),
    /// The upstream host is not the registered production host.
    NonProductionBaseUrl { expected: String, actual: String },
    /// The provider's environment selector is not a production value.
    NonProductionEnvironment {
        allowed: Vec<String>,
        actual: String,
    },
    /// The enclave runs on the world-known all-zero sealing key.
    ZeroSealingKey,
    /// The provider is not one the policy has rules for.
    UnknownProvider(String),
    /// Proofs are made under the development SRS (public trapdoor).
    DevelopmentSrs,
    /// The SRS digest is not one the policy accepts.
    UnknownSrs { actual: [u8; 32] },
    /// No deduplication committee is pinned: the deployment cannot seal
    /// batches (RFC-0015).
    NoCommittee,
    /// The jurisdiction is not one the policy has a scheme rule for
    /// (RFC-0016).
    UnknownJurisdiction(String),
    /// The bank-identifier scheme is not one the policy allows for the
    /// jurisdiction (RFC-0016).
    SchemeJurisdiction {
        jurisdiction: String,
        scheme: String,
        allowed: Vec<String>,
    },
    /// The upstream client trusts the platform root store instead of a
    /// pinned CA (RFC-0016).
    UpstreamNotPinned,
    /// The upstream is pinned to a CA the policy does not list for the
    /// provider (RFC-0016).
    UnknownUpstreamPin { actual: [u8; 32] },
    /// The policy requires an accepted SRS list and has none: without one
    /// any non-development SRS, including one the prover made itself,
    /// would pass.
    NoAcceptedSrs,
    /// The policy requires an accepted upstream-pin list for the provider
    /// and has none: without one any pinned CA, including the operator's
    /// own, would pass (RFC-0016).
    NoAcceptedUpstreamPins { provider: String },
    /// The pinned committee is not one this verifier trusts: the pin does
    /// not equal any committee in its registry (RFC-0015).
    UnknownCommittee { actual: [u8; 32] },
}

impl fmt::Display for SourceViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MockProvider => f.write_str("provider is mock (fabricated data)"),
            Self::DevmodeBuild => f.write_str("devmode build (upstream URL overridable)"),
            Self::UnknownBuildProfile(p) => write!(f, "unknown build profile '{p}'"),
            Self::NonProductionBaseUrl { expected, actual } => {
                write!(
                    f,
                    "base URL '{actual}' is not the production host '{expected}'"
                )
            }
            Self::NonProductionEnvironment { allowed, actual } => write!(
                f,
                "environment '{actual}' is not production (allowed: {})",
                allowed.join(", ")
            ),
            Self::ZeroSealingKey => f.write_str("all-zero sealing key (development identity)"),
            Self::UnknownProvider(p) => write!(f, "no policy for provider '{p}'"),
            Self::DevelopmentSrs => {
                f.write_str("commitment proofs use the development SRS (public trapdoor)")
            }
            Self::UnknownSrs { actual } => {
                write!(f, "SRS digest {} is not accepted", hex::encode(actual))
            }
            Self::NoCommittee => f.write_str("no deduplication committee is pinned"),
            Self::UnknownJurisdiction(j) => write!(f, "no scheme rule for jurisdiction '{j}'"),
            Self::SchemeJurisdiction {
                jurisdiction,
                scheme,
                allowed,
            } => write!(
                f,
                "scheme '{scheme}' does not fit jurisdiction '{jurisdiction}' (allowed: {})",
                allowed.join(", ")
            ),
            Self::UpstreamNotPinned => {
                f.write_str("upstream client trusts the platform root store (no CA pinned)")
            }
            Self::UnknownUpstreamPin { actual } => {
                write!(f, "upstream CA pin {} is not accepted", hex::encode(actual))
            }
            Self::NoAcceptedSrs => f.write_str(
                "the policy lists no accepted SRS digest (a production policy must pin the ceremony)",
            ),
            Self::NoAcceptedUpstreamPins { provider } => write!(
                f,
                "the policy lists no accepted upstream CA for provider '{provider}' (upstream_pins)"
            ),
            Self::UnknownCommittee { actual } => write!(
                f,
                "committee pin {} is not a committee this verifier trusts",
                hex::encode(actual)
            ),
        }
    }
}

/// What a consumer requires of the disclosed data source.
///
/// [`SourcePolicy::production`] encodes the design's real-value rule:
/// `provider ≠ mock ∧ build_profile = release ∧ effective_base_url =
/// registered production host ∧ provider_environment = production ∧
/// ¬sealing_key_is_zero`, plus a deduplication committee the verifier
/// trusts (RFC-0015). It is returned with an empty
/// [`accepted_committees`](Self::accepted_committees), which accepts no
/// stream: fill it from a verifier registry, as
/// `VerifierRegistry::source_policy` does. Consumers may build their own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourcePolicy {
    /// Reject `provider == "mock"`.
    pub forbid_mock: bool,
    /// Reject `build_profile != "release"`.
    pub require_release_build: bool,
    /// Reject `sealing_key_is_zero`.
    pub forbid_zero_sealing_key: bool,
    /// Providers without an entry are rejected as unknown.
    pub require_known_provider: bool,
    /// Per provider, the one acceptable `effective_base_url`.
    pub production_base_urls: BTreeMap<String, String>,
    /// Per provider, the acceptable `provider_environment` values. A
    /// provider absent from the map has no environment constraint.
    pub production_environments: BTreeMap<String, Vec<String>>,
    /// Reject the development SRS (RFC-0010).
    pub forbid_dev_srs: bool,
    /// SRS digests accepted. Empty means any (subject to `forbid_dev_srs`).
    pub accepted_srs_digests: Vec<[u8; 32]>,
    /// Require a deduplication committee to be pinned (RFC-0015).
    pub require_committee: bool,
    /// Per jurisdiction, the bank-identifier schemes that fit it
    /// (RFC-0016). Empty means no jurisdiction rule; otherwise a
    /// jurisdiction absent from the map is rejected as unknown.
    pub jurisdiction_schemes: BTreeMap<String, Vec<String>>,
    /// Reject a manifest with no upstream pins, i.e. a client that trusts
    /// the platform root store (RFC-0016).
    pub require_upstream_pins: bool,
    /// Per provider, the CA digests the upstream may be pinned to
    /// (RFC-0016). A provider present accepts only pins in its list; one
    /// absent accepts any pinned set unless `require_accepted_upstream_pins`.
    pub accepted_upstream_pins: BTreeMap<String, Vec<[u8; 32]>>,
    /// Refuse to evaluate with an empty `accepted_srs_digests`: a
    /// production verifier must say which ceremony it trusts.
    pub require_accepted_srs: bool,
    /// Refuse a provider with no `accepted_upstream_pins` entry: a
    /// production verifier must say which CAs it accepts for the upstream.
    pub require_accepted_upstream_pins: bool,
    /// The committee pins this verifier accepts: `SHA-256` over each
    /// trusted committee's id, tag and epoch keys, recomputed from the
    /// verifier registry (`VerifierRegistry::committee_pins`). Consulted
    /// only when `require_committee`, and then an empty list accepts
    /// nothing: a verifier that demands a committee must say which one.
    pub accepted_committees: Vec<[u8; 32]>,
}

/// The production jurisdiction → scheme table (RFC-0016): which
/// canonical bank-identifier schemes fit which jurisdiction. The EU
/// codes are the ones Plaid serves; a European deployment identifies
/// banks by domestic branch code or BIC.
pub fn production_jurisdiction_schemes() -> BTreeMap<String, Vec<String>> {
    let mut t: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut put = |j: &str, schemes: &[&str]| {
        t.insert(
            j.to_string(),
            schemes.iter().map(ToString::to_string).collect(),
        );
    };
    put("US", &["aba"]);
    put("CA", &["cacpa"]);
    put("MX", &["clabe"]);
    put("AU", &["aubsb"]);
    put("NZ", &["nzncc"]);
    put("CN", &["cnaps"]);
    put("HK", &["hkncc"]);
    put("IN", &["infsc"]);
    put("JP", &["jpzgn"]);
    put("RU", &["rucbc"]);
    put("SG", &["sgibg"]);
    put("TW", &["twncc"]);
    put("ZA", &["zancc"]);
    for j in [
        "GB", "EU", "AT", "BE", "DE", "DK", "EE", "ES", "FI", "FR", "IE", "IT", "LT", "LV", "NL",
        "NO", "PL", "PT", "SE",
    ] {
        put(j, &["dbc", "bic"]);
    }
    t
}

impl SourcePolicy {
    /// Accept anything: for reads that carry no value and for development.
    pub fn permissive() -> Self {
        Self {
            forbid_mock: false,
            require_release_build: false,
            forbid_zero_sealing_key: false,
            require_known_provider: false,
            production_base_urls: BTreeMap::new(),
            production_environments: BTreeMap::new(),
            forbid_dev_srs: false,
            accepted_srs_digests: Vec::new(),
            require_committee: false,
            jurisdiction_schemes: BTreeMap::new(),
            require_upstream_pins: false,
            accepted_upstream_pins: BTreeMap::new(),
            require_accepted_srs: false,
            require_accepted_upstream_pins: false,
            accepted_committees: Vec::new(),
        }
    }

    /// The real-value policy of design §4.5 for the known providers.
    ///
    /// Yapily has no non-secret production/sandbox tell; the only plaintext
    /// signal is `fix_sandbox_iban_checksums`, which this policy requires
    /// to be off. Distinguishing a Yapily production credential from a
    /// sandbox one needs a registry of credential commitments, which this
    /// policy does not carry.
    pub fn production() -> Self {
        let mut production_base_urls = BTreeMap::new();
        production_base_urls.insert(
            "plaid".to_string(),
            "https://production.plaid.com".to_string(),
        );
        production_base_urls.insert("yapily".to_string(), "https://api.yapily.com".to_string());
        production_base_urls.insert("teller".to_string(), "https://api.teller.io".to_string());

        let mut production_environments = BTreeMap::new();
        production_environments.insert("teller".to_string(), vec!["production".to_string()]);
        production_environments.insert(
            "yapily".to_string(),
            vec!["fix_sandbox_iban_checksums=false".to_string()],
        );
        // Plaid's selector is the jurisdiction, which is not an environment;
        // its production-ness is the base URL.

        Self {
            forbid_mock: true,
            require_release_build: true,
            forbid_zero_sealing_key: true,
            require_known_provider: true,
            production_base_urls,
            production_environments,
            forbid_dev_srs: true,
            accepted_srs_digests: Vec::new(),
            require_committee: true,
            jurisdiction_schemes: production_jurisdiction_schemes(),
            require_upstream_pins: true,
            accepted_upstream_pins: BTreeMap::new(),
            // The lists come from the verifier's registry; a production
            // policy without them refuses rather than accepts anything.
            require_accepted_srs: true,
            require_accepted_upstream_pins: true,
            accepted_committees: Vec::new(),
        }
    }

    /// Evaluate the policy; `Ok` means every rule passed.
    pub fn evaluate(&self, m: &ManifestFields<'_>) -> Result<(), Vec<SourceViolation>> {
        let mut violations = Vec::new();

        if self.forbid_mock && m.provider == MOCK_PROVIDER {
            violations.push(SourceViolation::MockProvider);
        }

        match m.build_profile {
            "release" => {}
            "devmode" => {
                if self.require_release_build {
                    violations.push(SourceViolation::DevmodeBuild);
                }
            }
            other => violations.push(SourceViolation::UnknownBuildProfile(other.to_string())),
        }

        if self.forbid_zero_sealing_key && m.sealing_key_is_zero {
            violations.push(SourceViolation::ZeroSealingKey);
        }

        let known = self.production_base_urls.contains_key(m.provider)
            || self.production_environments.contains_key(m.provider);
        if self.require_known_provider && !known && m.provider != MOCK_PROVIDER {
            violations.push(SourceViolation::UnknownProvider(m.provider.to_string()));
        }

        if let Some(expected) = self.production_base_urls.get(m.provider) {
            if expected != m.effective_base_url {
                violations.push(SourceViolation::NonProductionBaseUrl {
                    expected: expected.clone(),
                    actual: m.effective_base_url.to_string(),
                });
            }
        }

        if let Some(allowed) = self.production_environments.get(m.provider) {
            if !allowed.iter().any(|a| a == m.provider_environment) {
                violations.push(SourceViolation::NonProductionEnvironment {
                    allowed: allowed.clone(),
                    actual: m.provider_environment.to_string(),
                });
            }
        }

        if self.forbid_dev_srs && *m.srs_digest == bdp_sync_commitment_verkle::dev_srs_digest() {
            violations.push(SourceViolation::DevelopmentSrs);
        }
        if self.require_accepted_srs && self.accepted_srs_digests.is_empty() {
            violations.push(SourceViolation::NoAcceptedSrs);
        }
        if !self.accepted_srs_digests.is_empty()
            && !self.accepted_srs_digests.contains(m.srs_digest)
        {
            violations.push(SourceViolation::UnknownSrs {
                actual: *m.srs_digest,
            });
        }

        if self.require_committee {
            if *m.fs_committee == [0u8; 32] {
                violations.push(SourceViolation::NoCommittee);
            } else if !self.accepted_committees.contains(m.fs_committee) {
                // The pin is the deployment's statement of which committee
                // it seals against; a verifier that cannot match it to a
                // committee of its own has learnt nothing from it.
                violations.push(SourceViolation::UnknownCommittee {
                    actual: *m.fs_committee,
                });
            }
        }

        if !self.jurisdiction_schemes.is_empty() {
            match self.jurisdiction_schemes.get(m.jurisdiction) {
                None => violations.push(SourceViolation::UnknownJurisdiction(
                    m.jurisdiction.to_string(),
                )),
                Some(allowed) if !allowed.iter().any(|s| s == m.bank_identifier_scheme) => {
                    violations.push(SourceViolation::SchemeJurisdiction {
                        jurisdiction: m.jurisdiction.to_string(),
                        scheme: m.bank_identifier_scheme.to_string(),
                        allowed: allowed.clone(),
                    });
                }
                Some(_) => {}
            }
        }

        if self.require_upstream_pins && m.upstream_pins.is_empty() {
            violations.push(SourceViolation::UpstreamNotPinned);
        }
        match self.accepted_upstream_pins.get(m.provider) {
            Some(accepted) => {
                for pin in m.upstream_pins {
                    if !accepted.contains(pin) {
                        violations.push(SourceViolation::UnknownUpstreamPin { actual: *pin });
                    }
                }
            }
            None if self.require_accepted_upstream_pins => {
                violations.push(SourceViolation::NoAcceptedUpstreamPins {
                    provider: m.provider.to_string(),
                });
            }
            None => {}
        }

        if violations.is_empty() {
            Ok(())
        } else {
            Err(violations)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEERS: &[Vec<u8>] = &[];
    const SRS: &[u8; 32] = &[0xD1; 32];
    const FS: &[u8; 32] = &[0xF1; 32];
    const PINS: &[[u8; 32]] = &[[0xCA; 32]];
    const NO_PINS: &[[u8; 32]] = &[];

    /// The production policy as a verifier's registry would fill it: the
    /// ceremony digest, the providers' CA pins and the committee these
    /// manifests pin (RFC-0015); `SourcePolicy::production` on its own
    /// trusts none of them.
    fn production() -> SourcePolicy {
        let mut p = SourcePolicy::production();
        p.accepted_srs_digests = vec![*SRS];
        p.accepted_committees = vec![*FS];
        for provider in ["teller", "plaid", "yapily"] {
            p.accepted_upstream_pins
                .insert(provider.into(), vec![[0xCA; 32]]);
        }
        p
    }

    #[test]
    fn test_production_policy_refuses_to_run_without_its_lists() {
        let bare = SourcePolicy::production();
        let violations = bare.evaluate(&teller_prod()).unwrap_err();
        assert!(violations.contains(&SourceViolation::NoAcceptedSrs));
        assert!(
            violations.contains(&SourceViolation::NoAcceptedUpstreamPins {
                provider: "teller".into()
            })
        );
        assert_eq!(production().evaluate(&teller_prod()), Ok(()));
    }

    fn teller_prod() -> ManifestFields<'static> {
        ManifestFields {
            schema_version: 5,
            provider: "teller",
            build_profile: "release",
            effective_base_url: "https://api.teller.io",
            provider_environment: "production",
            bank_identifier_scheme: "aba",
            credential_id: "app_123",
            sealing_key_is_zero: false,
            peer_measurements: PEERS,
            srs_digest: SRS,
            fs_committee: FS,
            jurisdiction: "US",
            upstream_pins: PINS,
        }
    }

    fn mock() -> ManifestFields<'static> {
        ManifestFields {
            schema_version: 5,
            provider: "mock",
            build_profile: "release",
            effective_base_url: "",
            provider_environment: "mock",
            bank_identifier_scheme: "dbc",
            credential_id: "",
            sealing_key_is_zero: true,
            peer_measurements: PEERS,
            srs_digest: SRS,
            fs_committee: FS,
            jurisdiction: "mock",
            upstream_pins: NO_PINS,
        }
    }

    #[test]
    fn test_canonical_bytes_match_prover_crate() {
        use bdp_sync_prover::manifest::{BuildProfile, RuntimeManifest};

        let theirs = RuntimeManifest {
            provider: "teller".into(),
            build_profile: BuildProfile::Release,
            effective_base_url: "https://api.teller.io".into(),
            provider_environment: "production".into(),
            bank_identifier_scheme: "aba".into(),
            credential_id: "app_123".into(),
            sealing_key_is_zero: false,
            peer_measurements: Vec::new(),
            srs_digest: [0xD1; 32],
            fs_committee: [0xF1; 32],
            jurisdiction: "US".into(),
            upstream_pins: vec![[0xCA; 32]],
        };
        assert_eq!(teller_prod().canonical_bytes(), theirs.canonical_bytes());
        assert_eq!(teller_prod().digest(), theirs.digest());
        assert_eq!(
            MANIFEST_SCHEMA_VERSION,
            bdp_sync_prover::MANIFEST_SCHEMA_VERSION
        );
    }

    #[test]
    fn test_verify_manifest_digest() {
        let m = teller_prod();
        assert_eq!(manifest_digest(&m), Ok(m.digest()));
        assert!(verify_manifest_digest(&m, &m.digest()).is_ok());

        let tampered = ManifestFields {
            provider_environment: "sandbox",
            ..m.clone()
        };
        assert!(matches!(
            verify_manifest_digest(&tampered, &m.digest()),
            Err(ManifestVerificationError::DigestMismatch { .. })
        ));

        let future = ManifestFields {
            schema_version: 6,
            ..m.clone()
        };
        assert!(matches!(
            verify_manifest_digest(&future, &future.digest()),
            Err(ManifestVerificationError::UnsupportedSchema { version: 6 })
        ));
    }

    #[test]
    fn test_production_policy_accepts_release_production_teller() {
        assert_eq!(production().evaluate(&teller_prod()), Ok(()));
    }

    #[test]
    fn test_production_policy_rejects_mock_for_every_reason_it_has() {
        let violations = production().evaluate(&mock()).expect_err("mock must fail");
        assert!(violations.contains(&SourceViolation::MockProvider));
        assert!(violations.contains(&SourceViolation::ZeroSealingKey));
        assert!(!violations
            .iter()
            .any(|v| matches!(v, SourceViolation::UnknownProvider(_))));
    }

    #[test]
    fn test_production_policy_rejects_each_sandbox_tell() {
        let policy = production();

        let devmode = ManifestFields {
            build_profile: "devmode",
            ..teller_prod()
        };
        assert_eq!(
            policy.evaluate(&devmode),
            Err(vec![SourceViolation::DevmodeBuild])
        );

        let sandbox_url = ManifestFields {
            effective_base_url: "https://sandbox.teller.io",
            ..teller_prod()
        };
        assert!(matches!(
            policy.evaluate(&sandbox_url).unwrap_err()[..],
            [SourceViolation::NonProductionBaseUrl { .. }]
        ));

        let sandbox_env = ManifestFields {
            provider_environment: "sandbox",
            ..teller_prod()
        };
        assert!(matches!(
            policy.evaluate(&sandbox_env).unwrap_err()[..],
            [SourceViolation::NonProductionEnvironment { .. }]
        ));

        let zero_key = ManifestFields {
            sealing_key_is_zero: true,
            ..teller_prod()
        };
        assert_eq!(
            policy.evaluate(&zero_key),
            Err(vec![SourceViolation::ZeroSealingKey])
        );

        let unknown = ManifestFields {
            provider: "acme",
            ..teller_prod()
        };
        let violations = policy.evaluate(&unknown).unwrap_err();
        assert!(violations.contains(&SourceViolation::UnknownProvider("acme".into())));
        assert!(
            violations.contains(&SourceViolation::NoAcceptedUpstreamPins {
                provider: "acme".into()
            })
        );
    }

    #[test]
    fn test_production_policy_yapily_requires_checksum_fix_off() {
        let policy = production();
        let yapily = ManifestFields {
            provider: "yapily",
            effective_base_url: "https://api.yapily.com",
            provider_environment: "fix_sandbox_iban_checksums=false",
            bank_identifier_scheme: "bic",
            credential_id: "deadbeef",
            jurisdiction: "GB",
            ..teller_prod()
        };
        assert_eq!(policy.evaluate(&yapily), Ok(()));
        let sandbox = ManifestFields {
            provider_environment: "fix_sandbox_iban_checksums=true",
            ..yapily
        };
        assert!(policy.evaluate(&sandbox).is_err());
    }

    #[test]
    fn test_production_policy_plaid_is_judged_by_base_url() {
        let policy = production();
        let plaid = ManifestFields {
            provider: "plaid",
            effective_base_url: "https://production.plaid.com",
            provider_environment: "US",
            credential_id: "client-id",
            ..teller_prod()
        };
        assert_eq!(policy.evaluate(&plaid), Ok(()));
        let sandbox = ManifestFields {
            effective_base_url: "https://sandbox.plaid.com",
            ..plaid
        };
        assert!(policy.evaluate(&sandbox).is_err());
    }

    #[test]
    fn test_production_policy_rejects_dev_srs_and_unlisted_srs() {
        let dev = bdp_sync_commitment_verkle::dev_srs_digest();
        let policy = production();
        let on_dev = ManifestFields {
            srs_digest: &dev,
            ..teller_prod()
        };
        let violations = policy.evaluate(&on_dev).unwrap_err();
        assert!(violations.contains(&SourceViolation::DevelopmentSrs));
        let mut pinned = production();
        pinned.accepted_srs_digests = vec![[0xEE; 32]];
        assert!(matches!(
            pinned.evaluate(&teller_prod()).unwrap_err()[..],
            [SourceViolation::UnknownSrs { .. }]
        ));
        pinned.accepted_srs_digests = vec![*SRS];
        assert_eq!(pinned.evaluate(&teller_prod()), Ok(()));
    }

    #[test]
    fn test_production_policy_requires_a_committee_it_trusts() {
        let policy = production();
        let none = ManifestFields {
            fs_committee: &[0u8; 32],
            ..teller_prod()
        };
        assert_eq!(
            policy.evaluate(&none),
            Err(vec![SourceViolation::NoCommittee])
        );
        assert_eq!(SourcePolicy::permissive().evaluate(&none), Ok(()));

        // A pin the verifier cannot match to a committee of its own is not
        // evidence of anything, whether or not it is well formed.
        let other = [0xF2; 32];
        let unknown = ManifestFields {
            fs_committee: &other,
            ..teller_prod()
        };
        assert_eq!(
            policy.evaluate(&unknown),
            Err(vec![SourceViolation::UnknownCommittee { actual: other }])
        );
        assert_eq!(SourcePolicy::permissive().evaluate(&unknown), Ok(()));

        // The bare production policy names no committee, so it accepts
        // none: the list comes from the verifier's registry.
        assert!(SourcePolicy::production()
            .evaluate(&teller_prod())
            .unwrap_err()
            .contains(&SourceViolation::UnknownCommittee { actual: *FS }));
        assert_eq!(policy.evaluate(&teller_prod()), Ok(()));
    }

    #[test]
    fn test_production_policy_pairs_scheme_with_jurisdiction() {
        let policy = production();
        let mismatch = ManifestFields {
            bank_identifier_scheme: "dbc",
            ..teller_prod()
        };
        assert_eq!(
            policy.evaluate(&mismatch),
            Err(vec![SourceViolation::SchemeJurisdiction {
                jurisdiction: "US".into(),
                scheme: "dbc".into(),
                allowed: vec!["aba".into()],
            }])
        );
        let unknown = ManifestFields {
            jurisdiction: "XX",
            ..teller_prod()
        };
        assert_eq!(
            policy.evaluate(&unknown),
            Err(vec![SourceViolation::UnknownJurisdiction("XX".into())])
        );
        let european = ManifestFields {
            jurisdiction: "DE",
            bank_identifier_scheme: "bic",
            ..teller_prod()
        };
        assert_eq!(policy.evaluate(&european), Ok(()));
        assert_eq!(SourcePolicy::permissive().evaluate(&mismatch), Ok(()));
    }

    #[test]
    fn test_production_policy_requires_an_accepted_upstream_pin() {
        let policy = production();
        let unpinned = ManifestFields {
            upstream_pins: NO_PINS,
            ..teller_prod()
        };
        assert_eq!(
            policy.evaluate(&unpinned),
            Err(vec![SourceViolation::UpstreamNotPinned])
        );
        assert_eq!(SourcePolicy::permissive().evaluate(&unpinned), Ok(()));

        let mut listed = production();
        listed
            .accepted_upstream_pins
            .insert("teller".into(), vec![[0xCB; 32]]);
        assert_eq!(
            listed.evaluate(&teller_prod()),
            Err(vec![SourceViolation::UnknownUpstreamPin {
                actual: [0xCA; 32]
            }])
        );
        listed
            .accepted_upstream_pins
            .insert("teller".into(), vec![[0xCB; 32], [0xCA; 32]]);
        assert_eq!(listed.evaluate(&teller_prod()), Ok(()));
        // A provider the verifier lists no pins for is refused under the
        // production policy, and accepted under one that does not insist.
        listed.accepted_upstream_pins.remove("teller");
        assert_eq!(
            listed.evaluate(&teller_prod()),
            Err(vec![SourceViolation::NoAcceptedUpstreamPins {
                provider: "teller".into()
            }])
        );
        listed.require_accepted_upstream_pins = false;
        assert_eq!(listed.evaluate(&teller_prod()), Ok(()));
    }

    #[test]
    fn test_permissive_policy_accepts_mock() {
        assert_eq!(SourcePolicy::permissive().evaluate(&mock()), Ok(()));
    }
}
