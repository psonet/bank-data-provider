//! Attested runtime manifest (design §4.5, RFC-0008 Stage 3).
//!
//! Attestation proves *code*; the runtime manifest `RM` discloses **which
//! data source and semantics** that code was configured against, so a
//! verifier can tell a production deployment from a sandbox or mock one
//! (threat A13). Its digest is bound into the enclave's boot IDENTITY
//! report and the manifest itself travels in cleartext in every
//! `SyncCommitment`; a verifier recomputes the digest and rejects any
//! mismatch.
//!
//! The manifest carries exactly the behaviour-determining configuration
//! that the launch measurement does **not** already fix, with secrets
//! replaced by non-secret identities or commitments. Everything else
//! (bind addresses, store knobs, log level, retention) is allow-listed
//! inert and deliberately excluded.
//!
//! # Canonical encoding
//!
//! ```text
//! u16le(schema_version)
//! ‖ u32le(len) ‖ provider
//! ‖ u32le(len) ‖ build_profile           ("release" | "devmode")
//! ‖ u32le(len) ‖ effective_base_url
//! ‖ u32le(len) ‖ provider_environment
//! ‖ u32le(len) ‖ bank_identifier_scheme
//! ‖ u32le(len) ‖ credential_id
//! ‖ sealing_key_is_zero (1 byte)
//! ‖ u32le(n) ‖ [ u32le(len) ‖ peer_measurement ]*      (schema 2, RFC-0009)
//! ‖ srs_digest (32 bytes)                                (schema 3, RFC-0010)
//! ‖ u32le(len) ‖ jurisdiction                            (schema 5, RFC-0016)
//! ‖ u32le(n) ‖ [ upstream_pin (32 bytes) ]*             (schema 5, RFC-0016)
//! ‖ u32le(len) ‖ exchange_rate_endpoint                  (schema 7, RFC-0018)
//! ‖ u32le(n) ‖ [ exchange_rate_pin (32 bytes) ]*        (schema 7, RFC-0018)
//! ‖ u32le(n) ‖ [ u32le(len) ‖ source_key ‖ u32le(len) ‖ source_host ]*   (schema 7)
//! ‖ u32le(max_deviation_bps)                             (schema 7, RFC-0018)
//! ‖ reference_mode (1 byte: 0 warn, 1 refuse)            (schema 7, RFC-0018)
//! ‖ u32le(lookback_days)                                 (schema 7, RFC-0018)
//! ‖ u64le(fingerprint_genesis_secs)                      (schema 8, RFC-0020)
//! ‖ u32le(fingerprint_day_secs)                          (schema 8, RFC-0020)
//!
//! rm_digest = SHA-256(canonical bytes)
//! ```
//!
//! The field order is fixed by this module and by `bdp-sync-validator`,
//! which re-implements it from wire fields without depending on this
//! crate. Evolving the manifest means a new `schema_version`, never an
//! in-place change (design §9.3).
//!
//! The first five fields — `schema_version`, `provider`, `build_profile`,
//! `effective_base_url`, `provider_environment` — keep this position and
//! encoding under every schema version (RFC-0008, addendum of
//! 2026-09-22): the L2 `EnclaveRegistry` reads exactly that prefix out of
//! the manifest a registration submits and applies its provider policy to
//! it, whatever the schema says about the rest.

use std::fmt;

use bdp_seal_codec::wire::{push_len_prefixed, push_u32};
use sha2::{Digest, Sha256};

use crate::identity::DOMAIN_SEPARATOR;

// ── Constants ────────────────────────────────────────────────────────────

/// Version of the canonical form. Bump on any change to the field set or
/// encoding.
pub const MANIFEST_SCHEMA_VERSION: u16 = 8;

/// Domain label for [`RuntimeManifest::credential_commitment`].
const CREDENTIAL_COMMITMENT_LABEL: &[u8] = b"credential-id-v1";

// ── BuildProfile ─────────────────────────────────────────────────────────

/// Whether the binary was built with the `devmode` cargo feature.
///
/// `devmode` makes the upstream base URL runtime-overridable. It also
/// changes the measurement, but it is disclosed here too so a verifier
/// without a measurement policy still sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BuildProfile {
    /// Release build: the upstream base URL is a compiled-in constant.
    Release,
    /// `devmode` build: the upstream base URL may be overridden at runtime.
    Devmode,
}

impl BuildProfile {
    /// Map `cfg!(feature = "devmode")` onto a profile.
    pub fn from_devmode(devmode: bool) -> Self {
        if devmode {
            Self::Devmode
        } else {
            Self::Release
        }
    }

    /// Wire spelling of the profile.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Release => "release",
            Self::Devmode => "devmode",
        }
    }

    /// Parse the wire spelling.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "release" => Some(Self::Release),
            "devmode" => Some(Self::Devmode),
            _ => None,
        }
    }
}

impl fmt::Display for BuildProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// ── ReferenceMode ────────────────────────────────────────────────────────

/// What the enclave does with a quoted rate that strays from its
/// central-bank reference by more than the disclosed tolerance (RFC-0018).
///
/// The wire byte is contract: never renumber.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ReferenceMode {
    /// The rate is applied; the breach is counted and logged.
    Warn = 0,
    /// The record is delivered without a settlement amount
    /// (`RATE_OUT_OF_TOLERANCE`), still carrying the rate and its route.
    Refuse = 1,
}

impl ReferenceMode {
    /// The byte the canonical form carries.
    pub fn as_byte(self) -> u8 {
        self as u8
    }

    /// The mode a wire byte names, if any.
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Warn),
            1 => Some(Self::Refuse),
            _ => None,
        }
    }

    /// The configuration spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Warn => "warn",
            Self::Refuse => "refuse",
        }
    }
}

impl fmt::Display for ReferenceMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// ── RuntimeManifest ──────────────────────────────────────────────────────

/// The runtime manifest `RM` of design §4.5.
///
/// Holds no secrets: `credential_id` is a public identifier (Plaid
/// `client_id`, Teller `application_id`) or a one-way commitment
/// ([`RuntimeManifest::credential_commitment`]) to one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RuntimeManifest {
    /// Provider type: `mock`, `plaid`, `yapily`, `teller`. Cross-checked
    /// against the measurement; `mock` means fabricated data.
    pub provider: String,
    /// Release or `devmode` build.
    pub build_profile: BuildProfile,
    /// The upstream host actually in use. In a release build this is the
    /// provider's production constant; anything else is non-production.
    pub effective_base_url: String,
    /// The provider's in-binary sandbox/production selector: Teller
    /// `environment` verbatim; Yapily `fix_sandbox_iban_checksums=<bool>`;
    /// Plaid `jurisdiction`; `mock` for the mock provider.
    pub provider_environment: String,
    /// Effective bank identifier scheme (`bic`, `aba`, `dbc`, …). Changes
    /// the canonical fingerprint preimage, so it must match the fingerprint
    /// committee's accepted schemes.
    pub bank_identifier_scheme: String,
    /// Non-secret identity of the API credential in use, or a commitment
    /// to it. Never the secret itself.
    pub credential_id: String,
    /// Whether the enclave runs on the all-zero sealing key — the
    /// development tell (design P0-3).
    pub sealing_key_is_zero: bool,
    /// Launch measurements this instance will hand the deployment's enclave
    /// key to over RA-TLS (RFC-0009), as configured. A verifier reads it as
    /// "this list plus the instance's own measurement": the own measurement
    /// is always admitted and never listed, an empty list does not say that
    /// no key is distributed (whether a listener runs is not disclosed), and
    /// under the local profile the list is stamped but never enforced.
    pub peer_measurements: Vec<Vec<u8>>,
    /// SHA-256 of the canonical KZG SRS the commitment proofs are made
    /// under (RFC-0010). A verifier loads the same SRS by digest; the
    /// development SRS has a known digest that production policies reject.
    pub srs_digest: [u8; 32],
    /// The deployment's jurisdiction as configured for the provider
    /// (RFC-0016): `US`, `GB`, `EU` or an ISO 3166-1 alpha-2 code; `mock`
    /// for the mock provider. A verifier's policy pairs it with
    /// `bank_identifier_scheme`.
    pub jurisdiction: String,
    /// SHA-256 of each DER-encoded CA certificate the upstream HTTP client
    /// trusts *exclusively* (RFC-0016; `<provider>.upstream_ca_file`).
    /// Empty when the client trusts the platform root store. Sorted, so
    /// the same set of certificates always yields the same digest.
    pub upstream_pins: Vec<[u8; 32]>,
    /// The `host:port` the exchange-rate client dials (RFC-0018;
    /// `exchange_rate.endpoint`), the service every settlement amount's rate
    /// comes from.
    pub exchange_rate_endpoint: String,
    /// SHA-256 of each DER CA certificate the exchange-rate client trusts
    /// *exclusively* (`exchange_rate.tls.ca_certificate`). Empty when the
    /// connection is plaintext or verified against the platform root store.
    /// Sorted and deduplicated.
    pub exchange_rate_pins: Vec<[u8; 32]>,
    /// The central-bank reference sources the check is enabled for, as
    /// `(source_key, host)`: the `pso-cbr-providers` key and one host the
    /// adapter fetches from — a source with several hosts is several
    /// entries. Sorted by `(key, host)` and deduplicated. Empty when the
    /// reference check is disabled, which is how a verifier reads
    /// `enabled`.
    pub reference_sources: Vec<(String, String)>,
    /// Tolerance of the reference check in basis points (500 = 5.00 %).
    /// Disclosed whether or not the check is enabled.
    pub max_deviation_bps: u32,
    /// What a breach does. Disclosed whether or not the check is enabled.
    pub reference_mode: ReferenceMode,
    /// How many days before a record's settlement day a reference row may
    /// be dated, when the banks published nothing on the day itself. A
    /// verifier refuses a route through an older row, or a later one.
    pub lookback_days: u32,
    /// Unix time, in seconds, at which epoch 0 of the fingerprint service's
    /// calendar begins (RFC-0020; `fingerprint.calendar.genesis_secs`). With
    /// `fingerprint_day_secs` it decides which epoch key a record's
    /// fingerprint is evaluated under, so a verifier's policy names the
    /// network's calendar and refuses any other.
    pub fingerprint_genesis_secs: u64,
    /// Length of one day of the fingerprint service's calendar in seconds
    /// (RFC-0020; `fingerprint.calendar.day_secs`). 86 400 on every
    /// network; shorter on a test cluster that compresses the calendar.
    pub fingerprint_day_secs: u32,
}

/// Why a CA bundle could not be turned into upstream pins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinError {
    /// The file carries no `CERTIFICATE` block.
    NoCertificates,
    /// A block's body is not valid base64.
    Base64(String),
}

impl fmt::Display for PinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoCertificates => write!(f, "CA bundle contains no CERTIFICATE block"),
            Self::Base64(e) => write!(f, "CA bundle block is not valid base64: {e}"),
        }
    }
}

impl std::error::Error for PinError {}

/// The upstream pins of a PEM CA bundle: SHA-256 of the DER of every
/// `-----BEGIN CERTIFICATE-----` block, deduplicated and sorted.
///
/// The server discloses these in the manifest while the HTTP client is
/// built to trust exactly the same bundle, so a verifier that pins the
/// provider's public CA in its registry can check the deployment reaches
/// the provider through it and nothing else.
pub fn upstream_pins_from_pem(pem: &[u8]) -> Result<Vec<[u8; 32]>, PinError> {
    use base64::Engine as _;
    let text = String::from_utf8_lossy(pem);
    let mut pins = Vec::new();
    let mut body: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if line == "-----BEGIN CERTIFICATE-----" {
            body = Some(String::new());
        } else if line == "-----END CERTIFICATE-----" {
            if let Some(b) = body.take() {
                let der = base64::engine::general_purpose::STANDARD
                    .decode(b.as_bytes())
                    .map_err(|e| PinError::Base64(e.to_string()))?;
                pins.push(Sha256::digest(&der).into());
            }
        } else if let Some(b) = body.as_mut() {
            b.push_str(line);
        }
    }
    if pins.is_empty() {
        return Err(PinError::NoCertificates);
    }
    pins.sort_unstable();
    pins.dedup();
    Ok(pins)
}

impl RuntimeManifest {
    /// Canonical, versioned, length-prefixed serialization (see module docs).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(&MANIFEST_SCHEMA_VERSION.to_le_bytes());
        for field in [
            self.provider.as_str(),
            self.build_profile.as_str(),
            self.effective_base_url.as_str(),
            self.provider_environment.as_str(),
            self.bank_identifier_scheme.as_str(),
            self.credential_id.as_str(),
        ] {
            let len = u32::try_from(field.len()).expect("manifest field exceeds u32");
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(field.as_bytes());
        }
        out.push(u8::from(self.sealing_key_is_zero));
        let n = u32::try_from(self.peer_measurements.len()).expect("peer count exceeds u32");
        out.extend_from_slice(&n.to_le_bytes());
        for m in &self.peer_measurements {
            let len = u32::try_from(m.len()).expect("measurement exceeds u32");
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(m);
        }
        out.extend_from_slice(&self.srs_digest);
        let len = u32::try_from(self.jurisdiction.len()).expect("jurisdiction exceeds u32");
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(self.jurisdiction.as_bytes());
        let n = u32::try_from(self.upstream_pins.len()).expect("pin count exceeds u32");
        out.extend_from_slice(&n.to_le_bytes());
        for pin in &self.upstream_pins {
            out.extend_from_slice(pin);
        }
        // Schema 7 (RFC-0018): the rate service and the reference policy.
        push_len_prefixed(&mut out, self.exchange_rate_endpoint.as_bytes());
        push_u32(&mut out, self.exchange_rate_pins.len());
        for pin in &self.exchange_rate_pins {
            out.extend_from_slice(pin);
        }
        push_u32(&mut out, self.reference_sources.len());
        for (key, host) in &self.reference_sources {
            push_len_prefixed(&mut out, key.as_bytes());
            push_len_prefixed(&mut out, host.as_bytes());
        }
        out.extend_from_slice(&self.max_deviation_bps.to_le_bytes());
        out.push(self.reference_mode.as_byte());
        out.extend_from_slice(&self.lookback_days.to_le_bytes());
        // Schema 8 (RFC-0020): the fingerprint epoch calendar.
        out.extend_from_slice(&self.fingerprint_genesis_secs.to_le_bytes());
        out.extend_from_slice(&self.fingerprint_day_secs.to_le_bytes());
        out
    }

    /// `rm_digest = SHA-256(canonical_bytes)`.
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.canonical_bytes()).into()
    }

    /// One-way commitment to a credential that has no public identity
    /// (e.g. the Yapily `api_key`): `hex(SHA-256(DST ‖ "credential-id-v1"
    /// ‖ secret))`.
    ///
    /// A verifier that keeps a registry of production credential
    /// commitments can decide production-vs-sandbox without the operator
    /// disclosing the credential (design §4.5, Yapily caveat).
    pub fn credential_commitment(secret: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(DOMAIN_SEPARATOR);
        hasher.update(CREDENTIAL_COMMITMENT_LABEL);
        hasher.update(secret.as_bytes());
        hex::encode(hasher.finalize())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> RuntimeManifest {
        RuntimeManifest {
            provider: "teller".into(),
            build_profile: BuildProfile::Release,
            effective_base_url: "https://api.teller.io".into(),
            provider_environment: "production".into(),
            bank_identifier_scheme: "aba".into(),
            credential_id: "app_123".into(),
            sealing_key_is_zero: false,
            peer_measurements: vec![vec![0x8C; 48]],
            srs_digest: [0xD1; 32],
            jurisdiction: "US".into(),
            upstream_pins: vec![[0xCA; 32]],
            exchange_rate_endpoint: "rates.example:8443".into(),
            exchange_rate_pins: vec![[0xEE; 32]],
            reference_sources: vec![
                ("ECB".into(), "data-api.ecb.europa.eu".into()),
                ("FED".into(), "www.federalreserve.gov".into()),
            ],
            max_deviation_bps: 500,
            reference_mode: ReferenceMode::Warn,
            lookback_days: 10,
            fingerprint_genesis_secs: 1_767_225_600,
            fingerprint_day_secs: 86_400,
        }
    }

    #[test]
    fn test_canonical_layout_is_pinned() {
        let m = sample();
        let mut expected = Vec::new();
        expected.extend_from_slice(&8u16.to_le_bytes());
        for f in [
            "teller",
            "release",
            "https://api.teller.io",
            "production",
            "aba",
            "app_123",
        ] {
            expected.extend_from_slice(&u32::try_from(f.len()).expect("fits").to_le_bytes());
            expected.extend_from_slice(f.as_bytes());
        }
        expected.push(0);
        expected.extend_from_slice(&1u32.to_le_bytes());
        expected.extend_from_slice(&48u32.to_le_bytes());
        expected.extend_from_slice(&[0x8C; 48]);
        expected.extend_from_slice(&[0xD1; 32]);
        expected.extend_from_slice(&2u32.to_le_bytes());
        expected.extend_from_slice(b"US");
        expected.extend_from_slice(&1u32.to_le_bytes());
        expected.extend_from_slice(&[0xCA; 32]);
        // Schema 7.
        expected.extend_from_slice(&18u32.to_le_bytes());
        expected.extend_from_slice(b"rates.example:8443");
        expected.extend_from_slice(&1u32.to_le_bytes());
        expected.extend_from_slice(&[0xEE; 32]);
        expected.extend_from_slice(&2u32.to_le_bytes());
        for (k, h) in [
            ("ECB", "data-api.ecb.europa.eu"),
            ("FED", "www.federalreserve.gov"),
        ] {
            expected.extend_from_slice(&u32::try_from(k.len()).expect("fits").to_le_bytes());
            expected.extend_from_slice(k.as_bytes());
            expected.extend_from_slice(&u32::try_from(h.len()).expect("fits").to_le_bytes());
            expected.extend_from_slice(h.as_bytes());
        }
        expected.extend_from_slice(&500u32.to_le_bytes());
        expected.push(0);
        expected.extend_from_slice(&10u32.to_le_bytes());
        // Schema 8.
        expected.extend_from_slice(&1_767_225_600u64.to_le_bytes());
        expected.extend_from_slice(&86_400u32.to_le_bytes());
        assert_eq!(m.canonical_bytes(), expected);
        let digest: [u8; 32] = Sha256::digest(&expected).into();
        assert_eq!(m.digest(), digest);
    }

    #[test]
    fn test_every_field_changes_the_digest() {
        let base = sample();
        let variants = [
            RuntimeManifest {
                provider: "mock".into(),
                ..base.clone()
            },
            RuntimeManifest {
                build_profile: BuildProfile::Devmode,
                ..base.clone()
            },
            RuntimeManifest {
                effective_base_url: "https://sandbox.teller.io".into(),
                ..base.clone()
            },
            RuntimeManifest {
                provider_environment: "sandbox".into(),
                ..base.clone()
            },
            RuntimeManifest {
                bank_identifier_scheme: "bic".into(),
                ..base.clone()
            },
            RuntimeManifest {
                credential_id: "app_456".into(),
                ..base.clone()
            },
            RuntimeManifest {
                sealing_key_is_zero: true,
                ..base.clone()
            },
            RuntimeManifest {
                peer_measurements: vec![],
                ..base.clone()
            },
            RuntimeManifest {
                peer_measurements: vec![vec![0x8C; 48], vec![0x8D; 48]],
                ..base.clone()
            },
            RuntimeManifest {
                srs_digest: [0xD2; 32],
                ..base.clone()
            },
            RuntimeManifest {
                jurisdiction: "GB".into(),
                ..base.clone()
            },
            RuntimeManifest {
                upstream_pins: vec![],
                ..base.clone()
            },
            RuntimeManifest {
                upstream_pins: vec![[0xCA; 32], [0xCB; 32]],
                ..base.clone()
            },
            RuntimeManifest {
                exchange_rate_endpoint: "rates.example:8444".into(),
                ..base.clone()
            },
            RuntimeManifest {
                exchange_rate_pins: vec![],
                ..base.clone()
            },
            RuntimeManifest {
                exchange_rate_pins: vec![[0xEE; 32], [0xEF; 32]],
                ..base.clone()
            },
            RuntimeManifest {
                reference_sources: vec![("ECB".into(), "data-api.ecb.europa.eu".into())],
                ..base.clone()
            },
            RuntimeManifest {
                reference_sources: vec![
                    ("ECB".into(), "data-api.ecb.europa.eu".into()),
                    ("FED".into(), "mirror.example".into()),
                ],
                ..base.clone()
            },
            RuntimeManifest {
                reference_sources: vec![],
                ..base.clone()
            },
            RuntimeManifest {
                max_deviation_bps: 501,
                ..base.clone()
            },
            RuntimeManifest {
                reference_mode: ReferenceMode::Refuse,
                ..base.clone()
            },
            RuntimeManifest {
                lookback_days: 11,
                ..base.clone()
            },
            RuntimeManifest {
                fingerprint_genesis_secs: 1_767_225_601,
                ..base.clone()
            },
            RuntimeManifest {
                fingerprint_day_secs: 86_401,
                ..base.clone()
            },
        ];
        for (i, v) in variants.iter().enumerate() {
            assert_ne!(v.digest(), base.digest(), "variant {i}");
        }
    }

    /// The frozen prefix (RFC-0008, addendum of 2026-09-22): under
    /// `MANIFEST_SCHEMA_VERSION` the first five fields sit exactly where
    /// a reader of the prefix expects them, with the exact encoding —
    /// `u16le` schema, then four `u32le(len) ‖ bytes` fields. Anyone
    /// changing this test changes what the on-chain registry parses.
    #[test]
    fn test_first_five_fields_keep_their_offsets() {
        let bytes = sample().canonical_bytes();
        assert_eq!(&bytes[0..2], &MANIFEST_SCHEMA_VERSION.to_le_bytes());
        assert_eq!(&bytes[0..2], &[8, 0]);
        // (offset of the length prefix, field value) for fields 2–5 of the
        // sample: "teller" ends at 12, "release" at 23,
        // "https://api.teller.io" at 48, "production" at 62.
        let expected: [(usize, &str); 4] = [
            (2, "teller"),
            (12, "release"),
            (23, "https://api.teller.io"),
            (48, "production"),
        ];
        for (offset, value) in expected {
            let len = u32::try_from(value.len()).expect("fits");
            assert_eq!(
                &bytes[offset..offset + 4],
                &len.to_le_bytes(),
                "{value} length"
            );
            assert_eq!(
                &bytes[offset + 4..offset + 4 + value.len()],
                value.as_bytes(),
                "{value} bytes"
            );
        }
        // The frozen prefix ends at 62; schema-specific fields follow.
        assert_eq!(
            &bytes[62..66],
            &3u32.to_le_bytes(),
            "bank_identifier_scheme length"
        );
    }

    /// Length prefixes stop two manifests from colliding by moving a
    /// boundary between adjacent fields.
    #[test]
    fn test_field_boundaries_are_unambiguous() {
        let a = RuntimeManifest {
            provider: "ab".into(),
            provider_environment: "c".into(),
            ..sample()
        };
        let b = RuntimeManifest {
            provider: "a".into(),
            provider_environment: "bc".into(),
            ..sample()
        };
        assert_ne!(a.digest(), b.digest());
    }

    /// A source key and host cannot trade bytes across their boundary, nor
    /// can two source entries be re-cut into one.
    #[test]
    fn test_reference_source_boundaries_are_unambiguous() {
        let a = RuntimeManifest {
            reference_sources: vec![("ECB".into(), "x.example".into())],
            ..sample()
        };
        let b = RuntimeManifest {
            reference_sources: vec![("ECBx".into(), ".example".into())],
            ..sample()
        };
        assert_ne!(a.digest(), b.digest());
    }

    #[test]
    fn test_reference_mode_round_trips() {
        for m in [ReferenceMode::Warn, ReferenceMode::Refuse] {
            assert_eq!(ReferenceMode::from_byte(m.as_byte()), Some(m));
        }
        assert_eq!(ReferenceMode::Warn.as_byte(), 0);
        assert_eq!(ReferenceMode::Refuse.as_byte(), 1);
        assert_eq!(ReferenceMode::from_byte(2), None);
        assert_eq!(ReferenceMode::Refuse.as_str(), "refuse");
    }

    #[test]
    fn test_build_profile_round_trips() {
        for p in [BuildProfile::Release, BuildProfile::Devmode] {
            assert_eq!(BuildProfile::parse(p.as_str()), Some(p));
        }
        assert_eq!(BuildProfile::parse("debug"), None);
        assert_eq!(BuildProfile::from_devmode(true), BuildProfile::Devmode);
        assert_eq!(BuildProfile::from_devmode(false), BuildProfile::Release);
    }

    #[test]
    fn test_credential_commitment_hides_and_pins_the_secret() {
        let c = RuntimeManifest::credential_commitment("api-key-secret");
        assert_eq!(c.len(), 64);
        assert!(!c.contains("api-key"));
        assert_eq!(c, RuntimeManifest::credential_commitment("api-key-secret"));
        assert_ne!(c, RuntimeManifest::credential_commitment("api-key-secret2"));
    }

    #[test]
    fn test_upstream_pins_from_pem_hash_der_sorted_and_deduplicated() {
        use base64::Engine as _;
        let der_a = b"certificate-a".to_vec();
        let der_b = b"certificate-b".to_vec();
        let block = |der: &[u8]| {
            format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                base64::engine::general_purpose::STANDARD.encode(der)
            )
        };
        let bundle = format!(
            "# comment\n{}{}{}",
            block(&der_b),
            block(&der_a),
            block(&der_b)
        );
        let pins = upstream_pins_from_pem(bundle.as_bytes()).expect("pins");
        let mut expected: Vec<[u8; 32]> =
            vec![Sha256::digest(&der_a).into(), Sha256::digest(&der_b).into()];
        expected.sort_unstable();
        assert_eq!(pins, expected);
        assert_eq!(
            upstream_pins_from_pem(b"no blocks here"),
            Err(PinError::NoCertificates)
        );
        assert!(matches!(
            upstream_pins_from_pem(
                b"-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n"
            ),
            Err(PinError::Base64(_))
        ));
    }
}
