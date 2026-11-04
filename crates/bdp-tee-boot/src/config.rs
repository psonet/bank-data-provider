//! The `tee { … }` configuration section every provider binary shares (RFC-0008 Stage 1).
//!
//! One `tee { ... }` HOCON section, one parser, one policy for the sealing
//! key. Before this module each provider carried its own copy of the
//! struct, and every copy accepted the all-zero placeholder key that ships
//! in the embedded defaults — a world-known enclave identity (design
//! §12.9 P0-3). The rule now lives in one place:
//!
//! - the key must be exactly 32 bytes of hex;
//! - the all-zero key is **refused** unless the operator sets
//!   `allow_insecure_sealing_key = true`, which exists for the mock
//!   provider and local development only.
//!
//! # HOCON
//!
//! ```hocon
//! tee {
//!     platform = "local"                   # "local" (software) | "snp" (AMD SEV-SNP)
//!     sealing_key = "000102...1f"          # 64 hex chars = 32 bytes; local only
//!     allow_insecure_sealing_key = false   # true only for development
//!     deployment_registration_file = "/etc/bdp/registration.hex"  # optional
//!     snp { identity_cache_path = "/var/lib/bdp/identity.seal" }  # snp only
//!     sync_day {                           # RFC-0019; optional
//!         end_timestamp_tolerance_secs = 3600
//!     }
//! }
//! ```

use std::fmt;

use bdp_store::EnvelopeConfig;
use bdp_tee_local::{SealingKey, SEALING_KEY_LEN};
use serde::Deserialize;

pub use bdp_tee_snp::SnpConfig;

// ── TeePlatformKind ──────────────────────────────────────────────────────

/// Which enclave profile the binary runs (RFC-0008 Stage 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TeePlatformKind {
    /// Software-only development enclave keyed from `sealing_key`.
    #[default]
    Local,
    /// AMD SEV-SNP: in-guest key, one hardware report per boot. Linux only.
    Snp,
}

// ── Constants ────────────────────────────────────────────────────────────

/// Hex length of the sealing key as written in config.
const SEALING_KEY_HEX_LEN: usize = SEALING_KEY_LEN * 2;

// ── TeeConfigError ───────────────────────────────────────────────────────

/// Why a `tee` section cannot yield a usable sealing key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TeeConfigError {
    /// `sealing_key` is not valid hexadecimal.
    #[error("invalid tee.sealing_key hex: {reason}")]
    InvalidHex { reason: String },

    /// `sealing_key` decodes to the wrong number of bytes.
    #[error("tee.sealing_key must be exactly {SEALING_KEY_LEN} bytes ({SEALING_KEY_HEX_LEN} hex chars), got {len} bytes")]
    InvalidLength { len: usize },

    /// `sealing_key` is the all-zero placeholder and the override is unset.
    #[error(
        "tee.sealing_key is all zeros, which derives a world-known enclave identity; \
         set random key material, or set tee.allow_insecure_sealing_key = true for development only"
    )]
    InsecureZeroKey,
}

// ── TeeConfig ────────────────────────────────────────────────────────────

/// The `tee { ... }` configuration section.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeeConfig {
    /// Enclave profile. `local` needs a sealing key; `snp` generates its
    /// key in the guest and ignores `sealing_key`.
    #[serde(default)]
    pub platform: TeePlatformKind,

    /// 32-byte sealing key in hexadecimal (64 hex characters).
    ///
    /// All enclave keys are derived deterministically from this key, so
    /// the same value always produces the same enclave identity. The
    /// embedded default is all zeros, which [`TeeConfig::sealing_key`]
    /// refuses unless `allow_insecure_sealing_key` is set.
    #[serde(default = "default_sealing_key")]
    pub sealing_key: String,

    /// Accept the all-zero sealing key.
    ///
    /// Development only. A deployment with this set announces a
    /// world-known signing identity; the runtime manifest (RFC-0008
    /// Stage 3) discloses that fact to every verifier.
    #[serde(default)]
    pub allow_insecure_sealing_key: bool,

    /// SEV-SNP profile settings (RFC-0009): the sealed identity cache.
    #[serde(default)]
    pub snp: SnpConfig,

    /// Path of the hex-encoded deployment registration the operator's
    /// attester signed for this enclave (RFC-0008 Stage 5). Startup fails
    /// if the file does not certify this enclave's key, measurement and
    /// manifest digest. Absent means an unregistered deployment.
    #[serde(default)]
    pub deployment_registration_file: Option<String>,

    /// Where the enclave writes its identity request at boot (JSON: platform,
    /// enclave key, manifest digest and the canonical manifest bytes,
    /// measurement, the attestation document and its certificate chain).
    /// The operator signs a registration from it with `cli attester sign
    /// --identity-request`, which verifies the document before signing, and
    /// submits it with `cli attester register`. Absent: the request is only
    /// logged.
    #[serde(default)]
    pub identity_request_file: Option<String>,

    /// Envelope encryption of the store under keys derived from the
    /// enclave secret (RFC-0010 Stage 2, RFC-0014): the sealing strategy per
    /// namespace and the epoch retention.
    #[serde(default)]
    pub store_envelope: EnvelopeConfig,

    /// Instance heartbeat interval in seconds (RFC-0012 Stage 3): the
    /// clone / restore check. 0 disables it. Defaults to 15.
    #[serde(default = "default_heartbeat_secs")]
    pub heartbeat_secs: u32,

    /// The settlement day's request check (RFC-0019 B5): how far a
    /// request's `end_timestamp` may lie after the enclave's clock.
    #[serde(default)]
    pub sync_day: SyncDayConfig,
}

fn default_heartbeat_secs() -> u32 {
    15
}

/// The `tee.sync_day { … }` section (RFC-0019).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncDayConfig {
    /// How many seconds a request's `end_timestamp` may lie after the
    /// enclave's clock (B5). A request beyond it names a day that has not
    /// ended and is refused with `FAILED_PRECONDITION` (`DayNotEndedError`,
    /// retryable). Defaults to 3600, for a submitter that starts a day
    /// shortly before the last time zone finishes it. The clock is the host's, so this is a sanity check and
    /// nothing else rests on it.
    #[serde(default = "default_end_timestamp_tolerance_secs")]
    pub end_timestamp_tolerance_secs: u32,
}

fn default_end_timestamp_tolerance_secs() -> u32 {
    3_600
}

impl Default for SyncDayConfig {
    fn default() -> Self {
        Self {
            end_timestamp_tolerance_secs: default_end_timestamp_tolerance_secs(),
        }
    }
}

impl Default for TeeConfig {
    fn default() -> Self {
        Self {
            platform: TeePlatformKind::Local,
            sealing_key: default_sealing_key(),
            allow_insecure_sealing_key: false,
            snp: SnpConfig::default(),
            deployment_registration_file: None,
            identity_request_file: None,
            store_envelope: EnvelopeConfig::default(),
            heartbeat_secs: default_heartbeat_secs(),
            sync_day: SyncDayConfig::default(),
        }
    }
}

// Hand-written: `sealing_key` is secret material and must never reach a
// log through `{:?}` (DH-3, RS-D10).
impl fmt::Debug for TeeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TeeConfig")
            .field("platform", &self.platform)
            .field("sealing_key", &"[REDACTED]")
            .field(
                "allow_insecure_sealing_key",
                &self.allow_insecure_sealing_key,
            )
            .field("snp", &self.snp)
            .field(
                "deployment_registration_file",
                &self.deployment_registration_file,
            )
            .field("identity_request_file", &self.identity_request_file)
            .field("store_envelope", &self.store_envelope)
            .field("heartbeat_secs", &self.heartbeat_secs)
            .field("sync_day", &self.sync_day)
            .finish()
    }
}

impl TeeConfig {
    /// Decode and validate the sealing key.
    ///
    /// Fails on malformed hex, a wrong length, or the all-zero key when
    /// `allow_insecure_sealing_key` is false.
    pub fn sealing_key(&self) -> Result<SealingKey, TeeConfigError> {
        let bytes = hex::decode(&self.sealing_key).map_err(|e| TeeConfigError::InvalidHex {
            reason: e.to_string(),
        })?;
        let key: [u8; SEALING_KEY_LEN] = bytes
            .try_into()
            .map_err(|v: Vec<u8>| TeeConfigError::InvalidLength { len: v.len() })?;
        let key = SealingKey::new(key);
        if key.is_zero() && !self.allow_insecure_sealing_key {
            return Err(TeeConfigError::InsecureZeroKey);
        }
        Ok(key)
    }

    /// Whether the configured key is the all-zero placeholder.
    ///
    /// For the runtime manifest's `sealing_key_is_zero` field. A malformed
    /// key reports `false` here and fails [`TeeConfig::sealing_key`].
    pub fn sealing_key_is_zero(&self) -> bool {
        hex::decode(&self.sealing_key)
            .map(|b| b.len() == SEALING_KEY_LEN && b.iter().all(|x| *x == 0))
            .unwrap_or(false)
    }

    /// Decode and validate the sealing key, panicking on failure.
    ///
    /// Startup-boundary convenience for binaries (AR-2, RS-E4): a bad key
    /// must stop the process before it serves anything. Library code uses
    /// [`TeeConfig::sealing_key`].
    ///
    /// # Panics
    ///
    /// Panics with the [`TeeConfigError`] message when the key is invalid.
    #[allow(clippy::panic)]
    pub fn parse_sealing_key(&self) -> [u8; SEALING_KEY_LEN] {
        match self.sealing_key() {
            Ok(key) => key.into_bytes(),
            Err(e) => panic!("{e}"),
        }
    }
}

fn default_sealing_key() -> String {
    "0".repeat(SEALING_KEY_HEX_LEN)
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_KEY: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

    #[test]
    fn test_default_is_all_zero_placeholder() {
        let cfg = TeeConfig::default();
        assert_eq!(cfg.sealing_key.len(), SEALING_KEY_HEX_LEN);
        assert!(cfg.sealing_key.chars().all(|c| c == '0'));
        assert!(!cfg.allow_insecure_sealing_key);
    }

    #[test]
    fn test_sealing_key_is_zero_reports_the_placeholder_only() {
        assert!(TeeConfig::default().sealing_key_is_zero());
        assert!(!TeeConfig {
            sealing_key: VALID_KEY.to_string(),
            ..TeeConfig::default()
        }
        .sealing_key_is_zero());
        assert!(!TeeConfig {
            sealing_key: "zz".to_string(),
            ..TeeConfig::default()
        }
        .sealing_key_is_zero());
    }

    #[test]
    fn test_default_zero_key_is_refused() {
        let cfg = TeeConfig::default();
        assert_eq!(cfg.sealing_key(), Err(TeeConfigError::InsecureZeroKey));
    }

    #[test]
    fn test_zero_key_is_accepted_when_explicitly_allowed() {
        let cfg = TeeConfig {
            allow_insecure_sealing_key: true,
            ..TeeConfig::default()
        };
        let key = cfg.sealing_key().expect("allowed zero key");
        assert!(key.is_zero());
        assert_eq!(key.into_bytes(), [0u8; 32]);
    }

    #[test]
    fn test_valid_key_parses() {
        let cfg = TeeConfig {
            sealing_key: VALID_KEY.to_string(),
            ..TeeConfig::default()
        };
        let key = cfg.sealing_key().expect("valid key");
        assert!(!key.is_zero());
        assert_eq!(key.as_bytes()[0], 0x01);
        assert_eq!(key.as_bytes()[31], 0x20);
    }

    #[test]
    fn test_invalid_hex_is_reported() {
        let cfg = TeeConfig {
            sealing_key: "not-valid-hex".to_string(),
            ..TeeConfig::default()
        };
        assert!(matches!(
            cfg.sealing_key(),
            Err(TeeConfigError::InvalidHex { .. })
        ));
    }

    #[test]
    fn test_wrong_length_is_reported() {
        let cfg = TeeConfig {
            sealing_key: "0102030405".to_string(),
            ..TeeConfig::default()
        };
        assert_eq!(
            cfg.sealing_key(),
            Err(TeeConfigError::InvalidLength { len: 5 })
        );
    }

    #[test]
    #[should_panic(expected = "tee.sealing_key is all zeros")]
    fn test_parse_sealing_key_panics_on_refused_zero_key() {
        TeeConfig::default().parse_sealing_key();
    }

    #[test]
    #[should_panic(expected = "invalid tee.sealing_key hex")]
    fn test_parse_sealing_key_panics_on_invalid_hex() {
        TeeConfig {
            sealing_key: "zz".repeat(32),
            ..TeeConfig::default()
        }
        .parse_sealing_key();
    }

    #[test]
    fn test_debug_redacts_sealing_key() {
        let cfg = TeeConfig {
            sealing_key: VALID_KEY.to_string(),
            ..TeeConfig::default()
        };
        let debug = format!("{cfg:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(debug.contains("allow_insecure_sealing_key: false"));
        assert!(!debug.contains("01020304"));

        let key = cfg.sealing_key().expect("valid key");
        assert_eq!(format!("{key:?}"), "SealingKey([REDACTED])");
    }

    #[test]
    fn test_error_display_never_contains_key_material() {
        let cfg = TeeConfig {
            sealing_key: "0102".to_string(),
            ..TeeConfig::default()
        };
        let msg = cfg.sealing_key().expect_err("too short").to_string();
        assert!(!msg.contains("0102"));
    }

    #[test]
    fn test_hocon_section_deserializes_with_override_flag() {
        use hocon::HoconLoader;

        #[derive(Deserialize)]
        struct Root {
            tee: TeeConfig,
        }

        let root: Root = HoconLoader::new()
            .load_str(
                r#"
                tee {
                    sealing_key = "0000000000000000000000000000000000000000000000000000000000000000"
                    allow_insecure_sealing_key = true
                }
                "#,
            )
            .expect("parse")
            .resolve()
            .expect("resolve");
        assert!(root.tee.allow_insecure_sealing_key);
        assert!(root.tee.sealing_key().expect("allowed").is_zero());
        assert_eq!(root.tee.platform, TeePlatformKind::Local);
    }

    #[test]
    fn test_hocon_selects_snp_platform() {
        use hocon::HoconLoader;

        #[derive(Deserialize)]
        struct Root {
            tee: TeeConfig,
        }

        let root: Root = HoconLoader::new()
            .load_str(
                r#"tee {
                    platform = "snp"
                    snp { identity_cache_path = "/var/lib/bdp/identity.seal", seal_with_measurement = false }
                }"#,
            )
            .expect("parse")
            .resolve()
            .expect("resolve");
        assert_eq!(root.tee.platform, TeePlatformKind::Snp);
        assert_eq!(
            root.tee.snp.identity_cache_path.as_deref(),
            Some("/var/lib/bdp/identity.seal")
        );
        assert!(!root.tee.snp.seal_with_measurement);
    }

    #[test]
    fn test_sync_day_defaults_and_overrides() {
        use hocon::HoconLoader;

        #[derive(Deserialize)]
        struct Root {
            tee: TeeConfig,
        }

        let defaults: Root = HoconLoader::new()
            .load_str(r#"tee { heartbeat_secs = 15 }"#)
            .expect("parse")
            .resolve()
            .expect("resolve");
        assert_eq!(defaults.tee.sync_day.end_timestamp_tolerance_secs, 3_600);

        let set: Root = HoconLoader::new()
            .load_str(r#"tee { sync_day { end_timestamp_tolerance_secs = 600 } }"#)
            .expect("parse")
            .resolve()
            .expect("resolve");
        assert_eq!(
            set.tee.sync_day,
            SyncDayConfig {
                end_timestamp_tolerance_secs: 600,
            }
        );
    }

    #[test]
    fn test_hocon_rejects_unknown_tee_key() {
        use hocon::HoconLoader;

        #[derive(Deserialize)]
        struct Root {
            #[allow(dead_code)]
            tee: TeeConfig,
        }

        let result: Result<Root, _> = HoconLoader::new()
            .load_str(r#"tee { sealing_key = "00", sealng_key_typo = "x" }"#)
            .expect("parse")
            .resolve();
        assert!(result.is_err(), "a mistyped tee key must fail startup");
    }
}
