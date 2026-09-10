//! TEE configuration shared by every provider binary (RFC-0008 Stage 1).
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
//! }
//! ```

use std::fmt;

use serde::Deserialize;

pub use bdp_sync_prover_snp::SnpConfig;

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

/// Byte length of the sealing key.
pub const SEALING_KEY_LEN: usize = 32;

/// Hex length of the sealing key as written in config.
const SEALING_KEY_HEX_LEN: usize = SEALING_KEY_LEN * 2;

// ── SealingKey ───────────────────────────────────────────────────────────

/// 32-byte root secret of the local enclave's key hierarchy.
///
/// Every enclave key (Ed25519 signing, P-384 attestation) is HKDF-derived
/// from it, so it is treated as secret material: `Debug` prints only a
/// redaction marker and the raw bytes are reachable solely through
/// [`SealingKey::as_bytes`] / [`SealingKey::into_bytes`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SealingKey([u8; SEALING_KEY_LEN]);

impl SealingKey {
    /// Wrap raw key bytes.
    pub fn new(bytes: [u8; SEALING_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Whether this is the all-zero placeholder key.
    pub fn is_zero(&self) -> bool {
        self.0.iter().all(|b| *b == 0)
    }

    /// Borrow the raw key bytes.
    pub fn as_bytes(&self) -> &[u8; SEALING_KEY_LEN] {
        &self.0
    }

    /// Consume the wrapper and return the raw key bytes.
    pub fn into_bytes(self) -> [u8; SEALING_KEY_LEN] {
        self.0
    }
}

impl From<[u8; SEALING_KEY_LEN]> for SealingKey {
    fn from(bytes: [u8; SEALING_KEY_LEN]) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for SealingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SealingKey([REDACTED])")
    }
}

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
    /// enclave key, manifest digest, measurement, the attestation document
    /// and its certificate chain). The operator signs a registration from
    /// it with `cli attester sign --identity-request`, which verifies the
    /// document before signing. Absent: the request is only logged.
    #[serde(default)]
    pub identity_request_file: Option<String>,

    /// Envelope encryption of the consent store under a key derived from
    /// the enclave secret (RFC-0010 Stage 2).
    #[serde(default)]
    pub store_envelope: StoreEnvelopeConfig,

    /// Instance heartbeat interval in seconds (RFC-0012 Stage 3): the
    /// clone / restore check. 0 disables it. Defaults to 15.
    #[serde(default = "default_heartbeat_secs")]
    pub heartbeat_secs: u32,
}

fn default_heartbeat_secs() -> u32 {
    15
}

/// The `tee.store_envelope` section (RFC-0010): seal consent records at
/// rest under `HKDF(enclave_seed, "bdp-store-kek-v1")`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreEnvelopeConfig {
    /// Seal every consent-store write and open sealed records on read.
    /// Off means records are written in plaintext and a sealed record
    /// cannot be read.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Read records written before the envelope existed (no magic prefix)
    /// as plaintext; they are re-sealed on their next write. Set to
    /// `false` once every record has been rewritten, after which an
    /// unsealed record is a read error.
    #[serde(default = "default_true")]
    pub accept_plaintext: bool,
    /// The key epoch new writes are sealed under (RFC-0014). Raise it to
    /// rotate: the deployment records the epoch, re-wraps every record
    /// under the new key, and refuses to start on a lower value.
    #[serde(default = "default_epoch")]
    pub epoch: u32,
    /// Epochs whose keys this deployment never derives again: every record
    /// still sealed under one is erased. Must be below `epoch`.
    #[serde(default)]
    pub retired_epochs: Vec<u32>,
}

fn default_true() -> bool {
    true
}

fn default_epoch() -> u32 {
    1
}

impl Default for StoreEnvelopeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            accept_plaintext: true,
            epoch: default_epoch(),
            retired_epochs: Vec::new(),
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
            store_envelope: StoreEnvelopeConfig::default(),
            heartbeat_secs: default_heartbeat_secs(),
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
        let key = SealingKey(key);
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
