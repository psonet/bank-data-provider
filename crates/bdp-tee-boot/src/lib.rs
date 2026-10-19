//! Booting a TEE for a provider binary: the `tee` section, the enclave it
//! selects, and the boot sequence around it.
//!
//! The enclave implementations know nothing of configuration or of each
//! other: [`bdp_tee_local`] is the software profile, [`bdp_tee_snp`] the
//! AMD SEV-SNP profile, both over `bdp_sync_prover`'s `EnclaveOperations`.
//! This crate is where `tee.platform` picks one ([`build_enclave`]), and
//! where the four server binaries run the one boot sequence
//! ([`boot_prover`], [`boot_tee`]): the committee sealer, the store envelope
//! keys, the identity request and the operator's registration.

use bdp_sync_prover::enclave::{EnclaveError, EnclaveOperations};
use bdp_sync_prover::manifest::RuntimeManifest;
use bdp_sync_prover::registration::{
    AttesterAddress, AttesterKeyError, DeploymentRegistration, RegistrationError, RegistrationSlot,
};
use bdp_tee_local::LocalEnclave;
#[cfg(target_os = "linux")]
use bdp_tee_snp::{IdentityOrigin, SnpEnclave};
use bdp_tee_snp::{SnpConfig, SnpError};

pub mod boot;
pub mod config;

pub use bdp_ra_tls::KeyDistributionServer;
pub use boot::{
    boot_prover, boot_tee, upstream_pins, BootedProver, BootedRateSource, ProviderManifest,
    SettlementInputs, TeeBoot,
};
pub use config::{TeeConfig, TeeConfigError, TeePlatformKind};

/// Why the TEE did not boot. Every variant is a startup failure: the
/// binary stops rather than serving under a state it did not ask for.
#[derive(Debug, thiserror::Error)]
pub enum BootError {
    /// `fingerprint.attester_key_file` could not be read or decoded.
    #[error("fingerprint.attester_key_file: {0}")]
    AttesterKey(#[from] AttesterKeyError),
    /// The key in `fingerprint.attester_key_file` is not the configured
    /// attester's.
    #[error("fingerprint.attester_key_file is not the key of fingerprint.attester (key address {key}, configured {configured})")]
    AttesterMismatch { key: String, configured: String },
    /// Both `fingerprint.attester_key_file` and `fingerprint.attester_signer`
    /// are set: the attester is signed for in one place.
    #[error("fingerprint.attester_key_file and fingerprint.attester_signer are both set; the attester key is either a seed file here or held by the signer, not both")]
    AttesterCredentials,
    /// The remote signer in `fingerprint.attester_signer` could not be used:
    /// unreachable, the API key refused, or no secp256k1 key under the id.
    #[error("fingerprint.attester_signer: {0}")]
    AttesterSigner(#[from] bdp_attester_signer::ConnectError),
    /// The key `fingerprint.attester_signer` names is not the configured
    /// attester's.
    #[error("fingerprint.attester_signer key {key_id} is not the key of fingerprint.attester (key address {key}, configured {configured})")]
    AttesterSignerMismatch {
        key_id: String,
        key: String,
        configured: String,
    },
    /// The `tee` section did not yield a usable sealing key.
    #[error("failed to create enclave from `tee` config: {0}")]
    SealingKey(#[from] TeeConfigError),
    /// Key derivation or enclave construction failed.
    #[error("failed to create enclave from `tee` config: {0}")]
    Enclave(#[from] EnclaveError),
    /// The SEV-SNP profile could not boot.
    #[error("failed to create enclave from `tee` config: {0}")]
    Snp(#[from] SnpError),
    /// The SEV-SNP profile was selected on a platform without the guest
    /// device.
    #[error(
        "tee.platform = \"snp\" requires a Linux SEV-SNP guest; this binary was built for {0}"
    )]
    SnpUnsupported(&'static str),
    /// A store envelope key could not be derived.
    #[error("failed to derive the store envelope keys from the enclave: {0}")]
    EnvelopeKey(#[source] EnclaveError),
    /// The store envelope could not be activated (keys installed, epoch
    /// rows loaded).
    #[error("failed to activate the store envelope (tee.store_envelope): {0}")]
    EnvelopeEpoch(#[source] bdp_store::EnvelopeError),
    /// `tee.identity_request_file` could not be written.
    #[error("failed to write tee.identity_request_file {path}: {reason}")]
    IdentityRequestFile { path: String, reason: String },
    /// `tee.deployment_registration_file` could not be read.
    #[error("cannot read tee.deployment_registration_file {path}: {reason}")]
    RegistrationFile { path: String, reason: String },
    /// The configured registration does not certify this enclave.
    #[error("tee.deployment_registration_file: {0}")]
    Registration(#[from] RegistrationError),
    /// A configured file the runtime manifest discloses could not be read
    /// or understood (RFC-0018 `exchange_rate.tls.ca_certificate`).
    #[error("{message}")]
    Config { message: String },
}

/// The software enclave from the `tee` section, under the operator's
/// zero-key policy: the all-zero key is accepted only when
/// `allow_insecure_sealing_key` is set.
///
/// The manifest's `sealing_key_is_zero` is forced to the truth about the
/// configured key, so a binary cannot misreport it.
pub fn local_enclave(
    config: &TeeConfig,
    mut manifest: RuntimeManifest,
) -> Result<LocalEnclave, BootError> {
    let key = config.sealing_key()?;
    manifest.sealing_key_is_zero = key.is_zero();
    let enclave = if config.allow_insecure_sealing_key {
        LocalEnclave::new_insecure(key, manifest)?
    } else {
        LocalEnclave::new(key, manifest)?
    };
    Ok(enclave)
}

/// Write the enclave's identity request to `tee.identity_request_file`, if
/// configured, for `cli attester sign --identity-request` (RFC-0008 stage 5
/// as revised by the stack review: the signer verifies the document).
///
/// Returns the path it wrote, or `None` when no file is configured.
pub fn write_identity_request(
    config: &TeeConfig,
    enclave: &dyn EnclaveOperations,
    attester: Option<&AttesterAddress>,
) -> Result<Option<String>, BootError> {
    let Some(path) = &config.identity_request_file else {
        return Ok(None);
    };
    let request = bdp_sync_prover::IdentityRequest::from_enclave(enclave, attester);
    std::fs::write(path, request.to_json()).map_err(|e| BootError::IdentityRequestFile {
        path: path.clone(),
        reason: e.to_string(),
    })?;
    Ok(Some(path.clone()))
}

/// Load the registration named by `tee.deployment_registration_file`, if
/// any, and install it in `slot` after checking it certifies `enclave`.
///
/// Returns the attester address when a registration was installed. A
/// registration for another key, measurement or manifest is a startup
/// failure: serving under a stale certificate would be the silent
/// re-genesis of design threat A7.
pub fn install_configured_registration(
    config: &TeeConfig,
    enclave: &dyn EnclaveOperations,
    slot: &RegistrationSlot,
) -> Result<Option<AttesterAddress>, BootError> {
    let Some(path) = &config.deployment_registration_file else {
        return Ok(None);
    };
    let text = std::fs::read_to_string(path).map_err(|e| BootError::RegistrationFile {
        path: path.clone(),
        reason: e.to_string(),
    })?;
    let registration = DeploymentRegistration::from_hex(&text)?;
    Ok(Some(slot.install(registration, enclave)?))
}

// ── Enclave selection ────────────────────────────────────────────────────

/// What [`build_enclave`] produced: the enclave and, for a clustered
/// SEV-SNP member, the key-distribution listener the binary must run.
pub struct BuiltEnclave {
    /// The enclave, IDENTITY report taken.
    pub enclave: Box<dyn EnclaveOperations>,
    /// Serve it with `tokio::spawn(server.run())`; `None` when the instance
    /// distributes no key.
    pub key_distribution: Option<bdp_ra_tls::KeyDistributionServer>,
}

impl std::fmt::Debug for BuiltEnclave {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BuiltEnclave")
            .field("enclave_type", &self.enclave.enclave_type())
            .field("key_distribution", &self.key_distribution)
            .finish()
    }
}

/// Build the enclave the `tee` section selects (RFC-0008 Stage 4, RFC-0009).
///
/// `local` derives a [`LocalEnclave`] from the sealing key under the
/// operator's zero-key policy; `snp` boots the AMD SEV-SNP profile against
/// `/dev/sev-guest` with identity continuity: sealed cache, then attested
/// peers, then a fresh identity. Returned boxed because the choice is made
/// at runtime and the prover is generic over the enclave type.
pub async fn build_enclave(
    config: &TeeConfig,
    manifest: RuntimeManifest,
) -> Result<BuiltEnclave, BootError> {
    match config.platform {
        TeePlatformKind::Local => Ok(BuiltEnclave {
            enclave: Box::new(local_enclave(config, manifest)?),
            key_distribution: None,
        }),
        TeePlatformKind::Snp => build_snp_enclave(manifest, &config.snp).await,
    }
}

#[cfg(target_os = "linux")]
async fn build_snp_enclave(
    manifest: RuntimeManifest,
    snp: &SnpConfig,
) -> Result<BuiltEnclave, BootError> {
    let cluster = SnpEnclave::from_device(manifest, snp).await?;
    match cluster.origin {
        IdentityOrigin::RestoredFromCache => {
            tracing::info!(
                "SEV-SNP enclave identity restored from the cache; registration remains valid"
            )
        }
        IdentityOrigin::ReceivedFromPeer => {
            tracing::info!("SEV-SNP enclave identity received from a deployment member; registration remains valid")
        }
        IdentityOrigin::Generated => tracing::warn!(
            "SEV-SNP enclave generated a NEW identity: register it (cli attester sign); \
             set tee.snp.identity_cache_path and tee.snp.peers to keep it across restarts"
        ),
    }
    Ok(BuiltEnclave {
        enclave: Box::new(cluster.enclave),
        key_distribution: cluster.key_distribution,
    })
}

#[cfg(not(target_os = "linux"))]
async fn build_snp_enclave(
    _manifest: RuntimeManifest,
    _snp: &SnpConfig,
) -> Result<BuiltEnclave, BootError> {
    Err(BootError::SnpUnsupported(std::env::consts::OS))
}

#[cfg(test)]
mod tests {
    use super::*;

    use bdp_sync_prover::attestation::TeePlatform;
    use bdp_sync_prover::manifest::BuildProfile;

    fn manifest() -> RuntimeManifest {
        RuntimeManifest {
            provider: "test".into(),
            build_profile: BuildProfile::Release,
            effective_base_url: "https://example.test".into(),
            provider_environment: "production".into(),
            bank_identifier_scheme: "bic".into(),
            credential_id: "cred".into(),
            sealing_key_is_zero: false,
            peer_measurements: Vec::new(),
            srs_digest: [0u8; 32],
            jurisdiction: String::new(),
            upstream_pins: Vec::new(),
            exchange_rate_endpoint: String::new(),
            exchange_rate_pins: Vec::new(),
            reference_sources: Vec::new(),
            max_deviation_bps: 500,
            reference_mode: bdp_sync_prover::manifest::ReferenceMode::Warn,
            lookback_days: 10,
        }
    }

    fn other_manifest() -> RuntimeManifest {
        RuntimeManifest {
            provider_environment: "sandbox".into(),
            ..manifest()
        }
    }

    #[test]
    fn test_local_enclave_applies_operator_policy() {
        let refused = TeeConfig::default();
        assert!(matches!(
            local_enclave(&refused, manifest()),
            Err(BootError::SealingKey(TeeConfigError::InsecureZeroKey))
        ));

        let allowed = TeeConfig {
            allow_insecure_sealing_key: true,
            ..TeeConfig::default()
        };
        let insecure = local_enclave(&allowed, manifest()).expect("allowed");
        // The manifest cannot lie about the key: the enclave stamps the truth.
        assert!(insecure.runtime_manifest().sealing_key_is_zero);

        let real = TeeConfig {
            sealing_key: "ab".repeat(32),
            ..TeeConfig::default()
        };
        assert!(local_enclave(&real, manifest()).is_ok());
    }

    #[tokio::test]
    async fn test_build_enclave_selects_the_configured_profile() {
        let local = TeeConfig {
            sealing_key: "ab".repeat(32),
            ..TeeConfig::default()
        };
        let built = build_enclave(&local, manifest())
            .await
            .expect("local enclave");
        assert_eq!(
            built.enclave.enclave_type().id,
            bdp_tee_local::ENCLAVE_TYPE_ID
        );
        assert_eq!(built.enclave.identity_report().platform, TeePlatform::Local);
        assert!(built.key_distribution.is_none());

        // Off a Linux SEV-SNP guest the SNP profile cannot boot; the error
        // says why instead of falling back to the software enclave.
        let snp = TeeConfig {
            platform: TeePlatformKind::Snp,
            ..local
        };
        assert!(build_enclave(&snp, manifest()).await.is_err());
    }

    /// The enclave signs the configured attester's address into the boot
    /// document, so the registration the operator issues from it is version 2
    /// and no other attester can claim this deployment. With no attester
    /// configured the field is absent rather than empty.
    #[test]
    fn test_write_identity_request_binds_the_configured_attester() {
        use bdp_sync_prover::identity::attester_binding_message;
        use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};

        let dir = tempfile::tempdir().expect("tmp dir");
        let path = dir
            .path()
            .join("identity-request.json")
            .to_string_lossy()
            .into_owned();
        let cfg = TeeConfig {
            sealing_key: "cd".repeat(32),
            identity_request_file: Some(path.clone()),
            ..TeeConfig::default()
        };
        let enclave = local_enclave(&cfg, manifest()).expect("enclave");
        let attester = AttesterAddress::from_bytes([0xAB; 20]);

        write_identity_request(&cfg, &enclave, Some(&attester)).expect("written");
        let parsed = bdp_sync_prover::IdentityRequest::from_json(
            &std::fs::read_to_string(&path).expect("read back"),
        )
        .expect("parses");
        let sig = parsed
            .attester_binding_bytes()
            .expect("hex")
            .expect("the enclave signed the attester");
        VerifyingKey::from_bytes(&enclave.public_key())
            .expect("enclave key")
            .verify_strict(
                &attester_binding_message(attester.as_bytes()),
                &Signature::from_bytes(&sig),
            )
            .expect("valid under the enclave key");

        // Another address is not what was signed.
        assert!(VerifyingKey::from_bytes(&enclave.public_key())
            .expect("enclave key")
            .verify_strict(
                &attester_binding_message(&[0xCD; 20]),
                &Signature::from_bytes(&sig),
            )
            .is_err());

        write_identity_request(&cfg, &enclave, None).expect("written");
        let unbound = bdp_sync_prover::IdentityRequest::from_json(
            &std::fs::read_to_string(&path).expect("read back"),
        )
        .expect("parses");
        assert!(unbound.attester_binding.is_none());
    }

    /// The boot document carries the manifest bytes an on-chain
    /// registration submits, and they hash to its `rm_digest`.
    #[test]
    fn test_write_identity_request_carries_the_manifest_bytes() {
        let dir = tempfile::tempdir().expect("tmp dir");
        let path = dir
            .path()
            .join("identity-request.json")
            .to_string_lossy()
            .into_owned();
        let cfg = TeeConfig {
            sealing_key: "ab".repeat(32),
            identity_request_file: Some(path.clone()),
            ..TeeConfig::default()
        };
        let enclave = local_enclave(&cfg, manifest()).expect("enclave");
        assert_eq!(
            write_identity_request(&cfg, &enclave, None).expect("written"),
            Some(path.clone())
        );
        let json = std::fs::read_to_string(&path).expect("read back");
        let parsed =
            bdp_sync_prover::IdentityRequest::from_json(&json).expect("boot document parses");
        assert_eq!(parsed.platform, "local");
        assert_eq!(parsed.rm_digest, hex::encode(enclave.rm_digest()));
        assert_eq!(
            parsed
                .runtime_manifest_bytes()
                .expect("hashes to rm_digest"),
            Some(enclave.runtime_manifest().canonical_bytes())
        );
    }

    #[test]
    fn test_install_configured_registration() {
        use bdp_sync_prover::registration::{
            AttesterKey, RegistrationPayload, ATTESTER_PUBLIC_KEY_LEN,
        };

        let cfg = TeeConfig {
            sealing_key: "ab".repeat(32),
            ..TeeConfig::default()
        };
        let enclave = local_enclave(&cfg, manifest()).expect("enclave");
        let slot = RegistrationSlot::empty();

        // No file configured: unregistered, not an error.
        assert_eq!(
            install_configured_registration(&cfg, &enclave, &slot).expect("ok"),
            None
        );
        assert!(slot.current().is_none());

        // A registration that certifies this enclave installs.
        let attester = AttesterKey::from_seed([5; 32]).expect("valid secp256k1 scalar");
        let reg = attester.sign(RegistrationPayload {
            enclave_public_key: enclave.public_key(),
            measurements: vec![enclave.identity_report().measurement.clone()],
            platform_tcb: vec![],
            rm_digest: *enclave.rm_digest(),
            attester_public_key: [0; ATTESTER_PUBLIC_KEY_LEN],
            enclave_attester_sig: None,
        });
        let dir = std::env::temp_dir().join(format!("bdp-reg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("tmp dir");
        let path = dir.join("registration.hex");
        std::fs::write(&path, reg.to_hex()).expect("write");
        let cfg_with = TeeConfig {
            deployment_registration_file: Some(path.to_string_lossy().into_owned()),
            ..cfg.clone()
        };
        assert_eq!(
            install_configured_registration(&cfg_with, &enclave, &slot).expect("installs"),
            Some(attester.address())
        );
        assert_eq!(slot.current(), Some(reg));

        // A registration for a different manifest is a startup failure.
        let other = local_enclave(&cfg, other_manifest()).expect("enclave");
        assert!(matches!(
            install_configured_registration(&cfg_with, &other, &RegistrationSlot::empty()),
            Err(BootError::Registration(
                RegistrationError::ManifestMismatch { .. }
            ))
        ));

        // A missing file is a startup failure too.
        let missing = TeeConfig {
            deployment_registration_file: Some(dir.join("nope.hex").to_string_lossy().into_owned()),
            ..cfg
        };
        assert!(matches!(
            install_configured_registration(&missing, &enclave, &slot),
            Err(BootError::RegistrationFile { .. })
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
