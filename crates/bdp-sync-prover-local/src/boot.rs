//! The TEE boot sequence every provider binary runs, once, in one place.
//!
//! [`boot_tee`] is what the four server binaries used to spell out by hand,
//! each in its own copy: choose the committee sealer from the attester
//! credential (RFC-0015), build the enclave the `tee` section selects
//! (RFC-0008, RFC-0009), serve the key to attested peers, install the store
//! envelope keys (RFC-0010, RFC-0014), disclose the identity request and
//! install the operator's registration (design §10.3). What comes back is
//! what a binary needs to assemble its prover: the enclave, the registration
//! slot and the seal source.

use std::sync::Arc;

use bdp_fingerprint::{FingerprintClient, FingerprintConfig};
use bdp_metrics::Metrics;
use bdp_store::{store_kek_label, EnvelopeRuntime, EpochPlan, StoreKek};
use bdp_sync_commitment_verkle::{install_srs_from_spec, SrsSpec};
use bdp_sync_fingerprint::{FingerprintSealer, TransactionSyncFingerprinter};
use bdp_sync_prover::manifest::{upstream_pins_from_pem, PinError};
use bdp_sync_prover::{
    AttesterKey, AttesterKeyError, BuildProfile, CommitteeSealSource, CommitteeSealer,
    EnclaveOperations, NotServedYet, RegistrationSlot, RuntimeManifest, TransactionSyncProver,
};
use tracing::{info, warn};

use crate::{
    build_enclave, install_configured_registration, write_identity_request, LocalEnclaveError,
    TeeConfig,
};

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
    /// The enclave the `tee` section selects could not be built.
    #[error("failed to create enclave from `tee` config: {0}")]
    Enclave(#[source] LocalEnclaveError),
    /// The store envelope key for an epoch could not be derived.
    #[error("failed to derive the store envelope key from the enclave: {0}")]
    EnvelopeKey(#[source] bdp_sync_prover::EnclaveError),
    /// The store envelope epoch could not be activated.
    #[error("failed to activate the store envelope epoch (tee.store_envelope): {0}")]
    EnvelopeEpoch(#[source] bdp_store::EnvelopeError),
    /// `tee.identity_request_file` could not be written.
    #[error("failed to write `tee.identity_request_file`: {0}")]
    IdentityRequest(#[source] LocalEnclaveError),
    /// `tee.deployment_registration_file` could not be installed.
    #[error("failed to install `tee.deployment_registration_file`: {0}")]
    Registration(#[source] LocalEnclaveError),
}

/// What [`boot_tee`] produced.
pub struct TeeBoot {
    /// The enclave, IDENTITY report taken, envelope keys installed.
    pub enclave: Arc<Box<dyn EnclaveOperations>>,
    /// The operator's registration of this enclave, installed when
    /// configured.
    pub registration: RegistrationSlot,
    /// Where the prover asks for batch seals (RFC-0015).
    pub seal_source: Arc<CommitteeSealSource>,
}

impl std::fmt::Debug for TeeBoot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TeeBoot")
            .field("enclave_type", &self.enclave.enclave_type())
            .finish_non_exhaustive()
    }
}

impl TeeBoot {
    /// The prover over `inner`: this enclave, the installed registration
    /// and the seal source.
    pub fn prover<B>(
        self,
        inner: Arc<B>,
        metrics: Arc<Metrics>,
    ) -> TransactionSyncProver<B, Box<dyn EnclaveOperations>> {
        TransactionSyncProver::new(inner, self.enclave, metrics)
            .with_registration(self.registration)
            .with_seal_source(self.seal_source)
    }
}

/// The pins of `<provider>.upstream_ca_file` for the runtime manifest
/// (RFC-0016), with the operator-facing log: a pinned upstream is
/// reported, an unpinned one warned about, since the production source
/// policy rejects a stream whose upstream is reached through the platform
/// root store. `pem` is the file's content, read once by the binary and
/// also handed to its upstream client, so the two cannot diverge.
pub fn upstream_pins(
    provider: &str,
    jurisdiction: &str,
    pem: Option<&[u8]>,
) -> Result<Vec<[u8; 32]>, PinError> {
    let pins = match pem {
        Some(pem) => upstream_pins_from_pem(pem)?,
        None => Vec::new(),
    };
    match pins.len() {
        0 => warn!(
            "no {provider}.upstream_ca_file configured: the upstream is reached through the \
             platform root store and the production source policy rejects this stream (RFC-0016)"
        ),
        n => info!(pins = n, jurisdiction, "Upstream CA pinned (RFC-0016)"),
    }
    Ok(pins)
}

/// The runtime-manifest values only the provider knows (design §4.5).
///
/// Everything else the manifest carries — the sealing-key disclosure, the
/// peer measurements, the SRS digest and the reserved committee — is the
/// same for every provider and is filled in by [`boot_prover`].
#[derive(Debug, Clone)]
pub struct ProviderManifest {
    /// The provider name the source policy matches on ("plaid", "mock", …).
    pub provider: String,
    /// Whether this binary was built with its crate's `devmode` feature: the
    /// build profile a verifier reads. Evaluated in the provider crate,
    /// where the feature lives.
    pub devmode: bool,
    /// The upstream host this deployment is configured against.
    pub effective_base_url: String,
    /// The provider's own environment selector (sandbox/production, or
    /// whatever plaintext tell the provider has).
    pub provider_environment: String,
    /// The jurisdiction whose semantics this binary applies.
    pub jurisdiction: String,
    /// The bank identifier scheme the jurisdiction fixes.
    pub bank_identifier_scheme: String,
    /// The public half of the upstream credential — never the secret.
    pub credential_id: String,
    /// The pins of `<provider>.upstream_ca_file` (RFC-0016), from
    /// [`upstream_pins`].
    pub upstream_pins: Vec<[u8; 32]>,
}

/// Boot the TEE and assemble the prover, the way every provider binary
/// does it (RFC-0008/0009/0010/0014/0015).
///
/// In order: the fingerprint-service client and the fingerprinting stage
/// over `inner` (the provider's commitment stage — `F` is derived, so it
/// has no place in the commitment root and the prover signs straight
/// through this stage), the KZG SRS the proofs are made under, installed
/// process-wide before any commitment is computed and its digest bound
/// into the runtime manifest, then [`boot_tee`] over that manifest and the
/// prover it produces.
///
/// RFC-0015: no committee is configured here. The fingerprint service
/// discloses the group key and the hash-to-curve tag with every seal it
/// signs, the enclave verifies the handle under exactly those, and the seal
/// carries both. The manifest's `fs_committee` is reserved zero. What the
/// deployment does hold is the organisation's attester credential, which
/// must be the configured attester.
///
/// Startup boundary: every failure here stops the process with an
/// operator-facing message rather than serving under a state the operator
/// did not ask for.
#[allow(clippy::panic)] // startup boundary: a TEE that will not boot must stop the process
pub async fn boot_prover<B>(
    manifest: ProviderManifest,
    tee: &TeeConfig,
    fingerprint: &FingerprintConfig,
    srs: &SrsSpec,
    envelope: &EnvelopeRuntime,
    inner: Arc<B>,
    metrics: Arc<Metrics>,
) -> Arc<TransactionSyncProver<TransactionSyncFingerprinter<B>, Box<dyn EnclaveOperations>>> {
    let fingerprint_client = Arc::new(
        FingerprintClient::new(fingerprint)
            .expect("Failed to build fingerprint client from `fingerprint` config"),
    );
    if fingerprint.exceeds_safe_age_window() {
        warn!(
            max_settlement_age_days = fingerprint.max_settlement_age_days,
            "fingerprint.max_settlement_age_days exceeds the service's guaranteed window; \
             pages containing a record settled late in an epoch will be rejected whole",
        );
    }
    let fingerprinter = Arc::new(TransactionSyncFingerprinter::new(
        inner,
        Arc::clone(&fingerprint_client),
        fingerprint.attester,
        fingerprint.window(),
        Arc::clone(&metrics),
    ));

    let srs_digest = install_srs_from_spec(srs)
        .await
        .expect("Failed to install the KZG SRS from `commitment.srs`");

    let runtime_manifest = RuntimeManifest {
        provider: manifest.provider,
        build_profile: BuildProfile::from_devmode(manifest.devmode),
        effective_base_url: manifest.effective_base_url,
        provider_environment: manifest.provider_environment,
        jurisdiction: manifest.jurisdiction,
        bank_identifier_scheme: manifest.bank_identifier_scheme,
        credential_id: manifest.credential_id,
        upstream_pins: manifest.upstream_pins,
        sealing_key_is_zero: tee.sealing_key_is_zero(),
        peer_measurements: tee
            .snp
            .peer_measurement_bytes()
            .expect("tee.snp.peer_measurements must be hex measurements"),
        srs_digest,
        fs_committee: [0u8; 32],
    };

    let boot = boot_tee(
        tee,
        fingerprint,
        fingerprint_client,
        runtime_manifest,
        envelope,
    )
    .await
    .unwrap_or_else(|e| panic!("TEE boot failed: {e}"));
    Arc::new(boot.prover(fingerprinter, metrics))
}

/// Boot the TEE for a provider binary.
///
/// In order: the committee sealer (a deployment holding
/// `fingerprint.attester_key_file` proposes a seal per claimed batch under
/// that key; one without it proposes none — the credential is the switch),
/// the enclave `tee.platform` selects with its one IDENTITY report over
/// `manifest`, the key-distribution listener for a clustered SEV-SNP member,
/// the store envelope keys derived from the enclave secret and installed
/// into `envelope` (one per open epoch; the boot that retires an epoch
/// re-wraps its stragglers first), the identity request for `cli attester
/// sign`, and the configured registration, which must certify this exact
/// enclave.
pub async fn boot_tee(
    tee: &TeeConfig,
    fingerprint: &FingerprintConfig,
    fingerprint_client: Arc<FingerprintClient>,
    manifest: RuntimeManifest,
    envelope: &EnvelopeRuntime,
) -> Result<TeeBoot, BootError> {
    let sealer = committee_sealer(fingerprint, fingerprint_client)?;

    // `tee.platform` selects the software enclave (sealing-key derived, the
    // all-zero placeholder refused unless explicitly allowed) or the AMD
    // SEV-SNP profile (in-guest key, one hardware report). Either way the
    // enclave takes its one IDENTITY report here, at boot.
    let built = build_enclave(tee, manifest)
        .await
        .map_err(BootError::Enclave)?;
    if let Some(server) = built.key_distribution {
        info!(addr = ?server.local_addr(), "Serving the enclave key to attested peers (RFC-0009)");
        tokio::spawn(server.run());
    }
    let enclave: Arc<Box<dyn EnclaveOperations>> = Arc::new(built.enclave);
    let ops: &dyn EnclaveOperations = &**enclave;

    install_store_envelope(tee, &enclave, envelope).await?;

    // The identity request an operator signs with `attester sign` (design
    // §10.3 step 3): everything the registration must cover.
    info!(
        platform = ?enclave.identity_report().platform,
        enclave_type = %enclave.enclave_type(),
        enclave_public_key = %hex::encode(enclave.public_key()),
        measurement = %hex::encode(&enclave.identity_report().measurement),
        rm_digest = %hex::encode(enclave.rm_digest()),
        runtime_manifest = ?enclave.runtime_manifest(),
        "Enclave ready — identity request",
    );
    if let Some(path) = write_identity_request(tee, ops).map_err(BootError::IdentityRequest)? {
        info!(
            path,
            "identity request written; sign it with `cli attester sign --identity-request`"
        );
    } else {
        info!(
            "set tee.identity_request_file to write the identity request for `cli attester sign`"
        );
    }

    // The attester's certification of this enclave key, if the operator has
    // issued one. A registration that does not certify this exact enclave
    // stops the process (design threat A7).
    let registration = RegistrationSlot::empty();
    if let Some(attester) =
        install_configured_registration(tee, ops, &registration).map_err(BootError::Registration)?
    {
        info!(%attester, "Deployment registered under attester");
    } else {
        warn!(
            "Deployment is unregistered: no tee.deployment_registration_file; \
             consumers that require a known operator will reject this stream"
        );
    }

    Ok(TeeBoot {
        enclave,
        registration,
        seal_source: Arc::new(CommitteeSealSource::new(sealer, fingerprint.attester)),
    })
}

/// The committee sealer the attester credential selects (RFC-0015).
fn committee_sealer(
    fingerprint: &FingerprintConfig,
    client: Arc<FingerprintClient>,
) -> Result<Arc<dyn CommitteeSealer>, BootError> {
    let Some(path) = &fingerprint.attester_key_file else {
        info!(
            attester = %hex::encode(fingerprint.attester),
            "batch sealing: no fingerprint.attester_key_file, so no seal is proposed \
             and syncs complete without a settlement certificate (RFC-0015)",
        );
        return Ok(Arc::new(NotServedYet::new(fingerprint.attester)));
    };
    // Reads, decodes and zeroizes what it read: the seed ends up in the
    // key and nowhere else.
    let key = AttesterKey::from_seed_file(path)?;
    if *key.address().as_bytes() != fingerprint.attester {
        return Err(BootError::AttesterMismatch {
            key: key.address().to_string(),
            configured: hex::encode(fingerprint.attester),
        });
    }
    info!(
        attester = %key.address(),
        "batch sealing: proposing seals to the deduplication committee (RFC-0015)",
    );
    Ok(Arc::new(FingerprintSealer::new(
        client,
        key,
        fingerprint.attester,
    )))
}

/// RFC-0010 / RFC-0014: the consent store's envelope keys are derived from
/// the enclave secret, one per epoch, so they exist only where the enclave
/// key does. Installed before the first request; the stores were built
/// with an empty keyring. Raising `tee.store_envelope.epoch` rotates: the
/// ledger records it and a re-wrap sweep moves every record.
async fn install_store_envelope(
    tee: &TeeConfig,
    enclave: &Arc<Box<dyn EnclaveOperations>>,
    envelope: &EnvelopeRuntime,
) -> Result<(), BootError> {
    let se = &tee.store_envelope;
    if !se.enabled {
        warn!(
            "tee.store_envelope.enabled = false: consent records (provider tokens) are \
             written in PLAINTEXT"
        );
        return Ok(());
    }
    let mut keks: Vec<(u32, StoreKek)> = Vec::new();
    for epoch in (1..=se.epoch).filter(|e| !se.retired_epochs.contains(e)) {
        let key = enclave
            .derive_key(&store_kek_label(epoch))
            .map_err(BootError::EnvelopeKey)?;
        keks.push((epoch, StoreKek::new(key)));
    }
    // RFC-0014 re-wrap-then-retire: the boot that retires an epoch derives
    // its key once more, so records a straggler left under it are moved to
    // the current epoch before the retirement is recorded. Every later boot
    // leaves it alone.
    let deriver = {
        let enclave = Arc::clone(enclave);
        Arc::new(move |epoch: u32| {
            enclave
                .derive_key(&store_kek_label(epoch))
                .ok()
                .map(StoreKek::new)
        })
    };
    let activation = envelope
        .activate(EpochPlan {
            current: se.epoch,
            keks,
            retired: se.retired_epochs.clone(),
            deriver: Some(deriver),
        })
        .await
        .map_err(BootError::EnvelopeEpoch)?;
    info!(
        kek_id = %hex::encode(envelope.keyring.kek_id().expect("installed")),
        epoch = activation.current_epoch,
        open_epochs = ?activation.open_epochs,
        retired_epochs = ?activation.retired_epochs,
        retiring_epochs = ?activation.retiring_epochs,
        previous_epoch = activation.previous_epoch,
        sweeping = activation.sweeping,
        accept_plaintext = se.accept_plaintext,
        "Consent store envelope enabled (RFC-0010, RFC-0014)",
    );
    Ok(())
}
