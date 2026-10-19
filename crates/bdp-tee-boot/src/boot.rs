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

use bdp_attester_signer::PopSigner;
use bdp_exchange_rate::{ExchangeRateConfig, GrpcExchangeRateSource};
use bdp_fingerprint::{FingerprintClient, FingerprintConfig};
use bdp_metrics::Metrics;
use bdp_reference_rate::{ChainStore, CheckedExchangeRateSource, ReferenceRates};
use bdp_store::wiring::NS_CONSENT_RECORDS;
use bdp_store::{EnvelopeRuntime, SealStrategy, StoreKek, STORE_EPOCH_WRAP_LABEL, STORE_KEK_LABEL};
use bdp_sync_commitment_verkle::{install_srs_from_spec, SrsSpec};
use bdp_sync_exchange_rate::TransactionSyncExchangeRate;
use bdp_sync_fingerprint::{FingerprintSealer, TransactionSyncFingerprinter};
use bdp_sync_prover::manifest::{upstream_pins_from_pem, PinError, ReferenceMode};
use bdp_sync_prover::{
    AttesterKey, AttesterKeyError, AttesterSigner, BuildProfile, CommitteeSealSource,
    CommitteeSealer, EnclaveOperations, NoSigner, RegistrationSlot, RuntimeManifest,
    TransactionSyncProver,
};
use tracing::{info, warn};

use crate::{
    build_enclave, install_configured_registration, write_identity_request, AttesterAddress,
    BootError, TeeConfig,
};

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

/// The pins of `exchange_rate.tls.ca_certificate` for the runtime manifest
/// (RFC-0018 `exchange_rate_pins`): the SHA-256 of every certificate in the
/// bundle the rate client trusts exclusively, or none when the connection
/// is plaintext or verified against the platform root store. The file is
/// read here, once; the client reads the same path when it builds its
/// connector, so the disclosure and the trust cannot name different files.
pub fn exchange_rate_pins(exchange_rate: &ExchangeRateConfig) -> Result<Vec<[u8; 32]>, BootError> {
    let Some(path) = exchange_rate
        .tls
        .as_ref()
        .and_then(|tls| tls.ca_certificate.as_deref())
        .filter(|_| exchange_rate.uses_tls())
    else {
        return Ok(Vec::new());
    };
    let pem = std::fs::read(path).map_err(|e| BootError::Config {
        message: format!("exchange_rate.tls.ca_certificate {path:?}: {e}"),
    })?;
    let pins = upstream_pins_from_pem(&pem).map_err(|e| BootError::Config {
        message: format!("exchange_rate.tls.ca_certificate {path:?}: {e}"),
    })?;
    info!(
        pins = pins.len(),
        endpoint = %exchange_rate.endpoint,
        "Exchange-rate service CA pinned; disclosed in the manifest (RFC-0018)"
    );
    Ok(pins)
}

/// The reference-source entries of the runtime manifest (RFC-0018
/// `reference_sources`): one `(key, host)` per host each configured source
/// fetches from, sorted and deduplicated; empty when the check is disabled,
/// which is how a verifier reads `enabled`.
pub fn reference_source_entries(reference: &ReferenceRates) -> Vec<(String, String)> {
    if !reference.policy().enabled {
        return Vec::new();
    }
    let mut entries = reference.hosts();
    entries.sort();
    entries.dedup();
    entries
}

/// The manifest byte of a configured reference mode.
fn manifest_reference_mode(mode: bdp_exchange_rate::ReferenceMode) -> ReferenceMode {
    match mode {
        bdp_exchange_rate::ReferenceMode::Warn => ReferenceMode::Warn,
        bdp_exchange_rate::ReferenceMode::Refuse => ReferenceMode::Refuse,
    }
}

/// The runtime-manifest values only the provider knows (design §4.5).
///
/// Everything else the manifest carries — the sealing-key disclosure, the
/// peer measurements, the SRS digest, the exchange-rate service and the
/// reference policy (RFC-0018) — is the same for every provider and is
/// filled in by [`boot_prover`].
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

/// The rate source [`boot_prover`] assembles: the gRPC client under the
/// central-bank reference check (RFC-0018). The decorator is always there;
/// a deployment with `exchange_rate.reference.enabled = false` runs it with
/// a disabled reference, which checks nothing and contacts no bank.
pub type BootedRateSource = CheckedExchangeRateSource<GrpcExchangeRateSource>;

/// What the settlement stages of [`boot_prover`] are built from: the
/// exchange-rate service configuration (RFC-0017) and the store the
/// reference check keeps observed bank certificate chains in (RFC-0018).
pub struct SettlementInputs<'a> {
    /// The `exchange_rate` configuration section, reference block included.
    pub exchange_rate: &'a ExchangeRateConfig,
    /// Where observed bank certificate chains are kept, served by
    /// `GET /tee/reference-certs/{leaf_sha256}`.
    pub reference_certs: Arc<dyn ChainStore>,
}

/// The pipeline [`boot_prover`] assembles: the prover over the fingerprint
/// stage over the exchange-rate stage over the provider's commitment stage.
pub type BootedProver<B> = TransactionSyncProver<
    TransactionSyncFingerprinter<TransactionSyncExchangeRate<B, BootedRateSource>>,
    Box<dyn EnclaveOperations>,
>;

/// Boot the TEE and assemble the prover, the way every provider binary
/// does it (RFC-0008/0009/0010/0014/0015/0017).
///
/// In order: the exchange-rate client under the central-bank reference
/// check (RFC-0018: the reference cache is warm-started here, before
/// anything is served, and its refresh task spawned; observed certificate
/// chains go to `reference_certs`; `mode = "refuse"` with the check
/// disabled is refused here) and the conversion stage over `inner` (the
/// provider's commitment stage — the settlement amount is derived, so it
/// has no place in the commitment root), the fingerprint-service client
/// and the fingerprinting stage over that (RFC-0017: a record is claimed
/// into the deduplication batch only once it is settled, so the claim
/// reads the conversion's verdict; `F` is derived too, and the prover
/// signs straight through both stages), the KZG SRS the proofs are made
/// under, installed process-wide before any commitment is computed and its
/// digest bound into the runtime manifest, then [`boot_tee`] over that
/// manifest and the prover it produces.
///
/// RFC-0015: no committee is configured here. The fingerprint service
/// discloses the group key and the hash-to-curve tag with every seal it
/// signs, the enclave verifies the handle under exactly those, and the seal
/// carries both. What the deployment does hold is the organisation's
/// attester credential, which must be the configured attester.
///
/// Startup boundary: every failure here stops the process with an
/// operator-facing message rather than serving under a state the operator
/// did not ask for.
#[allow(clippy::panic)] // startup boundary: a TEE that will not boot must stop the process
pub async fn boot_prover<B>(
    manifest: ProviderManifest,
    tee: &TeeConfig,
    fingerprint: &FingerprintConfig,
    settlement: SettlementInputs<'_>,
    srs: &SrsSpec,
    envelope: &EnvelopeRuntime,
    inner: Arc<B>,
    metrics: Arc<Metrics>,
) -> Arc<BootedProver<B>> {
    let SettlementInputs {
        exchange_rate,
        reference_certs,
    } = settlement;
    // RFC-0017: the settlement-amount stage over the commitment stage. The
    // exchange-rate service is an upstream the enclave talks to; its
    // endpoint and transport are logged at boot so an operator reading the
    // log sees what the manifest does not yet disclose.
    let grpc_source = GrpcExchangeRateSource::new(exchange_rate)
        .expect("Failed to build exchange-rate client from `exchange_rate` config");
    info!(
        endpoint = %exchange_rate.endpoint,
        tls = exchange_rate.uses_tls(),
        max_concurrent_calls = exchange_rate.max_concurrent_calls,
        batch = exchange_rate.batch,
        "Exchange-rate service configured (RFC-0017)",
    );
    // RFC-0018: every quoted rate is held against the central banks. The
    // cache fetches its window before serving starts — a bank that does not
    // answer is left to the refresh task, never a reason not to serve — and
    // the effective configuration is logged by the boot itself.
    let reference = ReferenceRates::boot(
        &exchange_rate.reference,
        reference_certs,
        Arc::clone(&metrics),
    )
    .await
    .expect("Failed to set up the reference rate check from `exchange_rate.reference` config");
    // RFC-0018: what the manifest discloses about the rate service and the
    // reference check, read from the same configuration the clients above
    // were built from.
    let exchange_rate_pins = exchange_rate_pins(exchange_rate)
        .unwrap_or_else(|e| panic!("exchange-rate CA pins for the manifest: {e}"));
    let reference_sources = reference_source_entries(&reference);
    let reference_policy = reference.policy().clone();
    let rate_source = Arc::new(CheckedExchangeRateSource::new(grpc_source, reference));
    let converter = Arc::new(TransactionSyncExchangeRate::new(
        inner,
        rate_source,
        Arc::clone(&metrics),
    ));

    // RFC-0015/0017: the fingerprinting stage over the conversion, so a
    // record is claimed into the deduplication batch only once it is
    // settled — and, under `refuse`, only once its rate was checked.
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
        converter,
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
        exchange_rate_endpoint: exchange_rate.endpoint.clone(),
        exchange_rate_pins,
        reference_sources,
        max_deviation_bps: reference_policy.max_deviation_bps,
        reference_mode: manifest_reference_mode(reference_policy.mode),
        lookback_days: reference_policy.lookback_days,
    };

    let boot = boot_tee(
        tee,
        fingerprint,
        fingerprint_client,
        runtime_manifest,
        envelope,
        &metrics,
    )
    .await
    .unwrap_or_else(|e| panic!("TEE boot failed: {e}"));
    Arc::new(boot.prover(fingerprinter, metrics))
}

/// Boot the TEE for a provider binary.
///
/// In order: the committee sealer (the deployment proposes a seal per
/// claimed batch, signed under `fingerprint.attester_key_file`, by the
/// remote signer `fingerprint.attester_signer` names, or unsigned without
/// either),
/// the enclave `tee.platform` selects with its one IDENTITY report over
/// `manifest`, the key-distribution listener for a clustered SEV-SNP member,
/// the store envelope keys derived from the enclave secret and installed
/// into `envelope` (the deployment key and the epoch wrap key; the epoch
/// rows are loaded and today's created), the identity request for `cli
/// attester sign`, and the configured registration, which must certify
/// this exact enclave.
pub async fn boot_tee(
    tee: &TeeConfig,
    fingerprint: &FingerprintConfig,
    fingerprint_client: Arc<FingerprintClient>,
    manifest: RuntimeManifest,
    envelope: &EnvelopeRuntime,
    metrics: &Arc<Metrics>,
) -> Result<TeeBoot, BootError> {
    let sealer = committee_sealer(fingerprint, fingerprint_client, metrics).await?;

    // `tee.platform` selects the software enclave (sealing-key derived, the
    // all-zero placeholder refused unless explicitly allowed) or the AMD
    // SEV-SNP profile (in-guest key, one hardware report). Either way the
    // enclave takes its one IDENTITY report here, at boot.
    let built = build_enclave(tee, manifest).await?;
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
    // The attester the deployment is configured under: the enclave signs its
    // address so the registration the operator issues is version 2 (the L2
    // registry's enclave-attester binding), and no other attester can claim
    // this deployment.
    let configured_attester = AttesterAddress::from_bytes(fingerprint.attester);
    if let Some(path) = write_identity_request(tee, ops, Some(&configured_attester))? {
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
    if let Some(attester) = install_configured_registration(tee, ops, &registration)? {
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
        seal_source: Arc::new(CommitteeSealSource::new(
            sealer,
            fingerprint.attester,
            fingerprint.window().future_skew_secs,
        )),
    })
}

/// The committee sealer over the attester credential (RFC-0015).
///
/// With `fingerprint.attester_key_file`, proposals are signed with that key;
/// with `fingerprint.attester_signer`, by the remote signer that holds it,
/// whose key is read here, so an unreachable signer or a refused API key
/// stops the boot. Either way the key must be `fingerprint.attester`'s, and
/// setting both is refused. With neither, proposals go unsigned, and only a
/// fingerprint service that does not authenticate attesters (`attesters {
/// authenticate = false }`) seals them; any other refuses every proposal,
/// and every claimed pool is delivered without a seal. The boot log says
/// which is in force.
async fn committee_sealer(
    fingerprint: &FingerprintConfig,
    client: Arc<FingerprintClient>,
    metrics: &Arc<Metrics>,
) -> Result<Arc<dyn CommitteeSealer>, BootError> {
    match (&fingerprint.attester_key_file, &fingerprint.attester_signer) {
        (Some(_), Some(_)) => Err(BootError::AttesterCredentials),
        (Some(path), None) => {
            // Reads, decodes and zeroizes what it read: the seed ends up in
            // the key and nowhere else.
            let key = AttesterKey::from_seed_file(path)?;
            if *key.address().as_bytes() != fingerprint.attester {
                return Err(BootError::AttesterMismatch {
                    key: key.address().to_string(),
                    configured: hex::encode(fingerprint.attester),
                });
            }
            info!(
                attester = %key.address(),
                seal_attempts = fingerprint.seal_attempts,
                "batch sealing: proposing signed seals to the deduplication committee (RFC-0015)",
            );
            Ok(fingerprint_sealer(fingerprint, client, Some(key)))
        }
        (None, Some(remote)) => {
            let signer = PopSigner::connect(remote)
                .await?
                .with_metrics(Arc::clone(metrics));
            if *signer.address().as_bytes() != fingerprint.attester {
                return Err(BootError::AttesterSignerMismatch {
                    key_id: signer.key_id().to_string(),
                    key: signer.address().to_string(),
                    configured: hex::encode(fingerprint.attester),
                });
            }
            info!(
                attester = %signer.address(),
                signer = %remote.url(),
                key_id = %signer.key_id(),
                seal_attempts = fingerprint.seal_attempts,
                "batch sealing: proposing seals signed by the remote attester signer to the \
                 deduplication committee (RFC-0015)",
            );
            Ok(fingerprint_sealer(fingerprint, client, Some(signer)))
        }
        (None, None) => {
            warn!(
                attester = %hex::encode(fingerprint.attester),
                seal_attempts = fingerprint.seal_attempts,
                "batch sealing: neither fingerprint.attester_key_file nor \
                 fingerprint.attester_signer, so seal proposals are unsigned; only a \
                 fingerprint service that does not authenticate attesters seals them, and \
                 any other leaves every claimed pool without a seal (RFC-0015)",
            );
            Ok(fingerprint_sealer::<NoSigner>(fingerprint, client, None))
        }
    }
}

/// The sealer `fingerprint` configures, signing through `signer`.
fn fingerprint_sealer<S: AttesterSigner + 'static>(
    fingerprint: &FingerprintConfig,
    client: Arc<FingerprintClient>,
    signer: Option<S>,
) -> Arc<dyn CommitteeSealer> {
    Arc::new(FingerprintSealer::new(
        client,
        signer,
        fingerprint.attester,
        fingerprint.seal_attempts,
    ))
}

/// RFC-0010 / RFC-0014: the store's envelope keys are derived from the
/// enclave secret, so they exist only where the enclave key does: the
/// deployment key that seals the `seed` namespaces for good, and the wrap
/// key the daily epoch rows are sealed under. Installed before the first
/// request; the stores were built with an empty keyring.
async fn install_store_envelope(
    tee: &TeeConfig,
    enclave: &Arc<Box<dyn EnclaveOperations>>,
    envelope: &EnvelopeRuntime,
) -> Result<(), BootError> {
    let se = &tee.store_envelope;
    if se.strategy(NS_CONSENT_RECORDS) == SealStrategy::None {
        warn!(
            "tee.store_envelope.namespaces.consent_records = \"none\": consent records (provider \
             tokens) are written in PLAINTEXT"
        );
    }
    let derive = |label: &[u8]| {
        enclave
            .derive_key(label)
            .map(StoreKek::new)
            .map_err(BootError::EnvelopeKey)
    };
    let seed = derive(STORE_KEK_LABEL)?;
    let wrap = derive(STORE_EPOCH_WRAP_LABEL)?;
    let activation = envelope
        .activate(seed, wrap)
        .await
        .map_err(BootError::EnvelopeEpoch)?;
    info!(
        kek_id = %hex::encode(envelope.keyring.kek_id().expect("installed")),
        today = activation.today,
        epochs = ?activation.epochs,
        pruned = ?activation.pruned,
        epoch_retention_days = se.epoch_retention_days,
        namespaces = ?se.namespaces,
        "Store envelope enabled (RFC-0010, RFC-0014)",
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // test code: a panic is the report

    use super::*;
    use bdp_attester_signer::SignerConfig;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const KEY_ID: &str = "6f1c2a51-3f0e-4d3c-9a0b-6a2f9e8d7c41";

    fn attester_key() -> AttesterKey {
        AttesterKey::from_seed([0x11; 32]).unwrap()
    }

    /// A fingerprint section under `attester`, signing through `signer`.
    fn fingerprint(attester: [u8; 20], signer: Option<SignerConfig>) -> FingerprintConfig {
        let mut cfg = FingerprintConfig::new("127.0.0.1:9091").unwrap();
        cfg.attester = attester;
        cfg.attester_signer = signer;
        cfg
    }

    fn client(cfg: &FingerprintConfig) -> Arc<FingerprintClient> {
        Arc::new(FingerprintClient::new(cfg).unwrap())
    }

    fn signer_at(url: &str) -> SignerConfig {
        SignerConfig::new(url, KEY_ID, "api-key", true, 2).unwrap()
    }

    /// A Pop Signer holding the attester key under `KEY_ID`.
    async fn signer_server() -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/v1/keys/{KEY_ID}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {
                    "id": KEY_ID,
                    "name": "sra-attester",
                    "namespace_id": "0b8e6f0e-0000-4000-8000-000000000001",
                    "public_key": hex::encode(attester_key().public_key()),
                    "address": "unused",
                    "algorithm": "secp256k1",
                    "exportable": false,
                    "created_at": "2026-10-17T00:00:00Z",
                }
            })))
            .mount(&server)
            .await;
        server
    }

    #[tokio::test]
    async fn test_a_signer_holding_the_attester_key_installs_a_sealer() {
        let server = signer_server().await;
        let attester = *attester_key().address().as_bytes();
        let cfg = fingerprint(attester, Some(signer_at(&server.uri())));
        let metrics = Arc::new(Metrics::new());
        assert!(committee_sealer(&cfg, client(&cfg), &metrics).await.is_ok());
    }

    #[tokio::test]
    async fn test_a_signer_holding_another_key_stops_the_boot() {
        let server = signer_server().await;
        let cfg = fingerprint([0xAB; 20], Some(signer_at(&server.uri())));
        let metrics = Arc::new(Metrics::new());
        let Err(err) = committee_sealer(&cfg, client(&cfg), &metrics).await else {
            panic!("a key that is not the attester's must not seal")
        };
        assert!(
            matches!(err, BootError::AttesterSignerMismatch { .. }),
            "{err}"
        );
    }

    #[tokio::test]
    async fn test_an_unreachable_signer_stops_the_boot() {
        // Nothing listens on the discard port.
        let cfg = fingerprint([0xAB; 20], Some(signer_at("http://127.0.0.1:9")));
        let metrics = Arc::new(Metrics::new());
        let Err(err) = committee_sealer(&cfg, client(&cfg), &metrics).await else {
            panic!("an unreachable signer must stop the boot")
        };
        assert!(matches!(err, BootError::AttesterSigner(_)), "{err}");
    }

    #[tokio::test]
    async fn test_a_key_file_and_a_signer_together_are_refused() {
        let mut cfg = fingerprint([0xAB; 20], Some(signer_at("https://signer.example")));
        cfg.attester_key_file = Some("/etc/bdp/attester.seed".into());
        let metrics = Arc::new(Metrics::new());
        let Err(err) = committee_sealer(&cfg, client(&cfg), &metrics).await else {
            panic!("two attester credentials must stop the boot")
        };
        assert!(matches!(err, BootError::AttesterCredentials), "{err}");
    }
}
