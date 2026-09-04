use std::sync::Arc;
use std::time::Duration;

use bdp_core::account::AccountServiceOrchestrator;
use bdp_core::consent::{ConsentServiceOrchestrator, ConsentStateEraser, RetentionPolicy};
use bdp_core::integration::bank_identifier::BankIdentifierScheme;
use bdp_core::integration::instance::Quarantine;
use bdp_core::ConsentStore;
use bdp_fingerprint::FingerprintClient;
use bdp_grpc::grpc::health::v1::HealthServer;
use bdp_grpc::net::pso::sra::provider::account::v1::AccountServiceServer;
use bdp_grpc::net::pso::sra::provider::consent::v1::ConsentServiceServer;
use bdp_grpc::net::pso::sra::provider::transaction::v1::TransactionServiceServer;
use bdp_grpc::{AccountServiceGrpcApi, ConsentServiceGrpcApi, HealthRegistry, TransactionGrpcApi};
use bdp_kv_store::NamespaceConfig;
use bdp_kv_store_inmemory::InMemoryBackend;
use bdp_kv_store_sql::SqlKvStore;
use bdp_metrics::{start_management_server, Metrics};
use bdp_mock::background_jobs;
use bdp_mock::config::{ConfigRoot, MockConfig, StoreConfig};
use bdp_mock::consent_page::{consent_page_router, ConsentPageState};
use bdp_mock::data_store::MockBankDataStore;
use bdp_mock::{MockIntegration, MockProviderData};
use bdp_store::{
    store_kek_label, CommitmentStoreKv, ConsentStoreKv, EnvelopeConfig, EnvelopeKeyring,
    EnvelopeKvStore, EnvelopeRuntime, EpochPlan, Heartbeat, KvConsentEraser, KvEpochLedger,
    SnapshotStoreKv, StoreKek, SyncHeadStoreKv,
};
use bdp_sync_adapter::{SnapshotStore, TransactionSyncAdapter, TransactionSyncOrchestrator};
use bdp_sync_commitment::{SyncCommitmentStore, SyncHeadStore};
use bdp_sync_commitment_verkle::commitment::TransactionSyncCommitment;
use bdp_sync_commitment_verkle::install_srs_from_spec;
use bdp_sync_commitment_verkle::{VerkleSyncCommitment, VerkleTreeState};
use bdp_sync_fingerprint::TransactionSyncFingerprinter;
use bdp_sync_prover::{
    AttesterKey, BuildProfile, CommitteeKeys, CommitteeSealSource, EnclaveOperations, NotServedYet,
    RegistrationSlot, RuntimeManifest, TransactionSyncProver,
};
use bdp_sync_prover_local::{
    build_enclave, install_configured_registration, write_identity_request,
};
use clap::Parser;
use hocon::HoconLoader;
use sqlx::postgres::PgPoolOptions;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;
use volo_http::server::Server as HttpServer;

/// Default configuration embedded into the binary at compile time.
const DEFAULT_CONFIG: &str = include_str!("../../resources/default.conf");

/// Mock bank-data-provider gRPC server.
#[derive(Parser)]
#[command(about = "Mock bank-data-provider gRPC server for development and testing")]
struct Cli {
    /// Increase logging verbosity (-v = warn, -vv = info, -vvv = debug, -vvvv = trace).
    /// Default (no flag) is error only.
    #[arg(short, long, action = clap::ArgAction::Count)]
    verbose: u8,

    /// Path to a HOCON configuration file.
    /// When omitted the built-in default config is used;
    /// when provided its values are merged on top of the defaults.
    #[arg(short, long, value_name = "FILE")]
    config: Option<String>,
}

/// Map `-v` repeat count to a `tracing` filter directive.
fn verbosity_to_filter(level: u8) -> EnvFilter {
    // RUST_LOG always wins when set.
    if let Ok(filter) = EnvFilter::try_from_default_env() {
        return filter;
    }
    let directive = match level {
        0 => "error",
        1 => "warn",
        2 => "info",
        3 => "debug",
        _ => "trace",
    };
    EnvFilter::new(directive)
}

/// Namespace configuration shared by both backends.
fn store_namespaces(retention: Duration) -> Vec<NamespaceConfig> {
    vec![
        NamespaceConfig::new("consent_records"),
        NamespaceConfig::new("pending_index"),
        NamespaceConfig::new("provider_ref_index"),
        NamespaceConfig::new("snapshots").with_ttl(retention),
        NamespaceConfig::new("sync_state").with_ttl(retention),
        NamespaceConfig::new("sync_heads"),
        NamespaceConfig::new("instances"),
        NamespaceConfig::new("store_meta"),
    ]
}

/// Start the gRPC and HTTP consent page servers with the given store backends.
///
/// Generic over the consent store (`CS`), snapshot store (`SS`), and
/// sync state store (`SSS`), allowing both in-memory and RocksDB backends.
async fn run_server<CS, SS, SSS, HS>(
    config: MockConfig,
    consent_store: Arc<CS>,
    snapshot_store: Arc<SS>,
    sync_state_store: Arc<SSS>,
    head_store: Arc<HS>,
    integration: Arc<MockIntegration>,
    bank_data_store: Arc<MockBankDataStore>,
    metrics: Arc<Metrics>,
    envelope: EnvelopeRuntime,
    quarantine: Quarantine,
    eraser: Arc<dyn ConsentStateEraser>,
) where
    CS: ConsentStore<MockProviderData> + 'static,
    SS: SnapshotStore + 'static,
    SSS: SyncCommitmentStore<VerkleTreeState> + 'static,
    HS: SyncHeadStore + 'static,
{
    // ── Management HTTP server (metrics + health) ────────────────────────
    let management_handle = start_management_server(&config.management, Arc::clone(&metrics));

    let consent_service = Arc::new(
        ConsentServiceOrchestrator::new(
            integration.clone(),
            consent_store.clone(),
            config.consent.max_confirmation_age_secs,
            Arc::clone(&metrics),
        )
        // RFC-0014: deleting a consent erases its snapshots, tree states and
        // sync heads too.
        .with_eraser(eraser),
    );
    // RFC-0014: consents that can no longer produce data are deleted after
    // their retention, through the same path.
    if config.consent.retention.enabled {
        let r = &config.consent.retention;
        let retention = RetentionPolicy {
            terminal_days: r.terminal_days,
            pending_hours: r.pending_hours,
            sweep_interval_secs: r.sweep_interval_secs,
        };
        // AR-2: a horizon that would delete on the first sweep stops the
        // process here rather than disabling retention at runtime.
        retention
            .validate()
            .expect("Invalid `consent.retention` config (RFC-0014)");
        tokio::spawn(Arc::clone(&consent_service).run_retention_janitor(retention));
    }

    // Composable pipeline: raw → changes → proved changes → prover
    let tracked_integration = Arc::new(TransactionSyncAdapter::new(
        integration.clone(),
        snapshot_store,
        Arc::clone(&metrics),
    ));
    let commitment = Arc::new(
        TransactionSyncCommitment::<_, _, VerkleSyncCommitment, _>::new(
            tracked_integration,
            sync_state_store,
            head_store,
            bdp_sync_commitment::lease_from_secs(config.commitment.sync_lease_secs),
            Arc::clone(&metrics),
        ),
    );

    // Fingerprinting sits between the commitment stage and the prover. `F` is
    // derived, so it has no place in the commitment root; the prover signs
    // straight through this stage, leaving the signing payload untouched — see
    // `bdp_sync_fingerprint` for both, and for what will attest `F` later.
    let fingerprint_client = Arc::new(
        FingerprintClient::new(&config.fingerprint)
            .expect("Failed to build fingerprint client from `fingerprint` config"),
    );
    if config.fingerprint.exceeds_safe_age_window() {
        warn!(
            max_settlement_age_days = config.fingerprint.max_settlement_age_days,
            "fingerprint.max_settlement_age_days exceeds the service's guaranteed window; \
             pages containing a record settled late in an epoch will be rejected whole",
        );
    }
    let fingerprinter = Arc::new(TransactionSyncFingerprinter::new(
        commitment.clone(),
        fingerprint_client,
        config.fingerprint.attester,
        config.fingerprint.window(),
        Arc::clone(&metrics),
    ));

    // The KZG SRS the commitment proofs are made under (RFC-0010): fetched
    // from the pinned trusted source and installed process-wide before any
    // commitment is computed; its digest is bound into the manifest.
    let srs_digest = install_srs_from_spec(&config.commitment.srs)
        .await
        .expect("Failed to install the KZG SRS from `commitment.srs`");

    // The runtime manifest (design §4.5) discloses which data source this
    // measured binary is configured against; its digest is bound into the
    // enclave's boot IDENTITY report so a verifier can tell production from
    // sandbox or mock. Secrets never enter it.
    // RFC-0015: the deduplication committee this deployment seals against,
    // pinned into the manifest; and the organisation's attester credential,
    // which must be the configured attester.
    let committee_keys = config.fingerprint.committee.as_ref().map(|c| {
        Arc::new(
            CommitteeKeys::new(
                c.id.clone(),
                c.group_key_bytes()
                    .expect("fingerprint.committee.group_keys must be hex"),
                c.handle_dst.clone().map(String::into_bytes),
            )
            .expect("fingerprint.committee.group_keys must be valid BLS12-381 G2 keys"),
        )
    });
    let fs_committee = committee_keys.as_ref().map_or([0u8; 32], |k| k.pin());
    if let Some(path) = &config.fingerprint.attester_key_file {
        let text = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("cannot read fingerprint.attester_key_file {path}: {e}"));
        let mut text = text;
        let mut seed: [u8; 32] = hex::decode(text.trim())
            .ok()
            .and_then(|b| b.try_into().ok())
            .expect("fingerprint.attester_key_file must hold 32 hex bytes");
        let key = AttesterKey::from_seed(seed);
        // The copies outside the key type are wiped once the key is built.
        seed.fill(0);
        text.replace_range(.., &"0".repeat(text.len()));
        drop(text);
        assert_eq!(
            *key.address().as_bytes(),
            config.fingerprint.attester,
            "fingerprint.attester_key_file is not the key of fingerprint.attester"
        );
        info!(attester = %key.address(), "Attester credential loaded (RFC-0015)");
    }
    match &committee_keys {
        Some(keys) => info!(
            committee = %keys.id,
            epochs = ?keys.group_keys.keys().collect::<Vec<_>>(),
            fs_committee = %hex::encode(fs_committee),
            "Deduplication committee pinned (RFC-0015)"
        ),
        None => warn!(
            "no fingerprint.committee configured: batches are not sealed and the production \
             source policy rejects this stream"
        ),
    }

    let runtime_manifest = RuntimeManifest {
        provider: "mock".to_string(),
        build_profile: BuildProfile::from_devmode(cfg!(feature = "devmode")),
        // The mock fabricates data; there is no upstream.
        effective_base_url: String::new(),
        provider_environment: "mock".to_string(),
        jurisdiction: "mock".to_string(),
        upstream_pins: Vec::new(),
        bank_identifier_scheme: BankIdentifierScheme::Dbc.to_string(),
        credential_id: String::new(),
        sealing_key_is_zero: config.tee.sealing_key_is_zero(),
        peer_measurements: config
            .tee
            .snp
            .peer_measurement_bytes()
            .expect("tee.snp.peer_measurements must be hex measurements"),
        srs_digest,
        fs_committee,
    };

    // `tee.platform` selects the software enclave (sealing-key derived, the
    // all-zero placeholder refused unless explicitly allowed) or the AMD
    // SEV-SNP profile (in-guest key, one hardware report). Either way the
    // enclave takes its one IDENTITY report here, at boot.
    let built = build_enclave(&config.tee, runtime_manifest)
        .await
        .expect("Failed to create enclave from `tee` config");
    if let Some(server) = built.key_distribution {
        info!(addr = ?server.local_addr(), "Serving the enclave key to attested peers (RFC-0009)");
        tokio::spawn(server.run());
    }
    let enclave = Arc::new(built.enclave);
    // RFC-0010 / RFC-0014: the consent store's envelope keys are derived
    // from the enclave secret, one per epoch, so they exist only where the
    // enclave key does. Installed here, before the first request; the stores
    // were built with an empty keyring. Raising `tee.store_envelope.epoch`
    // rotates: the ledger records it and a re-wrap sweep moves every record.
    if config.tee.store_envelope.enabled {
        let se = &config.tee.store_envelope;
        let derive = |epoch: u32| -> StoreKek {
            StoreKek::new(
                enclave
                    .derive_key(&store_kek_label(epoch))
                    .expect("Failed to derive the store envelope key from the enclave"),
            )
        };
        let keks: Vec<(u32, StoreKek)> = (1..=se.epoch)
            .filter(|e| !se.retired_epochs.contains(e))
            .map(|e| (e, derive(e)))
            .collect();
        // RFC-0014 re-wrap-then-retire: the boot that retires an epoch
        // derives its key once more, so records a straggler left under it
        // are moved to the current epoch before the retirement is
        // recorded. Every later boot leaves it alone.
        let deriver = {
            let enclave = Arc::clone(&enclave);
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
            .expect("Failed to activate the store envelope epoch (tee.store_envelope)");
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
    } else {
        warn!(
            "tee.store_envelope.enabled = false: consent records (provider tokens) are \
             written in PLAINTEXT"
        );
    }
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
    match write_identity_request(&config.tee, enclave.as_ref())
        .expect("Failed to write `tee.identity_request_file`")
    {
        Some(path) => info!(
            path,
            "identity request written; sign it with `cli attester sign --identity-request`"
        ),
        None => info!(
            "set tee.identity_request_file to write the identity request for `cli attester sign`"
        ),
    }

    // The attester's certification of this enclave key, if the operator has
    // issued one. A registration that does not certify this exact enclave
    // stops the process (design threat A7).
    let registration = RegistrationSlot::empty();
    match install_configured_registration(&config.tee, enclave.as_ref(), &registration)
        .expect("Failed to install `tee.deployment_registration_file`")
    {
        Some(attester) => info!(%attester, "Deployment registered under attester"),
        None => warn!(
            "Deployment is unregistered: no tee.deployment_registration_file; \
             consumers that require a known operator will reject this stream"
        ),
    }
    let prover = Arc::new(
        TransactionSyncProver::new(fingerprinter, enclave, Arc::clone(&metrics))
            .with_registration(registration)
            .with_optional_seal_source(committee_keys.map(|keys| {
                Arc::new(CommitteeSealSource::new(
                    keys,
                    Arc::new(NotServedYet::new(config.fingerprint.attester)),
                    config.fingerprint.attester,
                )) as Arc<dyn bdp_sync_prover::prover::SealSource>
            })),
    );
    let orchestrator = Arc::new(TransactionSyncOrchestrator::new(
        consent_service.clone(),
        prover,
        metrics,
    ));

    let account_service = Arc::new(AccountServiceOrchestrator::new(
        consent_service.clone(),
        integration.clone(),
    ));

    // GRPC API
    let transaction_grpc =
        TransactionGrpcApi::new(orchestrator).with_quarantine(quarantine.clone());
    let account_grpc = AccountServiceGrpcApi::new(account_service);
    let consent_grpc = ConsentServiceGrpcApi::new(consent_service);

    // ── Extract config values before grpc moves config.grpc ────────────
    let consent_addr: std::net::SocketAddr = config
        .consent_listen_address
        .parse()
        .expect("invalid consent_listen_address");
    let consent_public_url = config.effective_consent_url();
    let consent_generation_config = config.generation.clone();
    let consent_consent_config = config.consent.clone();
    let consent_bank_name = config.bank_name.clone();
    let url_signing_key = config.tee.parse_sealing_key();

    // ── gRPC server ──────────────────────────────────────────────────────
    let grpc_addr = config.grpc.socket_addr();
    info!(%grpc_addr, "Mock bank gRPC server starting");

    let transaction_grpc =
        volo_grpc::server::ServiceBuilder::new(TransactionServiceServer::new(transaction_grpc))
            .build();
    let account_grpc =
        volo_grpc::server::ServiceBuilder::new(AccountServiceServer::new(account_grpc)).build();
    let consent_grpc =
        volo_grpc::server::ServiceBuilder::new(ConsentServiceServer::new(consent_grpc)).build();
    let health_grpc = volo_grpc::server::ServiceBuilder::new(HealthServer::new(
        HealthRegistry::with_provider_services().with_quarantine(quarantine.clone()),
    ))
    .build();

    let grpc_handle = tokio::spawn(async move {
        config
            .grpc
            .apply(volo_grpc::server::Server::new())
            .add_service(transaction_grpc)
            .add_service(account_grpc)
            .add_service(consent_grpc)
            .add_service(health_grpc)
            .run(volo::net::Address::from(grpc_addr))
            .await
            .expect("gRPC server exited with error");
    });

    // ── HTTP consent page server ─────────────────────────────────────────
    info!(%consent_addr, bank_name = %consent_bank_name, "Mock bank consent page HTTP server starting");

    let consent_state = Arc::new(ConsentPageState {
        store: consent_store,
        data_store: Arc::clone(&bank_data_store),
        generation_config: consent_generation_config,
        consent_config: consent_consent_config,
        bank_name: consent_bank_name,
        consent_public_url: consent_public_url.clone(),
        url_signing_key,
    });
    let consent_app = consent_page_router(consent_state);

    let http_handle = tokio::spawn(async move {
        HttpServer::new(consent_app)
            .run(volo::net::Address::from(consent_addr))
            .await
            .expect("HTTP consent page server exited with error");
    });

    // ── Background jobs ──────────────────────────────────────────────────
    let gen_store = Arc::clone(&bank_data_store);
    let gen_config = config.generation.clone();
    let gen_interval = Duration::from_secs(config.generation_job_interval_secs);
    let gen_handle = tokio::spawn(async move {
        background_jobs::run_transaction_generation_job(gen_store, gen_config, gen_interval).await;
    });

    let settle_store = Arc::clone(&bank_data_store);
    let settle_config = config.generation.clone();
    let settle_interval = Duration::from_secs(config.settlement_job_interval_secs);
    let settle_handle = tokio::spawn(async move {
        background_jobs::run_settlement_job(settle_store, settle_config, settle_interval).await;
    });

    // Wait for any server to finish (or fail)
    tokio::select! {
        _ = grpc_handle => {},
        _ = http_handle => {},
        _ = gen_handle => {},
        _ = settle_handle => {},
        _ = async { if let Some(h) = management_handle { h.await.ok(); } else { std::future::pending::<()>().await; } } => {},
    }
}

#[volo::main]
async fn main() {
    let cli = Cli::parse();

    tracing_subscriber::fmt()
        .with_env_filter(verbosity_to_filter(cli.verbose))
        .init();

    let mut loader = HoconLoader::new()
        .load_str(DEFAULT_CONFIG)
        .expect("failed to parse embedded default config");

    if let Some(ref path) = cli.config {
        loader = loader
            .load_file(path)
            .unwrap_or_else(|e| panic!("failed to load config file {path}: {e}"));
    }

    let root: ConfigRoot = loader.resolve().expect("failed to resolve config");
    let config = root.mock;

    info!(
        bank_name = %config.bank_name,
        bank_data_connection = %redact_connection_string(&config.bank_data_connection_string),
        min_accounts = config.generation.min_accounts,
        max_accounts = config.generation.max_accounts,
        min_transactions = config.generation.min_transactions,
        max_transactions = config.generation.max_transactions,
        "Mock bank data provider configured",
    );

    // Open PostgreSQL pool for generated bank data
    let bank_data_pool = PgPoolOptions::new()
        .max_connections(config.bank_data_sql.pool_size)
        .idle_timeout(Duration::from_secs(config.bank_data_sql.pool_idle_timeout))
        .connect(&config.bank_data_connection_string)
        .await
        .expect("failed to connect to bank data PostgreSQL");

    let bank_data_store = Arc::new(
        MockBankDataStore::open(Arc::new(bank_data_pool))
            .await
            .expect("failed to initialize bank data store"),
    );

    let metrics = Arc::new(Metrics::new());

    // Build integration (read-only, no generation)
    let url_signing_key = config.tee.parse_sealing_key();
    let integration = Arc::new(MockIntegration::new(
        Arc::clone(&bank_data_store),
        config.generation.currency.clone(),
        config.effective_consent_url(),
        config.consent.clone(),
        config.bank_name.clone(),
        Arc::clone(&metrics),
        url_signing_key,
    ));

    info!(
        commitment_retention_days = config.commitment.retention_days,
        tee_allow_insecure_sealing_key = config.tee.allow_insecure_sealing_key,
        "Commitment and TEE configured",
    );

    let retention = Duration::from_secs(u64::from(config.commitment.retention_days) * 86400);

    // RFC-0010: the consent namespaces are sealed under a key the enclave
    // derives once it has booted (see run_server); the keyring is filled then.
    let envelope = EnvelopeKeyring::new();
    // RFC-0012: the instance heartbeat quarantines a clone or a restored
    // instance; the transaction service refuses syncs while it is set.
    let quarantine = Quarantine::new();
    let envelope_config = EnvelopeConfig {
        enabled: config.tee.store_envelope.enabled,
        accept_plaintext: config.tee.store_envelope.accept_plaintext,
    };

    match config.store {
        StoreConfig::InMemory => {
            info!("Using in-memory stores (data will not persist across restarts)");
            let backend = InMemoryBackend::open(&store_namespaces(retention));
            if config.tee.heartbeat_secs > 0 {
                tokio::spawn(
                    Heartbeat::new(backend.namespace("instances"), quarantine.clone())
                        .run(Duration::from_secs(u64::from(config.tee.heartbeat_secs))),
                );
            }
            let records = EnvelopeKvStore::new(
                backend.namespace("consent_records"),
                "consent_records",
                envelope.clone(),
                envelope_config,
            );
            let pending = EnvelopeKvStore::new(
                backend.namespace("pending_index"),
                "pending_index",
                envelope.clone(),
                envelope_config,
            );
            let provider_ref = EnvelopeKvStore::new(
                backend.namespace("provider_ref_index"),
                "provider_ref_index",
                envelope.clone(),
                envelope_config,
            );
            let consent_store = Arc::new(ConsentStoreKv::new(
                records.clone(),
                pending.clone(),
                provider_ref.clone(),
            ));
            // RFC-0014: the sealed namespaces to re-wrap on rotation, and the epoch ledger.
            let envelope_runtime = EnvelopeRuntime::new(envelope.clone())
                .with_target(Arc::new(records))
                .with_target(Arc::new(pending))
                .with_target(Arc::new(provider_ref))
                .with_ledger(Arc::new(KvEpochLedger::new(
                    backend.namespace("store_meta"),
                )));
            let snapshot_store = Arc::new(SnapshotStoreKv::new(backend.namespace("snapshots")));
            let commitment_store = Arc::new(CommitmentStoreKv::<_, VerkleTreeState>::new(
                backend.namespace("sync_state"),
            ));
            let head_store = Arc::new(SyncHeadStoreKv::new(backend.namespace("sync_heads")));
            let eraser: Arc<dyn ConsentStateEraser> = Arc::new(KvConsentEraser::new(
                backend.namespace("snapshots"),
                backend.namespace("sync_state"),
                backend.namespace("sync_heads"),
            ));
            run_server(
                config,
                consent_store,
                snapshot_store,
                commitment_store,
                head_store,
                integration,
                bank_data_store,
                metrics,
                envelope_runtime,
                quarantine.clone(),
                eraser,
            )
            .await;
        }
        StoreConfig::Sql {
            ref connection_string,
            ref sql,
        } => {
            info!(
                connection_string = %redact_connection_string(connection_string),
                pool_size = sql.pool_size,
                "Using SQL (PostgreSQL) persistent stores",
            );
            let store_pool = Arc::new(
                PgPoolOptions::new()
                    .max_connections(sql.pool_size)
                    .idle_timeout(Duration::from_secs(sql.pool_idle_timeout))
                    .connect(connection_string)
                    .await
                    .expect("failed to connect to store PostgreSQL"),
            );
            let backend = SqlKvStore::open(Arc::clone(&store_pool), &store_namespaces(retention))
                .await
                .expect("failed to initialize SQL KV store");
            if config.tee.heartbeat_secs > 0 {
                tokio::spawn(
                    Heartbeat::new(
                        backend.namespace("instances").expect("instances namespace"),
                        quarantine.clone(),
                    )
                    .run(Duration::from_secs(u64::from(config.tee.heartbeat_secs))),
                );
            }
            let records = EnvelopeKvStore::new(
                backend
                    .namespace("consent_records")
                    .expect("consent_records namespace"),
                "consent_records",
                envelope.clone(),
                envelope_config,
            );
            let pending = EnvelopeKvStore::new(
                backend
                    .namespace("pending_index")
                    .expect("pending_index namespace"),
                "pending_index",
                envelope.clone(),
                envelope_config,
            );
            let provider_ref = EnvelopeKvStore::new(
                backend
                    .namespace("provider_ref_index")
                    .expect("provider_ref_index namespace"),
                "provider_ref_index",
                envelope.clone(),
                envelope_config,
            );
            let consent_store = Arc::new(ConsentStoreKv::new(
                records.clone(),
                pending.clone(),
                provider_ref.clone(),
            ));
            // RFC-0014: the sealed namespaces to re-wrap on rotation, and the epoch ledger.
            let envelope_runtime = EnvelopeRuntime::new(envelope.clone())
                .with_target(Arc::new(records))
                .with_target(Arc::new(pending))
                .with_target(Arc::new(provider_ref))
                .with_ledger(Arc::new(KvEpochLedger::new(
                    backend
                        .namespace("store_meta")
                        .expect("store_meta namespace"),
                )));
            let snapshot_store = Arc::new(SnapshotStoreKv::new(
                backend.namespace("snapshots").expect("snapshots namespace"),
            ));
            let commitment_store = Arc::new(CommitmentStoreKv::<_, VerkleTreeState>::new(
                backend
                    .namespace("sync_state")
                    .expect("sync_state namespace"),
            ));
            let head_store = Arc::new(SyncHeadStoreKv::new(
                backend
                    .namespace("sync_heads")
                    .expect("sync_heads namespace"),
            ));
            let eraser: Arc<dyn ConsentStateEraser> = Arc::new(KvConsentEraser::new(
                backend.namespace("snapshots").expect("snapshots namespace"),
                backend
                    .namespace("sync_state")
                    .expect("sync_state namespace"),
                backend
                    .namespace("sync_heads")
                    .expect("sync_heads namespace"),
            ));
            run_server(
                config,
                consent_store,
                snapshot_store,
                commitment_store,
                head_store,
                integration,
                bank_data_store,
                metrics,
                envelope_runtime,
                quarantine.clone(),
                eraser,
            )
            .await;
        }
    }
}

/// Redact sensitive information from a database connection string for logging.
fn redact_connection_string(s: &str) -> String {
    // Redact passwords after :// and before @
    if let Some(at_pos) = s.rfind('@') {
        if let Some(scheme_pos) = s.find("://") {
            let scheme_end = scheme_pos + 3;
            if scheme_end < at_pos {
                return format!("{}[REDACTED]@{}", &s[..scheme_end], &s[at_pos + 1..]);
            }
        }
    }
    s.to_string()
}
