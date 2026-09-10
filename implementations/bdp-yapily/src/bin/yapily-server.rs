use std::sync::Arc;
use std::time::Duration;

use bdp_core::account::AccountServiceOrchestrator;
use bdp_core::consent::ConsentServiceOrchestrator;
use bdp_core::integration::instance::Quarantine;
use bdp_fingerprint::FingerprintClient;
use bdp_grpc::grpc::health::v1::HealthServer;
use bdp_grpc::net::pso::sra::provider::account::v1::AccountServiceServer;
use bdp_grpc::net::pso::sra::provider::consent::v1::ConsentServiceServer;
use bdp_grpc::net::pso::sra::provider::transaction::v1::TransactionServiceServer;
use bdp_grpc::{AccountServiceGrpcApi, ConsentServiceGrpcApi, HealthRegistry, TransactionGrpcApi};
use bdp_kv_store::{KvStore, NamespaceConfig};
use bdp_kv_store_inmemory::InMemoryBackend;
use bdp_kv_store_sql::SqlKvStore;
use bdp_metrics::{start_management_server, Metrics};
use bdp_store::{wire_sealed_stores, EnvelopeConfig, EnvelopeKeyring, SealedStores};
use bdp_sync_adapter::{TransactionSyncAdapter, TransactionSyncOrchestrator};
use bdp_sync_commitment_verkle::commitment::TransactionSyncCommitment;
use bdp_sync_commitment_verkle::install_srs_from_spec;
use bdp_sync_commitment_verkle::{VerkleSyncCommitment, VerkleTreeState};
use bdp_sync_fingerprint::TransactionSyncFingerprinter;
use bdp_sync_prover::{BuildProfile, RuntimeManifest};
use bdp_sync_prover_local::{boot_tee, upstream_pins};
use bdp_yapily::config::{ConfigRoot, StoreConfig, YapilyConfig};
use bdp_yapily::{
    callback_router, YapilyCallbackHandler, YapilyClient, YapilyIntegration, YapilyProviderData,
};
use clap::Parser;
use hocon::HoconLoader;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;
use volo_http::server::Server as HttpServer;

/// The Yapily API host this build talks to: the production constant in a
/// release build, the configured override under `devmode`.
fn yapily_base_url(config: &YapilyConfig) -> &str {
    #[cfg(feature = "devmode")]
    {
        config.api_base_url.as_str()
    }
    #[cfg(not(feature = "devmode"))]
    {
        let _ = config;
        "https://api.yapily.com"
    }
}

/// Default configuration embedded into the binary at compile time.
const DEFAULT_CONFIG: &str = include_str!("../../resources/default.conf");

/// Yapily bank-data-provider gRPC server.
#[derive(Parser)]
#[command(about = "Yapily bank-data-provider gRPC server")]
struct Cli {
    /// Increase logging verbosity (-v = warn, -vv = info, -vvv = debug, -vvvv = trace).
    /// Default (no flag) is error only.
    #[arg(short, long, action = clap::ArgAction::Count)]
    verbose: u8,

    /// HOCON configuration files, merged on top of the built-in defaults in
    /// the order given: the last file to set a key wins. May be repeated, so
    /// an image can carry a base config and a deployment add only its
    /// difference rather than restating the whole thing.
    #[arg(short, long, value_name = "FILE", action = clap::ArgAction::Append)]
    config: Vec<String>,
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
        NamespaceConfig::new("pending_index").with_ttl(retention),
        NamespaceConfig::new("provider_ref_index").with_ttl(retention),
        NamespaceConfig::new("snapshots").with_ttl(retention),
        NamespaceConfig::new("sync_state").with_ttl(retention),
        NamespaceConfig::new("sync_heads"),
        NamespaceConfig::new("instances"),
        NamespaceConfig::new("store_meta"),
    ]
}

/// Start the gRPC and HTTP callback servers with the given store backends.
///
/// Generic over the consent store (`CS`), snapshot store (`SS`), and
/// sync state store (`SSS`), allowing both in-memory and RocksDB backends.
async fn run_server<S>(
    config: YapilyConfig,
    mut stores: SealedStores<S, VerkleTreeState>,
    integration: Arc<YapilyIntegration>,
    api_client: Arc<YapilyClient>,
    metrics: Arc<Metrics>,
    upstream_ca_pem: Option<Vec<u8>>,
    quarantine: Quarantine,
) where
    S: KvStore + Clone + 'static,
{
    // RFC-0012: the instance heartbeat quarantines a clone or a restored
    // instance; the transaction service refuses syncs while it is set.
    if let Some((heartbeat, every)) = stores.heartbeat.take() {
        tokio::spawn(heartbeat.run(every));
    }

    // ── Management HTTP server (metrics + health) ────────────────────────
    let management_handle = start_management_server(&config.management, Arc::clone(&metrics), {
        let quarantine = quarantine.clone();
        move || quarantine.is_quarantined()
    });

    let consent_service = Arc::new(
        ConsentServiceOrchestrator::new(
            integration.clone(),
            Arc::clone(&stores.consent_store),
            config.consent.max_confirmation_age_secs,
            Arc::clone(&metrics),
        )
        // RFC-0014: deleting a consent erases its snapshots, tree states and
        // sync heads too.
        .with_eraser(Arc::clone(&stores.eraser)),
    );
    // RFC-0014: consents that can no longer produce data are deleted after
    // their retention, through the same path.
    if config.consent.retention.enabled {
        let retention = config.consent.retention.policy();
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
        Arc::clone(&stores.snapshot_store),
        Arc::clone(&metrics),
    ));
    let commitment = Arc::new(
        TransactionSyncCommitment::<_, _, VerkleSyncCommitment, _>::new(
            tracked_integration,
            Arc::clone(&stores.commitment_store),
            Arc::clone(&stores.head_store),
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
        Arc::clone(&fingerprint_client),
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
    // RFC-0015: no committee is configured here. The fingerprint service
    // discloses the group key and the hash-to-curve tag with every seal it
    // signs, the enclave verifies the handle under exactly those, and the
    // seal carries both. The manifest's `fs_committee` is reserved zero.
    // What the deployment does hold is the organisation's attester
    // credential, which must be the configured attester.
    let fs_committee = [0u8; 32];
    let upstream_pins = upstream_pins("yapily", &config.jurisdiction, upstream_ca_pem.as_deref())
        .unwrap_or_else(|e| panic!("yapily.upstream_ca_file: {e}"));

    let runtime_manifest = RuntimeManifest {
        provider: "yapily".to_string(),
        build_profile: BuildProfile::from_devmode(cfg!(feature = "devmode")),
        effective_base_url: yapily_base_url(&config).to_string(),
        // Yapily has no non-secret prod/sandbox selector; the checksum fix is
        // the only plaintext sandbox tell (design §4.5 caveat).
        provider_environment: format!(
            "fix_sandbox_iban_checksums={}",
            config.fix_sandbox_iban_checksums
        ),
        bank_identifier_scheme: config.bank_identifier_scheme.to_string(),
        // The api_key selects the aggregator account; bind a one-way
        // commitment to it, never the key.
        credential_id: RuntimeManifest::credential_commitment(&config.api_key),
        sealing_key_is_zero: config.tee.sealing_key_is_zero(),
        peer_measurements: config
            .tee
            .snp
            .peer_measurement_bytes()
            .expect("tee.snp.peer_measurements must be hex measurements"),
        srs_digest,
        fs_committee,
        jurisdiction: config.jurisdiction.clone(),
        upstream_pins,
    };

    // RFC-0008/0009/0010/0014/0015: the enclave, its envelope keys, the
    // identity request, the registration and the seal source, in one place
    // for every provider binary.
    let boot = boot_tee(
        &config.tee,
        &config.fingerprint,
        fingerprint_client,
        runtime_manifest,
        &stores.envelope,
    )
    .await
    .unwrap_or_else(|e| panic!("TEE boot failed: {e}"));
    let prover = Arc::new(boot.prover(fingerprinter, Arc::clone(&metrics)));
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

    // ── gRPC server ──────────────────────────────────────────────────────
    let grpc_addr = config.grpc.socket_addr();
    info!(%grpc_addr, "Yapily gRPC server starting");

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

    // ── HTTP callback server ────────────────────────────────────────────
    let callback_addr: std::net::SocketAddr = config
        .callback_listen_address
        .parse()
        .expect("invalid callback_listen_address");

    info!(%callback_addr, "Yapily consent callback HTTP server starting");

    let callback_handler = Arc::new(YapilyCallbackHandler::new(
        Arc::clone(&stores.consent_store),
        api_client,
    ));
    let callback_app = callback_router(callback_handler);

    let http_handle = tokio::spawn(async move {
        HttpServer::new(callback_app)
            .run(volo::net::Address::from(callback_addr))
            .await
            .expect("HTTP callback server exited with error");
    });

    // Wait for any server to finish (or fail)
    tokio::select! {
        _ = grpc_handle => {},
        _ = http_handle => {},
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

    for path in &cli.config {
        loader = loader
            .load_file(path)
            .unwrap_or_else(|e| panic!("failed to load config file {path}: {e}"));
    }

    let root: ConfigRoot = loader.resolve().expect("failed to resolve config");
    let config = root.yapily;
    config.validate().expect("invalid Yapily configuration");

    #[cfg(feature = "devmode")]
    let api_base_url = config.api_base_url.as_str();
    #[cfg(not(feature = "devmode"))]
    let api_base_url = "https://api.yapily.com";

    let upstream_ca_pem = config.upstream_ca_file.as_ref().map(|path| {
        std::fs::read(path)
            .unwrap_or_else(|e| panic!("failed to read yapily.upstream_ca_file '{path}': {e}"))
    });
    let api_client = Arc::new(
        YapilyClient::new_pinned(
            api_base_url,
            &config.api_key,
            &config.api_secret,
            upstream_ca_pem.as_deref(),
        )
        .expect("failed to build Yapily client"),
    );
    info!(
        strategy = ?config.mutability.strategy,
        immutable_after_days = config.mutability.immutable_after_days,
        "Transaction mutability strategy configured",
    );

    let metrics = Arc::new(Metrics::new());

    // Provider (pure API client — no storage access)
    let integration = Arc::new(YapilyIntegration::new(
        Arc::clone(&api_client),
        config.callback_url.clone(),
        config.mutability.clone(),
        config.accounts.unsupported_types.iter().cloned().collect(),
        Arc::clone(&metrics),
        config.bank_identifier_scheme,
        config.fix_sandbox_iban_checksums,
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
            let stores = wire_sealed_stores(
                |name| Ok(backend.namespace(name)),
                &envelope,
                envelope_config,
                &quarantine,
                config.tee.heartbeat_secs,
            )
            .expect("failed to open the in-memory store namespaces");
            run_server(
                config,
                stores,
                integration,
                Arc::clone(&api_client),
                metrics,
                upstream_ca_pem,
                quarantine,
            )
            .await;
        }
        StoreConfig::Sql {
            ref connection_string,
            ref sql,
        } => {
            info!(pool_size = sql.pool_size, "Using PostgreSQL stores");
            let pool = bdp_kv_store_sql::sqlx::postgres::PgPoolOptions::new()
                .max_connections(sql.pool_size)
                .idle_timeout(Duration::from_secs(sql.pool_idle_timeout))
                .connect(connection_string)
                .await
                .expect("failed to connect to PostgreSQL");
            let backend = SqlKvStore::open(Arc::new(pool), &store_namespaces(retention))
                .await
                .expect("failed to initialize SQL store");
            let stores = wire_sealed_stores(
                |name| backend.namespace(name),
                &envelope,
                envelope_config,
                &quarantine,
                config.tee.heartbeat_secs,
            )
            .expect("failed to open the SQL store namespaces");
            run_server(
                config,
                stores,
                integration,
                Arc::clone(&api_client),
                metrics,
                upstream_ca_pem,
                quarantine,
            )
            .await;
        }
    }
}
