// Development/integration mock server. Same lint note as the crate root:
// this binary exists to serve fabricated data, and a generator that hid a
// broken invariant would produce plausible-looking wrong fixtures.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use bdp_core::account::AccountServiceOrchestrator;
use bdp_core::consent::ConsentServiceOrchestrator;
use bdp_core::integration::bank_identifier::BankIdentifierScheme;
use bdp_core::integration::instance::Quarantine;
use bdp_grpc::auth::{AuthLayer, JwtVerifier};
use bdp_grpc::grpc::health::v1::HealthServer;
use bdp_grpc::net::pso::sra::provider::account::v1::AccountServiceServer;
use bdp_grpc::net::pso::sra::provider::consent::v1::ConsentServiceServer;
use bdp_grpc::net::pso::sra::provider::transaction::v1::TransactionServiceServer;
use bdp_grpc::{AccountServiceGrpcApi, ConsentServiceGrpcApi, HealthRegistry, TransactionGrpcApi};
use bdp_kv_store::{KvStore, NamespaceConfig};
use bdp_metrics::{start_management_server_with_routes, verbosity_to_filter, Metrics};
use bdp_mock::background_jobs;
use bdp_mock::config::{ConfigRoot, MockConfig, StoreConfig};
use bdp_mock::consent_page::{consent_page_router, ConsentPageState};
use bdp_mock::data_store::MockBankDataStore;
use bdp_mock::{MockIntegration, MockProviderData};
use bdp_reference_rate::{reference_certs_router, ChainStore, KvChainStore};
use bdp_store::{open_stores_and_run, RunWithStores, SealedStores};
use bdp_sync_adapter::cursor::CursorKeys;
use bdp_sync_adapter::{TransactionSyncAdapter, TransactionSyncOrchestrator};
use bdp_sync_commitment_verkle::commitment::TransactionSyncCommitment;
use bdp_sync_commitment_verkle::{VerkleSyncCommitment, VerkleTreeState};
use bdp_tee_boot::{boot_prover, ProviderManifest, SettlementInputs};
use clap::Parser;
use hocon::HoconLoader;
use sqlx::postgres::PgPoolOptions;
use tracing::info;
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

    /// HOCON configuration files, merged on top of the built-in defaults in
    /// the order given: the last file to set a key wins. May be repeated, so
    /// an image can carry a base config and a deployment add only its
    /// difference rather than restating the whole thing.
    #[arg(short, long, value_name = "FILE", action = clap::ArgAction::Append)]
    config: Vec<String>,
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
        NamespaceConfig::new("reference_certs"), // RFC-0018: observed bank certificate chains
        NamespaceConfig::new("store_meta"),
    ]
}

/// Start the gRPC and HTTP consent page servers with the given store backends.
///
/// Generic over the consent store (`CS`), snapshot store (`SS`), and
/// sync state store (`SSS`), allowing both in-memory and RocksDB backends.
async fn run_server<S>(
    config: MockConfig,
    mut stores: SealedStores<S, VerkleTreeState>,
    integration: Arc<MockIntegration>,
    bank_data_store: Arc<MockBankDataStore>,
    metrics: Arc<Metrics>,
    quarantine: Quarantine,
    cursor_keys: CursorKeys,
) where
    S: KvStore + Clone + 'static,
{
    // RFC-0012: the instance heartbeat quarantines a clone or a restored
    // instance; the transaction service refuses syncs while it is set.
    if let Some((heartbeat, every)) = stores.heartbeat.take() {
        tokio::spawn(heartbeat.run(every));
    }

    // RFC-0018: the certificate chains the reference sources present, kept
    // under their leaf hash for the boot to fill and the management server
    // to serve.
    let reference_certs: Arc<dyn ChainStore> =
        Arc::new(KvChainStore::new(stores.reference_certs.clone()));

    // ── Management HTTP server (metrics, health, reference certificates) ──
    let management_handle = start_management_server_with_routes(
        &config.management,
        Arc::clone(&metrics),
        {
            let quarantine = quarantine.clone();
            move || quarantine.is_quarantined()
        },
        reference_certs_router(Arc::clone(&reference_certs)),
    );

    let consent_service = Arc::new(
        ConsentServiceOrchestrator::new(
            Arc::clone(&integration),
            Arc::clone(&stores.consent_store),
            config.consent.common.max_confirmation_age_secs,
            Arc::clone(&metrics),
        )
        // RFC-0014: deleting a consent erases its snapshots, tree states and
        // sync heads too.
        .with_eraser(Arc::clone(&stores.eraser)),
    );
    // RFC-0014: consents that can no longer produce data are deleted after
    // their retention, through the same path.
    if config.consent.common.retention.enabled {
        let retention = config.consent.common.retention.policy();
        // AR-2: a horizon that would delete on the first sweep stops the
        // process here rather than disabling retention at runtime.
        retention
            .validate()
            .expect("Invalid `consent.retention` config (RFC-0014)");
        tokio::spawn(Arc::clone(&consent_service).run_retention_janitor(retention));
    }

    // Composable pipeline: raw → changes → proved changes → prover
    let tracked_integration = Arc::new(TransactionSyncAdapter::new(
        Arc::clone(&integration),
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

    // Fingerprinting between the commitment stage and the prover, the KZG
    // SRS, the runtime manifest and the enclave over them: the boot every
    // provider binary shares (RFC-0008/0009/0010/0014/0015).
    let prover = boot_prover(
        ProviderManifest {
            provider: "mock".to_string(),
            devmode: cfg!(feature = "devmode"),
            // The mock fabricates the bank it serves: there is no upstream
            // host to name and no API credential to identify. Both fields
            // say so in as many words, so a verifier reads a deliberate
            // statement rather than a value that was never filled in (the
            // source policy rejects the mock provider by name anyway).
            effective_base_url: format!("mock://{}", config.bank_name),
            provider_environment: "mock".to_string(),
            jurisdiction: "mock".to_string(),
            bank_identifier_scheme: BankIdentifierScheme::Dbc.to_string(),
            credential_id: "mock:no-credential".to_string(),
            upstream_pins: Vec::new(),
        },
        &config.tee,
        &config.fingerprint,
        SettlementInputs {
            exchange_rate: &config.exchange_rate,
            reference_certs,
        },
        &config.commitment.srs,
        &stores.envelope,
        &cursor_keys,
        commitment,
        Arc::clone(&metrics),
    )
    .await;
    let orchestrator = Arc::new(TransactionSyncOrchestrator::new(
        Arc::clone(&consent_service),
        prover,
        Arc::clone(&metrics),
    ));

    let account_service = Arc::new(AccountServiceOrchestrator::new(
        Arc::clone(&consent_service),
        Arc::clone(&integration),
    ));

    // GRPC API
    // RFC-0021: the date-range read beside the sync, straight off the
    // integration; it shares the consent service and nothing else.
    let raw_orchestrator = Arc::new(bdp_core::RawTransactionOrchestrator::new(
        Arc::clone(&consent_service),
        Arc::clone(&integration),
        Arc::clone(&metrics),
    ));
    let transaction_grpc = TransactionGrpcApi::new(orchestrator, raw_orchestrator)
        .with_quarantine(quarantine.clone())
        .with_end_timestamp_tolerance_secs(config.tee.sync_day.end_timestamp_tolerance_secs);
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

    // Every inbound RPC must carry a service token verified against the
    // authorization server's JWKS (see the `auth` config block).
    let verifier = JwtVerifier::new(&config.auth);

    let grpc_handle = tokio::spawn(async move {
        config
            .grpc
            .apply(volo_grpc::server::Server::new())
            .layer(AuthLayer::new(verifier))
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
        store: Arc::clone(&stores.consent_store),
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

/// What `main` does once the stores are open. The two backends hand back
/// different namespace handles, so this step is generic over them.
struct RunMock {
    config: MockConfig,
    integration: Arc<MockIntegration>,
    bank_data_store: Arc<MockBankDataStore>,
    metrics: Arc<Metrics>,
    quarantine: Quarantine,
    cursor_keys: CursorKeys,
}

impl RunWithStores for RunMock {
    type State = VerkleTreeState;

    async fn run<S: KvStore + Clone + 'static>(self, stores: SealedStores<S, Self::State>) {
        run_server(
            self.config,
            stores,
            self.integration,
            self.bank_data_store,
            self.metrics,
            self.quarantine,
            self.cursor_keys,
        )
        .await;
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
    let config = root.mock;

    // Fail fast on missing auth settings. The mock is a test provider, so a
    // plain-http JWKS URL is acceptable.
    config
        .auth
        .validate(true)
        .expect("invalid auth configuration");

    info!(
        bank_name = %config.bank_name,
        bank_data_connection = %bdp_store::redact_connection_string(&config.bank_data_connection_string),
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
    // RFC-0019: the sync cursors' MAC key, installed by the boot once the
    // enclave exists.
    let cursor_keys = CursorKeys::empty();
    let integration = Arc::new(MockIntegration::new(
        Arc::clone(&bank_data_store),
        config.generation.currency.clone(),
        config.effective_consent_url(),
        config.consent.clone(),
        config.bank_name.clone(),
        Arc::clone(&metrics),
        url_signing_key,
        cursor_keys.clone(),
    ));

    info!(
        commitment_retention_days = config.commitment.retention_days,
        tee_allow_insecure_sealing_key = config.tee.allow_insecure_sealing_key,
        "Commitment and TEE configured",
    );

    let retention = Duration::from_secs(u64::from(config.commitment.retention_days) * 86400);

    // RFC-0012: the instance heartbeat quarantines a clone or a restored
    // instance; the transaction service refuses syncs while it is set.
    let quarantine = Quarantine::new();

    open_stores_and_run(
        config.store.clone(),
        &store_namespaces(retention),
        &[],
        config.tee.store_envelope.clone(),
        &quarantine,
        config.tee.heartbeat_secs,
        RunMock {
            quarantine: quarantine.clone(),
            config,
            integration,
            bank_data_store,
            metrics,
            cursor_keys,
        },
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::store_namespaces;
    use std::time::Duration;

    /// The shared store wiring opens every namespace in `bdp_store::NAMESPACES`
    /// for every provider, and on the SQL backend only a declared namespace
    /// has a table — an omission here surfaces as a failed request, not a
    /// failed start.
    #[test]
    fn declares_every_namespace_the_store_wiring_opens() {
        let declared = store_namespaces(Duration::from_secs(60));
        for required in bdp_store::NAMESPACES {
            assert!(
                declared.iter().any(|c| c.name == required),
                "namespace {required:?} is opened by the store wiring but not declared here"
            );
        }
    }
}
