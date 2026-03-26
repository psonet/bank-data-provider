use std::sync::Arc;
use std::time::Duration;

use bdp_core::account::AccountServiceOrchestrator;
use bdp_core::consent::ConsentServiceOrchestrator;
use bdp_core::ConsentStore;
use bdp_fake::config::{ConfigRoot, FakeConfig, StoreConfig};
use bdp_fake::consent_page::{consent_page_router, ConsentPageState};
use bdp_fake::data_store::FakeBankDataStore;
use bdp_fake::{FakeIntegration, FakeProviderData};
use bdp_grpc::net::pso::sra::provider::account::v1::AccountServiceServer;
use bdp_grpc::net::pso::sra::provider::consent::v1::ConsentServiceServer;
use bdp_grpc::net::pso::sra::provider::transaction::v1::TransactionServiceServer;
use bdp_grpc::{AccountServiceGrpcApi, ConsentServiceGrpcApi, TransactionGrpcApi};
use bdp_kv_store::NamespaceConfig;
use bdp_kv_store_inmemory::InMemoryBackend;
use bdp_kv_store_rocksdb::RocksDbBackend;
use bdp_metrics::{start_management_server, Metrics};
use bdp_store::{CommitmentStoreKv, ConsentStoreKv, SnapshotStoreKv};
use bdp_sync_adapter::{SnapshotStore, TransactionSyncAdapter, TransactionSyncOrchestrator};
use bdp_sync_commitment::SyncCommitmentStore;
use bdp_sync_commitment_verkle::commitment::TransactionSyncCommitment;
use bdp_sync_commitment_verkle::{VerkleSyncCommitment, VerkleTreeState};
use bdp_sync_prover::TransactionSyncProver;
use bdp_sync_prover_local::LocalEnclave;
use clap::Parser;
use hocon::HoconLoader;
use tracing::info;
use tracing_subscriber::EnvFilter;
use volo_http::server::Server as HttpServer;

/// Default configuration embedded into the binary at compile time.
const DEFAULT_CONFIG: &str = include_str!("../../resources/default.conf");

/// Fake bank-data-provider gRPC server.
#[derive(Parser)]
#[command(about = "Fake bank-data-provider gRPC server for development and testing")]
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
    ]
}

/// Start the gRPC and HTTP consent page servers with the given store backends.
///
/// Generic over the consent store (`CS`), snapshot store (`SS`), and
/// sync state store (`SSS`), allowing both in-memory and RocksDB backends.
async fn run_server<CS, SS, SSS>(
    config: FakeConfig,
    consent_store: Arc<CS>,
    snapshot_store: Arc<SS>,
    sync_state_store: Arc<SSS>,
    integration: Arc<FakeIntegration>,
    metrics: Arc<Metrics>,
) where
    CS: ConsentStore<FakeProviderData> + 'static,
    SS: SnapshotStore + 'static,
    SSS: SyncCommitmentStore<VerkleTreeState> + 'static,
{
    // ── Management HTTP server (metrics + health) ────────────────────────
    let management_handle = start_management_server(&config.management, Arc::clone(&metrics));

    let consent_service = Arc::new(ConsentServiceOrchestrator::new(
        integration.clone(),
        consent_store.clone(),
        config.consent.max_confirmation_age_secs,
        Arc::clone(&metrics),
    ));

    // Composable pipeline: raw → changes → proved changes → prover
    let tracked_integration = Arc::new(TransactionSyncAdapter::new(
        integration.clone(),
        snapshot_store,
        Arc::clone(&metrics),
    ));
    let commitment = Arc::new(
        TransactionSyncCommitment::<_, _, VerkleSyncCommitment>::new(
            tracked_integration,
            sync_state_store,
            Arc::clone(&metrics),
        ),
    );
    let sealing_key = config.tee.parse_sealing_key();
    let enclave = Arc::new(LocalEnclave::new(sealing_key).expect("Failed to create local enclave"));
    let prover = Arc::new(TransactionSyncProver::new(
        commitment.clone(),
        enclave,
        Arc::clone(&metrics),
    ));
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
    let transaction_grpc = TransactionGrpcApi::new(orchestrator);
    let account_grpc = AccountServiceGrpcApi::new(account_service);
    let consent_grpc = ConsentServiceGrpcApi::new(consent_service);

    // ── gRPC server ──────────────────────────────────────────────────────
    let grpc_addr = config.grpc.socket_addr();
    info!(%grpc_addr, "Fake bank gRPC server starting");

    let transaction_grpc =
        volo_grpc::server::ServiceBuilder::new(TransactionServiceServer::new(transaction_grpc))
            .build();
    let account_grpc =
        volo_grpc::server::ServiceBuilder::new(AccountServiceServer::new(account_grpc)).build();
    let consent_grpc =
        volo_grpc::server::ServiceBuilder::new(ConsentServiceServer::new(consent_grpc)).build();

    let grpc_handle = tokio::spawn(async move {
        config
            .grpc
            .apply(volo_grpc::server::Server::new())
            .add_service(transaction_grpc)
            .add_service(account_grpc)
            .add_service(consent_grpc)
            .run(volo::net::Address::from(grpc_addr))
            .await
            .expect("gRPC server exited with error");
    });

    // ── HTTP consent page server ─────────────────────────────────────────
    let consent_addr: std::net::SocketAddr = config
        .consent_listen_address
        .parse()
        .expect("invalid consent_listen_address");

    info!(%consent_addr, bank_name = %config.bank_name, "Fake bank consent page HTTP server starting");

    let consent_state = Arc::new(ConsentPageState {
        store: consent_store,
        bank_name: config.bank_name.clone(),
        consent_listen_address: config.consent_listen_address.clone(),
    });
    let consent_app = consent_page_router(consent_state);

    let http_handle = tokio::spawn(async move {
        HttpServer::new(consent_app)
            .run(volo::net::Address::from(consent_addr))
            .await
            .expect("HTTP consent page server exited with error");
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

    if let Some(ref path) = cli.config {
        loader = loader
            .load_file(path)
            .unwrap_or_else(|e| panic!("failed to load config file {path}: {e}"));
    }

    let root: ConfigRoot = loader.resolve().expect("failed to resolve config");
    let config = root.fake;

    info!(
        bank_name = %config.bank_name,
        bank_data_path = %config.bank_data_path,
        min_accounts = config.generation.min_accounts,
        max_accounts = config.generation.max_accounts,
        min_transactions = config.generation.min_transactions,
        max_transactions = config.generation.max_transactions,
        "Fake bank data provider configured",
    );

    // Open separate RocksDB for generated bank data
    let bank_data_store = Arc::new(
        FakeBankDataStore::open(&config.bank_data_path).expect("failed to open bank data RocksDB"),
    );

    let metrics = Arc::new(Metrics::new());

    // Build integration
    let integration = Arc::new(FakeIntegration::new(
        bank_data_store,
        config.generation.clone(),
        config.consent_listen_address.clone(),
        config.bank_name.clone(),
        config.supported_banks.clone(),
        Arc::clone(&metrics),
    ));

    info!(
        commitment_retention_days = config.commitment.retention_days,
        tee_sealing_key_prefix = %&config.tee.sealing_key[..8],
        "Commitment and TEE configured",
    );

    let retention = Duration::from_secs(u64::from(config.commitment.retention_days) * 86400);

    match config.store {
        StoreConfig::InMemory => {
            info!("Using in-memory stores (data will not persist across restarts)");
            let backend = InMemoryBackend::open(&store_namespaces(retention));
            let consent_store = Arc::new(ConsentStoreKv::new(
                backend.namespace("consent_records"),
                backend.namespace("pending_index"),
                backend.namespace("provider_ref_index"),
            ));
            let snapshot_store = Arc::new(SnapshotStoreKv::new(backend.namespace("snapshots")));
            let commitment_store = Arc::new(CommitmentStoreKv::<_, VerkleTreeState>::new(
                backend.namespace("sync_state"),
            ));
            run_server(
                config,
                consent_store,
                snapshot_store,
                commitment_store,
                integration,
                metrics,
            )
            .await;
        }
        StoreConfig::RocksDb { ref path } => {
            info!(path = %path, "Using RocksDB persistent stores");
            let backend = RocksDbBackend::open(path, &store_namespaces(retention))
                .expect("failed to open RocksDB store");
            let consent_store = Arc::new(ConsentStoreKv::new(
                backend.namespace("consent_records"),
                backend.namespace("pending_index"),
                backend.namespace("provider_ref_index"),
            ));
            let snapshot_store = Arc::new(SnapshotStoreKv::new(backend.namespace("snapshots")));
            let commitment_store = Arc::new(CommitmentStoreKv::<_, VerkleTreeState>::new(
                backend.namespace("sync_state"),
            ));
            run_server(
                config,
                consent_store,
                snapshot_store,
                commitment_store,
                integration,
                metrics,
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
                "SQL backend support is planned for a future release"
            );
            eprintln!("error: SQL storage backend is not yet integrated with the fake server");
            eprintln!("       Please use 'inmemory' or 'rocksdb' for store.type in your config");
            std::process::exit(1);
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
