//! Plaid bank-data-provider gRPC + HTTP server binary.
//!
//! Wires the Plaid Path B pipeline: PlaidDateRangeFilter wraps PlaidClient
//! with date-range enforcement, then feeds into TransactionSyncCommitment
//! (no TransactionSyncAdapter, no SnapshotStore).

use std::sync::Arc;
use std::time::Duration;

use bdp_core::account::AccountServiceOrchestrator;
use bdp_core::consent::ConsentServiceOrchestrator;
use bdp_core::ConsentStore;
use bdp_grpc::net::pso::sra::provider::account::v1::AccountServiceServer;
use bdp_grpc::net::pso::sra::provider::consent::v1::ConsentServiceServer;
use bdp_grpc::net::pso::sra::provider::institution::v1::InstitutionServiceServer;
use bdp_grpc::net::pso::sra::provider::transaction::v1::TransactionServiceServer;
use bdp_grpc::{
    AccountServiceGrpcApi, ConsentServiceGrpcApi, InstitutionServiceGrpcApi, TransactionGrpcApi,
};
use bdp_kv_store::NamespaceConfig;
use bdp_kv_store_inmemory::InMemoryBackend;
use bdp_kv_store_sql::SqlKvStore;
use bdp_metrics::{start_management_server, Metrics, ProviderInfo};
use bdp_plaid::config::{ConfigRoot, PlaidConfig, StoreConfig};
use bdp_plaid::{
    callback_router, webhook_router_raw, InstitutionMapping, JwkKeyCache, PlaidCallbackHandler,
    PlaidClient, PlaidDateRangeFilter, PlaidIntegration, PlaidProviderData, PlaidWebhookHandler,
};
use bdp_store::{CommitmentStoreKv, ConsentStoreKv};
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

/// Plaid bank-data-provider gRPC server.
#[derive(Parser)]
#[command(about = "Plaid bank-data-provider gRPC server")]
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

/// Namespace configuration for Path B providers.
///
/// Path B providers do NOT use the `snapshots` namespace (no snapshot
/// diffing). Only consent records, pending index, and sync state.
fn store_namespaces(retention: Duration) -> Vec<NamespaceConfig> {
    vec![
        NamespaceConfig::new("consent_records"),
        NamespaceConfig::new("pending_index"),
        NamespaceConfig::new("provider_ref_index"),
        NamespaceConfig::new("sync_state").with_ttl(retention),
    ]
}

/// Start the gRPC and HTTP callback servers with the given store backends.
///
/// Generic over the consent store (`CS`) and sync state store (`SSS`),
/// allowing both in-memory and RocksDB backends.
///
/// Note: Path B providers do NOT need a snapshot store parameter.
async fn run_server<CS, SSS>(
    config: PlaidConfig,
    consent_store: Arc<CS>,
    sync_state_store: Arc<SSS>,
    integration: Arc<PlaidIntegration>,
    institution_mapping: Arc<InstitutionMapping>,
    client: Arc<PlaidClient>,
    metrics: Arc<Metrics>,
) where
    CS: ConsentStore<PlaidProviderData> + 'static,
    SSS: SyncCommitmentStore<VerkleTreeState> + 'static,
{
    // ── Management HTTP server (metrics + health + info) ─────────────────
    let provider_info = ProviderInfo {
        name: config.name.clone(),
        company_name: config.company_name.clone(),
        version: config.version.clone(),
        service_endpoint: config.service_endpoint.clone(),
        consent_price: config.consent_price,
    };
    let management_handle =
        start_management_server(&config.management, Arc::clone(&metrics), provider_info);

    let consent_service = Arc::new(ConsentServiceOrchestrator::new(
        Arc::clone(&integration),
        Arc::clone(&consent_store),
        config.consent.max_confirmation_age_secs,
        Arc::clone(&metrics),
    ));

    // Path B pipeline: PlaidDateRangeFilter → commitment → prover → orchestrator
    // PlaidDateRangeFilter wraps PlaidIntegration with date-range enforcement
    // and re-call cursor positioning. No TransactionSyncAdapter, no SnapshotStore.
    let date_filter = Arc::new(PlaidDateRangeFilter::new(Arc::clone(&client)));
    let commitment = Arc::new(
        TransactionSyncCommitment::<_, _, VerkleSyncCommitment>::new(
            date_filter,
            sync_state_store,
            Arc::clone(&metrics),
        ),
    );
    let sealing_key = config.tee.parse_sealing_key();
    let enclave = Arc::new(LocalEnclave::new(sealing_key).expect("Failed to create local enclave"));
    let prover = Arc::new(TransactionSyncProver::new(
        Arc::clone(&commitment),
        enclave,
        Arc::clone(&metrics),
    ));
    let orchestrator = Arc::new(bdp_core::TransactionSyncOrchestrator::new(
        Arc::clone(&consent_service),
        prover,
        metrics,
    ));

    let account_service = Arc::new(AccountServiceOrchestrator::new(
        Arc::clone(&consent_service),
        Arc::clone(&integration),
    ));

    // gRPC API
    let transaction_grpc = TransactionGrpcApi::new(orchestrator);
    let account_grpc = AccountServiceGrpcApi::new(account_service);
    let consent_grpc = ConsentServiceGrpcApi::new(consent_service, config.institution_resolver());

    // ── gRPC server ──────────────────────────────────────────────────────
    let grpc_addr = config.grpc.socket_addr();
    info!(%grpc_addr, "Plaid gRPC server starting");

    let transaction_grpc =
        volo_grpc::server::ServiceBuilder::new(TransactionServiceServer::new(transaction_grpc))
            .build();
    let account_grpc =
        volo_grpc::server::ServiceBuilder::new(AccountServiceServer::new(account_grpc)).build();
    let consent_grpc =
        volo_grpc::server::ServiceBuilder::new(ConsentServiceServer::new(consent_grpc)).build();
    let institution_grpc = volo_grpc::server::ServiceBuilder::new(InstitutionServiceServer::new(
        InstitutionServiceGrpcApi::new(config.supported_institutions()),
    ))
    .build();

    let grpc_handle = tokio::spawn(async move {
        config
            .grpc
            .apply(volo_grpc::server::Server::new())
            .add_service(transaction_grpc)
            .add_service(account_grpc)
            .add_service(consent_grpc)
            .add_service(institution_grpc)
            .run(volo::net::Address::from(grpc_addr))
            .await
            .expect("gRPC server exited with error");
    });

    // ── HTTP callback + webhook server ─────────────────────────────────
    let callback_addr: std::net::SocketAddr = config
        .callback_listen_address
        .parse()
        .expect("invalid callback_listen_address");

    info!(%callback_addr, "Plaid HTTP server starting (callback + webhook)");

    let callback_handler = Arc::new(PlaidCallbackHandler::new(
        Arc::clone(&client),
        Arc::clone(&consent_store),
        institution_mapping,
        config.consent.default_consent_expiration_days,
    ));
    let callback_app = callback_router(callback_handler);

    // Combine callback and webhook routes on the same HTTP server.
    // The callback handler serves GET /callback and the webhook handler
    // serves POST /webhook. Webhook endpoint is only enabled when
    // webhook_url is configured.
    let http_app = if config.webhook_url.is_some() {
        info!("Webhook endpoint enabled at POST /webhook");
        let key_cache = Arc::new(JwkKeyCache::new(client));
        let webhook_handler = Arc::new(PlaidWebhookHandler::new(key_cache, consent_store));
        callback_app.merge(webhook_router_raw(webhook_handler))
    } else {
        info!("Webhook endpoint disabled (no webhook_url configured)");
        callback_app
    };

    let http_handle = tokio::spawn(async move {
        HttpServer::new(http_app)
            .run(volo::net::Address::from(callback_addr))
            .await
            .expect("HTTP server exited with error");
    });

    // Wait for any server to finish (or fail)
    tokio::select! {
        _ = grpc_handle => {},
        _ = http_handle => {},
        _ = async { if let Some(h) = management_handle { h.await.ok(); } else { std::future::pending::<()>().await; } } => {},
    }
}

// Startup-boundary: panics are acceptable in main() for invalid
// configuration — the server must fail fast with a clear error message.
#[allow(clippy::panic)]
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
    let mut config = root.plaid;
    config.validate();
    // Gated start: a configured institutions CSV must load or the server
    // refuses to come up.
    config
        .load_institutions_csv()
        .expect("gated start: failed to load institutions CSV");
    let config = config;

    let base_url = config.effective_base_url();
    let client = Arc::new(PlaidClient::new(
        base_url,
        &config.client_id,
        &config.secret,
    ));
    let institution_mapping = Arc::new(InstitutionMapping::new(config.institution_mapping.clone()));

    if let Some(ref path) = config.institutions_csv_path {
        info!(
            path = %path,
            count = config.institution_mapping.len(),
            "Institution mapping loaded from CSV"
        );
    } else if config.institution_mapping.is_empty() {
        info!("Institution mapping: none configured");
    } else {
        info!(
            count = config.institution_mapping.len(),
            "Institution mapping configured"
        );
        for (bic, entry) in &config.institution_mapping {
            info!(
                bic = %bic,
                institution_id = %entry.institution_id,
                name = ?entry.name,
                "  mapped BIC",
            );
        }
    }

    info!(
        base_url = %base_url,
        "Plaid client configured",
    );

    let metrics = Arc::new(Metrics::new());

    // Provider (pure API client — no storage access)
    let integration = Arc::new(PlaidIntegration::new(
        Arc::clone(&client),
        config.clone(),
        Arc::clone(&institution_mapping),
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
            let commitment_store = Arc::new(CommitmentStoreKv::<_, VerkleTreeState>::new(
                backend.namespace("sync_state"),
            ));
            run_server(
                config,
                consent_store,
                commitment_store,
                integration,
                institution_mapping,
                client,
                metrics,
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
            let consent_store = Arc::new(ConsentStoreKv::new(
                backend
                    .namespace("consent_records")
                    .expect("invalid namespace"),
                backend
                    .namespace("pending_index")
                    .expect("invalid namespace"),
                backend
                    .namespace("provider_ref_index")
                    .expect("invalid namespace"),
            ));
            let commitment_store = Arc::new(CommitmentStoreKv::<_, VerkleTreeState>::new(
                backend.namespace("sync_state").expect("invalid namespace"),
            ));
            run_server(
                config,
                consent_store,
                commitment_store,
                integration,
                institution_mapping,
                client,
                metrics,
            )
            .await;
        }
    }
}
