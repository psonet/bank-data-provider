// Server entry point. `panic` at a startup boundary is the policy's own
// exception: a process that cannot read its own config or CA bundle should
// refuse to start rather than serve with a half-built configuration.
#![allow(clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use bdp_core::account::AccountServiceOrchestrator;
use bdp_core::consent::ConsentServiceOrchestrator;
use bdp_core::integration::instance::Quarantine;
use bdp_grpc::auth::{AuthLayer, JwtVerifier};
use bdp_grpc::grpc::health::v1::HealthServer;
use bdp_grpc::net::pso::sra::provider::account::v1::AccountServiceServer;
use bdp_grpc::net::pso::sra::provider::consent::v1::ConsentServiceServer;
use bdp_grpc::net::pso::sra::provider::transaction::v1::TransactionServiceServer;
use bdp_grpc::{AccountServiceGrpcApi, ConsentServiceGrpcApi, HealthRegistry, TransactionGrpcApi};
use bdp_kv_store::{KvStore, NamespaceConfig};
use bdp_metrics::{start_management_server_with_routes, verbosity_to_filter, Metrics};
use bdp_reference_rate::{reference_certs_router, ChainStore, KvChainStore};
use bdp_store::{open_stores_and_run, RunWithStores, SealedStores};
use bdp_sync_adapter::cursor::CursorKeys;
use bdp_sync_adapter::{TransactionSyncAdapter, TransactionSyncOrchestrator};
use bdp_sync_commitment_verkle::commitment::TransactionSyncCommitment;
use bdp_sync_commitment_verkle::{VerkleSyncCommitment, VerkleTreeState};
use bdp_sync_prover::RuntimeManifest;
use bdp_tee_boot::{boot_prover, upstream_pins, ProviderManifest, SettlementInputs};
use bdp_yapily::config::{ConfigRoot, StoreConfig, YapilyConfig};
use bdp_yapily::{
    callback_router, YapilyCallbackHandler, YapilyClient, YapilyIntegration, YapilyProviderData,
};
use clap::Parser;
use hocon::HoconLoader;
use tracing::info;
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
        NamespaceConfig::new("reference_certs"), // RFC-0018: observed bank certificate chains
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
            provider: "yapily".to_string(),
            devmode: cfg!(feature = "devmode"),
            effective_base_url: yapily_base_url(&config).to_string(),
            // Yapily has no non-secret prod/sandbox selector; the checksum
            // fix is the only plaintext sandbox tell (design §4.5 caveat).
            provider_environment: format!(
                "fix_sandbox_iban_checksums={}",
                config.fix_sandbox_iban_checksums
            ),
            jurisdiction: config.jurisdiction.clone(),
            bank_identifier_scheme: config.bank_identifier_scheme.to_string(),
            // The api_key selects the aggregator account; bind a one-way
            // commitment to it, never the key.
            credential_id: RuntimeManifest::credential_commitment(&config.api_key),
            upstream_pins: upstream_pins(
                "yapily",
                &config.jurisdiction,
                upstream_ca_pem.as_deref(),
            )
            .unwrap_or_else(|e| panic!("yapily.upstream_ca_file: {e}")),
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
    // RFC-0021: the date-range read beside the sync, straight off the
    // integration; it shares the consent service and nothing else.
    let raw_orchestrator = Arc::new(bdp_core::RawTransactionOrchestrator::new(
        Arc::clone(&consent_service),
        Arc::clone(&integration),
        metrics,
    ));

    let account_service = Arc::new(AccountServiceOrchestrator::new(
        Arc::clone(&consent_service),
        Arc::clone(&integration),
    ));

    // GRPC API
    let transaction_grpc = TransactionGrpcApi::new(orchestrator, raw_orchestrator)
        .with_quarantine(quarantine.clone())
        .with_end_timestamp_tolerance_secs(config.tee.sync_day.end_timestamp_tolerance_secs);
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

/// What `main` does once the stores are open. The two backends hand back
/// different namespace handles, so this step is generic over them.
struct RunYapily {
    config: YapilyConfig,
    integration: Arc<YapilyIntegration>,
    api_client: Arc<YapilyClient>,
    metrics: Arc<Metrics>,
    upstream_ca_pem: Option<Vec<u8>>,
    quarantine: Quarantine,
    cursor_keys: CursorKeys,
}

impl RunWithStores for RunYapily {
    type State = VerkleTreeState;

    async fn run<S: KvStore + Clone + 'static>(self, stores: SealedStores<S, Self::State>) {
        run_server(
            self.config,
            stores,
            self.integration,
            self.api_client,
            self.metrics,
            self.upstream_ca_pem,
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
    let config = root.yapily;
    config.validate().expect("invalid Yapily configuration");

    // Fail fast on missing/invalid auth settings (devmode builds may use a
    // plain-http JWKS URL).
    config
        .auth
        .validate(cfg!(feature = "devmode"))
        .expect("invalid auth configuration");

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
    // RFC-0019: the sync cursors' MAC key, installed by the boot once the
    // enclave exists.
    let cursor_keys = CursorKeys::empty();
    let integration = Arc::new(YapilyIntegration::new(
        Arc::clone(&api_client),
        config.callback_url.clone(),
        config.mutability.clone(),
        config.accounts.unsupported_types.iter().cloned().collect(),
        Arc::clone(&metrics),
        config.bank_identifier_scheme,
        config.fix_sandbox_iban_checksums,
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
        RunYapily {
            quarantine: quarantine.clone(),
            config,
            integration,
            api_client,
            metrics,
            upstream_ca_pem,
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
