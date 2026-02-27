use clap::Parser;
use hocon::HoconLoader;
use tracing_subscriber::EnvFilter;

/// Default configuration embedded into the binary at compile time.
const DEFAULT_CONFIG: &str = include_str!("../default.conf");

#[derive(serde::Deserialize)]
struct ConfigRoot {
    plaid: PlaidConfig,
}

#[derive(serde::Deserialize)]
struct PlaidConfig {
    client_id: String,
    secret: String,
    #[serde(default = "default_listen_address")]
    listen_address: String,
}

fn default_listen_address() -> String {
    "[::1]:8080".to_string()
}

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

    let _root: ConfigRoot = loader.resolve().expect("failed to resolve config");
    /*let config = root.plaid;

    let plaid_client = PlaidClient::new(&config.client_id, &config.secret);
    let provider = Arc::new(PlaidIntegration::new(plaid_client));
    let fingerprinter = Arc::new(StubFingerprintService);
    let storage = Arc::new(StubProcessingStorage);

    let pagination = Arc::new(TransactionSyncService::new(provider));

    let service = TransactionGrpcApi::new(pagination);

    let addr: std::net::SocketAddr = config
        .listen_address
        .parse()
        .expect("invalid listen_address");

    eprintln!("Plaid bank data provider listening on {}", addr);

    let grpc_service =
        volo_grpc::server::ServiceBuilder::new(TransactionServiceServer::new(service)).build();

    volo_grpc::server::Server::new()
        .add_service(grpc_service)
        .run(volo::net::Address::from(addr))
        .await
        .expect("server exited with error");*/

    todo!()
}
