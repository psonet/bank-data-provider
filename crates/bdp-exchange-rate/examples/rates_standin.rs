//! A one-process stand-in for the exchange-rate service, for end-to-end runs
//! where the real service is not the thing under test.
//!
//! Serves `CurrencyExchangeRateService` — both `GetExchangeRate` and
//! `BatchGetExchangeRates` — quoting every pair at one fixed rate with a
//! day-long `time_window`, so a page of records over a few days exercises the
//! client's batching and its session cache. With `RATES_STANDIN_BATCH=false`
//! the batch method answers `UNIMPLEMENTED`, which is how a run exercises the
//! client's fallback to single calls.
//!
//! ```text
//! RATES_STANDIN_LISTEN=127.0.0.1:9091 RATES_STANDIN_RATE=1.1 \
//!   cargo run -p bdp-exchange-rate --features test-util --example rates_standin
//! ```
//!
//! What it is not: a source of market rates. The rate is whatever
//! `RATES_STANDIN_RATE` says (default `1.1`), for every pair.

use bdp_exchange_rate::fake::FakeRateService;
use tracing::info;

/// Parse a decimal such as `1.1` into `(units, atto)`.
fn parse_rate(text: &str) -> Option<(u64, u64)> {
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    let units: u64 = whole.parse().ok()?;
    if fraction.len() > 18 || !fraction.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let atto = if fraction.is_empty() {
        0
    } else {
        format!("{fraction:0<18}").parse().ok()?
    };
    Some((units, atto))
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let listen =
        std::env::var("RATES_STANDIN_LISTEN").unwrap_or_else(|_| "127.0.0.1:9091".to_string());
    let batch = std::env::var("RATES_STANDIN_BATCH")
        .map(|v| !matches!(v.trim(), "false" | "0" | "no" | "off"))
        .unwrap_or(true);
    let rate_text = std::env::var("RATES_STANDIN_RATE").unwrap_or_else(|_| "1.1".to_string());
    let (units, atto) =
        parse_rate(&rate_text).expect("RATES_STANDIN_RATE is a decimal with at most 18 places");

    let service = FakeRateService::new()
        .quoting_everything_at(units, atto)
        .with_batch(batch);

    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .expect("bind RATES_STANDIN_LISTEN");
    info!(
        listen,
        batch,
        rate = %rate_text,
        "rates-standin ready — serving CurrencyExchangeRateService (day-long windows, one rate for every pair)"
    );
    volo_grpc::server::Server::new()
        .add_service(volo_grpc::server::ServiceBuilder::new(service.server()).build())
        .run(volo::net::incoming::DefaultIncoming::from(listener))
        .await
        .expect("serve");
}
