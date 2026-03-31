//! Background jobs for ongoing transaction generation and settlement.
//!
//! Two long-running async loops:
//! - [`run_transaction_generation_job`] — generates new transactions every interval
//! - [`run_settlement_job`] — settles pending transactions every interval
//!
//! Both discover active consents via `data_store.list_consent_tokens()`
//! so they have no dependency on the ConsentStore trait.

use std::sync::Arc;
use std::time::Duration;

use tracing::{error, info};

use crate::config::DataGenerationConfig;
use crate::data_lifecycle;
use crate::data_store::MockBankDataStore;

/// Run the transaction generation background job.
///
/// Every `interval`, generates new transactions for the next hour
/// for all known consent/account pairs.
pub async fn run_transaction_generation_job(
    data_store: Arc<MockBankDataStore>,
    config: DataGenerationConfig,
    interval: Duration,
) {
    info!(
        interval_secs = interval.as_secs(),
        "Transaction generation background job started",
    );

    loop {
        tokio::time::sleep(interval).await;

        if let Err(e) = data_lifecycle::generate_hourly_for_all(&data_store, &config).await {
            error!(error = %e, "Transaction generation job failed");
        }
    }
}

/// Run the settlement background job.
///
/// Every `interval`, settles pending transactions that have passed
/// their settlement window, marking them as posted or cancelled.
pub async fn run_settlement_job(
    data_store: Arc<MockBankDataStore>,
    config: DataGenerationConfig,
    interval: Duration,
) {
    info!(
        interval_secs = interval.as_secs(),
        "Settlement background job started",
    );

    loop {
        tokio::time::sleep(interval).await;

        if let Err(e) = data_lifecycle::settle_pending_for_all(&data_store, &config).await {
            error!(error = %e, "Settlement job failed");
        }
    }
}
