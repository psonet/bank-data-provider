//! Orchestration between the generator (pure data creation) and the data store
//! (persistence). This module bridges the two without either knowing about the other.
//!
//! Three entry points:
//! - [`generate_initial_data`] — called on consent authorization
//! - [`generate_hourly_for_all`] — called by the generation background job
//! - [`settle_pending_for_all`] — called by the settlement background job

use std::sync::Arc;

use chrono::{Duration, Utc};
use rand::Rng;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::config::DataGenerationConfig;
use crate::data_store::MockBankDataStore;
use crate::generator;

/// Generate and store initial data for a newly authorized consent.
///
/// Creates accounts and transactions spanning from
/// `-initial_history_days` to `+initial_future_days` relative to now.
pub async fn generate_initial_data(
    data_store: &MockBankDataStore,
    consent_id: Uuid,
    config: &DataGenerationConfig,
) -> anyhow::Result<()> {
    let now = Utc::now();
    let start = now - Duration::days(i64::from(config.initial_history_days));
    let end = now + Duration::days(i64::from(config.initial_future_days));

    let accounts = generator::generate_accounts(consent_id, config);
    data_store.store_accounts(consent_id, &accounts).await?;

    // Set initial generation state: the hour up to which we've generated
    let current_epoch_hour = end.timestamp() / 3600;

    for account in &accounts {
        let transactions =
            generator::generate_transactions(consent_id, account.id, config, start, end, now);
        data_store
            .store_transactions(consent_id, account.id, &transactions)
            .await?;

        // Mark that we've generated up to `end`
        data_store
            .set_last_generated_hour(consent_id, account.id, current_epoch_hour)
            .await?;

        info!(
            %consent_id,
            account_id = %account.id,
            transaction_count = transactions.len(),
            "Generated initial transactions for account",
        );
    }

    info!(
        %consent_id,
        account_count = accounts.len(),
        "Initial mock bank data generation complete",
    );

    Ok(())
}

/// Generate hourly transactions for all active consents.
///
/// For each consent+account, checks the saved generation state,
/// generates transactions for the next hour, and advances the state.
/// This prevents gaps and overlaps between generation runs.
pub async fn generate_hourly_for_all(
    data_store: &Arc<MockBankDataStore>,
    config: &DataGenerationConfig,
) -> anyhow::Result<()> {
    let current_epoch_hour = Utc::now().timestamp() / 3600;
    let consent_ids = data_store.list_active_consent_ids().await?;

    debug!(
        consent_count = consent_ids.len(),
        "Starting hourly transaction generation (active consents only)",
    );

    for consent_id in &consent_ids {
        let account_ids = data_store.list_account_ids(*consent_id).await?;
        for account_id in &account_ids {
            let last_hour = data_store
                .get_last_generated_hour(*consent_id, *account_id)
                .await?;

            // Generate for each hour from last_hour+1 up to current_epoch_hour
            let next_hour = last_hour + 1;
            if next_hour > current_epoch_hour {
                continue; // already up to date
            }

            let txs = generator::generate_hourly_transactions(
                *consent_id,
                *account_id,
                config,
                next_hour,
            );
            if !txs.is_empty() {
                data_store
                    .store_transactions(*consent_id, *account_id, &txs)
                    .await?;
                debug!(
                    %consent_id,
                    %account_id,
                    epoch_hour = next_hour,
                    count = txs.len(),
                    "Generated hourly transactions",
                );
            }

            data_store
                .set_last_generated_hour(*consent_id, *account_id, next_hour)
                .await?;
        }
    }

    info!(
        consent_count = consent_ids.len(),
        "Hourly transaction generation complete",
    );

    Ok(())
}

/// Settle pending transactions for all active consents.
///
/// For each pending transaction whose initiation_date + settlement_days
/// has passed, marks it as posted or cancelled based on `cancel_probability`.
pub async fn settle_pending_for_all(
    data_store: &Arc<MockBankDataStore>,
    config: &DataGenerationConfig,
) -> anyhow::Result<()> {
    let now = Utc::now();
    let consent_ids = data_store.list_active_consent_ids().await?;

    debug!(
        consent_count = consent_ids.len(),
        "Starting pending transaction settlement (active consents only)",
    );

    let mut settled_count: u64 = 0;
    let mut cancelled_count: u64 = 0;

    for consent_id in &consent_ids {
        let account_ids = data_store.list_account_ids(*consent_id).await?;
        for account_id in &account_ids {
            let pending = data_store
                .find_pending_transactions(*consent_id, *account_id)
                .await?;

            for tx in &pending {
                let Some(init_date) = tx.initiation_date else {
                    continue;
                };

                // Per-transaction deterministic settlement decision
                let mut rng = generator::seeded_rng(&format!("settle:{}", tx.id));
                let settlement_days = i64::from(
                    rng.random_range(config.min_settlement_days..=config.max_settlement_days),
                );
                let expected_settlement = init_date + Duration::days(settlement_days);

                if expected_settlement <= now {
                    if rng.random::<f64>() < config.cancel_probability {
                        data_store
                            .update_transaction_status(tx.id, false, true, None)
                            .await?;
                        cancelled_count += 1;
                    } else {
                        data_store
                            .update_transaction_status(
                                tx.id,
                                false,
                                false,
                                Some(expected_settlement),
                            )
                            .await?;
                        settled_count += 1;
                    }
                }
            }
        }
    }

    if settled_count > 0 || cancelled_count > 0 {
        info!(
            settled_count,
            cancelled_count, "Pending transaction settlement complete"
        );
    } else {
        debug!("No pending transactions ready for settlement");
    }

    Ok(())
}
