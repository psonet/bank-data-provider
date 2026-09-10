#![cfg(feature = "test-integration")]

//! PostgreSQL integration tests for the mock bank data store.
//!
//! Requires Docker. Run with:
//! ```sh
//! cargo test -p bdp-mock --features test-integration
//! ```

use std::sync::Arc;

use bdp_mock::data_store::{MockBankDataStore, SerializableAccount, SerializableTransaction};
use chrono::{Duration, Utc};
use testcontainers::clients::Cli;
use testcontainers_modules::postgres::Postgres;
use uuid::Uuid;

fn tx(initiated_days_ago: i64, is_pending: bool) -> SerializableTransaction {
    let initiated = Utc::now() - Duration::days(initiated_days_ago);
    SerializableTransaction {
        id: Uuid::now_v7(),
        bank_identifier: "dbc:GB:MOCK".into(),
        currency: "GBP".into(),
        amount_base: 1,
        amount_atto: 0,
        initiation_date: Some(initiated),
        settlement_date: (!is_pending).then(|| initiated + Duration::days(1)),
        name: "t".into(),
        is_pending,
        is_cancelled: false,
        is_spending: true,
    }
}

/// A continuation window must keep returning a pending record initiated
/// before the cursor (the adapter would otherwise report it removed), return
/// it once more when it settles (a modification), and drop it after that.
#[tokio::test]
async fn continuation_keeps_pending_records_until_settled() {
    let docker = Cli::default();
    let container = docker.run(Postgres::default());
    let url = format!(
        "postgres://postgres:postgres@127.0.0.1:{}/postgres",
        container.get_host_port_ipv4(5432)
    );
    let pool = Arc::new(
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .connect(&url)
            .await
            .expect("connect"),
    );
    let store = MockBankDataStore::open(pool).await.expect("schema");
    let (consent, account) = (Uuid::now_v7(), Uuid::now_v7());
    store
        .save_consent_state(consent, "token", None)
        .await
        .expect("consent");
    store
        .store_accounts(
            consent,
            &[SerializableAccount {
                id: account,
                name: None,
                official_name: None,
                mask: None,
                urn: None,
            }],
        )
        .await
        .expect("account");
    let posted = tx(10, false);
    let pending = tx(5, true);
    store
        .store_transactions(consent, account, &[posted.clone(), pending.clone()])
        .await
        .expect("store");

    let ids =
        |rows: Vec<SerializableTransaction>| rows.into_iter().map(|t| t.id).collect::<Vec<_>>();
    let now = Utc::now();
    let cursor = now - Duration::days(1);

    // Initial load: both.
    let initial = store
        .load_transactions_page(consent, account, None, now, 0, 100)
        .await
        .expect("load");
    assert_eq!(ids(initial), vec![posted.id, pending.id]);

    // Continuation from yesterday: the posted record is out of the window,
    // the pending one is still there.
    let cont = store
        .load_transactions_page(consent, account, Some(cursor), now, 0, 100)
        .await
        .expect("load");
    assert_eq!(ids(cont), vec![pending.id]);
    assert_eq!(
        store
            .count_transactions(consent, account, Some(cursor), now)
            .await
            .expect("count"),
        1
    );

    // Settled now: reported once more in a window that starts before the
    // settlement, gone from one that starts after it.
    store
        .update_transaction_status(pending.id, false, false, Some(now))
        .await
        .expect("settle");
    let settled = store
        .load_transactions_page(
            consent,
            account,
            Some(cursor),
            now + Duration::seconds(1),
            0,
            100,
        )
        .await
        .expect("load");
    assert_eq!(ids(settled), vec![pending.id]);
    let later = store
        .load_transactions_page(
            consent,
            account,
            Some(now + Duration::seconds(1)),
            now + Duration::seconds(2),
            0,
            100,
        )
        .await
        .expect("load");
    assert!(
        later.is_empty(),
        "a settled record leaves the window like any posted one"
    );
}
