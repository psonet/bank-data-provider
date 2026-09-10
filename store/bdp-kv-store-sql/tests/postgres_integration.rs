#![cfg(feature = "test-integration")]

//! PostgreSQL integration tests for the SQL KvStore backend.
//!
//! Requires Docker. Run with:
//! ```sh
//! cargo test -p bdp-kv-store-sql --features test-integration
//! ```

use std::sync::Arc;
use std::time::Duration;

use bdp_kv_store::{KvStore, NamespaceConfig};
use bdp_kv_store_sql::SqlKvStore;
use testcontainers::clients::Cli;
use testcontainers_modules::postgres::Postgres;

/// Run all 7 KvStore contract tests against a real PostgreSQL container.
#[tokio::test]
async fn test_pg_contract_tests() {
    let docker = Cli::default();
    let container = docker.run(Postgres::default());
    let port = container.get_host_port_ipv4(5432);
    let url = format!("postgres://postgres:postgres@127.0.0.1:{}/postgres", port);

    let pool = Arc::new(
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(5)
            .connect(&url)
            .await
            .expect("Failed to connect to PostgreSQL"),
    );

    // Each contract test gets its own namespace to avoid cross-test interference.
    let configs = vec![
        NamespaceConfig::new("t_roundtrip"),
        NamespaceConfig::new("t_missing"),
        NamespaceConfig::new("t_overwrite"),
        NamespaceConfig::new("t_delete"),
        NamespaceConfig::new("t_delete_noop"),
        NamespaceConfig::new("t_list"),
        NamespaceConfig::new("t_list_empty"),
        NamespaceConfig::new("t_cas_insert"),
        NamespaceConfig::new("t_cas_update"),
        NamespaceConfig::new("t_cas_put"),
    ];

    let store = SqlKvStore::open(pool, &configs)
        .await
        .expect("Failed to open SQL store");

    bdp_kv_store::test_utils::test_basic_roundtrip(&store.namespace("t_roundtrip").unwrap()).await;

    bdp_kv_store::test_utils::test_get_missing_returns_none(&store.namespace("t_missing").unwrap())
        .await;

    bdp_kv_store::test_utils::test_put_overwrites(&store.namespace("t_overwrite").unwrap()).await;

    bdp_kv_store::test_utils::test_delete(&store.namespace("t_delete").unwrap()).await;

    bdp_kv_store::test_utils::test_delete_missing_is_noop(
        &store.namespace("t_delete_noop").unwrap(),
    )
    .await;

    bdp_kv_store::test_utils::test_list_all(&store.namespace("t_list").unwrap()).await;

    bdp_kv_store::test_utils::test_list_all_empty(&store.namespace("t_list_empty").unwrap()).await;
    bdp_kv_store::test_utils::test_cas_insert_only_when_absent(
        &store.namespace("t_cas_insert").unwrap(),
    )
    .await;
    bdp_kv_store::test_utils::test_cas_update_requires_current_version(
        &store.namespace("t_cas_update").unwrap(),
    )
    .await;
    bdp_kv_store::test_utils::test_plain_put_bumps_version(&store.namespace("t_cas_put").unwrap())
        .await;
}

/// The `list_keys_with_prefix` / `prefix_upper_bound` contract: exact vs.
/// sibling prefixes, the all-`0xFF` prefix (open-ended range scan), and
/// TTL-expired rows excluded. This is the erasure primitive (RFC-0014), so
/// it must hold against the real range-scan SQL, not just the in-memory
/// backend's `HashMap` filter.
#[tokio::test]
async fn test_pg_list_keys_with_prefix() {
    let docker = Cli::default();
    let container = docker.run(Postgres::default());
    let port = container.get_host_port_ipv4(5432);
    let url = format!("postgres://postgres:postgres@127.0.0.1:{}/postgres", port);

    let pool = Arc::new(
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(5)
            .connect(&url)
            .await
            .expect("Failed to connect to PostgreSQL"),
    );

    let configs = vec![NamespaceConfig::new("t_prefix").with_ttl(Duration::from_secs(1))];
    let store = SqlKvStore::open(pool, &configs)
        .await
        .expect("Failed to open SQL store");

    bdp_kv_store::test_utils::test_list_keys_with_prefix(&store.namespace("t_prefix").unwrap())
        .await;
}

/// Verify that separate namespaces are isolated from each other.
#[tokio::test]
async fn test_pg_namespace_isolation() {
    let docker = Cli::default();
    let container = docker.run(Postgres::default());
    let port = container.get_host_port_ipv4(5432);
    let url = format!("postgres://postgres:postgres@127.0.0.1:{}/postgres", port);

    let pool = Arc::new(
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(5)
            .connect(&url)
            .await
            .expect("Failed to connect to PostgreSQL"),
    );

    let configs = vec![
        NamespaceConfig::new("ns_alpha"),
        NamespaceConfig::new("ns_beta"),
    ];

    let store = SqlKvStore::open(pool, &configs)
        .await
        .expect("Failed to open SQL store");

    let ns1 = store.namespace("ns_alpha").unwrap();
    let ns2 = store.namespace("ns_beta").unwrap();

    // Write same key to both namespaces with different values
    ns1.put(b"shared_key", b"alpha_value").await.unwrap();
    ns2.put(b"shared_key", b"beta_value").await.unwrap();

    // Each namespace returns its own value
    assert_eq!(
        ns1.get(b"shared_key").await.unwrap(),
        Some(b"alpha_value".to_vec())
    );
    assert_eq!(
        ns2.get(b"shared_key").await.unwrap(),
        Some(b"beta_value".to_vec())
    );

    // Delete from one namespace doesn't affect the other
    ns1.delete(b"shared_key").await.unwrap();
    assert!(ns1.get(b"shared_key").await.unwrap().is_none());
    assert_eq!(
        ns2.get(b"shared_key").await.unwrap(),
        Some(b"beta_value".to_vec())
    );

    // list_all is scoped to namespace
    let entries1 = ns1.list_all().await.unwrap();
    let entries2 = ns2.list_all().await.unwrap();
    assert_eq!(entries1.len(), 0);
    assert_eq!(entries2.len(), 1);
}

/// Verify that TTL-enabled namespaces store the ttl_seconds value and that
/// reads filter out entries once they have expired.
///
/// Uses a 1-second TTL to keep the test fast.
#[tokio::test]
async fn test_pg_ttl_expiration() {
    let docker = Cli::default();
    let container = docker.run(Postgres::default());
    let port = container.get_host_port_ipv4(5432);
    let url = format!("postgres://postgres:postgres@127.0.0.1:{}/postgres", port);

    let pool = Arc::new(
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(5)
            .connect(&url)
            .await
            .expect("Failed to connect to PostgreSQL"),
    );

    let configs = vec![
        NamespaceConfig::new("ttl_ns").with_ttl(Duration::from_secs(1)),
        NamespaceConfig::new("persistent_ns"),
    ];

    let store = SqlKvStore::open(pool, &configs)
        .await
        .expect("Failed to open SQL store");

    let ttl_ns = store.namespace("ttl_ns").unwrap();
    let persistent_ns = store.namespace("persistent_ns").unwrap();

    // Write to both namespaces
    ttl_ns.put(b"ephemeral", b"data").await.unwrap();
    persistent_ns.put(b"permanent", b"data").await.unwrap();

    // Immediately after write, both are visible
    assert_eq!(
        ttl_ns.get(b"ephemeral").await.unwrap(),
        Some(b"data".to_vec())
    );
    assert_eq!(
        persistent_ns.get(b"permanent").await.unwrap(),
        Some(b"data".to_vec())
    );

    // Wait for TTL to expire
    tokio::time::sleep(Duration::from_millis(1500)).await;

    // TTL namespace entry is now invisible
    assert!(
        ttl_ns.get(b"ephemeral").await.unwrap().is_none(),
        "Expected expired entry to return None"
    );
    // list_all also excludes expired entries
    assert!(
        ttl_ns.list_all().await.unwrap().is_empty(),
        "Expected expired entries excluded from list_all"
    );

    // Persistent namespace entry is still visible
    assert_eq!(
        persistent_ns.get(b"permanent").await.unwrap(),
        Some(b"data".to_vec())
    );
}

/// Verify that the store handles opening with standard BDP namespaces.
#[tokio::test]
async fn test_pg_standard_namespaces() {
    let docker = Cli::default();
    let container = docker.run(Postgres::default());
    let port = container.get_host_port_ipv4(5432);
    let url = format!("postgres://postgres:postgres@127.0.0.1:{}/postgres", port);

    let pool = Arc::new(
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(5)
            .connect(&url)
            .await
            .expect("Failed to connect to PostgreSQL"),
    );

    let retention = Duration::from_secs(21 * 24 * 3600);
    let configs = vec![
        NamespaceConfig::new("consent_records"),
        NamespaceConfig::new("pending_index"),
        NamespaceConfig::new("snapshots").with_ttl(retention),
        NamespaceConfig::new("sync_state").with_ttl(retention),
    ];

    let store = SqlKvStore::open(pool, &configs)
        .await
        .expect("Failed to open SQL store with standard namespaces");

    // All namespaces are accessible
    let _ = store.namespace("consent_records").unwrap();
    let _ = store.namespace("pending_index").unwrap();
    let _ = store.namespace("snapshots").unwrap();
    let _ = store.namespace("sync_state").unwrap();

    // Invalid namespace name is rejected
    assert!(store.namespace("invalid-name").is_err());
}

/// Verify that opening the store twice (idempotent migrations and table creation).
#[tokio::test]
async fn test_pg_idempotent_open() {
    let docker = Cli::default();
    let container = docker.run(Postgres::default());
    let port = container.get_host_port_ipv4(5432);
    let url = format!("postgres://postgres:postgres@127.0.0.1:{}/postgres", port);

    let pool = Arc::new(
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(5)
            .connect(&url)
            .await
            .expect("Failed to connect to PostgreSQL"),
    );

    let configs = vec![NamespaceConfig::new("idem_test")];

    // First open: creates tables
    let store1 = SqlKvStore::open(pool.clone(), &configs)
        .await
        .expect("First open failed");
    let ns1 = store1.namespace("idem_test").unwrap();
    ns1.put(b"key", b"value").await.unwrap();

    // Second open: same tables, data persists
    let store2 = SqlKvStore::open(pool, &configs)
        .await
        .expect("Second open failed (not idempotent)");
    let ns2 = store2.namespace("idem_test").unwrap();
    assert_eq!(ns2.get(b"key").await.unwrap(), Some(b"value".to_vec()));
}

/// RFC-0012: a table created before the version column existed gains it in
/// place on `open`; its rows read back at version 1 and CAS works on them.
#[tokio::test]
async fn test_pg_version_column_migration() {
    let docker = Cli::default();
    let container = docker.run(Postgres::default());
    let port = container.get_host_port_ipv4(5432);
    let url = format!("postgres://postgres:postgres@127.0.0.1:{}/postgres", port);
    let pool = Arc::new(
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(5)
            .connect(&url)
            .await
            .expect("Failed to connect to PostgreSQL"),
    );

    // The pre-RFC-0012 schema with one row.
    sqlx::query(
        "CREATE TABLE store_legacy (key BYTEA PRIMARY KEY, value BYTEA NOT NULL, \
         created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), ttl_seconds INT DEFAULT NULL)",
    )
    .execute(pool.as_ref())
    .await
    .unwrap();
    sqlx::query("INSERT INTO store_legacy (key, value) VALUES ($1, $2)")
        .bind(b"old".as_slice())
        .bind(b"value".as_slice())
        .execute(pool.as_ref())
        .await
        .unwrap();

    let store = SqlKvStore::open(pool, &[NamespaceConfig::new("legacy")])
        .await
        .expect("open migrates the table");
    let ns = store.namespace("legacy").unwrap();
    assert_eq!(
        ns.get_versioned(b"old").await.unwrap(),
        Some(bdp_kv_store::Versioned {
            value: b"value".to_vec(),
            version: 1
        })
    );
    assert_eq!(
        ns.put_if_version(b"old", Some(1), b"new").await.unwrap(),
        bdp_kv_store::CasOutcome::Stored { version: 2 }
    );
    assert_eq!(ns.get(b"old").await.unwrap(), Some(b"new".to_vec()));
}

/// RFC-0012: an expired row counts as absent for CAS and restarts at 1.
#[tokio::test]
async fn test_pg_rewrite_keeps_the_deadline() {
    let docker = Cli::default();
    let container = docker.run(Postgres::default());
    let port = container.get_host_port_ipv4(5432);
    let url = format!("postgres://postgres:postgres@127.0.0.1:{}/postgres", port);
    let pool = Arc::new(
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(5)
            .connect(&url)
            .await
            .expect("Failed to connect to PostgreSQL"),
    );
    // The SQL deadline has one-second resolution (`ttl_seconds`), so the
    // shared contract test runs with a two-second TTL.
    let ttl = Duration::from_secs(2);
    let store = SqlKvStore::open(
        pool,
        &[
            NamespaceConfig::new("rewrite_versions"),
            NamespaceConfig::new("rewrite_ttl").with_ttl(ttl),
        ],
    )
    .await
    .unwrap();
    bdp_kv_store::test_utils::test_rewrite_if_version_requires_current_version(
        &store.namespace("rewrite_versions").unwrap(),
    )
    .await;
    bdp_kv_store::test_utils::test_rewrite_if_version_keeps_the_deadline(
        &store.namespace("rewrite_ttl").unwrap(),
        ttl,
    )
    .await;
}

#[tokio::test]
async fn test_pg_cas_expired_rows() {
    let docker = Cli::default();
    let container = docker.run(Postgres::default());
    let port = container.get_host_port_ipv4(5432);
    let url = format!("postgres://postgres:postgres@127.0.0.1:{}/postgres", port);
    let pool = Arc::new(
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(5)
            .connect(&url)
            .await
            .expect("Failed to connect to PostgreSQL"),
    );
    let store = SqlKvStore::open(
        pool,
        &[NamespaceConfig::new("ttl_cas").with_ttl(Duration::from_secs(1))],
    )
    .await
    .unwrap();
    let ns = store.namespace("ttl_cas").unwrap();
    assert_eq!(
        ns.put_if_version(b"k", None, b"v1").await.unwrap(),
        bdp_kv_store::CasOutcome::Stored { version: 1 }
    );
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(ns.get_versioned(b"k").await.unwrap(), None);
    assert_eq!(
        ns.put_if_version(b"k", Some(1), b"v2").await.unwrap(),
        bdp_kv_store::CasOutcome::Conflict { current: None }
    );
    assert_eq!(
        ns.put_if_version(b"k", None, b"v2").await.unwrap(),
        bdp_kv_store::CasOutcome::Stored { version: 1 }
    );
    ns.put(b"k", b"v3").await.unwrap();
    assert_eq!(ns.get_versioned(b"k").await.unwrap().unwrap().version, 2);
}
