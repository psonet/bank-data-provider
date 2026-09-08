//! SQL-backed key-value store backend (PostgreSQL).
//!
//! Provides a PostgreSQL implementation of the [`KvStore`] trait via SQLx.
//! Each namespace maps to a separate table (`store_{namespace}`) with
//! optional TTL-based expiration tracking.
//!
//! # TTL semantics
//!
//! Entries in TTL-enabled namespaces carry a `ttl_seconds` column set at
//! insertion time. Reads filter out expired rows; a background task
//! periodically deletes them.
//!
//! [`KvStore`]: bdp_kv_store::KvStore

pub use sqlx;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use bdp_kv_store::{CasOutcome, KvError, KvStore, NamespaceConfig, Versioned};
use sqlx::Row;
use tracing::{debug, error, warn};

// ── Helpers ────────────────────────────────────────────────────────

/// Validate that a namespace name contains only alphanumeric chars and
/// underscores. This prevents SQL injection in dynamic table names.
fn validate_namespace(name: &str) -> Result<(), KvError> {
    if name.is_empty() || !name.chars().all(|c| c.is_alphanumeric() || c == '_') {
        return Err(KvError::Backend(format!(
            "Invalid namespace name: '{}' (must be non-empty, alphanumeric + underscores)",
            name
        )));
    }
    Ok(())
}

// ── Store ──────────────────────────────────────────────────────────

/// PostgreSQL-backed KV store.
///
/// Each namespace is a separate table (`store_{name}`). The store holds
/// a shared connection pool and per-namespace TTL configuration.
pub struct SqlKvStore {
    pool: Arc<sqlx::postgres::PgPool>,
    namespace_ttls: HashMap<String, Option<i64>>,
}

impl SqlKvStore {
    /// Open a PostgreSQL backend, run migrations, and create namespace tables.
    ///
    /// Spawns a background cleanup task for expired entries.
    pub async fn open(
        pool: Arc<sqlx::postgres::PgPool>,
        configs: &[NamespaceConfig],
    ) -> Result<Self, KvError> {
        debug!("SqlKvStore initializing");

        // Run migrations
        sqlx::migrate!("./migrations")
            .run(pool.as_ref())
            .await
            .map_err(|e| {
                error!("Migration failed: {}", e);
                KvError::Backend(format!("Migration error: {}", e))
            })?;
        debug!("Migrations completed");

        // Create namespace tables and store TTL configs
        let mut namespace_ttls = HashMap::new();
        for cfg in configs {
            #[allow(clippy::cast_possible_wrap)]
            let ttl_secs = cfg.ttl.map(|d| d.as_secs() as i64);
            namespace_ttls.insert(cfg.name.clone(), ttl_secs);

            create_namespace_table(pool.as_ref(), &cfg.name, cfg.ttl)
                .await
                .map_err(|e| {
                    error!("Failed to create namespace table {}: {}", cfg.name, e);
                    e
                })?;
        }

        let store = Self {
            pool: Arc::clone(&pool),
            namespace_ttls,
        };

        // Spawn background cleanup task for ephemeral namespaces
        let cleanup_pool = Arc::clone(&store.pool);
        let ephemeral: Vec<String> = configs
            .iter()
            .filter(|c| c.ttl.is_some())
            .map(|c| c.name.clone())
            .collect();
        if !ephemeral.is_empty() {
            tokio::spawn(async move {
                cleanup_expired_entries(cleanup_pool, ephemeral).await;
            });
        }

        Ok(store)
    }

    /// Get a namespace handle by name.
    ///
    /// The namespace must have been declared in the `configs` passed to
    /// [`open()`]. Returns an error if the name is invalid.
    pub fn namespace(&self, name: &str) -> Result<SqlNamespace, KvError> {
        validate_namespace(name)?;

        let ttl_seconds = self.namespace_ttls.get(name).copied().flatten();

        Ok(SqlNamespace {
            pool: Arc::clone(&self.pool),
            table_name: format!("store_{}", name),
            ttl_seconds,
        })
    }
}

/// Row predicate: not expired. Qualified with the table name so it is
/// unambiguous next to `EXCLUDED` in an upsert.
fn live_row(table: &str) -> String {
    format!(
        "({t}.ttl_seconds IS NULL OR {t}.created_at + INTERVAL '1 second' * {t}.ttl_seconds > NOW())",
        t = table
    )
}

// ── Namespace ──────────────────────────────────────────────────────

/// A single namespace (table) in the PostgreSQL backend.
///
/// Cheap to clone (wraps `Arc<Pool>`).
#[derive(Clone)]
pub struct SqlNamespace {
    pool: Arc<sqlx::postgres::PgPool>,
    table_name: String,
    ttl_seconds: Option<i64>,
}

impl KvStore for SqlNamespace {
    async fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, KvError> {
        let sql = format!(
            "SELECT value FROM {} WHERE key = $1 \
             AND (ttl_seconds IS NULL OR created_at + INTERVAL '1 second' * ttl_seconds > NOW())",
            self.table_name
        );

        sqlx::query_scalar::<_, Vec<u8>>(&sql)
            .bind(key)
            .fetch_optional(self.pool.as_ref())
            .await
            .map_err(|e| {
                error!("get failed on {}: {}", self.table_name, e);
                KvError::Backend(format!("Query error: {}", e))
            })
    }

    async fn put(&self, key: &[u8], value: &[u8]) -> Result<(), KvError> {
        // An expired row is overwritten as if absent: its version restarts.
        let sql = format!(
            "INSERT INTO {t} (key, value, created_at, ttl_seconds, version) \
             VALUES ($1, $2, NOW(), $3, 1) \
             ON CONFLICT (key) DO UPDATE \
             SET value = EXCLUDED.value, created_at = EXCLUDED.created_at, \
                 ttl_seconds = EXCLUDED.ttl_seconds, \
                 version = CASE WHEN {live} THEN {t}.version + 1 ELSE 1 END",
            t = self.table_name,
            live = live_row(&self.table_name),
        );

        #[allow(clippy::cast_possible_truncation)]
        let ttl_i32 = self.ttl_seconds.map(|t| t as i32);

        sqlx::query(&sql)
            .bind(key)
            .bind(value)
            .bind(ttl_i32)
            .execute(self.pool.as_ref())
            .await
            .map_err(|e| {
                error!("put failed on {}: {}", self.table_name, e);
                KvError::Backend(format!("Query error: {}", e))
            })?;

        Ok(())
    }

    async fn delete(&self, key: &[u8]) -> Result<(), KvError> {
        let sql = format!("DELETE FROM {} WHERE key = $1", self.table_name);

        sqlx::query(&sql)
            .bind(key)
            .execute(self.pool.as_ref())
            .await
            .map_err(|e| {
                error!("delete failed on {}: {}", self.table_name, e);
                KvError::Backend(format!("Query error: {}", e))
            })?;

        Ok(())
    }

    async fn get_versioned(&self, key: &[u8]) -> Result<Option<Versioned>, KvError> {
        let sql = format!(
            "SELECT value, version FROM {t} WHERE key = $1 AND {live}",
            t = self.table_name,
            live = live_row(&self.table_name),
        );
        let row = sqlx::query(&sql)
            .bind(key)
            .fetch_optional(self.pool.as_ref())
            .await
            .map_err(|e| {
                error!("get_versioned failed on {}: {}", self.table_name, e);
                KvError::Backend(format!("Query error: {}", e))
            })?;
        Ok(row.map(|row| Versioned {
            value: row.get::<Vec<u8>, _>(0),
            version: u64::try_from(row.get::<i64, _>(1)).unwrap_or(0),
        }))
    }

    async fn put_if_version(
        &self,
        key: &[u8],
        expected: Option<u64>,
        value: &[u8],
    ) -> Result<CasOutcome, KvError> {
        #[allow(clippy::cast_possible_truncation)]
        let ttl_i32 = self.ttl_seconds.map(|t| t as i32);
        let stored: Option<i64> = match expected {
            // Absent-only: insert, or take over an expired row.
            None => {
                let sql = format!(
                    "INSERT INTO {t} (key, value, created_at, ttl_seconds, version) \
                     VALUES ($1, $2, NOW(), $3, 1) \
                     ON CONFLICT (key) DO UPDATE \
                     SET value = EXCLUDED.value, created_at = EXCLUDED.created_at, \
                         ttl_seconds = EXCLUDED.ttl_seconds, version = 1 \
                     WHERE NOT ({live}) \
                     RETURNING version",
                    t = self.table_name,
                    live = live_row(&self.table_name),
                );
                sqlx::query_scalar::<_, i64>(&sql)
                    .bind(key)
                    .bind(value)
                    .bind(ttl_i32)
                    .fetch_optional(self.pool.as_ref())
                    .await
            }
            Some(v) => {
                let sql = format!(
                    "UPDATE {t} SET value = $2, created_at = NOW(), ttl_seconds = $3, \
                         version = version + 1 \
                     WHERE key = $1 AND version = $4 AND {live} \
                     RETURNING version",
                    t = self.table_name,
                    live = live_row(&self.table_name),
                );
                sqlx::query_scalar::<_, i64>(&sql)
                    .bind(key)
                    .bind(value)
                    .bind(ttl_i32)
                    .bind(i64::try_from(v).unwrap_or(i64::MAX))
                    .fetch_optional(self.pool.as_ref())
                    .await
            }
        }
        .map_err(|e| {
            error!("put_if_version failed on {}: {}", self.table_name, e);
            KvError::Backend(format!("Query error: {}", e))
        })?;
        match stored {
            Some(version) => Ok(CasOutcome::Stored {
                version: u64::try_from(version).unwrap_or(0),
            }),
            None => Ok(CasOutcome::Conflict {
                current: self.get_versioned(key).await?,
            }),
        }
    }

    async fn rewrite_if_version(
        &self,
        key: &[u8],
        expected: u64,
        value: &[u8],
    ) -> Result<CasOutcome, KvError> {
        // `created_at` and `ttl_seconds` are left alone: the row keeps the
        // deadline it had.
        let sql = format!(
            "UPDATE {t} SET value = $2, version = version + 1 \
             WHERE key = $1 AND version = $3 AND {live} \
             RETURNING version",
            t = self.table_name,
            live = live_row(&self.table_name),
        );
        let stored = sqlx::query_scalar::<_, i64>(&sql)
            .bind(key)
            .bind(value)
            .bind(i64::try_from(expected).unwrap_or(i64::MAX))
            .fetch_optional(self.pool.as_ref())
            .await
            .map_err(|e| {
                error!("rewrite_if_version failed on {}: {}", self.table_name, e);
                KvError::Backend(format!("Query error: {}", e))
            })?;
        match stored {
            Some(version) => Ok(CasOutcome::Stored {
                version: u64::try_from(version).unwrap_or(0),
            }),
            None => Ok(CasOutcome::Conflict {
                current: self.get_versioned(key).await?,
            }),
        }
    }

    async fn list_keys_with_prefix(&self, prefix: &[u8]) -> Result<Vec<Vec<u8>>, KvError> {
        // A range scan on the primary key: `key >= prefix AND key < upper`.
        let live = live_row(&self.table_name);
        let rows = match bdp_kv_store::prefix_upper_bound(prefix) {
            Some(upper) => {
                let sql = format!(
                    "SELECT key FROM {t} WHERE key >= $1 AND key < $2 AND {live} ORDER BY key",
                    t = self.table_name
                );
                sqlx::query_scalar::<_, Vec<u8>>(&sql)
                    .bind(prefix)
                    .bind(upper)
                    .fetch_all(self.pool.as_ref())
                    .await
            }
            None => {
                let sql = format!(
                    "SELECT key FROM {t} WHERE key >= $1 AND {live} ORDER BY key",
                    t = self.table_name
                );
                sqlx::query_scalar::<_, Vec<u8>>(&sql)
                    .bind(prefix)
                    .fetch_all(self.pool.as_ref())
                    .await
            }
        }
        .map_err(|e| {
            error!("list_keys_with_prefix failed on {}: {}", self.table_name, e);
            KvError::Backend(format!("Query error: {}", e))
        })?;
        Ok(rows)
    }

    async fn list_all(&self) -> Result<Vec<(Vec<u8>, Vec<u8>)>, KvError> {
        let sql = format!(
            "SELECT key, value FROM {} \
             WHERE ttl_seconds IS NULL OR created_at + INTERVAL '1 second' * ttl_seconds > NOW() \
             ORDER BY key",
            self.table_name
        );

        let rows = sqlx::query(&sql)
            .fetch_all(self.pool.as_ref())
            .await
            .map_err(|e| {
                error!("list_all failed on {}: {}", self.table_name, e);
                KvError::Backend(format!("Query error: {}", e))
            })?;

        let entries = rows
            .into_iter()
            .map(|row| {
                let key: Vec<u8> = row.get(0);
                let value: Vec<u8> = row.get(1);
                (key, value)
            })
            .collect();

        Ok(entries)
    }
}

// ── Schema Creation ────────────────────────────────────────────────

/// Create a namespace table in PostgreSQL if it doesn't exist.
async fn create_namespace_table(
    pool: &sqlx::postgres::PgPool,
    namespace: &str,
    ttl: Option<Duration>,
) -> Result<(), KvError> {
    validate_namespace(namespace)?;

    let table_name = format!("store_{}", namespace);

    let sql = format!(
        "CREATE TABLE IF NOT EXISTS {} (
            key BYTEA PRIMARY KEY,
            value BYTEA NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            ttl_seconds INT DEFAULT NULL,
            version BIGINT NOT NULL DEFAULT 1
        )",
        table_name
    );

    sqlx::query(&sql).execute(pool).await.map_err(|e| {
        error!("Failed to create table {}: {}", table_name, e);
        KvError::Backend(format!("Table creation error: {}", e))
    })?;

    // RFC-0012: the version column, added in place on tables created
    // before it existed (their rows start at version 1).
    let alter_sql = format!(
        "ALTER TABLE {} ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 1",
        table_name
    );
    sqlx::query(&alter_sql).execute(pool).await.map_err(|e| {
        error!("Failed to add version column to {}: {}", table_name, e);
        KvError::Backend(format!("Table migration error: {}", e))
    })?;

    // Create partial index for TTL cleanup (only rows with TTL)
    if ttl.is_some() {
        let index_sql = format!(
            "CREATE INDEX IF NOT EXISTS idx_ttl_{} ON {} (created_at, ttl_seconds) \
             WHERE ttl_seconds IS NOT NULL",
            namespace, table_name
        );

        sqlx::query(&index_sql).execute(pool).await.map_err(|e| {
            warn!("Failed to create TTL index for {}: {}", table_name, e);
            KvError::Backend(format!("Index creation warning: {}", e))
        })?;
    }

    debug!("Created namespace table: {}", table_name);
    Ok(())
}

// ── Background Cleanup ─────────────────────────────────────────────

/// Periodically removes expired entries from ephemeral tables.
async fn cleanup_expired_entries(
    pool: Arc<sqlx::postgres::PgPool>,
    ephemeral_namespaces: Vec<String>,
) {
    let interval = Duration::from_secs(300);

    loop {
        tokio::time::sleep(interval).await;

        for namespace in &ephemeral_namespaces {
            let table_name = format!("store_{}", namespace);
            let sql = format!(
                "DELETE FROM {} WHERE ttl_seconds IS NOT NULL \
                 AND created_at + INTERVAL '1 second' * ttl_seconds < NOW()",
                table_name
            );

            match sqlx::query(&sql).execute(pool.as_ref()).await {
                Ok(result) => {
                    let n = result.rows_affected();
                    if n > 0 {
                        debug!("Cleanup: deleted {} expired entries from {}", n, namespace);
                    }
                }
                Err(e) => {
                    warn!("Cleanup failed for {}: {}", namespace, e);
                }
            }
        }
    }
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_namespace_valid() {
        assert!(validate_namespace("test").is_ok());
        assert!(validate_namespace("snapshots").is_ok());
        assert!(validate_namespace("test_123").is_ok());
        assert!(validate_namespace("sync_state").is_ok());
        assert!(validate_namespace("consent_records").is_ok());
    }

    #[test]
    fn test_validate_namespace_invalid() {
        assert!(validate_namespace("test-name").is_err());
        assert!(validate_namespace("test.sql").is_err());
        assert!(validate_namespace("test name").is_err());
        assert!(validate_namespace("test@").is_err());
        assert!(validate_namespace("").is_err());
        assert!(validate_namespace("DROP TABLE").is_err());
    }

    #[test]
    fn test_table_name_construction() {
        assert_eq!(format!("store_{}", "snapshots"), "store_snapshots");
        assert_eq!(
            format!("store_{}", "consent_records"),
            "store_consent_records"
        );
    }
}
