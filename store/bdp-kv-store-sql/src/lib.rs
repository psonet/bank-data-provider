//! SQL-backed key-value store backend.
//!
//! Provides a PostgreSQL and MySQL implementation of the [`KvStore`] trait
//! via SQLx for async SQL operations. Each namespace maps to a separate table
//! with TTL-based expiration tracking.
//!
//! [`KvStore`]: bdp_kv_store::KvStore

use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use bdp_kv_store::{KvError, KvStore, NamespaceConfig};
use sqlx::Row;
use tracing::{debug, error, warn};

// ── Types ──────────────────────────────────────────────────────────

/// Error type for SQL operations (internal).
#[derive(Debug, thiserror::Error)]
enum SqlError {
    #[error("Query error: {0}")]
    Query(String),

    #[error("Invalid namespace name: {0}")]
    InvalidNamespace(String),

    #[error("Connection error: {0}")]
    Connection(String),
}

impl From<SqlError> for KvError {
    fn from(err: SqlError) -> Self {
        KvError::Backend(err.to_string())
    }
}

// ── PostgreSQL Implementation ──────────────────────────────────────

/// PostgreSQL-backed KV store.
pub struct SqlKvStorePostgres {
    pool: Arc<sqlx::postgres::PgPool>,
}

impl SqlKvStorePostgres {
    /// Open a PostgreSQL backend and run migrations.
    pub async fn open(
        pool: Arc<sqlx::postgres::PgPool>,
        configs: &[NamespaceConfig],
    ) -> Result<Self, KvError> {
        debug!("SqlKvStore (PostgreSQL) initializing");

        // Run migrations
        debug!("Running migrations...");
        sqlx::migrate!("./migrations")
            .run(pool.as_ref())
            .await
            .map_err(|e| {
                error!("Migration failed: {}", e);
                KvError::Backend(format!("Migration error: {}", e))
            })?;
        debug!("Migrations completed");

        // Create namespace tables
        for cfg in configs {
            create_namespace_table_postgres(pool.as_ref(), &cfg.name, cfg.ttl)
                .await
                .map_err(|e| {
                    error!("Failed to create namespace table {}: {}", cfg.name, e);
                    e
                })?;
        }

        let store = Self {
            pool: Arc::clone(&pool),
        };

        // Spawn background cleanup task for ephemeral namespaces
        let cleanup_pool = Arc::clone(&store.pool);
        tokio::spawn(async move {
            cleanup_expired_entries_postgres(cleanup_pool).await;
        });

        Ok(store)
    }

    /// Get a namespace handle by name.
    pub fn namespace(&self, name: &str) -> Result<SqlNamespacePostgres, KvError> {
        // Validate namespace name: alphanumeric + underscores only
        if !name
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_')
        {
            return Err(KvError::Backend(format!(
                "Invalid namespace name: '{}' (must be alphanumeric + underscores)",
                name
            )));
        }

        Ok(SqlNamespacePostgres {
            pool: Arc::clone(&self.pool),
            table_name: format!("store_{}", name),
        })
    }
}

/// A single namespace (table) in the PostgreSQL backend.
#[derive(Clone)]
pub struct SqlNamespacePostgres {
    pool: Arc<sqlx::postgres::PgPool>,
    table_name: String,
}

impl KvStore for SqlNamespacePostgres {
    async fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, KvError> {
        let table_name = self.table_name.clone();
        let key = key.to_vec();

        // Query with TTL filtering (PostgreSQL syntax)
        let sql = format!(
            "SELECT value FROM {} WHERE key = $1 AND (ttl_seconds IS NULL OR created_at + INTERVAL '1 second' * ttl_seconds > NOW())",
            table_name
        );

        let result = sqlx::query_scalar::<_, Vec<u8>>(&sql)
            .bind(&key)
            .fetch_optional(self.pool.as_ref())
            .await
            .map_err(|e| {
                error!("Failed to execute get query: {}", e);
                KvError::Backend(format!("Query error: {}", e))
            })?;

        Ok(result)
    }

    async fn put(&self, key: &[u8], value: &[u8]) -> Result<(), KvError> {
        let table_name = self.table_name.clone();
        let key = key.to_vec();
        let value = value.to_vec();

        // Upsert: INSERT ... ON CONFLICT (PostgreSQL)
        let sql = format!(
            "INSERT INTO {} (key, value, created_at, ttl_seconds) VALUES ($1, $2, NOW(), NULL) \
             ON CONFLICT (key) DO UPDATE SET value = $2, created_at = NOW(), ttl_seconds = NULL",
            table_name
        );

        sqlx::query(&sql)
            .bind(&key)
            .bind(&value)
            .execute(self.pool.as_ref())
            .await
            .map_err(|e| {
                error!("Failed to execute put query: {}", e);
                KvError::Backend(format!("Query error: {}", e))
            })?;

        Ok(())
    }

    async fn delete(&self, key: &[u8]) -> Result<(), KvError> {
        let table_name = self.table_name.clone();
        let key = key.to_vec();

        let sql = format!("DELETE FROM {} WHERE key = $1", table_name);

        sqlx::query(&sql)
            .bind(&key)
            .execute(self.pool.as_ref())
            .await
            .map_err(|e| {
                error!("Failed to execute delete query: {}", e);
                KvError::Backend(format!("Query error: {}", e))
            })?;

        Ok(())
    }

    async fn list_all(&self) -> Result<Vec<(Vec<u8>, Vec<u8>)>, KvError> {
        let table_name = self.table_name.clone();

        // Query with TTL filtering (PostgreSQL)
        let sql = format!(
            "SELECT key, value FROM {} WHERE ttl_seconds IS NULL OR created_at + INTERVAL '1 second' * ttl_seconds > NOW() ORDER BY key",
            table_name
        );

        let rows = sqlx::query(&sql)
            .fetch_all(self.pool.as_ref())
            .await
            .map_err(|e| {
                error!("Failed to execute list_all query: {}", e);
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

// ── MySQL Implementation ───────────────────────────────────────────

/// MySQL-backed KV store.
pub struct SqlKvStoreMySQL {
    pool: Arc<sqlx::mysql::MySqlPool>,
}

impl SqlKvStoreMySQL {
    /// Open a MySQL backend and run migrations.
    pub async fn open(
        pool: Arc<sqlx::mysql::MySqlPool>,
        configs: &[NamespaceConfig],
    ) -> Result<Self, KvError> {
        debug!("SqlKvStore (MySQL) initializing");

        // Run migrations
        debug!("Running migrations...");
        sqlx::migrate!("./migrations")
            .run(pool.as_ref())
            .await
            .map_err(|e| {
                error!("Migration failed: {}", e);
                KvError::Backend(format!("Migration error: {}", e))
            })?;
        debug!("Migrations completed");

        // Create namespace tables
        for cfg in configs {
            create_namespace_table_mysql(pool.as_ref(), &cfg.name, cfg.ttl)
                .await
                .map_err(|e| {
                    error!("Failed to create namespace table {}: {}", cfg.name, e);
                    e
                })?;
        }

        let store = Self {
            pool: Arc::clone(&pool),
        };

        // Spawn background cleanup task for ephemeral namespaces
        let cleanup_pool = Arc::clone(&store.pool);
        tokio::spawn(async move {
            cleanup_expired_entries_mysql(cleanup_pool).await;
        });

        Ok(store)
    }

    /// Get a namespace handle by name.
    pub fn namespace(&self, name: &str) -> Result<SqlNamespaceMySQL, KvError> {
        // Validate namespace name: alphanumeric + underscores only
        if !name
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_')
        {
            return Err(KvError::Backend(format!(
                "Invalid namespace name: '{}' (must be alphanumeric + underscores)",
                name
            )));
        }

        Ok(SqlNamespaceMySQL {
            pool: Arc::clone(&self.pool),
            table_name: format!("store_{}", name),
        })
    }
}

/// A single namespace (table) in the MySQL backend.
#[derive(Clone)]
pub struct SqlNamespaceMySQL {
    pool: Arc<sqlx::mysql::MySqlPool>,
    table_name: String,
}

impl KvStore for SqlNamespaceMySQL {
    async fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, KvError> {
        let table_name = self.table_name.clone();
        let key = key.to_vec();

        // Query with TTL filtering (MySQL syntax)
        let sql = format!(
            "SELECT value FROM {} WHERE key = ? AND (ttl_seconds IS NULL OR DATE_ADD(created_at, INTERVAL ttl_seconds SECOND) > NOW())",
            table_name
        );

        let result = sqlx::query_scalar::<_, Vec<u8>>(&sql)
            .bind(&key)
            .fetch_optional(self.pool.as_ref())
            .await
            .map_err(|e| {
                error!("Failed to execute get query: {}", e);
                KvError::Backend(format!("Query error: {}", e))
            })?;

        Ok(result)
    }

    async fn put(&self, key: &[u8], value: &[u8]) -> Result<(), KvError> {
        let table_name = self.table_name.clone();
        let key = key.to_vec();
        let value = value.to_vec();

        // Upsert: INSERT ... ON DUPLICATE KEY UPDATE (MySQL)
        let sql = format!(
            "INSERT INTO {} (key, value, created_at, ttl_seconds) VALUES (?, ?, NOW(), NULL) \
             ON DUPLICATE KEY UPDATE value = VALUES(value), created_at = NOW(), ttl_seconds = NULL",
            table_name
        );

        sqlx::query(&sql)
            .bind(&key)
            .bind(&value)
            .execute(self.pool.as_ref())
            .await
            .map_err(|e| {
                error!("Failed to execute put query: {}", e);
                KvError::Backend(format!("Query error: {}", e))
            })?;

        Ok(())
    }

    async fn delete(&self, key: &[u8]) -> Result<(), KvError> {
        let table_name = self.table_name.clone();
        let key = key.to_vec();

        let sql = format!("DELETE FROM {} WHERE key = ?", table_name);

        sqlx::query(&sql)
            .bind(&key)
            .execute(self.pool.as_ref())
            .await
            .map_err(|e| {
                error!("Failed to execute delete query: {}", e);
                KvError::Backend(format!("Query error: {}", e))
            })?;

        Ok(())
    }

    async fn list_all(&self) -> Result<Vec<(Vec<u8>, Vec<u8>)>, KvError> {
        let table_name = self.table_name.clone();

        // Query with TTL filtering (MySQL)
        let sql = format!(
            "SELECT key, value FROM {} WHERE ttl_seconds IS NULL OR DATE_ADD(created_at, INTERVAL ttl_seconds SECOND) > NOW() ORDER BY key",
            table_name
        );

        let rows = sqlx::query(&sql)
            .fetch_all(self.pool.as_ref())
            .await
            .map_err(|e| {
                error!("Failed to execute list_all query: {}", e);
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

// ── Schema Creation (PostgreSQL) ───────────────────────────────────

/// Create a namespace table in PostgreSQL if it doesn't exist.
async fn create_namespace_table_postgres(
    pool: &sqlx::postgres::PgPool,
    namespace: &str,
    ttl: Option<Duration>,
) -> Result<(), KvError> {
    // Validate namespace name
    if !namespace
        .chars()
        .all(|c| c.is_alphanumeric() || c == '_')
    {
        return Err(KvError::Backend(format!(
            "Invalid namespace name: '{}'",
            namespace
        )));
    }

    let table_name = format!("store_{}", namespace);

    let sql = format!(
        "CREATE TABLE IF NOT EXISTS {} (
            key BYTEA PRIMARY KEY,
            value BYTEA NOT NULL,
            created_at TIMESTAMP DEFAULT NOW(),
            ttl_seconds INT DEFAULT NULL
        )",
        table_name
    );

    sqlx::query(&sql).execute(pool).await.map_err(|e| {
        error!("Failed to create table {}: {}", table_name, e);
        KvError::Backend(format!("Table creation error: {}", e))
    })?;

    // Create TTL index
    if ttl.is_some() {
        let index_sql = format!(
            "CREATE INDEX IF NOT EXISTS idx_ttl_{} ON {} (created_at, ttl_seconds) WHERE ttl_seconds IS NOT NULL",
            namespace, table_name
        );

        sqlx::query(&index_sql).execute(pool).await.map_err(|e| {
            warn!(
                "Failed to create TTL index for {}: {} (non-critical)",
                table_name, e
            );
            KvError::Backend(format!("Index creation warning: {}", e))
        })?;
    }

    debug!("Created namespace table: {}", table_name);
    Ok(())
}

// ── Schema Creation (MySQL) ────────────────────────────────────────

/// Create a namespace table in MySQL if it doesn't exist.
async fn create_namespace_table_mysql(
    pool: &sqlx::mysql::MySqlPool,
    namespace: &str,
    ttl: Option<Duration>,
) -> Result<(), KvError> {
    // Validate namespace name
    if !namespace
        .chars()
        .all(|c| c.is_alphanumeric() || c == '_')
    {
        return Err(KvError::Backend(format!(
            "Invalid namespace name: '{}'",
            namespace
        )));
    }

    let table_name = format!("store_{}", namespace);

    let sql = format!(
        "CREATE TABLE IF NOT EXISTS {} (
            key BLOB NOT NULL PRIMARY KEY (key(255)),
            value BLOB NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            ttl_seconds INT DEFAULT NULL
        ) ENGINE=InnoDB",
        table_name
    );

    sqlx::query(&sql).execute(pool).await.map_err(|e| {
        error!("Failed to create table {}: {}", table_name, e);
        KvError::Backend(format!("Table creation error: {}", e))
    })?;

    // Create TTL index
    if ttl.is_some() {
        let index_sql = format!(
            "CREATE INDEX IF NOT EXISTS idx_ttl_{} ON {} (created_at, ttl_seconds)",
            namespace, table_name
        );

        sqlx::query(&index_sql).execute(pool).await.map_err(|e| {
            warn!(
                "Failed to create TTL index for {}: {} (non-critical)",
                table_name, e
            );
            KvError::Backend(format!("Index creation warning: {}", e))
        })?;
    }

    debug!("Created namespace table: {}", table_name);
    Ok(())
}

// ── Background Cleanup Task (PostgreSQL) ───────────────────────────

/// Background task that periodically removes expired entries in PostgreSQL.
async fn cleanup_expired_entries_postgres(pool: Arc<sqlx::postgres::PgPool>) {
    let cleanup_interval = Duration::from_secs(300); // 5 minutes
    let ephemeral_namespaces = vec!["snapshots", "sync_state"];

    loop {
        tokio::time::sleep(cleanup_interval).await;

        for namespace in &ephemeral_namespaces {
            let table_name = format!("store_{}", namespace);

            let sql = format!(
                "DELETE FROM {} WHERE ttl_seconds IS NOT NULL AND created_at + INTERVAL '1 second' * ttl_seconds < NOW()",
                table_name
            );

            match sqlx::query(&sql).execute(pool.as_ref()).await {
                Ok(result) => {
                    let deleted_count = result.rows_affected();
                    if deleted_count > 0 {
                        debug!(
                            "Cleanup: deleted {} expired entries from {}",
                            deleted_count, namespace
                        );
                    }
                }
                Err(e) => {
                    warn!("Cleanup failed for {}: {} (will retry next interval)", namespace, e);
                }
            }
        }
    }
}

// ── Background Cleanup Task (MySQL) ────────────────────────────────

/// Background task that periodically removes expired entries in MySQL.
async fn cleanup_expired_entries_mysql(pool: Arc<sqlx::mysql::MySqlPool>) {
    let cleanup_interval = Duration::from_secs(300); // 5 minutes
    let ephemeral_namespaces = vec!["snapshots", "sync_state"];

    loop {
        tokio::time::sleep(cleanup_interval).await;

        for namespace in &ephemeral_namespaces {
            let table_name = format!("store_{}", namespace);

            let sql = format!(
                "DELETE FROM {} WHERE ttl_seconds IS NOT NULL AND DATE_ADD(created_at, INTERVAL ttl_seconds SECOND) < NOW()",
                table_name
            );

            match sqlx::query(&sql).execute(pool.as_ref()).await {
                Ok(result) => {
                    let deleted_count = result.rows_affected();
                    if deleted_count > 0 {
                        debug!(
                            "Cleanup: deleted {} expired entries from {}",
                            deleted_count, namespace
                        );
                    }
                }
                Err(e) => {
                    warn!("Cleanup failed for {}: {} (will retry next interval)", namespace, e);
                }
            }
        }
    }
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // Phase 1 tests: construction and basic types
    #[test]
    fn test_namespace_name_validation_valid() {
        let valid_names = vec!["test", "snapshots", "test_123", "sync_state"];
        for name in valid_names {
            assert!(
                name.chars().all(|c| c.is_alphanumeric() || c == '_'),
                "Name {} should be valid",
                name
            );
        }
    }

    #[test]
    fn test_namespace_name_validation_invalid() {
        let invalid_names = vec!["test-name", "test.sql", "test name", "test@"];
        for name in invalid_names {
            assert!(
                !name
                    .chars()
                    .all(|c| c.is_alphanumeric() || c == '_'),
                "Name {} should be invalid",
                name
            );
        }
    }

    #[test]
    fn test_table_name_construction() {
        assert_eq!(
            format!("store_{}", "snapshots"),
            "store_snapshots"
        );
        assert_eq!(
            format!("store_{}", "consent_records"),
            "store_consent_records"
        );
    }
}
