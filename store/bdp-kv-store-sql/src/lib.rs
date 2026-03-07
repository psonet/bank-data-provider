//! SQL-backed key-value store backend.
//!
//! Provides PostgreSQL and MySQL implementations of the [`KvStore`] trait
//! via SQLx for async SQL operations. Each namespace maps to a separate table
//! (`store_{namespace}`) with optional TTL-based expiration tracking.
//!
//! # TTL semantics
//!
//! Entries in TTL-enabled namespaces carry a `ttl_seconds` column set at
//! insertion time. Reads filter out expired rows; a background task
//! periodically deletes them.
//!
//! [`KvStore`]: bdp_kv_store::KvStore

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use bdp_kv_store::{KvError, KvStore, NamespaceConfig};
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

// ── PostgreSQL Implementation ──────────────────────────────────────

/// PostgreSQL-backed KV store.
///
/// Each namespace is a separate table (`store_{name}`). The store holds
/// shared connection pool and per-namespace TTL configuration.
pub struct SqlKvStorePostgres {
    pool: Arc<sqlx::postgres::PgPool>,
    namespace_ttls: HashMap<String, Option<i64>>,
}

impl SqlKvStorePostgres {
    /// Open a PostgreSQL backend, run migrations, and create namespace tables.
    ///
    /// Spawns a background cleanup task for expired entries.
    pub async fn open(
        pool: Arc<sqlx::postgres::PgPool>,
        configs: &[NamespaceConfig],
    ) -> Result<Self, KvError> {
        debug!("SqlKvStore (PostgreSQL) initializing");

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

            create_namespace_table_postgres(pool.as_ref(), &cfg.name, cfg.ttl)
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
                cleanup_expired_entries_postgres(cleanup_pool, ephemeral).await;
            });
        }

        Ok(store)
    }

    /// Get a namespace handle by name.
    ///
    /// The namespace must have been declared in the `configs` passed to
    /// [`open()`]. Returns an error if the name is invalid.
    pub fn namespace(&self, name: &str) -> Result<SqlNamespacePostgres, KvError> {
        validate_namespace(name)?;

        let ttl_seconds = self.namespace_ttls.get(name).copied().flatten();

        Ok(SqlNamespacePostgres {
            pool: Arc::clone(&self.pool),
            table_name: format!("store_{}", name),
            ttl_seconds,
        })
    }
}

/// A single namespace (table) in the PostgreSQL backend.
///
/// Cheap to clone (wraps `Arc<Pool>`).
#[derive(Clone)]
pub struct SqlNamespacePostgres {
    pool: Arc<sqlx::postgres::PgPool>,
    table_name: String,
    ttl_seconds: Option<i64>,
}

impl KvStore for SqlNamespacePostgres {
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
        let sql = format!(
            "INSERT INTO {} (key, value, created_at, ttl_seconds) VALUES ($1, $2, NOW(), $3) \
             ON CONFLICT (key) DO UPDATE \
             SET value = EXCLUDED.value, created_at = EXCLUDED.created_at, ttl_seconds = EXCLUDED.ttl_seconds",
            self.table_name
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

// ── MySQL Implementation ───────────────────────────────────────────

/// MySQL-backed KV store.
///
/// Each namespace is a separate table (`store_{name}`). The store holds
/// shared connection pool and per-namespace TTL configuration.
pub struct SqlKvStoreMySQL {
    pool: Arc<sqlx::mysql::MySqlPool>,
    namespace_ttls: HashMap<String, Option<i64>>,
}

impl SqlKvStoreMySQL {
    /// Open a MySQL backend, run migrations, and create namespace tables.
    ///
    /// Spawns a background cleanup task for expired entries.
    pub async fn open(
        pool: Arc<sqlx::mysql::MySqlPool>,
        configs: &[NamespaceConfig],
    ) -> Result<Self, KvError> {
        debug!("SqlKvStore (MySQL) initializing");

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

            create_namespace_table_mysql(pool.as_ref(), &cfg.name, cfg.ttl)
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
                cleanup_expired_entries_mysql(cleanup_pool, ephemeral).await;
            });
        }

        Ok(store)
    }

    /// Get a namespace handle by name.
    ///
    /// The namespace must have been declared in the `configs` passed to
    /// [`open()`]. Returns an error if the name is invalid.
    pub fn namespace(&self, name: &str) -> Result<SqlNamespaceMySQL, KvError> {
        validate_namespace(name)?;

        let ttl_seconds = self.namespace_ttls.get(name).copied().flatten();

        Ok(SqlNamespaceMySQL {
            pool: Arc::clone(&self.pool),
            table_name: format!("store_{}", name),
            ttl_seconds,
        })
    }
}

/// A single namespace (table) in the MySQL backend.
///
/// Cheap to clone (wraps `Arc<Pool>`).
///
/// Column names `key` and `value` are backtick-quoted in all queries
/// because `KEY` is a reserved word in MySQL.
#[derive(Clone)]
pub struct SqlNamespaceMySQL {
    pool: Arc<sqlx::mysql::MySqlPool>,
    table_name: String,
    ttl_seconds: Option<i64>,
}

impl KvStore for SqlNamespaceMySQL {
    async fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, KvError> {
        let sql = format!(
            "SELECT `value` FROM {} WHERE `key` = ? \
             AND (ttl_seconds IS NULL OR DATE_ADD(created_at, INTERVAL ttl_seconds SECOND) > NOW())",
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
        let sql = format!(
            "INSERT INTO {} (`key`, `value`, created_at, ttl_seconds) VALUES (?, ?, NOW(), ?) \
             ON DUPLICATE KEY UPDATE \
             `value` = VALUES(`value`), created_at = VALUES(created_at), ttl_seconds = VALUES(ttl_seconds)",
            self.table_name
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
        let sql = format!("DELETE FROM {} WHERE `key` = ?", self.table_name);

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

    async fn list_all(&self) -> Result<Vec<(Vec<u8>, Vec<u8>)>, KvError> {
        let sql = format!(
            "SELECT `key`, `value` FROM {} \
             WHERE ttl_seconds IS NULL OR DATE_ADD(created_at, INTERVAL ttl_seconds SECOND) > NOW() \
             ORDER BY `key`",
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

// ── Schema Creation (PostgreSQL) ───────────────────────────────────

/// Create a namespace table in PostgreSQL if it doesn't exist.
async fn create_namespace_table_postgres(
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
            ttl_seconds INT DEFAULT NULL
        )",
        table_name
    );

    sqlx::query(&sql).execute(pool).await.map_err(|e| {
        error!("Failed to create table {}: {}", table_name, e);
        KvError::Backend(format!("Table creation error: {}", e))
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

// ── Schema Creation (MySQL) ────────────────────────────────────────

/// Create a namespace table in MySQL if it doesn't exist.
///
/// Uses `VARBINARY(255)` for keys (supports full primary-key indexing)
/// and `MEDIUMBLOB` for values (up to 16 MB).
async fn create_namespace_table_mysql(
    pool: &sqlx::mysql::MySqlPool,
    namespace: &str,
    ttl: Option<Duration>,
) -> Result<(), KvError> {
    validate_namespace(namespace)?;

    let table_name = format!("store_{}", namespace);

    let sql = format!(
        "CREATE TABLE IF NOT EXISTS {} (
            `key` VARBINARY(255) NOT NULL,
            `value` MEDIUMBLOB NOT NULL,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            ttl_seconds INT DEFAULT NULL,
            PRIMARY KEY (`key`)
        ) ENGINE=InnoDB",
        table_name
    );

    sqlx::query(&sql).execute(pool).await.map_err(|e| {
        error!("Failed to create table {}: {}", table_name, e);
        KvError::Backend(format!("Table creation error: {}", e))
    })?;

    // Create index for TTL cleanup queries
    if ttl.is_some() {
        let index_sql = format!(
            "CREATE INDEX idx_ttl_{} ON {} (created_at, ttl_seconds)",
            namespace, table_name
        );

        // MySQL doesn't support IF NOT EXISTS for indexes, so ignore
        // "Duplicate key name" errors.
        match sqlx::query(&index_sql).execute(pool).await {
            Ok(_) => {}
            Err(e) if e.to_string().contains("Duplicate key name") => {
                debug!("TTL index for {} already exists", table_name);
            }
            Err(e) => {
                warn!("Failed to create TTL index for {}: {}", table_name, e);
                return Err(KvError::Backend(format!(
                    "Index creation error: {}",
                    e
                )));
            }
        }
    }

    debug!("Created namespace table: {}", table_name);
    Ok(())
}

// ── Background Cleanup (PostgreSQL) ────────────────────────────────

/// Periodically removes expired entries from ephemeral PostgreSQL tables.
async fn cleanup_expired_entries_postgres(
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

// ── Background Cleanup (MySQL) ─────────────────────────────────────

/// Periodically removes expired entries from ephemeral MySQL tables.
async fn cleanup_expired_entries_mysql(
    pool: Arc<sqlx::mysql::MySqlPool>,
    ephemeral_namespaces: Vec<String>,
) {
    let interval = Duration::from_secs(300);

    loop {
        tokio::time::sleep(interval).await;

        for namespace in &ephemeral_namespaces {
            let table_name = format!("store_{}", namespace);
            let sql = format!(
                "DELETE FROM {} WHERE ttl_seconds IS NOT NULL \
                 AND DATE_ADD(created_at, INTERVAL ttl_seconds SECOND) < NOW()",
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
