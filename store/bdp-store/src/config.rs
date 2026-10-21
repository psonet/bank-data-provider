//! The configuration sections every provider binary shares, in one place.
//!
//! A provider's HOCON file names the store backend, how long a commitment
//! tree state is kept and the consent keys the shared orchestrator reads.
//! Those three sections say the same thing for every provider, so they are
//! defined here and re-exported from each provider's `config` module (the
//! way `tee { … }` is already re-exported from `bdp_tee_boot`).
//! Provider-specific consent keys stay in the provider's own
//! `ConsentConfig`, which flattens [`CommonConsentConfig`] into itself.

use bdp_kv_store_sql::sqlx;
use bdp_kv_store_sql::sqlx::postgres::PgConnectOptions;
use bdp_sync_commitment_verkle::SrsSpec;
use serde::Deserialize;

use bdp_core::consent::RetentionConfig;

// ── Store config ──────────────────────────────────────────────────────

/// Configuration for the store backend.
///
/// Selects between in-memory (default, no persistence) and SQL
/// (persistent, Postgres-backed) storage.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(tag = "type")]
pub enum StoreConfig {
    #[serde(rename = "inmemory")]
    #[default]
    InMemory,
    #[serde(rename = "sql")]
    Sql {
        connection_string: ConnectionString,
        #[serde(default)]
        sql: SqlStoreConfig,
    },
}

/// A PostgreSQL connection string. It can carry the password, so its `Debug`
/// shows only what [`crate::redact_connection_string`] keeps.
#[derive(Clone, Deserialize)]
#[serde(transparent)]
pub struct ConnectionString(String);

impl ConnectionString {
    /// Parse it the way the pool would.
    pub fn parse(&self) -> Result<PgConnectOptions, sqlx::Error> {
        self.0.parse()
    }
}

impl From<&str> for ConnectionString {
    fn from(s: &str) -> Self {
        Self(s.to_owned())
    }
}

impl std::fmt::Debug for ConnectionString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&crate::redact_connection_string(&self.0), f)
    }
}

/// SQL-specific configuration options.
#[derive(Debug, Clone, Deserialize)]
pub struct SqlStoreConfig {
    /// Connection pool size (default: 16).
    #[serde(default = "default_pool_size")]
    pub pool_size: u32,

    /// Connection idle timeout in seconds (default: 300).
    #[serde(default = "default_pool_idle_timeout")]
    pub pool_idle_timeout: u64,
}

impl Default for SqlStoreConfig {
    fn default() -> Self {
        Self {
            pool_size: default_pool_size(),
            pool_idle_timeout: default_pool_idle_timeout(),
        }
    }
}

fn default_pool_size() -> u32 {
    16
}

fn default_pool_idle_timeout() -> u64 {
    300
}

// ── Commitment config ─────────────────────────────────────────────────

/// Configuration for the commitment tree.
///
/// Controls how long commitment tree states are retained per cursor.
///
/// # HOCON
///
/// ```hocon
/// commitment {
///     retention_days = 60
/// }
/// ```
#[derive(Debug, Clone, Deserialize)]
pub struct CommitmentConfig {
    /// Number of days to retain commitment tree states per cursor.
    ///
    /// Each sync produces a tree state keyed to its outgoing cursor.
    /// States older than this are evicted. Defaults to 60 days, the epoch
    /// retention (RFC-0014): a longer value would outlive the key that seals them.
    #[serde(default = "default_commitment_retention_days")]
    pub retention_days: u32,

    /// The KZG SRS the commitment proofs are made under (RFC-0010): a pinned
    /// trusted source, or the embedded development SRS by default (which
    /// production verifiers reject).
    #[serde(default)]
    pub srs: SrsSpec,

    /// How long a sync holds its account's lease before another sync may
    /// take it over (RFC-0012): the wait after a crashed sync. Defaults to
    /// 120 seconds.
    #[serde(default = "default_sync_lease_secs")]
    pub sync_lease_secs: u32,
}

impl Default for CommitmentConfig {
    fn default() -> Self {
        Self {
            retention_days: default_commitment_retention_days(),
            srs: SrsSpec::default(),
            sync_lease_secs: default_sync_lease_secs(),
        }
    }
}

fn default_commitment_retention_days() -> u32 {
    60
}

fn default_sync_lease_secs() -> u32 {
    120
}

// ── Consent config ────────────────────────────────────────────────────

/// The `consent { … }` keys the shared consent orchestrator reads, whatever
/// the provider.
///
/// Each provider's own `ConsentConfig` flattens this into itself, so the
/// HOCON section stays flat — `consent { max_confirmation_age_secs = 300 }`
/// — while the provider only spells out the keys that are its own.
#[derive(Debug, Clone, Deserialize)]
pub struct CommonConsentConfig {
    /// Maximum age in seconds for `user_confirmed_at` in `ExtendConsent`
    /// requests. Requests with older timestamps are rejected.
    ///
    /// Default: 300 (5 minutes).
    #[serde(default = "default_max_confirmation_age_secs")]
    pub max_confirmation_age_secs: u64,

    /// Retention of consents that can no longer produce data (RFC-0014).
    #[serde(default)]
    pub retention: RetentionConfig,
}

impl Default for CommonConsentConfig {
    fn default() -> Self {
        Self {
            max_confirmation_age_secs: default_max_confirmation_age_secs(),
            retention: RetentionConfig::default(),
        }
    }
}

fn default_max_confirmation_age_secs() -> u64 {
    300
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_shows_the_connection_string() {
        let config = StoreConfig::Sql {
            connection_string: "postgresql://bdp:s3cret@postgres:5432/bdp?password=s3cret".into(),
            sql: SqlStoreConfig::default(),
        };
        assert_eq!(
            format!("{config:?}"),
            r#"Sql { connection_string: "postgres:5432/bdp", sql: SqlStoreConfig { pool_size: 16, pool_idle_timeout: 300 } }"#
        );
        assert_eq!(format!("{:?}", StoreConfig::InMemory), "InMemory");
    }
}
