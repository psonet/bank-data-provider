//! PostgreSQL-backed store for generated mock bank data.
//!
//! All tables use `consent_id` (UUID) as the primary foreign key.
//! `consent_token` is stored only in `mock_consent_state` as a lookup field.
//! All identifiers use UUID v7 for natural time-ordering.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgPool;
use tracing::{debug, error};
use uuid::Uuid;

// ── Serializable domain types ──────────────────────────────────────────

/// Serializable account for storage.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SerializableAccount {
    pub id: Uuid,
    pub name: Option<String>,
    pub official_name: Option<String>,
    pub mask: Option<String>,
    pub urn: Option<String>,
}

impl From<SerializableAccount> for bdp_core::account::Account {
    fn from(a: SerializableAccount) -> Self {
        Self {
            id: a.id.to_string(),
            name: a.name,
            official_name: a.official_name,
            mask: a.mask,
            urn: a.urn,
        }
    }
}

/// Serializable transaction for storage.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SerializableTransaction {
    pub id: Uuid,
    /// Bank identifier in `{scheme}:{value}` format (e.g. `"dbc:GB:MOCK"`).
    /// Accepts legacy field name `bic` for backward-compatible deserialization.
    #[serde(alias = "bic")]
    pub bank_identifier: String,
    pub currency: String,
    pub amount_base: u64,
    pub amount_atto: u64,
    pub initiation_date: Option<DateTime<Utc>>,
    pub settlement_date: Option<DateTime<Utc>>,
    pub name: String,
    pub is_pending: bool,
    pub is_cancelled: bool,
    pub is_spending: bool,
}

// ── MockBankDataStore ──────────────────────────────────────────────────

/// PostgreSQL store for mock generated bank data.
///
/// All data is keyed by `consent_id` (UUID). The `consent_token` is only
/// stored in `mock_consent_state` for reverse lookups from the integration
/// layer (which receives consent_token from the AccountIntegration trait).
pub struct MockBankDataStore {
    pool: Arc<PgPool>,
}

impl MockBankDataStore {
    /// Schema DDL executed on startup. Uses `IF NOT EXISTS` so it's idempotent.
    const SCHEMA: &str = include_str!("../migrations/20260326_001_mock_bank_data.sql");

    /// Open and initialize the PostgreSQL store.
    ///
    /// Runs the schema DDL directly (not via `sqlx::migrate!`) to avoid
    /// migration-table conflicts when sharing a database with the KV store.
    pub async fn open(pool: Arc<PgPool>) -> anyhow::Result<Self> {
        debug!("MockBankDataStore: applying schema");
        sqlx::raw_sql(Self::SCHEMA)
            .execute(pool.as_ref())
            .await
            .map_err(|e| {
                error!("MockBankDataStore schema failed: {}", e);
                anyhow::anyhow!("Schema error: {}", e)
            })?;
        debug!("MockBankDataStore: schema ready");
        Ok(Self { pool })
    }

    /// Wrap an existing pool without applying the schema. Test-only: lets
    /// unit tests of code paths that never query the store build one around
    /// a lazy pool that never connects.
    #[cfg(test)]
    pub(crate) fn new_unconnected(pool: Arc<PgPool>) -> Self {
        Self { pool }
    }

    // ── Consent state ─────────────────────────────────────────────────

    /// Record consent state (links consent_id ↔ consent_token, sets expiration).
    pub async fn save_consent_state(
        &self,
        consent_id: Uuid,
        consent_token: &str,
        expires_at: Option<DateTime<Utc>>,
    ) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO mock_consent_state (consent_id, consent_token, expires_at)
             VALUES ($1, $2, $3)
             ON CONFLICT (consent_id) DO UPDATE
                SET expires_at = $3, consent_token = $2",
        )
        .bind(consent_id)
        .bind(consent_token)
        .bind(expires_at)
        .execute(self.pool.as_ref())
        .await?;
        Ok(())
    }

    /// Look up consent_id from consent_token.
    pub async fn resolve_consent_id(&self, consent_token: &str) -> anyhow::Result<Option<Uuid>> {
        let row: Option<(Uuid,)> =
            sqlx::query_as("SELECT consent_id FROM mock_consent_state WHERE consent_token = $1")
                .bind(consent_token)
                .fetch_optional(self.pool.as_ref())
                .await?;
        Ok(row.map(|r| r.0))
    }

    /// Get the expiration timestamp for a consent.
    pub async fn get_consent_expires_at(
        &self,
        consent_id: Uuid,
    ) -> anyhow::Result<Option<DateTime<Utc>>> {
        let row: Option<(Option<DateTime<Utc>>,)> =
            sqlx::query_as("SELECT expires_at FROM mock_consent_state WHERE consent_id = $1")
                .bind(consent_id)
                .fetch_optional(self.pool.as_ref())
                .await?;
        Ok(row.and_then(|r| r.0))
    }

    /// Check if a consent is revoked.
    pub async fn is_consent_revoked(&self, consent_id: Uuid) -> anyhow::Result<bool> {
        let row: Option<(bool,)> = sqlx::query_as(
            "SELECT revoked_at IS NOT NULL FROM mock_consent_state WHERE consent_id = $1",
        )
        .bind(consent_id)
        .fetch_optional(self.pool.as_ref())
        .await?;
        Ok(row.is_some_and(|r| r.0))
    }

    /// Revoke a consent and delete all linked data (cascades via FK).
    pub async fn revoke_and_delete(&self, consent_id: Uuid) -> anyhow::Result<()> {
        // Delete from mock_consent_state cascades to accounts, transactions, generation_state
        sqlx::query("DELETE FROM mock_consent_state WHERE consent_id = $1")
            .bind(consent_id)
            .execute(self.pool.as_ref())
            .await?;
        Ok(())
    }

    // ── Accounts ───────────────────────────────────────────────────────

    /// Check if accounts have been generated for the given consent.
    pub async fn has_accounts(&self, consent_id: Uuid) -> anyhow::Result<bool> {
        let row: (bool,) =
            sqlx::query_as("SELECT EXISTS(SELECT 1 FROM mock_accounts WHERE consent_id = $1)")
                .bind(consent_id)
                .fetch_one(self.pool.as_ref())
                .await?;
        Ok(row.0)
    }

    /// Store generated accounts for a consent.
    pub async fn store_accounts(
        &self,
        consent_id: Uuid,
        accounts: &[SerializableAccount],
    ) -> anyhow::Result<()> {
        for acc in accounts {
            sqlx::query(
                "INSERT INTO mock_accounts (consent_id, account_id, name, official_name, mask, urn)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (consent_id, account_id) DO NOTHING",
            )
            .bind(consent_id)
            .bind(acc.id)
            .bind(&acc.name)
            .bind(&acc.official_name)
            .bind(&acc.mask)
            .bind(&acc.urn)
            .execute(self.pool.as_ref())
            .await?;
        }
        Ok(())
    }

    /// Load accounts for a consent.
    pub async fn load_accounts(
        &self,
        consent_id: Uuid,
    ) -> anyhow::Result<Vec<SerializableAccount>> {
        let rows: Vec<(
            Uuid,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
        )> = sqlx::query_as(
            "SELECT account_id, name, official_name, mask, urn
                 FROM mock_accounts
                 WHERE consent_id = $1
                 ORDER BY account_id",
        )
        .bind(consent_id)
        .fetch_all(self.pool.as_ref())
        .await?;

        Ok(rows
            .into_iter()
            .map(|(id, name, official_name, mask, urn)| SerializableAccount {
                id,
                name,
                official_name,
                mask,
                urn,
            })
            .collect())
    }

    /// List all account IDs for a consent.
    pub async fn list_account_ids(&self, consent_id: Uuid) -> anyhow::Result<Vec<Uuid>> {
        let rows: Vec<(Uuid,)> = sqlx::query_as(
            "SELECT account_id FROM mock_accounts WHERE consent_id = $1 ORDER BY account_id",
        )
        .bind(consent_id)
        .fetch_all(self.pool.as_ref())
        .await?;
        Ok(rows.into_iter().map(|r| r.0).collect())
    }

    // ── Transactions ───────────────────────────────────────────────────

    /// Store generated transactions (idempotent via ON CONFLICT DO NOTHING).
    pub async fn store_transactions(
        &self,
        consent_id: Uuid,
        account_id: Uuid,
        transactions: &[SerializableTransaction],
    ) -> anyhow::Result<()> {
        for tx in transactions {
            sqlx::query(
                "INSERT INTO mock_transactions
                     (id, consent_id, account_id, bic, currency, amount_base, amount_atto,
                      initiation_date, settlement_date, name, is_pending, is_cancelled, is_spending)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
                 ON CONFLICT (id) DO NOTHING",
            )
            .bind(tx.id)
            .bind(consent_id)
            .bind(account_id)
            .bind(&tx.bank_identifier)
            .bind(&tx.currency)
            .bind(tx.amount_base as i64)
            .bind(tx.amount_atto as i64)
            .bind(tx.initiation_date)
            .bind(tx.settlement_date)
            .bind(&tx.name)
            .bind(tx.is_pending)
            .bind(tx.is_cancelled)
            .bind(tx.is_spending)
            .execute(self.pool.as_ref())
            .await?;
        }
        Ok(())
    }

    /// Load a page of transactions in the window, ordered by initiation_date.
    ///
    /// The window is `[start_date, end_date)` on the initiation date, **plus
    /// every still-pending transaction and every transaction settled since
    /// `start_date`**, whatever their initiation date. A continuation resumes
    /// from the previous window's end, and the sync adapter reads a mutable
    /// (pending) record that stops appearing as removed: a pending record
    /// initiated before the cursor must therefore keep appearing until it
    /// settles, and appear once more when it does, so its settlement is
    /// reported as a modification rather than a disappearance (the same
    /// contract the Yapily and Teller cursors keep with their
    /// `oldest_mutable_tx`). A cancelled record is excluded outright, which
    /// the adapter reports as removed — the right reading of a cancellation.
    pub async fn load_transactions_page(
        &self,
        consent_id: Uuid,
        account_id: Uuid,
        start_date: Option<DateTime<Utc>>,
        end_date: DateTime<Utc>,
        offset: i64,
        limit: i64,
    ) -> anyhow::Result<Vec<SerializableTransaction>> {
        let rows: Vec<(
            Uuid,   // id
            String, // bic
            String, // currency
            i64,    // amount_base
            i64,    // amount_atto
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
            String, // name
            bool,
            bool,
            bool,
        )> = sqlx::query_as(
            "SELECT id, bic, currency, amount_base, amount_atto,
                    initiation_date, settlement_date, name,
                    is_pending, is_cancelled, is_spending
             FROM mock_transactions
             WHERE consent_id = $1
               AND account_id = $2
               AND ($3::timestamptz IS NULL
                    OR initiation_date >= $3
                    OR is_pending = TRUE
                    OR settlement_date >= $3)
               AND initiation_date < $4
               AND is_cancelled = FALSE
             ORDER BY initiation_date ASC NULLS LAST
             LIMIT $5 OFFSET $6",
        )
        .bind(consent_id)
        .bind(account_id)
        .bind(start_date)
        .bind(end_date)
        .bind(limit)
        .bind(offset)
        .fetch_all(self.pool.as_ref())
        .await?;

        Ok(rows.into_iter().map(Self::row_to_transaction).collect())
    }

    /// Load one page of a raw read (RFC-0021): every transaction of the
    /// account whose settlement date, or initiation date when it has not
    /// settled, lies in `[start, end)`. Unlike
    /// [`Self::load_transactions_page`] nothing is left out: cancelled
    /// records are returned, and a pending one is not carried from before
    /// the range. Ordered by id, so offset paging is stable while the
    /// generator adds rows (ids are UUID v7, and new rows sort last).
    pub async fn load_raw_transactions_page(
        &self,
        consent_id: Uuid,
        account_id: Uuid,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        offset: i64,
        limit: i64,
    ) -> anyhow::Result<Vec<SerializableTransaction>> {
        let rows: Vec<(
            Uuid,   // id
            String, // bic
            String, // currency
            i64,    // amount_base
            i64,    // amount_atto
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
            String, // name
            bool,
            bool,
            bool,
        )> = sqlx::query_as(
            "SELECT id, bic, currency, amount_base, amount_atto,
                    initiation_date, settlement_date, name,
                    is_pending, is_cancelled, is_spending
             FROM mock_transactions
             WHERE consent_id = $1
               AND account_id = $2
               AND COALESCE(settlement_date, initiation_date) >= $3
               AND COALESCE(settlement_date, initiation_date) < $4
             ORDER BY id ASC
             LIMIT $5 OFFSET $6",
        )
        .bind(consent_id)
        .bind(account_id)
        .bind(start)
        .bind(end)
        .bind(limit)
        .bind(offset)
        .fetch_all(self.pool.as_ref())
        .await?;

        Ok(rows.into_iter().map(Self::row_to_transaction).collect())
    }

    /// Count transactions in the window (same window as
    /// [`Self::load_transactions_page`]).
    pub async fn count_transactions(
        &self,
        consent_id: Uuid,
        account_id: Uuid,
        start_date: Option<DateTime<Utc>>,
        end_date: DateTime<Utc>,
    ) -> anyhow::Result<i64> {
        let row: (i64,) = sqlx::query_as(
            "SELECT COUNT(*)
             FROM mock_transactions
             WHERE consent_id = $1
               AND account_id = $2
               AND ($3::timestamptz IS NULL
                    OR initiation_date >= $3
                    OR is_pending = TRUE
                    OR settlement_date >= $3)
               AND initiation_date < $4
               AND is_cancelled = FALSE",
        )
        .bind(consent_id)
        .bind(account_id)
        .bind(start_date)
        .bind(end_date)
        .fetch_one(self.pool.as_ref())
        .await?;

        Ok(row.0)
    }

    // ── Settlement operations ──────────────────────────────────────────

    /// Find all pending transactions for a consent+account pair.
    pub async fn find_pending_transactions(
        &self,
        consent_id: Uuid,
        account_id: Uuid,
    ) -> anyhow::Result<Vec<SerializableTransaction>> {
        let rows: Vec<(
            Uuid,
            String,
            String,
            i64,
            i64,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
            String,
            bool,
            bool,
            bool,
        )> = sqlx::query_as(
            "SELECT id, bic, currency, amount_base, amount_atto,
                    initiation_date, settlement_date, name,
                    is_pending, is_cancelled, is_spending
             FROM mock_transactions
             WHERE consent_id = $1
               AND account_id = $2
               AND is_pending = TRUE
             ORDER BY initiation_date ASC NULLS LAST",
        )
        .bind(consent_id)
        .bind(account_id)
        .fetch_all(self.pool.as_ref())
        .await?;

        Ok(rows.into_iter().map(Self::row_to_transaction).collect())
    }

    /// Update a transaction's settlement status.
    pub async fn update_transaction_status(
        &self,
        tx_id: Uuid,
        is_pending: bool,
        is_cancelled: bool,
        settlement_date: Option<DateTime<Utc>>,
    ) -> anyhow::Result<()> {
        sqlx::query(
            "UPDATE mock_transactions
             SET is_pending = $2, is_cancelled = $3, settlement_date = $4
             WHERE id = $1",
        )
        .bind(tx_id)
        .bind(is_pending)
        .bind(is_cancelled)
        .bind(settlement_date)
        .execute(self.pool.as_ref())
        .await?;
        Ok(())
    }

    // ── Generation state ──────────────────────────────────────────────

    /// Get the last generated epoch hour for a consent+account pair.
    pub async fn get_last_generated_hour(
        &self,
        consent_id: Uuid,
        account_id: Uuid,
    ) -> anyhow::Result<i64> {
        let row: Option<(i64,)> = sqlx::query_as(
            "SELECT last_generated_hour FROM mock_generation_state
             WHERE consent_id = $1 AND account_id = $2",
        )
        .bind(consent_id)
        .bind(account_id)
        .fetch_optional(self.pool.as_ref())
        .await?;
        Ok(row.map_or(0, |r| r.0))
    }

    /// Update the last generated epoch hour for a consent+account pair.
    pub async fn set_last_generated_hour(
        &self,
        consent_id: Uuid,
        account_id: Uuid,
        hour: i64,
    ) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO mock_generation_state (consent_id, account_id, last_generated_hour)
             VALUES ($1, $2, $3)
             ON CONFLICT (consent_id, account_id) DO UPDATE
                SET last_generated_hour = $3",
        )
        .bind(consent_id)
        .bind(account_id)
        .bind(hour)
        .execute(self.pool.as_ref())
        .await?;
        Ok(())
    }

    // ── Discovery (for background jobs) ────────────────────────────────

    /// List active (non-expired, non-revoked) consent IDs.
    pub async fn list_active_consent_ids(&self) -> anyhow::Result<Vec<Uuid>> {
        let rows: Vec<(Uuid,)> = sqlx::query_as(
            "SELECT consent_id FROM mock_consent_state
             WHERE revoked_at IS NULL
               AND (expires_at IS NULL OR expires_at > NOW())",
        )
        .fetch_all(self.pool.as_ref())
        .await?;
        Ok(rows.into_iter().map(|r| r.0).collect())
    }

    // ── Helpers ────────────────────────────────────────────────────────

    fn row_to_transaction(
        row: (
            Uuid,
            String,
            String,
            i64,
            i64,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
            String,
            bool,
            bool,
            bool,
        ),
    ) -> SerializableTransaction {
        SerializableTransaction {
            id: row.0,
            bank_identifier: row.1,
            currency: row.2,
            amount_base: row.3 as u64,
            amount_atto: row.4 as u64,
            initiation_date: row.5,
            settlement_date: row.6,
            name: row.7,
            is_pending: row.8,
            is_cancelled: row.9,
            is_spending: row.10,
        }
    }
}
