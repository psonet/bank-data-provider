//! RocksDB-backed store for generated fake bank data.
//!
//! Keeps generated accounts and transactions in a separate RocksDB instance
//! (distinct from the consent/snapshot store). This ensures that the same
//! consent token always returns identical data across server restarts.

use std::path::Path;
use std::sync::Arc;

use rocksdb::{ColumnFamilyDescriptor, Options, DB};
use serde::{Deserialize, Serialize};

use chrono::{DateTime, Utc};

// ── Column family names ────────────────────────────────────────────────

/// Accounts keyed by consent_token.
const CF_ACCOUNTS: &str = "fake_accounts";
/// Transactions keyed by `{consent_token}:{account_id}`.
const CF_TRANSACTIONS: &str = "fake_transactions";

// ── Serializable domain types ──────────────────────────────────────────

/// Serializable account for RocksDB storage.
///
/// Maps to/from [`bdp_core::account::Account`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SerializableAccount {
    pub id: String,
    pub name: Option<String>,
    pub official_name: Option<String>,
    pub mask: Option<String>,
    pub urn: Option<String>,
}

impl From<SerializableAccount> for bdp_core::account::Account {
    fn from(a: SerializableAccount) -> Self {
        Self {
            id: a.id,
            name: a.name,
            official_name: a.official_name,
            mask: a.mask,
            urn: a.urn,
        }
    }
}

impl From<&bdp_core::account::Account> for SerializableAccount {
    fn from(a: &bdp_core::account::Account) -> Self {
        Self {
            id: a.id.clone(),
            name: a.name.clone(),
            official_name: a.official_name.clone(),
            mask: a.mask.clone(),
            urn: a.urn.clone(),
        }
    }
}

/// Serializable transaction for RocksDB storage.
///
/// Maps to/from [`bdp_core::transaction::Transaction`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SerializableTransaction {
    pub id: String,
    pub bic: String,
    pub currency: String,
    pub amount_base: u64,
    pub amount_atto: u64,
    pub initiation_date: Option<DateTime<Utc>>,
    pub settlement_date: Option<DateTime<Utc>>,
    pub name: String,
    pub is_pending: bool,
    pub is_spending: bool,
}

// ── FakeBankDataStore ──────────────────────────────────────────────────

/// RocksDB store for fake generated bank data.
///
/// Uses two column families:
/// - `fake_accounts`: `{consent_token}` → JSON `Vec<SerializableAccount>`
/// - `fake_transactions`: `{consent_token}:{account_id}` → JSON `Vec<SerializableTransaction>`
pub struct FakeBankDataStore {
    db: Arc<DB>,
}

impl FakeBankDataStore {
    /// Open (or create) the RocksDB database.
    pub fn open(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let mut opts = Options::default();
        opts.create_if_missing(true);
        opts.create_missing_column_families(true);

        let cfs = vec![
            ColumnFamilyDescriptor::new(CF_ACCOUNTS, Options::default()),
            ColumnFamilyDescriptor::new(CF_TRANSACTIONS, Options::default()),
        ];
        let db = DB::open_cf_descriptors(&opts, path, cfs)?;

        Ok(Self { db: Arc::new(db) })
    }

    // ── Accounts ───────────────────────────────────────────────────────

    /// Check if accounts have been generated for the given consent token.
    pub fn has_accounts(&self, consent_token: &str) -> anyhow::Result<bool> {
        let cf = self
            .db
            .cf_handle(CF_ACCOUNTS)
            .ok_or_else(|| anyhow::anyhow!("CF not found: {}", CF_ACCOUNTS))?;
        Ok(self.db.get_cf(cf, consent_token.as_bytes())?.is_some())
    }

    /// Store generated accounts for a consent token.
    pub fn store_accounts(
        &self,
        consent_token: &str,
        accounts: &[SerializableAccount],
    ) -> anyhow::Result<()> {
        let cf = self
            .db
            .cf_handle(CF_ACCOUNTS)
            .ok_or_else(|| anyhow::anyhow!("CF not found: {}", CF_ACCOUNTS))?;
        let value = serde_json::to_vec(accounts)?;
        self.db.put_cf(cf, consent_token.as_bytes(), &value)?;
        Ok(())
    }

    /// Load accounts for a consent token.
    pub fn load_accounts(
        &self,
        consent_token: &str,
    ) -> anyhow::Result<Option<Vec<SerializableAccount>>> {
        let cf = self
            .db
            .cf_handle(CF_ACCOUNTS)
            .ok_or_else(|| anyhow::anyhow!("CF not found: {}", CF_ACCOUNTS))?;
        match self.db.get_cf(cf, consent_token.as_bytes())? {
            Some(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            None => Ok(None),
        }
    }

    // ── Transactions ───────────────────────────────────────────────────

    fn tx_key(consent_token: &str, account_id: &str) -> Vec<u8> {
        format!("{}:{}", consent_token, account_id).into_bytes()
    }

    /// Store generated transactions for a consent token and account.
    pub fn store_transactions(
        &self,
        consent_token: &str,
        account_id: &str,
        transactions: &[SerializableTransaction],
    ) -> anyhow::Result<()> {
        let cf = self
            .db
            .cf_handle(CF_TRANSACTIONS)
            .ok_or_else(|| anyhow::anyhow!("CF not found: {}", CF_TRANSACTIONS))?;
        let key = Self::tx_key(consent_token, account_id);
        let value = serde_json::to_vec(transactions)?;
        self.db.put_cf(cf, &key, &value)?;
        Ok(())
    }

    /// Load transactions for a consent token and account.
    pub fn load_transactions(
        &self,
        consent_token: &str,
        account_id: &str,
    ) -> anyhow::Result<Option<Vec<SerializableTransaction>>> {
        let cf = self
            .db
            .cf_handle(CF_TRANSACTIONS)
            .ok_or_else(|| anyhow::anyhow!("CF not found: {}", CF_TRANSACTIONS))?;
        let key = Self::tx_key(consent_token, account_id);
        match self.db.get_cf(cf, &key)? {
            Some(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store() -> (FakeBankDataStore, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = FakeBankDataStore::open(dir.path()).unwrap();
        (store, dir)
    }

    #[test]
    fn test_store_and_load_accounts() {
        let (store, _dir) = temp_store();
        let accounts = vec![
            SerializableAccount {
                id: "acc-1".to_string(),
                name: Some("Current Account".to_string()),
                official_name: Some("Fake Bank Current".to_string()),
                mask: Some("1234".to_string()),
                urn: Some("GB82WEST12345698765432".to_string()),
            },
            SerializableAccount {
                id: "acc-2".to_string(),
                name: Some("Savings".to_string()),
                official_name: None,
                mask: None,
                urn: None,
            },
        ];

        assert!(!store.has_accounts("token-1").unwrap());
        store.store_accounts("token-1", &accounts).unwrap();
        assert!(store.has_accounts("token-1").unwrap());

        let loaded = store.load_accounts("token-1").unwrap().unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].id, "acc-1");
        assert_eq!(loaded[1].id, "acc-2");
    }

    #[test]
    fn test_store_and_load_transactions() {
        let (store, _dir) = temp_store();
        let txs = vec![SerializableTransaction {
            id: "tx-1".to_string(),
            bic: "FAKEGB2L".to_string(),
            currency: "GBP".to_string(),
            amount_base: 42,
            amount_atto: 500_000_000_000_000_000,
            initiation_date: Some(Utc::now()),
            settlement_date: Some(Utc::now()),
            name: "Coffee Shop".to_string(),
            is_pending: false,
            is_spending: true,
        }];

        store.store_transactions("token-1", "acc-1", &txs).unwrap();
        let loaded = store
            .load_transactions("token-1", "acc-1")
            .unwrap()
            .unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id, "tx-1");
        assert_eq!(loaded[0].amount_base, 42);
    }

    #[test]
    fn test_separate_consent_tokens() {
        let (store, _dir) = temp_store();
        let accounts_a = vec![SerializableAccount {
            id: "acc-a".to_string(),
            name: Some("A".to_string()),
            official_name: None,
            mask: None,
            urn: None,
        }];
        let accounts_b = vec![SerializableAccount {
            id: "acc-b".to_string(),
            name: Some("B".to_string()),
            official_name: None,
            mask: None,
            urn: None,
        }];

        store.store_accounts("token-a", &accounts_a).unwrap();
        store.store_accounts("token-b", &accounts_b).unwrap();

        let loaded_a = store.load_accounts("token-a").unwrap().unwrap();
        let loaded_b = store.load_accounts("token-b").unwrap().unwrap();
        assert_eq!(loaded_a[0].id, "acc-a");
        assert_eq!(loaded_b[0].id, "acc-b");
    }

    #[test]
    fn test_persistence_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let accounts = vec![SerializableAccount {
            id: "acc-1".to_string(),
            name: Some("Persistent".to_string()),
            official_name: None,
            mask: None,
            urn: None,
        }];

        {
            let store = FakeBankDataStore::open(dir.path()).unwrap();
            store.store_accounts("token-1", &accounts).unwrap();
        }

        {
            let store = FakeBankDataStore::open(dir.path()).unwrap();
            let loaded = store.load_accounts("token-1").unwrap().unwrap();
            assert_eq!(loaded.len(), 1);
            assert_eq!(loaded[0].name, Some("Persistent".to_string()));
        }
    }
}
