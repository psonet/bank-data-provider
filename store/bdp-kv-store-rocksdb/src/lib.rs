//! RocksDB key-value store backend.
//!
//! Uses native per-column-family TTL via `open_cf_descriptors_with_ttl`
//! — no manual timestamps or prefix-scan eviction required. Expired
//! entries are removed automatically during RocksDB compaction.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rocksdb::{ColumnFamilyDescriptor, IteratorMode, Options, DB};

use bdp_kv_store::{KvError, KvStore, NamespaceConfig};

// ── RocksDbBackend ─────────────────────────────────────────────────────

/// RocksDB KV backend with per-namespace (column family) TTL.
///
/// Wraps a single `Arc<DB>` instance. Each namespace maps to a column
/// family. TTL is configured per-CF at open time; RocksDB handles
/// expiry during compaction.
pub struct RocksDbBackend {
    db: Arc<DB>,
}

impl RocksDbBackend {
    /// Open a RocksDB instance with the given namespace configurations.
    ///
    /// Each [`NamespaceConfig`] becomes a column family. Namespaces with
    /// `ttl: Some(d)` use RocksDB native TTL compaction; namespaces
    /// with `ttl: None` persist indefinitely.
    pub fn open(path: impl AsRef<Path>, configs: &[NamespaceConfig]) -> anyhow::Result<Self> {
        let mut opts = Options::default();
        opts.create_if_missing(true);
        opts.create_missing_column_families(true);

        let cfs: Vec<ColumnFamilyDescriptor> = configs
            .iter()
            .map(|cfg| {
                let mut cf_opts = Options::default();
                // Set prefix extractor for prefix iteration if needed.
                cf_opts.set_prefix_extractor(rocksdb::SliceTransform::create_noop());

                match cfg.ttl {
                    Some(ttl) => ColumnFamilyDescriptor::new_with_ttl(
                        &cfg.name,
                        cf_opts,
                        rocksdb::ColumnFamilyTtl::Duration(ttl),
                    ),
                    None => ColumnFamilyDescriptor::new_with_ttl(
                        &cfg.name,
                        cf_opts,
                        rocksdb::ColumnFamilyTtl::Disabled,
                    ),
                }
            })
            .collect();

        // Default TTL of ZERO is overridden per-CF by the descriptors above.
        let db = DB::open_cf_descriptors_with_ttl(&opts, path, cfs, Duration::ZERO)?;
        Ok(Self { db: Arc::new(db) })
    }

    /// Get a namespace handle by name.
    pub fn namespace(&self, name: &str) -> RocksDbNamespace {
        RocksDbNamespace {
            db: Arc::clone(&self.db),
            cf_name: name.to_string(),
        }
    }

    /// Return a reference to the underlying RocksDB handle.
    pub fn db(&self) -> &Arc<DB> {
        &self.db
    }
}

// ── RocksDbNamespace ───────────────────────────────────────────────────

/// A single namespace (column family) within the RocksDB backend.
///
/// Cheap to clone (wraps `Arc<DB>` + CF name).
#[derive(Clone)]
pub struct RocksDbNamespace {
    db: Arc<DB>,
    cf_name: String,
}

impl RocksDbNamespace {
    fn cf_handle(&self) -> Result<&rocksdb::ColumnFamily, KvError> {
        self.db
            .cf_handle(&self.cf_name)
            .ok_or_else(|| KvError::Backend(format!("Column family not found: {}", self.cf_name)))
    }
}

// rocksdb::Error is passed by value because `map_err` moves the error.
#[allow(clippy::needless_pass_by_value)]
fn rocks_err(e: rocksdb::Error) -> KvError {
    KvError::Backend(format!("RocksDB error: {}", e))
}

impl KvStore for RocksDbNamespace {
    async fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, KvError> {
        let cf = self.cf_handle()?;
        self.db.get_cf(cf, key).map_err(rocks_err)
    }

    async fn put(&self, key: &[u8], value: &[u8]) -> Result<(), KvError> {
        let cf = self.cf_handle()?;
        self.db.put_cf(cf, key, value).map_err(rocks_err)
    }

    async fn delete(&self, key: &[u8]) -> Result<(), KvError> {
        let cf = self.cf_handle()?;
        self.db.delete_cf(cf, key).map_err(rocks_err)
    }

    async fn list_all(&self) -> Result<Vec<(Vec<u8>, Vec<u8>)>, KvError> {
        let cf = self.cf_handle()?;
        let iter = self.db.iterator_cf(cf, IteratorMode::Start);
        let mut entries = Vec::new();
        for item in iter {
            let (k, v) = item.map_err(rocks_err)?;
            entries.push((k.to_vec(), v.to_vec()));
        }
        Ok(entries)
    }
}

// ── Tests ──────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use bdp_kv_store::test_utils;

    fn temp_backend(ttl: Option<Duration>) -> (RocksDbBackend, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let backend = RocksDbBackend::open(
            dir.path(),
            &[NamespaceConfig {
                name: "test".to_string(),
                ttl,
            }],
        )
        .unwrap();
        (backend, dir)
    }

    #[tokio::test]
    async fn test_basic_roundtrip() {
        let (b, _dir) = temp_backend(None);
        test_utils::test_basic_roundtrip(&b.namespace("test")).await;
    }

    #[tokio::test]
    async fn test_get_missing_returns_none() {
        let (b, _dir) = temp_backend(None);
        test_utils::test_get_missing_returns_none(&b.namespace("test")).await;
    }

    #[tokio::test]
    async fn test_put_overwrites() {
        let (b, _dir) = temp_backend(None);
        test_utils::test_put_overwrites(&b.namespace("test")).await;
    }

    #[tokio::test]
    async fn test_delete() {
        let (b, _dir) = temp_backend(None);
        test_utils::test_delete(&b.namespace("test")).await;
    }

    #[tokio::test]
    async fn test_delete_missing_is_noop() {
        let (b, _dir) = temp_backend(None);
        test_utils::test_delete_missing_is_noop(&b.namespace("test")).await;
    }

    #[tokio::test]
    async fn test_list_all() {
        let (b, _dir) = temp_backend(None);
        test_utils::test_list_all(&b.namespace("test")).await;
    }

    #[tokio::test]
    async fn test_list_all_empty() {
        let (b, _dir) = temp_backend(None);
        test_utils::test_list_all_empty(&b.namespace("test")).await;
    }

    #[tokio::test]
    async fn test_separate_namespaces() {
        let dir = tempfile::tempdir().unwrap();
        let backend = RocksDbBackend::open(
            dir.path(),
            &[NamespaceConfig::new("ns1"), NamespaceConfig::new("ns2")],
        )
        .unwrap();

        let ns1 = backend.namespace("ns1");
        let ns2 = backend.namespace("ns2");

        ns1.put(b"key", b"val1").await.unwrap();
        ns2.put(b"key", b"val2").await.unwrap();

        assert_eq!(ns1.get(b"key").await.unwrap(), Some(b"val1".to_vec()));
        assert_eq!(ns2.get(b"key").await.unwrap(), Some(b"val2".to_vec()));
    }

    #[tokio::test]
    async fn test_persistence_across_reopen() {
        let dir = tempfile::tempdir().unwrap();

        {
            let backend =
                RocksDbBackend::open(dir.path(), &[NamespaceConfig::new("test")]).unwrap();
            let ns = backend.namespace("test");
            ns.put(b"key", b"value").await.unwrap();
        }

        {
            let backend =
                RocksDbBackend::open(dir.path(), &[NamespaceConfig::new("test")]).unwrap();
            let ns = backend.namespace("test");
            let val = ns.get(b"key").await.unwrap();
            assert_eq!(val, Some(b"value".to_vec()));
        }
    }
}
