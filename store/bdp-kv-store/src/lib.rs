//! Backend-agnostic key-value store trait.
//!
//! Provides the [`KvStore`] trait that abstracts over storage backends
//! (RocksDB, in-memory, Redis, etc.). Each instance represents a single
//! logical namespace — a column family in RocksDB, a key prefix in Redis,
//! or a separate `HashMap` in memory.
//!
//! Values are raw bytes; serialization is the caller's responsibility.
//! TTL is configured at construction time by the backend.

use std::future::Future;
use std::time::Duration;

/// Error type for key-value store operations.
#[derive(Debug, thiserror::Error)]
pub enum KvError {
    /// A serialization or deserialization error.
    #[error("Serialization error: {0}")]
    Serialization(String),

    /// A backend-specific error (RocksDB, Redis, I/O, etc.).
    #[error("Backend error: {0}")]
    Backend(String),
}

/// A single key-value namespace.
///
/// Maps to a column family in RocksDB, a key prefix in Redis,
/// or a `HashMap` in the in-memory backend.
///
/// Values are raw bytes. Serialization is the caller's responsibility.
/// TTL (if configured) is applied transparently by the backend.
pub trait KvStore: Send + Sync {
    /// Retrieve a value by key. Returns `None` if the key does not exist
    /// (or has expired).
    fn get(&self, key: &[u8]) -> impl Future<Output = Result<Option<Vec<u8>>, KvError>> + Send;

    /// Store a value at the given key, replacing any existing value.
    fn put(&self, key: &[u8], value: &[u8]) -> impl Future<Output = Result<(), KvError>> + Send;

    /// Delete a key. No-op if the key does not exist.
    fn delete(&self, key: &[u8]) -> impl Future<Output = Result<(), KvError>> + Send;

    /// Iterate all live key-value pairs in this namespace.
    ///
    /// Used for predicate-based searches (e.g., consent store's `find_by`).
    /// Expired entries (if TTL is configured) are excluded.
    fn list_all(&self) -> impl Future<Output = Result<Vec<(Vec<u8>, Vec<u8>)>, KvError>> + Send;
}

/// Configuration for a namespace within a KV backend.
#[derive(Debug, Clone)]
pub struct NamespaceConfig {
    /// Namespace name (maps to CF name in RocksDB, key prefix in Redis, etc.).
    pub name: String,
    /// Optional TTL — entries expire after this duration.
    /// `None` means entries persist indefinitely.
    pub ttl: Option<Duration>,
}

impl NamespaceConfig {
    /// Create a namespace with no TTL (entries persist indefinitely).
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            ttl: None,
        }
    }

    /// Set a TTL on this namespace.
    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = Some(ttl);
        self
    }
}

// ── Reusable test utilities ────────────────────────────────────────────

/// Generic test functions that verify `KvStore` contract compliance.
///
/// Any backend can reuse these to confirm correct behaviour.
#[cfg(any(test, feature = "test-utils"))]
pub mod test_utils {
    use super::*;

    pub async fn test_basic_roundtrip(store: &impl KvStore) {
        store.put(b"key1", b"value1").await.unwrap();
        let val = store.get(b"key1").await.unwrap();
        assert_eq!(val, Some(b"value1".to_vec()));
    }

    pub async fn test_get_missing_returns_none(store: &impl KvStore) {
        let val = store.get(b"nonexistent").await.unwrap();
        assert!(val.is_none());
    }

    pub async fn test_put_overwrites(store: &impl KvStore) {
        store.put(b"key1", b"v1").await.unwrap();
        store.put(b"key1", b"v2").await.unwrap();
        let val = store.get(b"key1").await.unwrap();
        assert_eq!(val, Some(b"v2".to_vec()));
    }

    pub async fn test_delete(store: &impl KvStore) {
        store.put(b"key1", b"value1").await.unwrap();
        store.delete(b"key1").await.unwrap();
        let val = store.get(b"key1").await.unwrap();
        assert!(val.is_none());
    }

    pub async fn test_delete_missing_is_noop(store: &impl KvStore) {
        // Should not error.
        store.delete(b"nonexistent").await.unwrap();
    }

    pub async fn test_list_all(store: &impl KvStore) {
        store.put(b"a", b"1").await.unwrap();
        store.put(b"b", b"2").await.unwrap();
        let mut entries = store.list_all().await.unwrap();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0], (b"a".to_vec(), b"1".to_vec()));
        assert_eq!(entries[1], (b"b".to_vec(), b"2".to_vec()));
    }

    pub async fn test_list_all_empty(store: &impl KvStore) {
        let entries = store.list_all().await.unwrap();
        assert!(entries.is_empty());
    }
}
