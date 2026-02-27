//! In-memory key-value store backend.
//!
//! Suitable for development, testing, and single-instance deployments.
//! Data is lost on restart.
//!
//! Optional per-namespace TTL is supported: expired entries are filtered
//! on reads and evicted on writes.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::RwLock;

use bdp_kv_store::{KvError, KvStore, NamespaceConfig};

// ── InMemoryBackend ────────────────────────────────────────────────────

/// In-memory KV backend with optional per-namespace TTL.
pub struct InMemoryBackend {
    namespaces: HashMap<String, InMemoryNamespace>,
}

impl InMemoryBackend {
    /// Create a new backend with the given namespace configurations.
    pub fn open(configs: &[NamespaceConfig]) -> Self {
        let namespaces = configs
            .iter()
            .map(|cfg| {
                (
                    cfg.name.clone(),
                    InMemoryNamespace {
                        data: Arc::new(RwLock::new(HashMap::new())),
                        ttl: cfg.ttl,
                    },
                )
            })
            .collect();
        Self { namespaces }
    }

    /// Get a namespace handle by name.
    ///
    /// # Panics
    ///
    /// Panics if the namespace was not declared in `open()`.
    pub fn namespace(&self, name: &str) -> InMemoryNamespace {
        self.namespaces
            .get(name)
            .cloned()
            .unwrap_or_else(|| panic!("namespace not found: {name}"))
    }
}

// ── InMemoryNamespace ──────────────────────────────────────────────────

/// A single namespace within the in-memory backend.
///
/// Cheap to clone (wraps `Arc`).
#[derive(Clone)]
pub struct InMemoryNamespace {
    data: Arc<RwLock<HashMap<Vec<u8>, (Vec<u8>, Instant)>>>,
    ttl: Option<Duration>,
}

impl InMemoryNamespace {
    /// Check whether an entry has expired.
    fn is_expired(&self, stored_at: Instant) -> bool {
        match self.ttl {
            Some(ttl) => stored_at.elapsed() > ttl,
            None => false,
        }
    }
}

impl KvStore for InMemoryNamespace {
    async fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, KvError> {
        let data = self.data.read().await;
        match data.get(key) {
            Some((value, stored_at)) => {
                if self.is_expired(*stored_at) {
                    Ok(None)
                } else {
                    Ok(Some(value.clone()))
                }
            }
            None => Ok(None),
        }
    }

    async fn put(&self, key: &[u8], value: &[u8]) -> Result<(), KvError> {
        let mut data = self.data.write().await;
        data.insert(key.to_vec(), (value.to_vec(), Instant::now()));

        // Evict expired entries on write (amortized cleanup).
        if self.ttl.is_some() {
            data.retain(|_, (_, stored_at)| !self.is_expired(*stored_at));
        }

        Ok(())
    }

    async fn delete(&self, key: &[u8]) -> Result<(), KvError> {
        let mut data = self.data.write().await;
        data.remove(key);
        Ok(())
    }

    async fn list_all(&self) -> Result<Vec<(Vec<u8>, Vec<u8>)>, KvError> {
        let data = self.data.read().await;
        let entries = data
            .iter()
            .filter(|(_, (_, stored_at))| !self.is_expired(*stored_at))
            .map(|(k, (v, _))| (k.clone(), v.clone()))
            .collect();
        Ok(entries)
    }
}

// ── Tests ──────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use bdp_kv_store::test_utils;

    fn make_backend(ttl: Option<Duration>) -> InMemoryBackend {
        InMemoryBackend::open(&[NamespaceConfig {
            name: "test".to_string(),
            ttl,
        }])
    }

    #[tokio::test]
    async fn test_basic_roundtrip() {
        let b = make_backend(None);
        test_utils::test_basic_roundtrip(&b.namespace("test")).await;
    }

    #[tokio::test]
    async fn test_get_missing_returns_none() {
        let b = make_backend(None);
        test_utils::test_get_missing_returns_none(&b.namespace("test")).await;
    }

    #[tokio::test]
    async fn test_put_overwrites() {
        let b = make_backend(None);
        test_utils::test_put_overwrites(&b.namespace("test")).await;
    }

    #[tokio::test]
    async fn test_delete() {
        let b = make_backend(None);
        test_utils::test_delete(&b.namespace("test")).await;
    }

    #[tokio::test]
    async fn test_delete_missing_is_noop() {
        let b = make_backend(None);
        test_utils::test_delete_missing_is_noop(&b.namespace("test")).await;
    }

    #[tokio::test]
    async fn test_list_all() {
        let b = make_backend(None);
        test_utils::test_list_all(&b.namespace("test")).await;
    }

    #[tokio::test]
    async fn test_list_all_empty() {
        let b = make_backend(None);
        test_utils::test_list_all_empty(&b.namespace("test")).await;
    }

    #[tokio::test]
    async fn test_no_ttl_keeps_entries() {
        let b = make_backend(None);
        let ns = b.namespace("test");
        ns.put(b"key", b"value").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let val = ns.get(b"key").await.unwrap();
        assert_eq!(val, Some(b"value".to_vec()));
    }

    #[tokio::test]
    async fn test_ttl_expires_on_get() {
        let b = make_backend(Some(Duration::from_millis(10)));
        let ns = b.namespace("test");
        ns.put(b"key", b"value").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let val = ns.get(b"key").await.unwrap();
        assert!(val.is_none(), "expected expired entry to return None");
    }

    #[tokio::test]
    async fn test_ttl_excludes_from_list_all() {
        let b = make_backend(Some(Duration::from_millis(10)));
        let ns = b.namespace("test");
        ns.put(b"key", b"value").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let entries = ns.list_all().await.unwrap();
        assert!(
            entries.is_empty(),
            "expected expired entries excluded from list_all"
        );
    }

    #[tokio::test]
    async fn test_separate_namespaces() {
        let backend =
            InMemoryBackend::open(&[NamespaceConfig::new("ns1"), NamespaceConfig::new("ns2")]);
        let ns1 = backend.namespace("ns1");
        let ns2 = backend.namespace("ns2");

        ns1.put(b"key", b"val1").await.unwrap();
        ns2.put(b"key", b"val2").await.unwrap();

        assert_eq!(ns1.get(b"key").await.unwrap(), Some(b"val1".to_vec()));
        assert_eq!(ns2.get(b"key").await.unwrap(), Some(b"val2".to_vec()));
    }
}
