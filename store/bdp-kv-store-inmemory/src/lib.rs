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

use bdp_kv_store::{CasOutcome, KvError, KvStore, NamespaceConfig, Versioned};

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
/// A stored value: bytes, write time, version.
type Entry = (Vec<u8>, Instant, u64);

#[derive(Clone)]
pub struct InMemoryNamespace {
    data: Arc<RwLock<HashMap<Vec<u8>, Entry>>>,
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
            Some((value, stored_at, _)) => {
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
        let version = match data.get(key) {
            Some((_, stored_at, v)) if !self.is_expired(*stored_at) => v + 1,
            _ => 1,
        };
        data.insert(key.to_vec(), (value.to_vec(), Instant::now(), version));

        // Evict expired entries on write (amortized cleanup).
        if self.ttl.is_some() {
            data.retain(|_, (_, stored_at, _)| !self.is_expired(*stored_at));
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
            .filter(|(_, (_, stored_at, _))| !self.is_expired(*stored_at))
            .map(|(k, (v, _, _))| (k.clone(), v.clone()))
            .collect();
        Ok(entries)
    }

    async fn list_keys_with_prefix(&self, prefix: &[u8]) -> Result<Vec<Vec<u8>>, KvError> {
        let data = self.data.read().await;
        Ok(data
            .iter()
            .filter(|(k, (_, stored_at, _))| k.starts_with(prefix) && !self.is_expired(*stored_at))
            .map(|(k, _)| k.clone())
            .collect())
    }

    async fn get_versioned(&self, key: &[u8]) -> Result<Option<Versioned>, KvError> {
        let data = self.data.read().await;
        Ok(match data.get(key) {
            Some((value, stored_at, version)) if !self.is_expired(*stored_at) => Some(Versioned {
                value: value.clone(),
                version: *version,
            }),
            _ => None,
        })
    }

    async fn put_if_version(
        &self,
        key: &[u8],
        expected: Option<u64>,
        value: &[u8],
    ) -> Result<CasOutcome, KvError> {
        let mut data = self.data.write().await;
        let current = match data.get(key) {
            Some((v, stored_at, version)) if !self.is_expired(*stored_at) => Some(Versioned {
                value: v.clone(),
                version: *version,
            }),
            _ => None,
        };
        if current.as_ref().map(|c| c.version) != expected {
            return Ok(CasOutcome::Conflict { current });
        }
        let version = expected.map_or(1, |v| v + 1);
        data.insert(key.to_vec(), (value.to_vec(), Instant::now(), version));
        Ok(CasOutcome::Stored { version })
    }

    async fn rewrite_if_version(
        &self,
        key: &[u8],
        expected: u64,
        value: &[u8],
    ) -> Result<CasOutcome, KvError> {
        let mut data = self.data.write().await;
        let (current, stored_at) = match data.get(key) {
            Some((v, stored_at, version)) if !self.is_expired(*stored_at) => (
                Some(Versioned {
                    value: v.clone(),
                    version: *version,
                }),
                *stored_at,
            ),
            _ => return Ok(CasOutcome::Conflict { current: None }),
        };
        if current.as_ref().map(|c| c.version) != Some(expected) {
            return Ok(CasOutcome::Conflict { current });
        }
        let version = expected + 1;
        // The write time is the deadline's anchor and stays put.
        data.insert(key.to_vec(), (value.to_vec(), stored_at, version));
        Ok(CasOutcome::Stored { version })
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
    async fn test_cas_contract() {
        let b = make_backend(None);
        test_utils::test_cas_insert_only_when_absent(&b.namespace("test")).await;
        let b = make_backend(None);
        test_utils::test_cas_update_requires_current_version(&b.namespace("test")).await;
        let b = make_backend(None);
        test_utils::test_plain_put_bumps_version(&b.namespace("test")).await;
    }

    #[tokio::test]
    async fn test_rewrite_contract() {
        let b = make_backend(None);
        test_utils::test_rewrite_if_version_requires_current_version(&b.namespace("test")).await;
        let ttl = Duration::from_millis(80);
        let b = make_backend(Some(ttl));
        test_utils::test_rewrite_if_version_keeps_the_deadline(&b.namespace("test"), ttl).await;
    }

    #[tokio::test]
    async fn test_cas_treats_expired_as_absent() {
        let b = InMemoryBackend::open(&[
            NamespaceConfig::new("ttl").with_ttl(std::time::Duration::from_millis(20))
        ]);
        let ns = b.namespace("ttl");
        assert_eq!(
            ns.put_if_version(b"k", None, b"v1").await.unwrap(),
            CasOutcome::Stored { version: 1 }
        );
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        assert_eq!(ns.get_versioned(b"k").await.unwrap(), None);
        assert_eq!(
            ns.put_if_version(b"k", Some(1), b"v2").await.unwrap(),
            CasOutcome::Conflict { current: None }
        );
        assert_eq!(
            ns.put_if_version(b"k", None, b"v2").await.unwrap(),
            CasOutcome::Stored { version: 1 }
        );
    }

    #[tokio::test]
    async fn test_list_all_empty() {
        let b = make_backend(None);
        test_utils::test_list_all_empty(&b.namespace("test")).await;
    }

    #[tokio::test]
    async fn test_list_keys_with_prefix() {
        // A one-second TTL: the shared contract test sleeps past it to
        // assert expired rows are excluded.
        let b = InMemoryBackend::open(&[
            NamespaceConfig::new("prefix").with_ttl(Duration::from_secs(1))
        ]);
        test_utils::test_list_keys_with_prefix(&b.namespace("prefix")).await;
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
