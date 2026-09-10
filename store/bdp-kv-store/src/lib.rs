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

/// A value together with the version the backend holds it at.
///
/// Versions start at 1 on the first write of a key and increase by one on
/// every write, conditional or not (RFC-0012).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Versioned {
    pub value: Vec<u8>,
    pub version: u64,
}

/// Outcome of a conditional write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CasOutcome {
    /// The write applied; the record is now at `version`.
    Stored { version: u64 },
    /// The precondition failed; `current` is what the backend holds now
    /// (`None` when the key is absent or expired).
    Conflict { current: Option<Versioned> },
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

    /// Retrieve a value with its version (RFC-0012). `None` if the key does
    /// not exist (or has expired).
    fn get_versioned(
        &self,
        key: &[u8],
    ) -> impl Future<Output = Result<Option<Versioned>, KvError>> + Send;

    /// Store `value` only if the key is at `expected` (RFC-0012):
    /// `None` requires the key to be absent (or expired); `Some(v)` requires
    /// the record to still be at version `v`. Never overwrites otherwise.
    ///
    /// Versions are per key and restart when the key is deleted or
    /// expires: `None` → `Some(1)` can happen twice in a key's life, so a
    /// handle held across a delete is not protected (ABA). On `Conflict`,
    /// `current` may be read by a second query after the failed write and
    /// can already be newer than the value that caused the conflict.
    fn put_if_version(
        &self,
        key: &[u8],
        expected: Option<u64>,
        value: &[u8],
    ) -> impl Future<Output = Result<CasOutcome, KvError>> + Send;

    /// Replace the value of the record at version `expected` **without
    /// renewing its creation time**: a rewrite in place, so a row in a TTL
    /// namespace keeps the deadline it already had. Otherwise exactly
    /// [`put_if_version`](Self::put_if_version) with `Some(expected)`: the
    /// version still advances, and a stale or absent record is a
    /// `Conflict`.
    ///
    /// For a re-encoding of what is already stored (the RFC-0014 re-wrap
    /// sweep), where the record's age must not change because its bytes
    /// did. The default resets the creation time; every shipped backend
    /// overrides it.
    fn rewrite_if_version(
        &self,
        key: &[u8],
        expected: u64,
        value: &[u8],
    ) -> impl Future<Output = Result<CasOutcome, KvError>> + Send {
        async move { self.put_if_version(key, Some(expected), value).await }
    }

    /// The live keys starting with `prefix`, without their values. The
    /// default lists everything and filters; backends with a range scan
    /// override it. Callers that only need to find or delete records use
    /// this instead of `list_all` so a namespace is never loaded into
    /// memory for a key match (RFC-0014 erasure).
    fn list_keys_with_prefix(
        &self,
        prefix: &[u8],
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, KvError>> + Send {
        async move {
            Ok(self
                .list_all()
                .await?
                .into_iter()
                .filter_map(|(k, _)| k.starts_with(prefix).then_some(k))
                .collect())
        }
    }
}

/// The smallest byte string greater than every string with `prefix`, or
/// `None` when the prefix is all `0xFF` (then there is no upper bound).
pub fn prefix_upper_bound(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut upper = prefix.to_vec();
    while let Some(last) = upper.pop() {
        if last < 0xFF {
            upper.push(last + 1);
            return Some(upper);
        }
    }
    None
}

#[cfg(test)]
mod prefix_upper_bound_tests {
    use super::prefix_upper_bound;

    #[test]
    fn test_prefix_upper_bound_increments_the_last_byte() {
        assert_eq!(prefix_upper_bound(b"ab"), Some(b"ac".to_vec()));
    }

    #[test]
    fn test_prefix_upper_bound_carries_the_increment_over_trailing_0xff_bytes() {
        assert_eq!(prefix_upper_bound(&[b'a', 0xFF, 0xFF]), Some(vec![b'b']));
    }

    #[test]
    fn test_prefix_upper_bound_all_0xff_bytes_has_no_upper_bound() {
        assert_eq!(prefix_upper_bound(&[0xFF, 0xFF, 0xFF]), None);
    }

    #[test]
    fn test_prefix_upper_bound_empty_prefix_has_no_upper_bound() {
        assert_eq!(prefix_upper_bound(&[]), None);
    }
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

    /// Contract for `list_keys_with_prefix`: exact-match and sibling
    /// prefixes, the all-`0xFF` prefix (no upper bound in
    /// `prefix_upper_bound`), and TTL-expired rows.
    ///
    /// The store passed in must have a TTL configured of at least one
    /// second (SQL backends only track TTL at whole-second granularity),
    /// since the last case sleeps past it and expects the row gone.
    pub async fn test_list_keys_with_prefix(store: &impl KvStore) {
        // Sibling prefixes: "ab" is a strict prefix of "abc" — "ab" must
        // return both keys, "abc" only the longer one.
        store.put(b"ab", b"1").await.unwrap();
        store.put(b"abc", b"2").await.unwrap();
        store.put(b"unrelated", b"3").await.unwrap();

        let mut ab = store.list_keys_with_prefix(b"ab").await.unwrap();
        ab.sort();
        assert_eq!(
            ab,
            vec![b"ab".to_vec(), b"abc".to_vec()],
            "the shorter prefix must return every key that extends it"
        );

        let abc = store.list_keys_with_prefix(b"abc").await.unwrap();
        assert_eq!(
            abc,
            vec![b"abc".to_vec()],
            "the longer prefix must exclude the shorter sibling key"
        );

        // A prefix of all 0xFF bytes has no upper bound: a range-scan
        // backend must fall back to an open-ended `key >= prefix` scan
        // rather than miss every match.
        let ff_prefix = vec![0xFF, 0xFF];
        let mut ff_extended = ff_prefix.clone();
        ff_extended.push(0x00);
        let non_matching = vec![0xFE, 0xFF];
        store.put(&ff_prefix, b"ff-exact").await.unwrap();
        store.put(&ff_extended, b"ff-extended").await.unwrap();
        store.put(&non_matching, b"not-ff-prefixed").await.unwrap();

        let mut ff_matches = store.list_keys_with_prefix(&ff_prefix).await.unwrap();
        ff_matches.sort();
        assert_eq!(
            ff_matches,
            vec![ff_prefix.clone(), ff_extended.clone()],
            "an all-0xFF prefix must still match every key it prefixes"
        );
        assert!(
            !ff_matches.contains(&non_matching),
            "a key sharing only a shorter prefix must not match"
        );

        // Expired rows are excluded, the same as `list_all`.
        store.put(b"expiring-key", b"soon-gone").await.unwrap();
        assert!(
            !store
                .list_keys_with_prefix(b"expiring-key")
                .await
                .unwrap()
                .is_empty(),
            "the row must be visible before it expires"
        );
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        assert!(
            store
                .list_keys_with_prefix(b"expiring-key")
                .await
                .unwrap()
                .is_empty(),
            "an expired row must not be returned by list_keys_with_prefix"
        );
    }

    // ── CAS (RFC-0012) ─────────────────────────────────────────────────

    pub async fn test_cas_insert_only_when_absent(store: &impl KvStore) {
        assert_eq!(
            store.put_if_version(b"k", None, b"v1").await.unwrap(),
            CasOutcome::Stored { version: 1 }
        );
        // A second absent-only insert conflicts and reports the record.
        assert_eq!(
            store.put_if_version(b"k", None, b"v2").await.unwrap(),
            CasOutcome::Conflict {
                current: Some(Versioned {
                    value: b"v1".to_vec(),
                    version: 1
                })
            }
        );
        assert_eq!(store.get(b"k").await.unwrap(), Some(b"v1".to_vec()));
    }

    pub async fn test_cas_update_requires_current_version(store: &impl KvStore) {
        store.put_if_version(b"k", None, b"v1").await.unwrap();
        assert_eq!(
            store.put_if_version(b"k", Some(1), b"v2").await.unwrap(),
            CasOutcome::Stored { version: 2 }
        );
        // Stale version: refused, the current record comes back.
        assert_eq!(
            store.put_if_version(b"k", Some(1), b"v3").await.unwrap(),
            CasOutcome::Conflict {
                current: Some(Versioned {
                    value: b"v2".to_vec(),
                    version: 2
                })
            }
        );
        // Wrong expectation on an absent key.
        assert_eq!(
            store
                .put_if_version(b"missing", Some(1), b"v")
                .await
                .unwrap(),
            CasOutcome::Conflict { current: None }
        );
        assert_eq!(
            store.get_versioned(b"k").await.unwrap(),
            Some(Versioned {
                value: b"v2".to_vec(),
                version: 2
            })
        );
        assert_eq!(store.get_versioned(b"missing").await.unwrap(), None);
    }

    /// `rewrite_if_version` behaves as `put_if_version` on versions.
    pub async fn test_rewrite_if_version_requires_current_version(store: &impl KvStore) {
        assert_eq!(
            store.rewrite_if_version(b"k", 1, b"v").await.unwrap(),
            CasOutcome::Conflict { current: None }
        );
        store.put_if_version(b"k", None, b"v1").await.unwrap();
        assert_eq!(
            store.rewrite_if_version(b"k", 1, b"v2").await.unwrap(),
            CasOutcome::Stored { version: 2 }
        );
        assert_eq!(
            store.rewrite_if_version(b"k", 1, b"v3").await.unwrap(),
            CasOutcome::Conflict {
                current: Some(Versioned {
                    value: b"v2".to_vec(),
                    version: 2
                })
            }
        );
        assert_eq!(
            store.get_versioned(b"k").await.unwrap(),
            Some(Versioned {
                value: b"v2".to_vec(),
                version: 2
            })
        );
    }

    /// On a namespace configured with `ttl`: a rewrite keeps the record's
    /// deadline where a conditional put renews it.
    pub async fn test_rewrite_if_version_keeps_the_deadline(store: &impl KvStore, ttl: Duration) {
        store
            .put_if_version(b"rewritten", None, b"v1")
            .await
            .unwrap();
        store.put_if_version(b"renewed", None, b"v1").await.unwrap();
        tokio::time::sleep(ttl / 2).await;
        assert_eq!(
            store
                .rewrite_if_version(b"rewritten", 1, b"v2")
                .await
                .unwrap(),
            CasOutcome::Stored { version: 2 }
        );
        assert_eq!(
            store
                .put_if_version(b"renewed", Some(1), b"v2")
                .await
                .unwrap(),
            CasOutcome::Stored { version: 2 }
        );
        // Past the original deadline, short of the renewed one.
        tokio::time::sleep(ttl / 2 + ttl / 4).await;
        assert_eq!(
            store.get(b"rewritten").await.unwrap(),
            None,
            "a rewrite must not extend the record's life"
        );
        assert_eq!(
            store.get(b"renewed").await.unwrap(),
            Some(b"v2".to_vec()),
            "a conditional put renews the deadline"
        );
    }

    pub async fn test_plain_put_bumps_version(store: &impl KvStore) {
        store.put(b"k", b"v1").await.unwrap();
        assert_eq!(store.get_versioned(b"k").await.unwrap().unwrap().version, 1);
        store.put(b"k", b"v2").await.unwrap();
        assert_eq!(store.get_versioned(b"k").await.unwrap().unwrap().version, 2);
        // A CAS on the version a plain put produced applies.
        assert_eq!(
            store.put_if_version(b"k", Some(2), b"v3").await.unwrap(),
            CasOutcome::Stored { version: 3 }
        );
        // Delete resets: the next write starts at 1 again.
        store.delete(b"k").await.unwrap();
        assert_eq!(
            store.put_if_version(b"k", None, b"v4").await.unwrap(),
            CasOutcome::Stored { version: 1 }
        );
    }
}
