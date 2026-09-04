//! Instance heartbeat with clone detection (RFC-0012 stage 3).
//!
//! Each instance draws a random `instance_id` at boot and, every
//! `interval`, writes `instances/<id>` with `put_if_version`, expecting the
//! version it wrote last. A guest restored from a snapshot of a running
//! instance carries the same id and the same expectation; the first of
//! the two to beat wins and the other's write conflicts. The loser sets
//! the shared [`Quarantine`] and stops. A record that disappears (a store
//! restored from backup) is treated the same way.

use std::time::Duration;

use bdp_integration::error::DomainError;
use bdp_integration::instance::Quarantine;
use bdp_kv_store::{CasOutcome, KvStore};
use rand_core::{OsRng, RngCore};

use crate::{kv_to_domain, versioned};

/// Format tag of a stored `Beat` (AR-5).
const BEAT_MAGIC: &[u8; 4] = b"BDPB";
const BEAT_VERSION: u8 = 1;

/// What one heartbeat writes.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct Beat {
    /// Unix seconds of this beat.
    at: i64,
    /// Beats since boot.
    count: u64,
}

/// One instance's heartbeat state.
pub struct Heartbeat<S> {
    store: S,
    instance_id: [u8; 16],
    /// Version of our record after our last beat; `None` before the first.
    expected: Option<u64>,
    count: u64,
    quarantine: Quarantine,
}

/// Why a beat quarantined the instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BeatOutcome {
    /// The record is ours and was advanced.
    Alive,
    /// Another writer holds our instance id: a clone or restored snapshot.
    Cloned { their_version: u64 },
    /// Our record is at an older version than we wrote: the store was
    /// restored from a backup taken after this instance booted.
    StoreRolledBack { their_version: u64 },
    /// Our record is gone: the store was rolled back or replaced.
    RecordLost,
}

impl<S: KvStore> Heartbeat<S> {
    /// A heartbeat for a freshly drawn instance id.
    pub fn new(store: S, quarantine: Quarantine) -> Self {
        let mut instance_id = [0u8; 16];
        OsRng.fill_bytes(&mut instance_id);
        Self::with_id(store, quarantine, instance_id)
    }

    /// A heartbeat for a given id (tests model a clone by reusing one).
    pub fn with_id(store: S, quarantine: Quarantine, instance_id: [u8; 16]) -> Self {
        Self {
            store,
            instance_id,
            expected: None,
            count: 0,
            quarantine,
        }
    }

    pub fn instance_id(&self) -> [u8; 16] {
        self.instance_id
    }

    /// The version this heartbeat expects its record at (for cloning in
    /// tests).
    pub fn expected_version(&self) -> Option<u64> {
        self.expected
    }

    /// Model a snapshot of a running instance: same id, same expectation.
    pub fn clone_with_store(&self, store: S) -> Self {
        Self {
            store,
            instance_id: self.instance_id,
            expected: self.expected,
            count: self.count,
            quarantine: self.quarantine.clone(),
        }
    }

    fn key(&self) -> Vec<u8> {
        let mut key = b"instance:".to_vec();
        key.extend(
            self.instance_id
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
                .bytes(),
        );
        key
    }

    /// Write one beat at `now`. Sets the quarantine and returns the reason
    /// when the record is not ours any more.
    pub async fn beat(&mut self, now: i64) -> Result<BeatOutcome, DomainError> {
        if self.quarantine.is_quarantined() {
            return Ok(BeatOutcome::RecordLost);
        }
        let value = versioned::serialize(
            BEAT_MAGIC,
            BEAT_VERSION,
            &Beat {
                at: now,
                count: self.count + 1,
            },
        )?;
        let outcome = self
            .store
            .put_if_version(&self.key(), self.expected, &value)
            .await
            .map_err(kv_to_domain)?;
        match outcome {
            CasOutcome::Stored { version } => {
                self.expected = Some(version);
                self.count += 1;
                Ok(BeatOutcome::Alive)
            }
            CasOutcome::Conflict { current: Some(cur) }
                if self.expected.is_some_and(|e| cur.version < e) =>
            {
                tracing::error!(
                    instance_id = %hex_id(&self.instance_id),
                    expected = ?self.expected,
                    found = cur.version,
                    "instance record is older than this instance last wrote it: the store was \
                     restored from a backup; QUARANTINED (restart on the restored store)"
                );
                self.quarantine.quarantine();
                Ok(BeatOutcome::StoreRolledBack {
                    their_version: cur.version,
                })
            }
            CasOutcome::Conflict { current: Some(cur) } => {
                tracing::error!(
                    instance_id = %hex_id(&self.instance_id),
                    expected = ?self.expected,
                    found = cur.version,
                    "instance record written by another holder of this instance id: a clone or a \
                     restored snapshot is running; QUARANTINED (restart one of the two)"
                );
                self.quarantine.quarantine();
                Ok(BeatOutcome::Cloned {
                    their_version: cur.version,
                })
            }
            CasOutcome::Conflict { current: None } => {
                tracing::error!(
                    instance_id = %hex_id(&self.instance_id),
                    expected = ?self.expected,
                    "instance record gone: the store was rolled back or replaced; QUARANTINED"
                );
                self.quarantine.quarantine();
                Ok(BeatOutcome::RecordLost)
            }
        }
    }

    /// Beat every `interval` until quarantined. Spawn with `tokio::spawn`.
    ///
    /// A store that cannot be reached is not a clone: the beat is retried
    /// (with backoff, capped at the interval) and the next successful CAS
    /// decides — it either succeeds, in which case nothing happened, or
    /// conflicts, in which case the quarantine fires with the real reason.
    /// A fleet-wide database blip must not quarantine the fleet.
    pub async fn run(mut self, interval: Duration) {
        tracing::info!(
            instance_id = %hex_id(&self.instance_id),
            interval_secs = interval.as_secs(),
            "instance heartbeat started (RFC-0012)"
        );
        let mut failures = 0u32;
        loop {
            let wait = match self.beat(unix_now()).await {
                Ok(BeatOutcome::Alive) => {
                    failures = 0;
                    interval
                }
                Ok(_) => return,
                Err(e) => {
                    failures += 1;
                    tracing::warn!(error = %e, failures, "instance heartbeat write failed; retrying");
                    Duration::from_secs(1u64 << failures.min(6)).min(interval)
                }
            };
            tokio::time::sleep(wait).await;
        }
    }
}

fn hex_id(id: &[u8; 16]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

fn unix_now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    )
    .unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bdp_kv_store::NamespaceConfig;
    use bdp_kv_store_inmemory::{InMemoryBackend, InMemoryNamespace};

    fn ns() -> (InMemoryBackend, InMemoryNamespace) {
        let b = InMemoryBackend::open(&[NamespaceConfig::new("instances")]);
        let n = b.namespace("instances");
        (b, n)
    }

    #[tokio::test]
    async fn test_lone_instance_stays_alive() {
        let (_b, n) = ns();
        let q = Quarantine::new();
        let mut hb = Heartbeat::new(n, q.clone());
        for _ in 0..3 {
            assert_eq!(hb.beat(1).await.unwrap(), BeatOutcome::Alive);
        }
        assert_eq!(hb.expected_version(), Some(3));
        assert!(!q.is_quarantined());
    }

    /// A snapshot of a running instance: same id, same expected version.
    /// Whoever beats second is quarantined; the other keeps going.
    #[tokio::test]
    async fn test_clone_is_quarantined() {
        let (b, n) = ns();
        let q_a = Quarantine::new();
        let mut a = Heartbeat::new(n, q_a.clone());
        a.beat(1).await.unwrap();

        let q_b = Quarantine::new();
        let mut b_hb = Heartbeat::with_id(b.namespace("instances"), q_b.clone(), a.instance_id());
        b_hb = Heartbeat {
            expected: a.expected_version(),
            count: 1,
            ..b_hb
        };

        assert_eq!(a.beat(2).await.unwrap(), BeatOutcome::Alive);
        assert_eq!(
            b_hb.beat(2).await.unwrap(),
            BeatOutcome::Cloned { their_version: 2 }
        );
        assert!(q_b.is_quarantined());
        assert!(!q_a.is_quarantined());
        assert_eq!(a.beat(3).await.unwrap(), BeatOutcome::Alive);
        // Quarantine is sticky.
        assert_eq!(b_hb.beat(4).await.unwrap(), BeatOutcome::RecordLost);
    }

    /// The store restored from a backup without our record.
    #[tokio::test]
    async fn test_lost_record_quarantines() {
        let (b, n) = ns();
        let q = Quarantine::new();
        let mut hb = Heartbeat::new(n, q.clone());
        hb.beat(1).await.unwrap();
        b.namespace("instances").delete(&hb.key()).await.unwrap();
        assert_eq!(hb.beat(2).await.unwrap(), BeatOutcome::RecordLost);
        assert!(q.is_quarantined());
    }

    /// `clone_with_store` models the snapshot in one call.
    #[tokio::test]
    async fn test_clone_with_store_conflicts() {
        let (b, n) = ns();
        let mut a = Heartbeat::new(n, Quarantine::new());
        a.beat(1).await.unwrap();
        let mut c = a.clone_with_store(b.namespace("instances"));
        assert_eq!(c.beat(2).await.unwrap(), BeatOutcome::Alive);
        assert!(matches!(
            a.beat(3).await.unwrap(),
            BeatOutcome::Cloned { .. }
        ));
    }

    /// A record that comes back at an OLDER version than this instance
    /// last wrote (a restore of a backup taken before the last beat)
    /// quarantines with `StoreRolledBack`, not `Cloned`.
    #[tokio::test]
    async fn test_store_rolled_back_quarantines() {
        let (b, n) = ns();
        let q = Quarantine::new();
        let mut hb = Heartbeat::new(n, q.clone());
        hb.beat(1).await.unwrap();
        hb.beat(2).await.unwrap();
        hb.beat(3).await.unwrap();
        assert_eq!(hb.expected_version(), Some(3));

        // Simulate a restore to a backup taken before the third beat: wipe
        // the record and rewrite it once, landing back at version 1.
        let raw = b.namespace("instances");
        raw.delete(&hb.key()).await.unwrap();
        raw.put(&hb.key(), b"restored-from-backup").await.unwrap();

        let outcome = hb.beat(4).await.unwrap();
        assert_eq!(outcome, BeatOutcome::StoreRolledBack { their_version: 1 });
        assert!(
            q.is_quarantined(),
            "a record older than this instance's own last write must quarantine"
        );
    }

    /// A store whose `put_if_version` fails with a transient I/O error a
    /// few times must be retried with backoff by `run`, never quarantining
    /// — only a successful CAS that conflicts decides the instance is a
    /// clone or rolled back.
    #[derive(Clone)]
    struct FlakyStore {
        inner: InMemoryNamespace,
        remaining_failures: std::sync::Arc<std::sync::atomic::AtomicU32>,
    }

    impl bdp_kv_store::KvStore for FlakyStore {
        async fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, bdp_kv_store::KvError> {
            self.inner.get(key).await
        }

        async fn put(&self, key: &[u8], value: &[u8]) -> Result<(), bdp_kv_store::KvError> {
            self.inner.put(key, value).await
        }

        async fn delete(&self, key: &[u8]) -> Result<(), bdp_kv_store::KvError> {
            self.inner.delete(key).await
        }

        async fn list_all(&self) -> Result<Vec<(Vec<u8>, Vec<u8>)>, bdp_kv_store::KvError> {
            self.inner.list_all().await
        }

        async fn get_versioned(
            &self,
            key: &[u8],
        ) -> Result<Option<bdp_kv_store::Versioned>, bdp_kv_store::KvError> {
            self.inner.get_versioned(key).await
        }

        async fn put_if_version(
            &self,
            key: &[u8],
            expected: Option<u64>,
            value: &[u8],
        ) -> Result<bdp_kv_store::CasOutcome, bdp_kv_store::KvError> {
            let remaining = self
                .remaining_failures
                .load(std::sync::atomic::Ordering::SeqCst);
            if remaining > 0 {
                self.remaining_failures
                    .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                return Err(bdp_kv_store::KvError::Backend(
                    "simulated transient I/O failure".to_string(),
                ));
            }
            self.inner.put_if_version(key, expected, value).await
        }
    }

    /// The loop must never quarantine on a store error, however many come
    /// in a row: quarantine is for a conflicting write (a clone, a rolled
    /// back store), not for an unreachable store. The count is deliberately
    /// far above any threshold a "give up eventually" loop would use — an
    /// implementation that quarantines after N consecutive errors fails
    /// here for every N below the injected count.
    #[tokio::test(start_paused = true)]
    async fn test_run_retries_transient_errors_without_quarantining() {
        let backend = InMemoryBackend::open(&[NamespaceConfig::new("instances")]);
        let failures = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(12));
        let store = FlakyStore {
            inner: backend.namespace("instances"),
            remaining_failures: std::sync::Arc::clone(&failures),
        };
        let q = Quarantine::new();
        let hb = Heartbeat::new(store, q.clone());
        let interval = Duration::from_secs(30);

        let handle = tokio::spawn(hb.run(interval));

        // With time paused, tokio auto-advances the clock to the next
        // timer deadline once every task is parked on one — this walks
        // through the exponential backoff (2s, 4s, 8s, 16s, then the
        // 30 s interval) across the twelve injected failures almost
        // instantly.
        tokio::time::sleep(Duration::from_secs(600)).await;

        assert_eq!(
            failures.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the flaky store must have exhausted its injected failures by now"
        );
        assert!(
            !q.is_quarantined(),
            "retried transient I/O failures must not quarantine the instance, however many \
             come in a row"
        );
        // And the loop is beating again on the other side of them.
        let beats = backend
            .namespace("instances")
            .list_all()
            .await
            .expect("list")
            .len();
        assert_eq!(
            beats, 1,
            "the heartbeat wrote its record once the store came back"
        );
        handle.abort();
    }
}
