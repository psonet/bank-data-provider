//! [`SyncHeadStore`] adapter backed by [`KvStore`] compare-and-swap (RFC-0012).
//!
//! Key format: `{consent_id}:{account_id}`. Value: bincode `SyncHead`.
//! Every write is conditioned on the record's version, so two syncs of one
//! account cannot both take the lease, and an advance after a lease was
//! taken over fails instead of overwriting.

use bdp_integration::error::DomainError;
use bdp_kv_store::{CasOutcome, KvStore, Versioned};
use bdp_sync_commitment::{HeadHandle, Lease, SyncHead, SyncHeadStore};

use crate::account_key::account_key_part;
use crate::{kv_to_domain, versioned};

/// Format tag of a stored `SyncHead` (AR-5).
const HEAD_MAGIC: &[u8; 4] = b"BDPH";
const HEAD_VERSION: u8 = 1;

fn serialize(head: &SyncHead) -> Result<Vec<u8>, DomainError> {
    versioned::serialize(HEAD_MAGIC, HEAD_VERSION, head)
}

fn deserialize(bytes: &[u8]) -> Result<SyncHead, DomainError> {
    versioned::deserialize(HEAD_MAGIC, HEAD_VERSION, bytes)
}

/// Clock skew tolerated on another holder's lease, in multiples of
/// `lease_secs`.
///
/// A lease read as expiring beyond `now + (1 + this) * lease_secs` is stale
/// (see [`SyncHeadStoreKv::acquire`]). One lease of allowance covers ordinary
/// clock disagreement between instances without letting a slow clock steal a
/// peer's fresh lease.
const LEASE_SKEW_TOLERANCE_LEASES: i64 = 1;

/// [`SyncHeadStore`] over one KV namespace (`sync_heads`, no TTL).
#[derive(Debug)]
pub struct SyncHeadStoreKv<S> {
    store: S,
}

impl<S: KvStore> SyncHeadStoreKv<S> {
    pub fn new(store: S) -> Self {
        Self { store }
    }

    fn key(consent_id: &str, account_id: &str) -> Vec<u8> {
        format!("{consent_id}:{}", account_key_part(account_id)).into_bytes()
    }

    /// The record and its version, or the genesis head when absent.
    async fn current(&self, key: &[u8]) -> Result<(SyncHead, Option<u64>), DomainError> {
        match self
            .store
            .get_versioned(key)
            .await
            .map_err(|e| kv_to_domain(&e))?
        {
            Some(Versioned { value, version }) => Ok((deserialize(&value)?, Some(version))),
            None => Ok((SyncHead::genesis(), None)),
        }
    }
}

impl<S: KvStore> SyncHeadStore for SyncHeadStoreKv<S> {
    async fn acquire(
        &self,
        consent_id: &str,
        account_id: &str,
        holder: [u8; 16],
        now: i64,
        lease_secs: i64,
    ) -> Result<HeadHandle, DomainError> {
        let key = Self::key(consent_id, account_id);
        // One retry absorbs a concurrent writer that finished (released or
        // advanced) between our read and our write.
        for _ in 0..2 {
            let (head, version) = self.current(&key).await?;
            if let Some(lease) = head.lease.as_ref().filter(|l| l.holder != holder) {
                // A lease is never granted for longer than `lease_secs` (every
                // instance of a deployment shares the setting), so the furthest
                // ahead a peer whose clock agrees with ours can place
                // `expires_at` is `now + lease_secs`. Clocks do not agree
                // exactly, and a lease is rewritten at every acquisition, so a
                // holder whose clock runs ahead of ours by up to one lease is
                // tolerated: anything up to `now + 2 * lease_secs` is honoured.
                // Beyond that the value did not come from a peer we can agree
                // with -- a clock far ahead, or a bad write -- and honouring it
                // would lock the account fleet-wide for as long as the skew
                // says, so it is treated as stale. Nothing narrower would do:
                // with no tolerance the test reduces to `holder_now >
                // reader_now`, and every reader whose clock is a second behind
                // steals every fresh lease.
                let horizon = now
                    .saturating_add(lease_secs)
                    .saturating_add(LEASE_SKEW_TOLERANCE_LEASES.saturating_mul(lease_secs));
                match (lease.expires_at > horizon, lease.expires_at > now) {
                    (true, _) => tracing::warn!(
                        consent_id,
                        account_id,
                        expires_in_secs = lease.expires_at.saturating_sub(now),
                        lease_secs,
                        "sync lease expires further ahead than this deployment grants: treating it as stale"
                    ),
                    (false, true) => {
                        return Err(DomainError::SyncInProgress {
                            consent_id: consent_id.to_string(),
                            account_id: account_id.to_string(),
                            retry_after_secs: lease.expires_at.saturating_sub(now).max(1),
                        })
                    }
                    (false, false) => tracing::warn!(
                        consent_id,
                        account_id,
                        expired_secs_ago = now.saturating_sub(lease.expires_at),
                        "taking over an expired sync lease"
                    ),
                }
            }
            let mut leased = head.clone();
            leased.lease = Some(Lease {
                holder,
                expires_at: now.saturating_add(lease_secs),
            });
            let bytes = serialize(&leased)?;
            match self
                .store
                .put_if_version(&key, version, &bytes)
                .await
                .map_err(|e| kv_to_domain(&e))?
            {
                CasOutcome::Stored { version } => {
                    let mut head = head;
                    head.lease = None;
                    return Ok(HeadHandle {
                        head,
                        version,
                        holder,
                    });
                }
                CasOutcome::Conflict { .. } => continue,
            }
        }
        Err(DomainError::SyncInProgress {
            consent_id: consent_id.to_string(),
            account_id: account_id.to_string(),
            retry_after_secs: 1,
        })
    }

    async fn advance(
        &self,
        consent_id: &str,
        account_id: &str,
        handle: &HeadHandle,
        head: SyncHead,
    ) -> Result<(), DomainError> {
        let key = Self::key(consent_id, account_id);
        let bytes = serialize(&head)?;
        match self
            .store
            .put_if_version(&key, Some(handle.version), &bytes)
            .await
            .map_err(|e| kv_to_domain(&e))?
        {
            CasOutcome::Stored { .. } => Ok(()),
            CasOutcome::Conflict { .. } => Err(DomainError::TemporarilyUnavailable {
                message: format!(
                    "sync lease of consent {consent_id} account {account_id} was taken over \
                     before the commitment could be recorded; retry the sync"
                ),
            }),
        }
    }

    async fn renew(
        &self,
        consent_id: &str,
        account_id: &str,
        handle: &mut HeadHandle,
        now: i64,
        lease_secs: i64,
    ) -> Result<(), DomainError> {
        let key = Self::key(consent_id, account_id);
        let mut leased = handle.head.clone();
        leased.lease = Some(Lease {
            holder: handle.holder,
            expires_at: now.saturating_add(lease_secs),
        });
        let bytes = serialize(&leased)?;
        match self
            .store
            .put_if_version(&key, Some(handle.version), &bytes)
            .await
            .map_err(|e| kv_to_domain(&e))?
        {
            CasOutcome::Stored { version } => {
                handle.version = version;
                Ok(())
            }
            CasOutcome::Conflict { .. } => Err(DomainError::TemporarilyUnavailable {
                message: format!(
                    "sync lease of consent {consent_id} account {account_id} was taken over \
                     while the sync was running; retry the sync"
                ),
            }),
        }
    }

    async fn release(
        &self,
        consent_id: &str,
        account_id: &str,
        handle: &HeadHandle,
    ) -> Result<(), DomainError> {
        let key = Self::key(consent_id, account_id);
        let (mut head, version) = self.current(&key).await?;
        if head.lease.as_ref().map(|l| l.holder) != Some(handle.holder) {
            return Ok(());
        }
        head.lease = None;
        let bytes = serialize(&head)?;
        // A conflict means someone else already changed the record.
        let _ = self
            .store
            .put_if_version(&key, version, &bytes)
            .await
            .map_err(|e| kv_to_domain(&e))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bdp_kv_store::NamespaceConfig;
    use bdp_kv_store_inmemory::InMemoryBackend;

    fn make_store() -> SyncHeadStoreKv<bdp_kv_store_inmemory::InMemoryNamespace> {
        let backend = InMemoryBackend::open(&[NamespaceConfig::new("sync_heads")]);
        SyncHeadStoreKv::new(backend.namespace("sync_heads"))
    }

    fn head(sequence: u64) -> SyncHead {
        SyncHead {
            sequence,
            cursor: format!("cur-{sequence}"),
            commitment_root: vec![sequence as u8; 48],
            updated_at: 1_000 + sequence as i64,
            lease: None,
        }
    }

    #[test]
    fn test_key_is_unchanged_for_an_account_without_the_delimiter() {
        type Store = SyncHeadStoreKv<bdp_kv_store_inmemory::InMemoryNamespace>;
        assert_eq!(Store::key("c", "a1"), b"c:a1");
        assert_eq!(Store::key("c", "a:1"), b"c::613a31");
    }

    #[tokio::test]
    async fn test_acquire_advance_and_sequence() {
        let store = make_store();
        let h = store.acquire("c", "a", [1; 16], 100, 60).await.unwrap();
        assert_eq!(h.head, SyncHead::genesis());
        store.advance("c", "a", &h, head(1)).await.unwrap();

        let h2 = store.acquire("c", "a", [2; 16], 200, 60).await.unwrap();
        assert_eq!(h2.head.sequence, 1);
        assert_eq!(
            h2.head.lease, None,
            "the handle carries the head without our lease"
        );
        store.advance("c", "a", &h2, head(2)).await.unwrap();
        let (current, _) = store.current(b"c:a").await.unwrap();
        assert_eq!(current, head(2));
    }

    #[tokio::test]
    async fn test_second_acquire_is_refused_while_leased() {
        let store = make_store();
        let _h = store.acquire("c", "a", [1; 16], 100, 60).await.unwrap();
        let err = store.acquire("c", "a", [2; 16], 130, 60).await.unwrap_err();
        assert!(
            matches!(
                err,
                DomainError::SyncInProgress {
                    retry_after_secs: 30,
                    ..
                }
            ),
            "{err:?}"
        );
        // Other accounts are unaffected.
        store.acquire("c", "b", [2; 16], 130, 60).await.unwrap();
    }

    #[tokio::test]
    async fn test_expired_lease_is_taken_over_and_the_old_advance_fails() {
        let store = make_store();
        let stale = store.acquire("c", "a", [1; 16], 100, 60).await.unwrap();
        let fresh = store.acquire("c", "a", [2; 16], 161, 60).await.unwrap();
        // The crashed holder comes back late: its version is gone.
        let err = store.advance("c", "a", &stale, head(1)).await.unwrap_err();
        assert!(matches!(err, DomainError::TemporarilyUnavailable { .. }));
        store.advance("c", "a", &fresh, head(1)).await.unwrap();
    }

    #[tokio::test]
    async fn test_a_lease_beyond_the_deployment_horizon_is_treated_as_stale() {
        let store = make_store();
        // A holder whose clock ran a day ahead wrote a lease expiring at
        // 86_500; everyone else is at 100 with 60-second leases.
        let skewed = store.acquire("c", "a", [1; 16], 86_440, 60).await.unwrap();
        let taken = store.acquire("c", "a", [2; 16], 100, 60).await.unwrap();
        let err = store.advance("c", "a", &skewed, head(1)).await.unwrap_err();
        assert!(matches!(err, DomainError::TemporarilyUnavailable { .. }));
        store.advance("c", "a", &taken, head(1)).await.unwrap();
        // A lease within the horizon is still honoured.
        let _live = store.acquire("c", "b", [1; 16], 100, 60).await.unwrap();
        let err = store.acquire("c", "b", [2; 16], 120, 60).await.unwrap_err();
        assert!(matches!(err, DomainError::SyncInProgress { .. }));
    }

    #[tokio::test]
    async fn test_renew_moves_expiry_forward_and_bumps_version() {
        let store = make_store();
        let mut h = store.acquire("c", "a", [1; 16], 100, 60).await.unwrap();
        let version_after_acquire = h.version;
        store.renew("c", "a", &mut h, 130, 60).await.unwrap();
        assert_ne!(
            h.version, version_after_acquire,
            "renew must bump the stored version"
        );
        let (current, _) = store.current(b"c:a").await.unwrap();
        let lease = current.lease.expect("lease still held after renew");
        assert_eq!(lease.holder, [1; 16]);
        assert_eq!(
            lease.expires_at, 190,
            "renew must move expires_at forward from the renew time, not the acquire time"
        );
    }

    #[tokio::test]
    async fn test_renew_after_takeover_fails_and_does_not_touch_head() {
        let store = make_store();
        let mut stale = store.acquire("c", "a", [1; 16], 100, 60).await.unwrap();
        // The lease expires at 160; a new holder takes it over at 200.
        let fresh = store.acquire("c", "a", [2; 16], 200, 60).await.unwrap();
        let (before, _) = store.current(b"c:a").await.unwrap();

        let err = store
            .renew("c", "a", &mut stale, 210, 60)
            .await
            .unwrap_err();
        assert!(
            matches!(err, DomainError::TemporarilyUnavailable { .. }),
            "{err:?}"
        );

        let (after, _) = store.current(b"c:a").await.unwrap();
        assert_eq!(
            after, before,
            "a failed renew from the superseded holder must not touch the head"
        );
        assert_eq!(after.lease.map(|l| l.holder), Some(fresh.holder));
    }

    #[tokio::test]
    async fn test_a_lease_within_the_skew_tolerance_is_honoured() {
        let store = make_store();
        // Same clock: the lease expires exactly at the reader's horizon.
        let _live = store.acquire("c", "exact", [1; 16], 100, 60).await.unwrap();
        let err = store
            .acquire("c", "exact", [2; 16], 100, 60)
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::SyncInProgress { .. }), "{err:?}");

        // A holder one full lease ahead (expires at 100 + 2 * 60): the last
        // value inside the tolerance.
        let _live = store.acquire("c", "edge", [1; 16], 160, 60).await.unwrap();
        let err = store
            .acquire("c", "edge", [2; 16], 100, 60)
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::SyncInProgress { .. }), "{err:?}");

        // One second past the tolerance is stale and taken over.
        let skewed = store.acquire("c", "past", [1; 16], 161, 60).await.unwrap();
        let taken = store.acquire("c", "past", [2; 16], 100, 60).await.unwrap();
        let err = store
            .advance("c", "past", &skewed, head(1))
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::TemporarilyUnavailable { .. }));
        store.advance("c", "past", &taken, head(1)).await.unwrap();
    }

    #[tokio::test]
    async fn test_a_reader_whose_clock_is_behind_does_not_steal_a_fresh_lease() {
        let store = make_store();
        // The holder's clock reads 101, the reader's 100: ordinary skew, and
        // the reader must still see the lease as live.
        let _live = store.acquire("c", "a", [1; 16], 101, 60).await.unwrap();
        let err = store.acquire("c", "a", [2; 16], 100, 60).await.unwrap_err();
        assert!(matches!(err, DomainError::SyncInProgress { .. }), "{err:?}");
    }

    #[tokio::test]
    async fn test_release_clears_only_own_lease() {
        let store = make_store();
        let h = store.acquire("c", "a", [1; 16], 100, 60).await.unwrap();
        store.release("c", "a", &h).await.unwrap();
        let (current, _) = store.current(b"c:a").await.unwrap();
        assert_eq!(current.lease, None);
        // Releasing again, after another holder took the lease, is a no-op.
        let other = store.acquire("c", "a", [2; 16], 110, 60).await.unwrap();
        store.release("c", "a", &h).await.unwrap();
        let (current, _) = store.current(b"c:a").await.unwrap();
        assert_eq!(current.lease.map(|l| l.holder), Some(other.holder));
    }
}
