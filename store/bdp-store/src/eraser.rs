//! [`ConsentStateEraser`] over the sync namespaces (RFC-0014, design OQ-K5).
//!
//! Snapshots and tree states are keyed `{consent}:{account}:{cursor}`, sync
//! heads `{consent}:{account}`; everything under `{consent}:` goes when the
//! consent does. Keys are found with a prefix scan
//! (`KvStore::list_keys_with_prefix`), so no namespace is ever loaded into
//! memory for a deletion — the retention janitor makes deletion routine.
//!
//! Erasure is **best-effort against a concurrent sync**: the lease check and
//! the deletions are separate reads and writes, not one transaction. See
//! [`KvConsentEraser::erase_consent`] for what a sync that starts in between
//! sees.

use bdp_core::consent::{ConsentStateEraser, ErasureReport};
use bdp_integration::error::DomainError;
use bdp_kv_store::KvStore;
use bdp_sync_commitment::SyncHead;

use crate::{deserialize, kv_to_domain};

fn unix_now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    )
    .unwrap_or(i64::MAX)
}

/// Erases a consent's snapshots, tree states, sync heads and what the
/// provider keeps in its extra namespaces.
#[derive(Debug)]
pub struct KvConsentEraser<S> {
    snapshots: S,
    sync_state: S,
    sync_heads: S,
    extra: Vec<S>,
}

impl<S: KvStore> KvConsentEraser<S> {
    pub fn new(snapshots: S, sync_state: S, sync_heads: S, extra: Vec<S>) -> Self {
        Self {
            snapshots,
            sync_state,
            sync_heads,
            extra,
        }
    }

    /// Refuse while a sync holds one of the consent's account leases
    /// (RFC-0012): erasing under a running sync would leave the tree state
    /// and snapshots that sync writes afterwards orphaned until their TTL,
    /// and pull the head from under its final advance.
    ///
    /// Only the consent's own heads are read (a prefix scan, then one `get`
    /// per key): a deletion never loads the deployment's `sync_heads`. The
    /// check is best-effort against a sync that acquires a lease between it
    /// and the deletion below — that sync loses its head and re-reads it as
    /// genesis; the window is one erasure, and a sync only starts on an
    /// `Authorized` consent.
    async fn check_no_live_lease(
        &self,
        consent_id: &str,
        prefix: &[u8],
    ) -> Result<(), DomainError> {
        let now = unix_now();
        for key in self
            .sync_heads
            .list_keys_with_prefix(prefix)
            .await
            .map_err(|e| kv_to_domain(&e))?
        {
            let Some(value) = self
                .sync_heads
                .get(&key)
                .await
                .map_err(|e| kv_to_domain(&e))?
            else {
                // Deleted between the scan and the read: nothing to hold.
                continue;
            };
            let head: SyncHead = match deserialize(&value) {
                Ok(head) => head,
                // An unreadable head cannot be leased in any way we honour.
                Err(_) => continue,
            };
            if let Some(lease) = head.lease.filter(|l| l.expires_at > now) {
                let account_id = String::from_utf8_lossy(&key[prefix.len()..]).into_owned();
                return Err(DomainError::SyncInProgress {
                    consent_id: consent_id.to_string(),
                    account_id,
                    retry_after_secs: (lease.expires_at - now).max(1),
                });
            }
        }
        Ok(())
    }

    async fn erase_prefix(store: &S, prefix: &[u8]) -> Result<usize, DomainError> {
        let mut removed = 0;
        for key in store
            .list_keys_with_prefix(prefix)
            .await
            .map_err(|e| kv_to_domain(&e))?
        {
            store.delete(&key).await.map_err(|e| kv_to_domain(&e))?;
            removed += 1;
        }
        Ok(removed)
    }
}

impl<S: KvStore + 'static> ConsentStateEraser for KvConsentEraser<S> {
    /// Erase every snapshot, tree state, sync head and extra-namespace
    /// entry under `{consent_id}:`.
    ///
    /// Idempotent: a consent with nothing left (already erased, or one that
    /// never synced) reports zeroes. Refuses with
    /// [`DomainError::SyncInProgress`] while a sync holds one of the
    /// consent's account leases (RFC-0012).
    ///
    /// # Best-effort against a concurrent sync
    ///
    /// The lease check and the deletions are not one transaction, so a sync
    /// that acquires a lease between them is not refused: its head is
    /// deleted under it, and the `advance` at the end of its page fails the
    /// compare-and-swap (the head it read is gone), so that sync ends in
    /// error rather than writing onto an erased consent. The window is the
    /// duration of the scans. What can then remain is what that sync wrote
    /// after the corresponding namespace was scanned — snapshots, tree
    /// states and extra-namespace entries, all TTL-bounded; the deletion of
    /// the consent record itself is not undone. A caller that must close the
    /// window entirely has to stop the syncs first (revoke the consent and
    /// wait out `sync_lease_secs`).
    fn erase_consent<'a>(
        &'a self,
        consent_id: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<ErasureReport, DomainError>> + Send + 'a>,
    > {
        Box::pin(async move {
            let prefix = format!("{consent_id}:").into_bytes();
            self.check_no_live_lease(consent_id, &prefix).await?;
            // Extra namespaces first: they may hold transaction data, so a
            // failure further on leaves only hashes.
            let mut extra = 0;
            for store in &self.extra {
                extra += Self::erase_prefix(store, &prefix).await?;
            }
            Ok(ErasureReport {
                snapshots: Self::erase_prefix(&self.snapshots, &prefix).await?,
                sync_states: Self::erase_prefix(&self.sync_state, &prefix).await?,
                sync_heads: Self::erase_prefix(&self.sync_heads, &prefix).await?,
                extra,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bdp_kv_store::NamespaceConfig;
    use bdp_kv_store_inmemory::InMemoryBackend;

    #[tokio::test]
    async fn test_erase_removes_only_the_consents_keys() {
        let b = InMemoryBackend::open(&[
            NamespaceConfig::new("snapshots"),
            NamespaceConfig::new("sync_state"),
            NamespaceConfig::new("sync_heads"),
            NamespaceConfig::new("provider_a"),
            NamespaceConfig::new("provider_b"),
        ]);
        for (ns, keys) in [
            (
                "snapshots",
                vec![
                    "c1:a1:cur1",
                    "c1:a2:cur1",
                    "c1:a1:cur2",
                    "c10:a1:cur1",
                    "c2:a1:cur1",
                ],
            ),
            ("sync_state", vec!["c1:a1:cur1", "c1:a2:cur1", "c2:a1:cur1"]),
            ("sync_heads", vec!["c1:a1", "c1:a2", "c2:a1"]),
            (
                "provider_a",
                vec!["c1:a1:cur1", "c1:a2:cur2", "c10:a1:cur1"],
            ),
            ("provider_b", vec!["c1:a1"]),
        ] {
            for k in keys {
                b.namespace(ns).put(k.as_bytes(), b"x").await.unwrap();
            }
        }
        let eraser = KvConsentEraser::new(
            b.namespace("snapshots"),
            b.namespace("sync_state"),
            b.namespace("sync_heads"),
            vec![b.namespace("provider_a"), b.namespace("provider_b")],
        );
        let report = eraser.erase_consent("c1").await.unwrap();
        assert_eq!(
            report,
            ErasureReport {
                snapshots: 3,
                sync_states: 2,
                sync_heads: 2,
                extra: 3,
            }
        );
        // `c10` shares the characters but not the prefix `c1:`; `c2` untouched.
        let left: Vec<String> = b
            .namespace("snapshots")
            .list_all()
            .await
            .unwrap()
            .into_iter()
            .map(|(k, _)| String::from_utf8(k).unwrap())
            .collect();
        assert_eq!(left.len(), 2);
        assert!(
            left.contains(&"c10:a1:cur1".to_string()) && left.contains(&"c2:a1:cur1".to_string())
        );
        assert_eq!(b.namespace("sync_heads").list_all().await.unwrap().len(), 1);
        let kept: Vec<Vec<u8>> = b
            .namespace("provider_a")
            .list_all()
            .await
            .unwrap()
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        assert_eq!(kept, vec![b"c10:a1:cur1".to_vec()]);
        assert!(b
            .namespace("provider_b")
            .list_all()
            .await
            .unwrap()
            .is_empty());
        // Erasing again is a no-op.
        assert_eq!(
            eraser.erase_consent("c1").await.unwrap(),
            ErasureReport::default()
        );
    }

    #[tokio::test]
    async fn test_erase_refuses_while_an_account_lease_is_live() {
        use bdp_sync_commitment::Lease;
        let b = InMemoryBackend::open(&[
            NamespaceConfig::new("snapshots"),
            NamespaceConfig::new("sync_state"),
            NamespaceConfig::new("sync_heads"),
        ]);
        let heads = b.namespace("sync_heads");
        let now = unix_now();
        let mut leased = SyncHead::genesis();
        leased.lease = Some(Lease {
            holder: [7; 16],
            expires_at: now + 60,
        });
        heads
            .put(b"c1:a1", &crate::serialize(&leased).unwrap())
            .await
            .unwrap();
        let mut expired = SyncHead::genesis();
        expired.lease = Some(Lease {
            holder: [8; 16],
            expires_at: now - 60,
        });
        heads
            .put(b"c2:a1", &crate::serialize(&expired).unwrap())
            .await
            .unwrap();
        let eraser = KvConsentEraser::new(
            b.namespace("snapshots"),
            b.namespace("sync_state"),
            b.namespace("sync_heads"),
            Vec::new(),
        );

        let err = eraser.erase_consent("c1").await.unwrap_err();
        assert!(
            matches!(&err, DomainError::SyncInProgress { account_id, .. } if account_id == "a1"),
            "{err:?}"
        );
        assert!(
            heads.get(b"c1:a1").await.unwrap().is_some(),
            "nothing erased"
        );

        let report = eraser.erase_consent("c2").await.unwrap();
        assert_eq!(report.sync_heads, 1);
        assert!(heads.get(b"c2:a1").await.unwrap().is_none());
    }
}
