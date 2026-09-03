//! [`ConsentStateEraser`] over the sync namespaces (RFC-0014, design OQ-K5).
//!
//! Snapshots and tree states are keyed `{consent}:{account}:{cursor}`, sync
//! heads `{consent}:{account}`; everything under `{consent}:` goes when the
//! consent does. Keys are found with a prefix scan
//! (`KvStore::list_keys_with_prefix`), so no namespace is ever loaded into
//! memory for a deletion — the retention janitor makes deletion routine.

use bdp_core::consent::{ConsentStateEraser, ErasureReport};
use bdp_integration::error::DomainError;
use bdp_kv_store::KvStore;

use crate::kv_to_domain;

/// Erases a consent's snapshots, tree states and sync heads.
pub struct KvConsentEraser<S> {
    snapshots: S,
    sync_state: S,
    sync_heads: S,
}

impl<S: KvStore> KvConsentEraser<S> {
    pub fn new(snapshots: S, sync_state: S, sync_heads: S) -> Self {
        Self {
            snapshots,
            sync_state,
            sync_heads,
        }
    }

    async fn erase_prefix(store: &S, prefix: &[u8]) -> Result<usize, DomainError> {
        let mut removed = 0;
        for key in store
            .list_keys_with_prefix(prefix)
            .await
            .map_err(kv_to_domain)?
        {
            store.delete(&key).await.map_err(kv_to_domain)?;
            removed += 1;
        }
        Ok(removed)
    }
}

impl<S: KvStore + 'static> ConsentStateEraser for KvConsentEraser<S> {
    fn erase_consent<'a>(
        &'a self,
        consent_id: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<ErasureReport, DomainError>> + Send + 'a>,
    > {
        Box::pin(async move {
            let prefix = format!("{consent_id}:").into_bytes();
            Ok(ErasureReport {
                snapshots: Self::erase_prefix(&self.snapshots, &prefix).await?,
                sync_states: Self::erase_prefix(&self.sync_state, &prefix).await?,
                sync_heads: Self::erase_prefix(&self.sync_heads, &prefix).await?,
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
        ] {
            for k in keys {
                b.namespace(ns).put(k.as_bytes(), b"x").await.unwrap();
            }
        }
        let eraser = KvConsentEraser::new(
            b.namespace("snapshots"),
            b.namespace("sync_state"),
            b.namespace("sync_heads"),
        );
        let report = eraser.erase_consent("c1").await.unwrap();
        assert_eq!(
            report,
            ErasureReport {
                snapshots: 3,
                sync_states: 2,
                sync_heads: 2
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
        // Erasing again is a no-op.
        assert_eq!(
            eraser.erase_consent("c1").await.unwrap(),
            ErasureReport::default()
        );
    }
}
