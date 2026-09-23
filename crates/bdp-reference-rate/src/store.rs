//! Where the observed certificate chains are kept, by leaf hash.
//!
//! Only 32 bytes per bank travel on the stream — the SHA-256 of the
//! end-entity certificate — and a verifier resolves them here
//! (`GET /tee/reference-certs/{leaf_sha256_hex}`, see [`crate::http`]) or
//! through a Certificate Transparency log. Every distinct chain the recorder
//! accepted is stored under its leaf hash the first time it is seen; a chain
//! is public and immutable content, so a second write of the same hash is a
//! no-op by construction.
//!
//! [`KvChainStore`] keeps them in the provider's store under the declared
//! `reference_certs` namespace (`bdp_store::wiring::NS_REFERENCE_CERTS`,
//! opened plaintext: certificates disclose nothing an observer of the bank's
//! TLS could not see); [`InMemoryChainStore`] serves tests.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;

use base64::Engine;
use bdp_kv_store::{KvError, KvStore};
use thiserror::Error;

/// The future type [`ChainStore`]'s methods return: the store is chosen at
/// boot and held behind `dyn`, so its futures are boxed.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Why a chain could not be stored or read.
#[derive(Debug, Error)]
pub enum ChainStoreError {
    /// The backing store failed.
    #[error("chain store: {0}")]
    Kv(#[from] KvError),
    /// A stored value is not a chain this crate wrote.
    #[error("chain store holds a malformed chain under {leaf}")]
    Malformed {
        /// The leaf hash, hex.
        leaf: String,
    },
}

/// Observed certificate chains by the SHA-256 of their end-entity
/// certificate.
pub trait ChainStore: Send + Sync {
    /// Keep `chain` (end-entity first, DER) under `leaf_sha256`.
    fn put(
        &self,
        leaf_sha256: [u8; 32],
        chain: Vec<Vec<u8>>,
    ) -> BoxFuture<'_, Result<(), ChainStoreError>>;

    /// The chain kept under `leaf_sha256`, if this instance observed it.
    fn get(
        &self,
        leaf_sha256: [u8; 32],
    ) -> BoxFuture<'_, Result<Option<Vec<Vec<u8>>>, ChainStoreError>>;
}

/// A [`ChainStore`] in process memory, for tests and for a deployment that
/// keeps no store.
#[derive(Debug, Default)]
pub struct InMemoryChainStore {
    chains: Mutex<HashMap<[u8; 32], Vec<Vec<u8>>>>,
}

impl InMemoryChainStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// How many distinct chains are held.
    pub fn len(&self) -> usize {
        self.chains.lock().expect("chain store lock poisoned").len()
    }

    /// Whether nothing is held.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl ChainStore for InMemoryChainStore {
    fn put(
        &self,
        leaf_sha256: [u8; 32],
        chain: Vec<Vec<u8>>,
    ) -> BoxFuture<'_, Result<(), ChainStoreError>> {
        Box::pin(async move {
            self.chains
                .lock()
                .expect("chain store lock poisoned")
                .entry(leaf_sha256)
                .or_insert(chain);
            Ok(())
        })
    }

    fn get(
        &self,
        leaf_sha256: [u8; 32],
    ) -> BoxFuture<'_, Result<Option<Vec<Vec<u8>>>, ChainStoreError>> {
        Box::pin(async move {
            Ok(self
                .chains
                .lock()
                .expect("chain store lock poisoned")
                .get(&leaf_sha256)
                .cloned())
        })
    }
}

/// A [`ChainStore`] over one namespace of the provider's key-value store.
///
/// Key: the 32-byte leaf hash. Value: `u32le(n) ‖ [ u32le(len) ‖ DER ]*`,
/// end-entity first.
#[derive(Debug, Clone)]
pub struct KvChainStore<S> {
    store: S,
}

impl<S: KvStore> KvChainStore<S> {
    /// Over `store`, the `reference_certs` namespace.
    pub fn new(store: S) -> Self {
        Self { store }
    }
}

impl<S: KvStore + 'static> ChainStore for KvChainStore<S> {
    fn put(
        &self,
        leaf_sha256: [u8; 32],
        chain: Vec<Vec<u8>>,
    ) -> BoxFuture<'_, Result<(), ChainStoreError>> {
        Box::pin(async move {
            if self.store.get(&leaf_sha256).await?.is_some() {
                return Ok(());
            }
            self.store.put(&leaf_sha256, &encode_chain(&chain)).await?;
            Ok(())
        })
    }

    fn get(
        &self,
        leaf_sha256: [u8; 32],
    ) -> BoxFuture<'_, Result<Option<Vec<Vec<u8>>>, ChainStoreError>> {
        Box::pin(async move {
            match self.store.get(&leaf_sha256).await? {
                None => Ok(None),
                Some(bytes) => {
                    decode_chain(&bytes)
                        .map(Some)
                        .ok_or_else(|| ChainStoreError::Malformed {
                            leaf: hex::encode(leaf_sha256),
                        })
                }
            }
        })
    }
}

/// `u32le(n) ‖ [ u32le(len) ‖ DER ]*`.
pub fn encode_chain(chain: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + chain.iter().map(|c| 4 + c.len()).sum::<usize>());
    out.extend_from_slice(&u32::try_from(chain.len()).unwrap_or(u32::MAX).to_le_bytes());
    for cert in chain {
        out.extend_from_slice(&u32::try_from(cert.len()).unwrap_or(u32::MAX).to_le_bytes());
        out.extend_from_slice(cert);
    }
    out
}

/// The inverse of [`encode_chain`]; `None` for bytes it did not write.
pub fn decode_chain(bytes: &[u8]) -> Option<Vec<Vec<u8>>> {
    fn u32_at(bytes: &[u8], at: usize) -> Option<usize> {
        let word: [u8; 4] = bytes.get(at..at + 4)?.try_into().ok()?;
        usize::try_from(u32::from_le_bytes(word)).ok()
    }
    let count = u32_at(bytes, 0)?;
    let mut at = 4;
    let mut chain = Vec::with_capacity(count.min(16));
    for _ in 0..count {
        let len = u32_at(bytes, at)?;
        at += 4;
        chain.push(bytes.get(at..at + len)?.to_vec());
        at += len;
    }
    (at == bytes.len() && !chain.is_empty()).then_some(chain)
}

/// The chain as PEM, one `CERTIFICATE` block per certificate, end-entity
/// first: what the retrieval endpoint serves.
pub fn chain_to_pem(chain: &[Vec<u8>]) -> String {
    let mut pem = String::new();
    for cert in chain {
        pem.push_str("-----BEGIN CERTIFICATE-----\n");
        let body = base64::engine::general_purpose::STANDARD.encode(cert);
        for line in body.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(line).unwrap_or_default());
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
    }
    pem
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_chain_round_trips_through_the_row_format() {
        let chain = vec![vec![0x30, 0x03, 0x02, 0x01, 0x01], vec![0x30, 0x00]];
        let bytes = encode_chain(&chain);
        assert_eq!(decode_chain(&bytes), Some(chain.clone()));
        assert_eq!(decode_chain(&bytes[..bytes.len() - 1]), None, "truncated");
        assert_eq!(
            decode_chain(&encode_chain(&[])),
            None,
            "a chain is never empty"
        );
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(decode_chain(&longer), None, "trailing bytes");
    }

    #[test]
    fn pem_has_one_block_per_certificate_leaf_first() {
        let pem = chain_to_pem(&[vec![1u8; 70], vec![2u8; 3]]);
        assert_eq!(pem.matches("-----BEGIN CERTIFICATE-----").count(), 2);
        let first_body = pem.split('\n').nth(1).expect("first body line");
        assert_eq!(first_body.len(), 64, "wrapped at 64 columns");
        assert!(pem.ends_with("-----END CERTIFICATE-----\n"));
        assert!(
            pem.contains("\nAgIC\n"),
            "the three-byte second certificate"
        );
    }

    #[tokio::test]
    async fn the_kv_store_keeps_the_first_chain_seen_and_reads_it_back() {
        let backend =
            bdp_kv_store_inmemory::InMemoryBackend::open(&[bdp_kv_store::NamespaceConfig::new(
                "reference_certs",
            )]);
        let store = KvChainStore::new(backend.namespace("reference_certs"));
        let leaf = [7u8; 32];
        assert_eq!(store.get(leaf).await.expect("read"), None);
        store.put(leaf, vec![vec![1, 2, 3]]).await.expect("write");
        store
            .put(leaf, vec![vec![9]])
            .await
            .expect("second write is a no-op");
        assert_eq!(
            store.get(leaf).await.expect("read"),
            Some(vec![vec![1, 2, 3]])
        );

        let memory = InMemoryChainStore::new();
        memory.put(leaf, vec![vec![4]]).await.expect("write");
        memory.put(leaf, vec![vec![5]]).await.expect("no-op");
        assert_eq!(memory.get(leaf).await.expect("read"), Some(vec![vec![4]]));
        assert_eq!(memory.len(), 1);
    }
}
