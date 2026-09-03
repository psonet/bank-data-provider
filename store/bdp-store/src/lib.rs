//! Domain store adapters backed by [`KvStore`](bdp_kv_store::KvStore).
//!
//! Generic implementations of the three domain store traits that
//! delegate to a backend-agnostic key-value store. Each adapter
//! handles key formation and bincode serialization; the actual
//! storage is transparent.
//!
//! - [`SnapshotStoreKv`] — implements [`SnapshotStore`](bdp_sync_adapter::SnapshotStore)
//! - [`CommitmentStoreKv`] — implements [`SyncCommitmentStore`](bdp_sync_commitment::SyncCommitmentStore)
//! - [`ConsentStoreKv`] — implements [`ConsentStore`](bdp_core::consent::ConsentStore)

pub mod commitment;
pub mod consent;
pub mod consent_proto;
pub mod envelope;
pub mod eraser;
pub mod heartbeat;
pub mod snapshot;
pub mod sync_head;

pub use commitment::CommitmentStoreKv;
pub use consent::ConsentStoreKv;
pub use envelope::{
    store_kek_label, Activation, EnvelopeConfig, EnvelopeError, EnvelopeKeyring, EnvelopeKvStore,
    EnvelopeRuntime, EpochKeys, EpochLedger, EpochLedgerState, EpochPlan, KvEpochLedger,
    Reconciled, RewrapReport, Rewrapper, StoreKek, STORE_KEK_LABEL,
};
pub use eraser::KvConsentEraser;
pub use heartbeat::{BeatOutcome, Heartbeat};
pub use snapshot::SnapshotStoreKv;
pub use sync_head::SyncHeadStoreKv;

use bdp_integration::error::DomainError;
use bdp_kv_store::KvError;

/// Convert a [`KvError`] into a [`DomainError::Internal`].
fn kv_to_domain(e: KvError) -> DomainError {
    DomainError::Internal {
        message: e.to_string(),
    }
}

/// Serialize a value with bincode.
fn serialize<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, DomainError> {
    bincode::serialize(value).map_err(|e| DomainError::Internal {
        message: format!("serialize: {}", e),
    })
}

/// Deserialize a value with bincode.
fn deserialize<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, DomainError> {
    bincode::deserialize(bytes).map_err(|e| DomainError::Internal {
        message: format!("deserialize: {}", e),
    })
}

/// Persistent records that live for the life of the deployment carry a
/// format tag (AR-5, REQ-S1): four magic bytes naming the record kind and a
/// version byte, then bincode. `versioned_deserialize` reads a tagged
/// record of the current version, and falls back to the untagged layout
/// the first releases wrote, so an existing store keeps working; the next
/// write tags it.
pub mod versioned {
    use bdp_integration::error::DomainError;

    pub fn serialize<T: serde::Serialize>(
        magic: &[u8; 4],
        version: u8,
        value: &T,
    ) -> Result<Vec<u8>, DomainError> {
        let mut out = Vec::with_capacity(5 + 64);
        out.extend_from_slice(magic);
        out.push(version);
        out.extend(super::serialize(value)?);
        Ok(out)
    }

    pub fn deserialize<T: serde::de::DeserializeOwned>(
        magic: &[u8; 4],
        version: u8,
        bytes: &[u8],
    ) -> Result<T, DomainError> {
        if bytes.len() >= 5 && &bytes[..4] == magic {
            if bytes[4] != version {
                return Err(DomainError::Internal {
                    message: format!(
                        "record {} is format version {}, this build reads version {version}",
                        String::from_utf8_lossy(magic),
                        bytes[4]
                    ),
                });
            }
            return super::deserialize(&bytes[5..]);
        }
        // Untagged record from before the tag existed.
        super::deserialize(bytes)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
        struct Rec {
            a: u64,
            b: String,
        }

        #[test]
        fn tagged_round_trip_and_legacy_fallback() {
            let r = Rec {
                a: 7,
                b: "x".into(),
            };
            let tagged = serialize(b"TEST", 1, &r).unwrap();
            assert_eq!(&tagged[..4], b"TEST");
            assert_eq!(tagged[4], 1);
            assert_eq!(deserialize::<Rec>(b"TEST", 1, &tagged).unwrap(), r);
            let legacy = bincode::serialize(&r).unwrap();
            assert_eq!(deserialize::<Rec>(b"TEST", 1, &legacy).unwrap(), r);
            let err = deserialize::<Rec>(b"TEST", 2, &tagged).unwrap_err();
            assert!(err.to_string().contains("format version 1"));
        }
    }
}
