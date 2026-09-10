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
