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

mod account_key;
pub mod commitment;
pub mod config;
pub mod consent;
pub mod consent_codec;
pub mod envelope;
pub mod eraser;
pub mod heartbeat;
pub mod snapshot;
pub mod sync_head;
pub mod wiring;

pub use commitment::CommitmentStoreKv;
pub use config::{
    CommitmentConfig, CommonConsentConfig, ConnectionString, SqlStoreConfig, StoreConfig,
};
pub use consent::ConsentStoreKv;
pub use envelope::{
    today, Activation, EnvelopeConfig, EnvelopeError, EnvelopeKeyring, EnvelopeKvStore,
    EnvelopeRuntime, MetaStore, SealStrategy, StoreKek, META_NAMESPACE, STORE_EPOCH_WRAP_LABEL,
    STORE_KEK_LABEL,
};
pub use eraser::KvConsentEraser;
pub use heartbeat::{BeatOutcome, Heartbeat};
pub use snapshot::SnapshotStoreKv;
pub use sync_head::SyncHeadStoreKv;
pub use wiring::{
    open_stores_and_run, pg_host, redact_connection_string, wire_sealed_stores, RunWithStores,
    SealedStores, NAMESPACES,
};

use bdp_integration::error::DomainError;
use bdp_kv_store::KvError;

/// Convert a [`KvError`] into a [`DomainError::Internal`].
fn kv_to_domain(e: &KvError) -> DomainError {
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
/// version byte, then the body — bincode for records this build owns both
/// ends of, CBOR (`*_cbor`) for a body whose fields evolve independently of
/// the reader. `deserialize` accepts only a record tagged for that kind and
/// version, so a record of another kind or of a version this build does not
/// read fails instead of being misread.
pub mod versioned {
    use bdp_integration::error::DomainError;

    /// Start a record with its `magic ‖ version` header.
    fn tagged(magic: &[u8; 4], version: u8) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + 64);
        out.extend_from_slice(magic);
        out.push(version);
        out
    }

    /// Check the `magic ‖ version` header and return the body after it.
    fn body<'a>(magic: &[u8; 4], version: u8, bytes: &'a [u8]) -> Result<&'a [u8], DomainError> {
        if bytes.len() < 5 || &bytes[..4] != magic {
            return Err(DomainError::Internal {
                message: format!(
                    "deserialize: record is not tagged {}",
                    String::from_utf8_lossy(magic)
                ),
            });
        }
        if bytes[4] != version {
            return Err(DomainError::Internal {
                message: format!(
                    "record {} is format version {}, this build reads version {version}",
                    String::from_utf8_lossy(magic),
                    bytes[4]
                ),
            });
        }
        Ok(&bytes[5..])
    }

    pub fn serialize<T: serde::Serialize>(
        magic: &[u8; 4],
        version: u8,
        value: &T,
    ) -> Result<Vec<u8>, DomainError> {
        let mut out = tagged(magic, version);
        out.extend(super::serialize(value)?);
        Ok(out)
    }

    pub fn deserialize<T: serde::de::DeserializeOwned>(
        magic: &[u8; 4],
        version: u8,
        bytes: &[u8],
    ) -> Result<T, DomainError> {
        super::deserialize(body(magic, version, bytes)?)
    }

    /// Same tag discipline, CBOR body: self-describing, so a reader skips a
    /// field it does not know and defaults an `Option` that is absent.
    pub fn serialize_cbor<T: serde::Serialize>(
        magic: &[u8; 4],
        version: u8,
        value: &T,
    ) -> Result<Vec<u8>, DomainError> {
        let mut out = tagged(magic, version);
        ciborium::ser::into_writer(value, &mut out).map_err(|e| DomainError::Internal {
            message: format!("serialize: {e}"),
        })?;
        Ok(out)
    }

    /// Read a CBOR body written by [`serialize_cbor`].
    pub fn deserialize_cbor<T: serde::de::DeserializeOwned>(
        magic: &[u8; 4],
        version: u8,
        bytes: &[u8],
    ) -> Result<T, DomainError> {
        ciborium::de::from_reader(body(magic, version, bytes)?).map_err(|e| DomainError::Internal {
            message: format!("deserialize: {e}"),
        })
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
        fn tagged_round_trip() {
            let r = Rec {
                a: 7,
                b: "x".into(),
            };
            let tagged = serialize(b"TEST", 1, &r).unwrap();
            assert_eq!(&tagged[..4], b"TEST");
            assert_eq!(tagged[4], 1);
            assert_eq!(deserialize::<Rec>(b"TEST", 1, &tagged).unwrap(), r);
            let err = deserialize::<Rec>(b"TEST", 2, &tagged).unwrap_err();
            assert!(err.to_string().contains("format version 1"));
        }

        #[test]
        fn tagged_cbor_round_trip_and_tag_errors() {
            let r = Rec {
                a: 7,
                b: "x".into(),
            };
            let tagged = serialize_cbor(b"TEST", 1, &r).unwrap();
            assert_eq!(&tagged[..4], b"TEST");
            assert_eq!(tagged[4], 1);
            assert_eq!(deserialize_cbor::<Rec>(b"TEST", 1, &tagged).unwrap(), r);

            let err = deserialize_cbor::<Rec>(b"TEST", 2, &tagged).unwrap_err();
            assert!(err.to_string().contains("format version 1"), "{err}");
            let err = deserialize_cbor::<Rec>(b"OTHR", 1, &tagged).unwrap_err();
            assert!(err.to_string().contains("not tagged OTHR"), "{err}");
        }

        /// A blob tagged for a different record kind (a different 4-byte
        /// magic) must not be accepted by a deserializer expecting this
        /// type: the magic mismatch is an error rather than a silent
        /// misread.
        #[test]
        fn tagged_blob_with_the_wrong_magic_for_the_type_fails() {
            let r = Rec {
                a: 7,
                b: "x".into(),
            };
            // "BDPH" is the real magic of a different record kind
            // (`sync_head::HEAD_MAGIC`) — a realistic cross-type mix-up.
            let tagged_for_another_type = serialize(b"BDPH", 1, &r).unwrap();
            let err = deserialize::<Rec>(b"TEST", 1, &tagged_for_another_type).unwrap_err();
            assert!(
                err.to_string().contains("deserialize"),
                "a blob tagged for another record kind must not parse as Rec: {err}"
            );
        }
    }
}
