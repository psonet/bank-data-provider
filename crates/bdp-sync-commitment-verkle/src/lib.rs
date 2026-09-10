//! Verkle tree implementation of [`SyncCommitment`] and [`SyncCommitmentState`].
//!
//! Uses KZG polynomial commitments over BLS12-381 with pairing-based
//! proof verification. The tree is a variable-depth, 256-ary stem tree
//! (RFC-0011): every key has its own leaf slot and every key has a proof,
//! of membership or of absence.
//!
//! The tree state is persisted by serializing the full internal structure
//! (nodes, commitments, sparse vectors) — deserialization restores the
//! tree without recomputing any KZG commitments.

pub mod kzg;
pub mod tree;

#[cfg(feature = "blst")]
#[allow(unsafe_code)]
pub mod blst_backend;

pub use bdp_sync_commitment::*;

pub mod srs_source;

pub use kzg::{
    dev_srs_digest, embedded_dev_srs, explicit_srs_digest, install_bls12_381_srs,
    install_embedded_dev_srs, installed_srs_digest, KzgSrs, SrsError,
};
pub use srs_source::{install_srs_from_spec, load_srs, SrsFormat, SrsSpec};

use ark_bls12_381::Bls12_381;
use ark_ec::CurveGroup;
use ark_ff::{BigInteger, PrimeField, Zero};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use serde::{Deserialize, Serialize};
use sprs::CsVec;

use kzg::{KZGCommitment, KzgVectorCommitment};
use tree::{Child, Leaf, Node, Proof, Serializable, VectorCommitment, VerkleTree};

type BlsFr = ark_bls12_381::Fr;

#[cfg(not(feature = "blst"))]
type BlsVC = KzgVectorCommitment<Bls12_381>;
#[cfg(feature = "blst")]
type BlsVC = blst_backend::BlstVectorCommitment;

type BlsTree = VerkleTree<BlsFr, BlsVC>;
type BlsProof = Proof<BlsFr, BlsVC>;

/// Public type alias for downstream code that references `VerkleSyncCommitment`.
pub type VerkleSyncCommitment = BlsTree;

// ── VerkleTreeState ─────────────────────────────────────────────────────

/// Magic prefix of the version-3 state (stem tree, RFC-0011 revision 2).
/// It is the format tag: a future format bumps it and branches on it
/// while reading. No earlier format is read.
const STATE_V3_MAGIC: u64 = 0x5645_524B_4C45_5633; // "VERKLEV3"

/// Serializable snapshot of the Verkle tree (version 3, RFC-0011).
///
/// Captures the root, every internal node by path, and every leaf by path
/// with its stem, value vector and extension commitment. Deserialization
/// restores the tree directly — no commitment recomputation needed.
///
/// ## Serialized size (bincode)
///
/// A leaf costs `31 + 8 + (72 + 40 · nnz) + 56` bytes plus its path; with
/// SHA-256 keys each leaf has one value, so about 220 bytes per
/// transaction, plus shared internal nodes.
#[derive(Clone, Serialize, Deserialize)]
pub struct VerkleTreeState {
    /// Format tag, always [`STATE_V3_MAGIC`]; checked on read.
    magic: u64,
    root: NodeState,
    /// Internal nodes below the root: `(path, node)`.
    internals: Vec<(Vec<u8>, NodeState)>,
    /// Leaves: `(path, stem, values, ext commitment bytes)`.
    leaves: Vec<(Vec<u8>, [u8; 31], NodeState, Vec<u8>)>,
    live_count: u64,
}

/// Serializable representation of a single committed vector.
///
/// Stores the sparse vector as parallel `(indices, values)` arrays and
/// the KZG commitment as compressed G1 bytes.
///
/// Bincode size: `72 + 40 * nnz` bytes — 3 Vec length prefixes (24 bytes),
/// 48-byte compressed G1 commitment, plus 8-byte index + 32-byte field
/// element per non-zero entry.
#[derive(Clone, Serialize, Deserialize)]
struct NodeState {
    /// Sparse vector indices (0..255).
    indices: Vec<usize>,
    /// Field element values, one per index, as 32-byte little-endian.
    values: Vec<[u8; 32]>,
    /// Compressed G1 point (48 bytes for BLS12-381).
    commitment: Vec<u8>,
}

fn field_to_bytes(val: &BlsFr) -> [u8; 32] {
    let le_bytes = val.into_bigint().to_bytes_le();
    let mut v = [0u8; 32];
    let n = le_bytes.len().min(32);
    v[..n].copy_from_slice(&le_bytes[..n]);
    v
}

fn commitment_bytes(c: &<BlsVC as VectorCommitment<BlsFr>>::Commitment) -> Vec<u8> {
    let mut out = Vec::with_capacity(48);
    c.serialize_to(&mut out)
        .expect("commitment serialization cannot fail");
    out
}

fn commitment_from_bytes(
    bytes: &[u8],
) -> Result<<BlsVC as VectorCommitment<BlsFr>>::Commitment, SyncCommitmentError> {
    <BlsVC as VectorCommitment<BlsFr>>::Commitment::deserialize_from(std::io::Cursor::new(bytes))
        .map_err(|e| SyncCommitmentError::DeserializationFailed(format!("Invalid commitment: {e}")))
}

impl NodeState {
    fn from_node(node: &Node<BlsFr, BlsVC>) -> Self {
        let mut indices = Vec::with_capacity(node.values.nnz());
        let mut values = Vec::with_capacity(node.values.nnz());
        for (idx, val) in node.values.iter() {
            indices.push(idx);
            values.push(field_to_bytes(val));
        }
        NodeState {
            indices,
            values,
            commitment: commitment_bytes(&node.commitment),
        }
    }

    fn to_node(&self) -> Result<Node<BlsFr, BlsVC>, SyncCommitmentError> {
        let field_values: Vec<BlsFr> = self
            .values
            .iter()
            .map(|v| BlsFr::from_le_bytes_mod_order(v))
            .collect();
        if self.indices.len() != field_values.len() || self.indices.iter().any(|&i| i >= 256) {
            return Err(SyncCommitmentError::DeserializationFailed(
                "malformed node vector".into(),
            ));
        }
        let csvec = CsVec::new(256, self.indices.clone(), field_values);
        Ok(Node {
            values: csvec,
            commitment: commitment_from_bytes(&self.commitment)?,
        })
    }
}

// ── SyncCommitment impl ─────────────────────────────────────────────────────

impl SyncCommitment for BlsTree {
    type F = BlsFr;
    type Commitment = [u8; 48];

    fn new() -> Self {
        VerkleTree::new()
    }

    fn insert(&mut self, key: [u8; 32], value: BlsFr) {
        self.append_field(key, value);
    }

    fn remove(&mut self, key: [u8; 32]) {
        self.insert(key, BlsFr::zero());
    }

    fn root(&self) -> [u8; 48] {
        let mut bytes = [0u8; 48];
        self.root
            .commitment
            .serialize_to(&mut bytes[..])
            .expect("G1 compressed serialization to 48 bytes cannot fail");
        bytes
    }

    fn get(&self, key: &[u8; 32]) -> Option<BlsFr> {
        let v = VerkleTree::get(self, key);
        (!v.is_zero()).then_some(v)
    }

    /// Never fails (RFC-0011): every key has a membership or absence proof.
    fn prove(&self, key: [u8; 32]) -> Result<CommitmentProof, SyncCommitmentError> {
        let proof = self.prove_key(&key);
        let mut proof_bytes = Vec::new();
        proof
            .write(&mut proof_bytes)
            .map_err(|e| SyncCommitmentError::ProofFailed {
                key: key.iter().map(|b| format!("{b:02x}")).collect(),
                reason: format!("proof serialization failed: {e}"),
            })?;
        Ok(CommitmentProof {
            proof_data: proof_bytes,
        })
    }

    fn verify(
        root: &[u8; 48],
        key: &[u8; 32],
        value: Option<&BlsFr>,
        proof: &CommitmentProof,
    ) -> bool {
        let vp = match BlsProof::read(std::io::Cursor::new(&proof.proof_data)) {
            Ok(p) => p,
            Err(_) => return false,
        };
        let root_commitment = match <BlsVC as VectorCommitment<BlsFr>>::Commitment::deserialize_from(
            std::io::Cursor::new(&root[..]),
        ) {
            Ok(c) => c,
            Err(_) => return false,
        };
        // `Some(0)` and `None` both mean "absent".
        let value = value.copied().filter(|v| !v.is_zero());
        BlsTree::verify_key(key, value, &vp, &root_commitment)
    }

    fn len(&self) -> usize {
        self.entry_count()
    }
}

// ── SyncCommitmentState impl ──────────────────────────────────────────────

impl SyncCommitmentState for BlsTree {
    type State = VerkleTreeState;

    fn to_state(&self) -> VerkleTreeState {
        let mut internals = Vec::new();
        let mut leaves = Vec::new();
        for (path, child) in &self.children {
            match child {
                Child::Internal(node) => internals.push((path.clone(), NodeState::from_node(node))),
                Child::Leaf(leaf) => leaves.push((
                    path.clone(),
                    leaf.stem,
                    NodeState::from_node(&leaf.values),
                    commitment_bytes(&leaf.ext),
                )),
            }
        }
        // Deterministic order so equal trees serialize identically.
        internals.sort_by(|a, b| a.0.cmp(&b.0));
        leaves.sort_by(|a, b| a.0.cmp(&b.0));
        VerkleTreeState {
            magic: STATE_V3_MAGIC,
            root: NodeState::from_node(&self.root),
            internals,
            leaves,
            live_count: self.entry_count() as u64,
        }
    }

    fn from_state(state: VerkleTreeState) -> Result<Self, SyncCommitmentError> {
        if state.magic != STATE_V3_MAGIC {
            return Err(SyncCommitmentError::DeserializationFailed(format!(
                "unknown commitment state format: {:#018x}",
                state.magic
            )));
        }
        let root = state.root.to_node()?;
        let mut children = hashbrown::HashMap::new();
        for (path, ns) in state.internals {
            children.insert(path, Child::Internal(ns.to_node()?));
        }
        for (path, stem, ns, ext) in state.leaves {
            children.insert(
                path,
                Child::Leaf(Leaf {
                    stem,
                    values: ns.to_node()?,
                    ext: commitment_from_bytes(&ext)?,
                }),
            );
        }
        let live_count = usize::try_from(state.live_count)
            .map_err(|e| SyncCommitmentError::DeserializationFailed(format!("live_count: {e}")))?;
        Ok(VerkleTree::from_parts(root, children, live_count))
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ff::PrimeField;
    use sha2::{Digest, Sha256};

    fn hash_key(s: &str) -> [u8; 32] {
        Sha256::digest(s.as_bytes()).into()
    }

    fn make_value(n: u8) -> BlsFr {
        let mut bytes = [0u8; 32];
        bytes[0] = n;
        BlsFr::from_le_bytes_mod_order(&bytes)
    }

    fn make_value_bytes(n: u8) -> [u8; 32] {
        let mut v = [0u8; 32];
        v[0] = n;
        v
    }

    #[test]
    fn empty_tree_has_deterministic_root() {
        let t1 = VerkleSyncCommitment::new();
        let t2 = VerkleSyncCommitment::new();
        assert_eq!(t1.root(), t2.root());
        assert_eq!(t1.len(), 0);
        assert!(t1.is_empty());
    }

    #[test]
    fn insert_changes_root() {
        let mut tree = VerkleSyncCommitment::new();
        let root_before = tree.root();
        tree.insert(hash_key("tx-1"), make_value(1));
        assert_ne!(root_before, tree.root());
        assert_eq!(tree.len(), 1);
    }

    #[test]
    fn same_inserts_same_root() {
        let (k1, k2) = (hash_key("tx-1"), hash_key("tx-2"));
        let (v1, v2) = (make_value(1), make_value(2));

        let mut t1 = VerkleSyncCommitment::new();
        t1.insert(k1, v1);
        t1.insert(k2, v2);

        let mut t2 = VerkleSyncCommitment::new();
        t2.insert(k1, v1);
        t2.insert(k2, v2);

        assert_eq!(t1.root(), t2.root());
    }

    #[test]
    fn prove_and_verify_membership() {
        let mut tree = VerkleSyncCommitment::new();
        let key = hash_key("tx-1");
        let value = make_value(42);
        tree.insert(key, value);
        let root = tree.root();
        let proof = tree
            .prove(key)
            .expect("prove should succeed for inserted key");
        assert!(VerkleSyncCommitment::verify(
            &root,
            &key,
            Some(&value),
            &proof
        ));
    }

    #[test]
    fn verify_fails_with_wrong_value() {
        let mut tree = VerkleSyncCommitment::new();
        let key = hash_key("tx-1");
        tree.insert(key, make_value(42));
        let root = tree.root();
        let proof = tree
            .prove(key)
            .expect("prove should succeed for inserted key");
        let wrong = make_value(99);
        assert!(!VerkleSyncCommitment::verify(
            &root,
            &key,
            Some(&wrong),
            &proof
        ));
    }

    #[test]
    fn remove_changes_root() {
        let mut tree = VerkleSyncCommitment::new();
        let key = hash_key("tx-1");
        tree.insert(key, make_value(1));
        let root_with = tree.root();
        tree.remove(key);
        assert_ne!(root_with, tree.root());
        assert_eq!(tree.len(), 0);
    }

    #[test]
    fn state_roundtrip() {
        let mut tree = VerkleSyncCommitment::new();
        tree.insert(hash_key("tx-1"), make_value(1));
        tree.insert(hash_key("tx-2"), make_value(2));
        let original_root = tree.root();
        let state = tree.to_state();
        let restored = VerkleSyncCommitment::from_state(state).unwrap();
        assert_eq!(restored.root(), original_root);
        assert_eq!(restored.len(), 2);
    }

    #[test]
    fn state_bincode_roundtrip() {
        let mut tree = VerkleSyncCommitment::new();
        tree.insert(hash_key("tx-1"), make_value(1));
        tree.insert(hash_key("tx-2"), make_value(2));
        let original_root = tree.root();
        let state = tree.to_state();
        let mut bytes = bincode::serialize(&state).unwrap();
        assert_eq!(
            u64::from_le_bytes(bytes[..8].try_into().unwrap()),
            STATE_V3_MAGIC,
            "the state carries its format tag"
        );
        let restored_state: VerkleTreeState = bincode::deserialize(&bytes).unwrap();
        let restored = VerkleSyncCommitment::from_state(restored_state).unwrap();
        assert_eq!(restored.root(), original_root);
        assert_eq!(restored.len(), 2);

        // A different tag is refused, not guessed at.
        bytes[..8].copy_from_slice(&STATE_V3_MAGIC.wrapping_add(1).to_le_bytes());
        let other: VerkleTreeState = bincode::deserialize(&bytes).unwrap();
        assert!(VerkleSyncCommitment::from_state(other).is_err());
    }

    #[test]
    fn proof_serialization_roundtrip() {
        let mut tree = VerkleSyncCommitment::new();
        tree.insert(hash_key("tx-1"), make_value(1));
        let proof = tree
            .prove(hash_key("tx-1"))
            .expect("prove should succeed for inserted key");
        assert!(!proof.proof_data.is_empty());
        assert!(BlsProof::read(std::io::Cursor::new(&proof.proof_data)).is_ok());
    }

    #[test]
    fn prove_missing_key_is_an_absence_proof() {
        let mut tree = VerkleSyncCommitment::new();
        tree.insert(hash_key("tx-1"), make_value(1));
        let root = tree.root();
        let absent = hash_key("nonexistent");
        let proof = tree.prove(absent).expect("every key has a proof");
        assert!(VerkleSyncCommitment::verify(&root, &absent, None, &proof));
        assert!(!VerkleSyncCommitment::verify(
            &root,
            &absent,
            Some(&make_value(1)),
            &proof
        ));
        // Zero and None both mean absent.
        assert!(VerkleSyncCommitment::verify(
            &root,
            &absent,
            Some(&BlsFr::zero()),
            &proof
        ));
    }

    #[cfg(feature = "blst")]
    #[test]
    fn both_backends_use_the_same_extension_offset() {
        use ark_serialize::CanonicalSerialize;
        let mut ark = Vec::new();
        kzg::BLS12_381_EXTENSION_OFFSET
            .serialize_compressed(&mut ark)
            .unwrap();
        let mut blst = Vec::new();
        <blst_backend::BlstVectorCommitment as VectorCommitment<BlsFr>>::extension_offset()
            .serialize_to(&mut blst)
            .unwrap();
        assert_eq!(ark, blst);
        // Pinned: a change here changes every root in every deployment.
        assert_eq!(
            hex::encode(&ark),
            EXPECTED_EXTENSION_OFFSET_HEX,
            "extension offset moved"
        );
    }

    const EXPECTED_EXTENSION_OFFSET_HEX: &str =
        "b77f8f40ba968e21a54fac37b132bf0c7a18d7f6225003f5346d8243da425ff1c5f320c29d844a754e9db7c3523e482d";

    #[test]
    fn raw_entries_matches_inserts() {
        let mut tree = VerkleSyncCommitment::new();
        let (k1, k2) = (hash_key("tx-1"), hash_key("tx-2"));
        let (v1, v2) = (make_value_bytes(1), make_value_bytes(2));
        tree.append_bytes(k1, v1);
        tree.append_bytes(k2, v2);
        let entries = tree.raw_entries();
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().any(|(k, v)| *k == k1 && *v == v1));
        assert!(entries.iter().any(|(k, v)| *k == k2 && *v == v2));
    }

    #[test]
    fn raw_entries_excludes_removed() {
        let mut tree = VerkleSyncCommitment::new();
        let (k1, k2) = (hash_key("tx-1"), hash_key("tx-2"));
        tree.insert(k1, make_value(1));
        tree.insert(k2, make_value(2));
        tree.remove(k1);
        let entries = tree.raw_entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, k2);
    }
}

#[cfg(test)]
mod opening_cache_tests {
    use super::*;
    use bdp_sync_commitment::SyncCommitment;
    use sha2::{Digest, Sha256};

    /// Two keys with the same first byte open the root at the same index:
    /// the second proof reuses the first's root opening, and both proofs
    /// still verify. A repeated proof is byte-identical (the cache changes
    /// nothing about the proof).
    #[test]
    fn root_opening_is_shared_and_proofs_stay_valid() {
        let mut tree = VerkleSyncCommitment::new();
        let mut a: [u8; 32] = Sha256::digest(b"a").into();
        let mut b: [u8; 32] = Sha256::digest(b"b").into();
        a[0] = 7;
        b[0] = 7;
        tree.insert(a, BlsFr::from(1u64));
        tree.insert(b, BlsFr::from(2u64));
        let root = tree.root();

        let pa = tree.prove(a).unwrap();
        let pb = tree.prove(b).unwrap();
        assert!(VerkleSyncCommitment::verify(
            &root,
            &a,
            Some(&BlsFr::from(1u64)),
            &pa
        ));
        assert!(VerkleSyncCommitment::verify(
            &root,
            &b,
            Some(&BlsFr::from(2u64)),
            &pb
        ));
        assert_eq!(tree.prove(a).unwrap().proof_data, pa.proof_data);
    }

    #[test]
    fn cache_computes_once_per_key_and_clears_when_full() {
        let cache = crate::kzg::OpeningCache::<u32>::new();
        let mut calls = 0;
        for _ in 0..3 {
            let v = cache.get_or_compute(vec![1, 2, 3], 5, || {
                calls += 1;
                42
            });
            assert_eq!(v, 42);
        }
        assert_eq!(calls, 1);
        assert_eq!(cache.len(), 1);
        for i in 0..10_000u32 {
            cache.get_or_compute(i.to_le_bytes().to_vec(), 0, || i);
        }
        assert!(cache.len() <= 8192, "the cache is bounded");
    }
}
