//! Verkle tree implementation of [`SyncCommitment`] and [`SyncCommitmentState`].
//!
//! Uses KZG polynomial commitments over BLS12-381 with pairing-based
//! proof verification. The tree has a fixed 4-level structure with
//! 256-ary branching, supporting ~4.3 billion key-value pairs.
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
    dev_srs_digest, embedded_dev_srs, install_bls12_381_srs, installed_srs_digest, KzgSrs, SrsError,
};
pub use srs_source::{install_srs_from_spec, load_srs, SrsFormat, SrsSpec};

/// Eagerly initialize the KZG SRS and Lagrange weights.
///
/// Touches the installed BLS12-381 SRS (installing the embedded development
/// SRS if none was installed, see [`install_bls12_381_srs`]) and the
/// Lagrange weights so the first request pays no deserialization latency.
pub fn warmup_srs() {
    #[cfg(not(feature = "blst"))]
    {
        let _ = kzg::bls12_381_srs();
        let _ = &*kzg::BLS12_381_WEIGHTS;
    }
    #[cfg(feature = "blst")]
    {
        blst_backend::warmup();
    }
}

use ark_bls12_381::Bls12_381;
use ark_ec::CurveGroup;
use ark_ff::{BigInteger, PrimeField, Zero};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use serde::{Deserialize, Serialize};
use sprs::CsVec;

use kzg::{KZGCommitment, KzgVectorCommitment};
use tree::{BytesElement, Node, Proof, Serializable, VectorCommitment, VerkleTree};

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

/// Serializable snapshot of the Verkle tree's internal structure.
///
/// Captures every node (root, level-1, level-2, leaves) with its sparse
/// vector of field elements and KZG commitment. Deserialization restores
/// the tree directly — no commitment recomputation needed.
///
/// ## Serialized size (bincode)
///
/// Each [`NodeState`] serializes as `72 + 40 * nnz` bytes where `nnz` is
/// the number of non-zero sparse vector entries. With SHA-256-hashed keys
/// each leaf has `nnz = 1` (~112 bytes per leaf node).
///
/// | Transactions | Approx. state size |
/// |--------------|--------------------|
/// | 365 (~1 tx/day, 1 year) | ~110 KB |
/// | 730 (~2 tx/day, 1 year) | ~220 KB |
/// | 7,300 (~20 tx/day, 1 year) | ~2 MB |
#[derive(Clone, Serialize, Deserialize)]
pub struct VerkleTreeState {
    root: NodeState,
    level1: Vec<(u8, NodeState)>,
    level2: Vec<([u8; 2], NodeState)>,
    leaves: Vec<([u8; 31], NodeState)>,
    live_count: usize,
}

/// Serializable representation of a single tree node.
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

impl NodeState {
    fn from_node(node: &Node<BlsFr, BlsVC>) -> Self {
        let mut indices = Vec::with_capacity(node.values.nnz());
        let mut values = Vec::with_capacity(node.values.nnz());
        for (idx, &val) in node.values.iter() {
            indices.push(idx);
            let bigint = val.into_bigint();
            let le_bytes = bigint.to_bytes_le();
            let mut v = [0u8; 32];
            v[..le_bytes.len().min(32)].copy_from_slice(&le_bytes[..le_bytes.len().min(32)]);
            values.push(v);
        }

        let mut commitment = Vec::new();
        node.commitment
            .serialize_to(&mut commitment)
            .expect("commitment serialization cannot fail");

        NodeState {
            indices,
            values,
            commitment,
        }
    }

    fn to_node(&self) -> Result<Node<BlsFr, BlsVC>, SyncCommitmentError> {
        let field_values: Vec<BlsFr> = self
            .values
            .iter()
            .map(|v| BlsFr::from_le_bytes_mod_order(v))
            .collect();

        let csvec = CsVec::new(256, self.indices.clone(), field_values);

        let commitment = <BlsVC as VectorCommitment<BlsFr>>::Commitment::deserialize_from(
            std::io::Cursor::new(&self.commitment),
        )
        .map_err(|e| {
            SyncCommitmentError::DeserializationFailed(format!("Invalid commitment: {}", e))
        })?;

        Ok(Node {
            values: csvec,
            commitment,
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

    fn prove(&self, key: [u8; 32]) -> Result<CommitmentProof, SyncCommitmentError> {
        let key_hex = key.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let proof = self
            .prove_membership(key)
            .ok_or_else(|| SyncCommitmentError::ProofFailed {
                key: key_hex.clone(),
                reason: "key path does not exist in the tree".to_string(),
            })?;
        let mut proof_bytes = Vec::new();
        proof
            .write(&mut proof_bytes)
            .map_err(|e| SyncCommitmentError::ProofFailed {
                key: key_hex,
                reason: format!("proof serialization failed: {}", e),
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

        // For absence (value = None), verify against the zero field element.
        let elem_value = value.copied().unwrap_or(BlsFr::zero());
        let elem = BytesElement {
            key: *key,
            value: elem_value,
        };
        BlsTree::verify_proof(&elem, &vp, &root_commitment)
    }

    fn len(&self) -> usize {
        self.entry_count()
    }
}

impl Default for BlsTree {
    fn default() -> Self {
        SyncCommitment::new()
    }
}

// ── SyncCommitmentState impl ──────────────────────────────────────────────

impl SyncCommitmentState for BlsTree {
    type State = VerkleTreeState;

    fn to_state(&self) -> VerkleTreeState {
        VerkleTreeState {
            root: NodeState::from_node(&self.root),
            level1: self
                .level1
                .iter()
                .map(|(&k, node)| (k, NodeState::from_node(node)))
                .collect(),
            level2: self
                .level2
                .iter()
                .map(|(&k, node)| (k, NodeState::from_node(node)))
                .collect(),
            leaves: self
                .leaves
                .iter()
                .map(|(&k, node)| (k, NodeState::from_node(node)))
                .collect(),
            live_count: self.entry_count(),
        }
    }

    fn from_state(state: VerkleTreeState) -> Result<Self, SyncCommitmentError> {
        let root = state.root.to_node()?;

        let mut level1 = hashbrown::HashMap::new();
        for (k, ns) in state.level1 {
            level1.insert(k, ns.to_node()?);
        }

        let mut level2 = hashbrown::HashMap::new();
        for (k, ns) in state.level2 {
            level2.insert(k, ns.to_node()?);
        }

        let mut leaves = hashbrown::HashMap::new();
        for (k, ns) in state.leaves {
            leaves.insert(k, ns.to_node()?);
        }

        Ok(VerkleTree::from_parts(
            root,
            level1,
            level2,
            leaves,
            state.live_count,
        ))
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
        let bytes = bincode::serialize(&state).unwrap();
        let restored_state: VerkleTreeState = bincode::deserialize(&bytes).unwrap();
        let restored = VerkleSyncCommitment::from_state(restored_state).unwrap();
        assert_eq!(restored.root(), original_root);
        assert_eq!(restored.len(), 2);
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
    fn prove_missing_key_returns_error() {
        let tree = VerkleSyncCommitment::new();
        let result = tree.prove(hash_key("nonexistent"));
        assert!(result.is_err(), "prove on empty tree must return Err");
    }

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
