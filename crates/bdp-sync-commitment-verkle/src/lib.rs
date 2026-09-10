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

/// Magic prefix of the version-2 (stem tree, RFC-0011) state. A version-1
/// blob starts with the root's non-zero slot count (at most 256), so the
/// two cannot be confused.
const STATE_V2_MAGIC: u64 = 0x5645_524B_4C45_5632; // "VERKLEV2"
/// Magic prefix of the version-3 state: the same body as version 2, but the
/// extension commitments carry the offset `H` (RFC-0011 revision 2), so
/// every commitment differs. A version-2 blob is read and **rebuilt** from
/// its leaves; its stored commitments are stale.
const STATE_V3_MAGIC: u64 = 0x5645_524B_4C45_5633; // "VERKLEV3"

/// Serializable snapshot of the Verkle tree (version 2, RFC-0011).
///
/// Captures the root, every internal node by path, and every leaf by path
/// with its stem, value vector and extension commitment. Deserialization
/// restores the tree directly — no commitment recomputation needed.
///
/// A version-1 blob (the RFC-0003 fixed four-level layout) still
/// deserializes: [`SyncCommitmentState::from_state`] migrates it by
/// re-inserting every leaf entry into a stem tree, including entries the
/// old layout had unlinked from its root through stem collisions. The
/// migrated root differs from the last one disclosed.
///
/// ## Serialized size (bincode)
///
/// A leaf costs `31 + 8 + (72 + 40 · nnz) + 56` bytes plus its path; with
/// SHA-256 keys each leaf has one value, so about 220 bytes per
/// transaction, plus shared internal nodes.
#[derive(Clone)]
pub enum VerkleTreeState {
    /// The RFC-0003 layout, read for migration only.
    Legacy(LegacyTreeState),
    /// The stem tree (version 3).
    Stem(StemTreeState),
    /// A version-2 stem tree: same layout, commitments computed without the
    /// extension offset. Read for migration only; rebuilt from its leaves.
    StemV2(StemTreeState),
}

/// Version-2 body.
#[derive(Clone, Serialize, Deserialize)]
pub struct StemTreeState {
    root: NodeState,
    /// Internal nodes below the root: `(path, node)`.
    internals: Vec<(Vec<u8>, NodeState)>,
    /// Leaves: `(path, stem, values, ext commitment bytes)`.
    leaves: Vec<(Vec<u8>, [u8; 31], NodeState, Vec<u8>)>,
    live_count: u64,
}

/// The RFC-0003 fixed four-level layout (version 1).
#[derive(Clone, Serialize, Deserialize)]
pub struct LegacyTreeState {
    root: NodeState,
    level1: Vec<(u8, NodeState)>,
    level2: Vec<([u8; 2], NodeState)>,
    leaves: Vec<([u8; 31], NodeState)>,
    live_count: usize,
}

impl Serialize for VerkleTreeState {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        match self {
            Self::Stem(body) => {
                let mut t = serializer.serialize_tuple(2)?;
                t.serialize_element(&STATE_V3_MAGIC)?;
                t.serialize_element(body)?;
                t.end()
            }
            Self::StemV2(body) => {
                let mut t = serializer.serialize_tuple(2)?;
                t.serialize_element(&STATE_V2_MAGIC)?;
                t.serialize_element(body)?;
                t.end()
            }
            Self::Legacy(body) => body.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for VerkleTreeState {
    /// bincode carries no schema, so the first `u64` decides: the magic
    /// means a version-2 body follows; anything else is the root's
    /// `indices` length of a version-1 blob, whose remaining fields are
    /// read in order.
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = VerkleTreeState;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a Verkle tree state (version 1, 2 or 3)")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                use serde::de::Error;
                let first: u64 = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::custom("empty state"))?;
                if first == STATE_V3_MAGIC {
                    let body: StemTreeState = seq
                        .next_element()?
                        .ok_or_else(|| A::Error::custom("missing v3 body"))?;
                    return Ok(VerkleTreeState::Stem(body));
                }
                if first == STATE_V2_MAGIC {
                    let body: StemTreeState = seq
                        .next_element()?
                        .ok_or_else(|| A::Error::custom("missing v2 body"))?;
                    return Ok(VerkleTreeState::StemV2(body));
                }
                // Version 1: `first` was `root.indices.len()`.
                let n = usize::try_from(first).map_err(A::Error::custom)?;
                if n > 256 {
                    return Err(A::Error::custom("not a Verkle tree state"));
                }
                let mut indices = Vec::with_capacity(n);
                for _ in 0..n {
                    let i: u64 = seq
                        .next_element()?
                        .ok_or_else(|| A::Error::custom("truncated v1 root"))?;
                    indices.push(usize::try_from(i).map_err(A::Error::custom)?);
                }
                let values: Vec<[u8; 32]> = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::custom("truncated v1 root"))?;
                let commitment: Vec<u8> = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::custom("truncated v1 root"))?;
                let root = NodeState {
                    indices,
                    values,
                    commitment,
                };
                let level1 = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::custom("truncated v1 level1"))?;
                let level2 = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::custom("truncated v1 level2"))?;
                let leaves = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::custom("truncated v1 leaves"))?;
                let live_count: u64 = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::custom("truncated v1 live_count"))?;
                Ok(VerkleTreeState::Legacy(LegacyTreeState {
                    root,
                    level1,
                    level2,
                    leaves,
                    live_count: usize::try_from(live_count).map_err(A::Error::custom)?,
                }))
            }
        }
        // The length is a ceiling on elements read, not a promise.
        deserializer.deserialize_tuple(usize::MAX, Visitor)
    }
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
        VerkleTreeState::Stem(StemTreeState {
            root: NodeState::from_node(&self.root),
            internals,
            leaves,
            live_count: self.entry_count() as u64,
        })
    }

    fn from_state(state: VerkleTreeState) -> Result<Self, SyncCommitmentError> {
        match state {
            VerkleTreeState::Stem(body) => {
                let root = body.root.to_node()?;
                let mut children = hashbrown::HashMap::new();
                for (path, ns) in body.internals {
                    children.insert(path, Child::Internal(ns.to_node()?));
                }
                for (path, stem, ns, ext) in body.leaves {
                    children.insert(
                        path,
                        Child::Leaf(Leaf {
                            stem,
                            values: ns.to_node()?,
                            ext: commitment_from_bytes(&ext)?,
                        }),
                    );
                }
                let live_count = usize::try_from(body.live_count).map_err(|e| {
                    SyncCommitmentError::DeserializationFailed(format!("live_count: {e}"))
                })?;
                Ok(VerkleTree::from_parts(root, children, live_count))
            }
            VerkleTreeState::StemV2(body) => {
                // Same layout, stale commitments (no extension offset):
                // rebuild every entry so `E`, the parents and the root are
                // recomputed under the current formula.
                let mut tree = VerkleTree::new();
                let mut entries = 0usize;
                for (_path, stem, ns, _ext) in &body.leaves {
                    let node = ns.to_node()?;
                    for (suffix, value) in node.values.iter() {
                        if value.is_zero() {
                            continue;
                        }
                        let mut key = [0u8; 32];
                        key[..31].copy_from_slice(stem);
                        key[31] = u8::try_from(suffix).expect("node index < 256");
                        tree.append_field(key, *value);
                        entries += 1;
                    }
                }
                tracing::warn!(
                    entries,
                    v2_live_count = body.live_count,
                    "migrated a version-2 commitment state to version 3 (extension commitments \
                     carry the domain-separation offset); the root changes"
                );
                Ok(tree)
            }
            VerkleTreeState::Legacy(body) => {
                // Rebuild from the leaves: every entry the old layout held,
                // reachable from its root or not.
                let mut tree = VerkleTree::new();
                let mut entries = 0usize;
                for (stem, ns) in &body.leaves {
                    let node = ns.to_node()?;
                    for (suffix, value) in node.values.iter() {
                        if value.is_zero() {
                            continue;
                        }
                        let mut key = [0u8; 32];
                        key[..31].copy_from_slice(stem);
                        key[31] = u8::try_from(suffix).expect("node index < 256");
                        tree.append_field(key, *value);
                        entries += 1;
                    }
                }
                tracing::warn!(
                    entries,
                    legacy_live_count = body.live_count,
                    "migrated a version-1 (RFC-0003 layout) commitment state to the stem tree; \
                     the root changes"
                );
                Ok(tree)
            }
        }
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

    /// A version-1 blob (fixed four-level layout) loads with every entry,
    /// including one the old layout had unlinked through a stem collision.
    #[test]
    fn legacy_state_migrates() {
        // Two stems sharing a 3-byte prefix: the old tree kept both leaves
        // but linked only the second from level 2.
        let mut k1 = [0u8; 32];
        k1[..3].copy_from_slice(&[7, 7, 7]);
        k1[3] = 1;
        let mut k2 = k1;
        k2[3] = 2;
        let leaf = |key: [u8; 32], v: u8| -> ([u8; 31], NodeState) {
            let mut node = VerkleTree::<BlsFr, BlsVC>::new();
            node.append_field(key, make_value(v));
            // Only the value vector matters for migration.
            let Some(Child::Leaf(l)) = node.children.values().next() else {
                panic!("one leaf")
            };
            (l.stem, NodeState::from_node(&l.values))
        };
        let empty = NodeState::from_node(&VerkleTree::<BlsFr, BlsVC>::new().root);
        let legacy = VerkleTreeState::Legacy(LegacyTreeState {
            root: empty.clone(),
            level1: vec![(7, empty.clone())],
            level2: vec![([7, 7], empty)],
            leaves: vec![leaf(k1, 1), leaf(k2, 2)],
            live_count: 2,
        });
        let bytes = bincode::serialize(&legacy).unwrap();
        // The first u64 of a v1 blob is the root's nnz count.
        assert_eq!(u64::from_le_bytes(bytes[..8].try_into().unwrap()), 0);
        let decoded: VerkleTreeState = bincode::deserialize(&bytes).unwrap();
        assert!(matches!(decoded, VerkleTreeState::Legacy(_)));
        let tree = VerkleSyncCommitment::from_state(decoded).unwrap();
        assert_eq!(tree.len(), 2);
        let root = tree.root();
        for (k, v) in [(k1, 1u8), (k2, 2u8)] {
            let p = tree.prove(k).unwrap();
            assert!(VerkleSyncCommitment::verify(
                &root,
                &k,
                Some(&make_value(v)),
                &p
            ));
        }
        // Round-trips as v3 from now on.
        let v3 = bincode::serialize(&tree.to_state()).unwrap();
        assert_eq!(
            u64::from_le_bytes(v3[..8].try_into().unwrap()),
            STATE_V3_MAGIC
        );
        let again = VerkleSyncCommitment::from_state(bincode::deserialize(&v3).unwrap()).unwrap();
        assert_eq!(again.root(), root);
    }

    #[test]
    fn v2_state_is_rebuilt_under_the_offset() {
        // A v2 blob: the v3 body under the v2 magic. Its stored commitments
        // stand in for what the previous formula produced; the migration
        // must ignore them and rebuild from the entries.
        let mut tree = VerkleSyncCommitment::new();
        let keys: Vec<[u8; 32]> = (0..5u8).map(|i| hash_key(&format!("tx-{i}"))).collect();
        for (i, k) in keys.iter().enumerate() {
            tree.insert(*k, make_value(i as u8 + 1));
        }
        let root = tree.root();
        let VerkleTreeState::Stem(body) = tree.to_state() else {
            panic!("stem state");
        };
        let v2 = bincode::serialize(&VerkleTreeState::StemV2(body)).unwrap();
        assert_eq!(
            u64::from_le_bytes(v2[..8].try_into().unwrap()),
            STATE_V2_MAGIC
        );
        let migrated =
            VerkleSyncCommitment::from_state(bincode::deserialize(&v2).unwrap()).unwrap();
        assert_eq!(migrated.len(), 5);
        assert_eq!(migrated.root(), root, "recomputed from the same entries");
        for (i, k) in keys.iter().enumerate() {
            let p = migrated.prove(*k).unwrap();
            assert!(VerkleSyncCommitment::verify(
                &migrated.root(),
                k,
                Some(&make_value(i as u8 + 1)),
                &p
            ));
        }
    }

    /// Variant of `v2_state_is_rebuilt_under_the_offset`: the v2 body's
    /// stored root and every leaf's extension commitment are corrupted
    /// (as if the store held stale or bit-flipped bytes) before migration.
    /// The migration reads only the leaves' stem/value pairs, so the
    /// rebuilt root must be unaffected — stale v2 commitments are ignored,
    /// not trusted.
    #[test]
    fn v2_migration_ignores_a_corrupted_stored_root_and_extension_commitments() {
        let mut tree = VerkleSyncCommitment::new();
        let keys: Vec<[u8; 32]> = (0..5u8).map(|i| hash_key(&format!("tx-{i}"))).collect();
        for (i, k) in keys.iter().enumerate() {
            tree.insert(*k, make_value(i as u8 + 1));
        }
        let root = tree.root();
        let VerkleTreeState::Stem(mut body) = tree.to_state() else {
            panic!("stem state");
        };

        // Corrupt the root commitment: not even a valid curve point, which
        // is fine because the v2 migration never deserializes it.
        body.root.commitment = vec![0xAB; body.root.commitment.len()];
        // Corrupt every internal node's commitment too (usually empty for
        // five well-spread keys, but covered either way).
        for (_, node) in &mut body.internals {
            node.commitment = vec![0xCD; node.commitment.len()];
        }
        // Corrupt every leaf's extension commitment. Unlike the leaf's own
        // value-vector commitment (parsed, though unused, while rebuilding
        // the node), the extension bytes are never deserialized by the v2
        // migration, so garbage that isn't a valid curve point is fine.
        for leaf in &mut body.leaves {
            leaf.3 = vec![0xEF; leaf.3.len().max(1)];
        }

        let v2 = bincode::serialize(&VerkleTreeState::StemV2(body)).unwrap();
        let migrated =
            VerkleSyncCommitment::from_state(bincode::deserialize(&v2).unwrap()).unwrap();

        assert_eq!(migrated.len(), 5);
        assert_eq!(
            migrated.root(),
            root,
            "the migration must rebuild from the leaves' own stem/value pairs, ignoring \
             whatever commitment bytes the v2 body happened to carry for its root or extensions"
        );
        for (i, k) in keys.iter().enumerate() {
            let p = migrated.prove(*k).unwrap();
            assert!(VerkleSyncCommitment::verify(
                &migrated.root(),
                k,
                Some(&make_value(i as u8 + 1)),
                &p
            ));
        }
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
