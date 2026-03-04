use ark_ff::{BigInteger, PrimeField};
use hashbrown::HashMap;
use sprs::CsVec;
use std::io;

use bdp_sync_commitment::CommitmentSupport;
use sparse::{csvec_get, csvec_set};

/// A single opening query: commitment + sparse evaluation vector + opening index.
pub struct ProofQuery<'a, F: PrimeField, VC: VectorCommitment<F> + ?Sized> {
    pub commitment: &'a VC::Commitment,
    pub values: &'a CsVec<F>,
    pub index: usize,
}

/// A single verification query: commitment + claimed index + claimed value.
pub struct VerifyQuery<'a, F: PrimeField, VC: VectorCommitment<F> + ?Sized> {
    pub commitment: &'a VC::Commitment,
    pub index: usize,
    pub value: F,
}

pub trait IntoScalarField<F: PrimeField> {
    fn as_scalar_field(&self) -> F;
}

/// Trait for types that can be serialized/deserialized to bytes.
pub trait Serializable: Sized {
    fn serialize_to<W: io::Write>(&self, w: W) -> io::Result<()>;
    fn deserialize_from<R: io::Read>(r: R) -> io::Result<Self>;
}

/// A trait for vector commitment schemes over fixed-width 256-element vectors.
///
/// All methods are static — the scheme is selected at the type level, not via
/// an instance. Curve-specific constants (SRS, Lagrange weights) are provided
/// by the concrete type's associated trait impls.
///
/// The public contract exposes only what the Verkle tree needs:
/// - `commitment` / `update_commitment` / `commitment_to_scalar` for tree state management
/// - `proof` / `verify` for batched membership proofs
pub trait VectorCommitment<F: PrimeField> {
    type Commitment: Clone + IntoScalarField<F> + Serializable;
    type MultiProof: Clone + Serializable;

    /// Commit to a sparse 256-element vector.
    fn commitment(values: &CsVec<F>) -> Self::Commitment;

    /// Update a commitment after changing a single slot (delta-update).
    fn update_commitment(
        commitment: &Self::Commitment,
        index: usize,
        old_value: F,
        new_value: F,
    ) -> Self::Commitment;

    /// Batch-open multiple queries into a single aggregated proof.
    ///
    /// Uses random linear combination (γ-powers from Fiat-Shamir) to collapse
    /// multiple opening claims into one proof.
    fn proof(queries: &[ProofQuery<'_, F, Self>]) -> Self::MultiProof;

    /// Batch-verify a multi-proof against multiple queries.
    fn verify(queries: &[VerifyQuery<'_, F, Self>], proof: &Self::MultiProof) -> bool;
}

//
// ============================================================
// 4-Level Fixed-Depth Verkle Tree
// ============================================================
//
// Level 0 (root):  indexed by key[0]   — 256 slots
// Level 1:         indexed by key[1]   — 256 slots per L1 node
// Level 2:         indexed by key[2]   — 256 slots per L2 node
// Level 3 (leaf):  indexed by key[31]  — 256 slots per leaf node
//
// Capacity: 256^4 = ~4.3 billion key-value pairs.
//

/// A committed 256-slot node (used at every level).
///
/// Values are stored sparsely — only non-zero entries consume memory.
#[derive(Clone)]
pub struct Node<F: PrimeField, VC: VectorCommitment<F>> {
    pub values: CsVec<F>,
    pub commitment: VC::Commitment,
}

#[derive(Clone)]
pub struct VerkleTree<F: PrimeField + Copy, VC: VectorCommitment<F>> {
    /// Root node (level 0). Slots hold commitment_to_scalar(L1 child).
    pub root: Node<F, VC>,

    /// Level 1 inner nodes, keyed by `key[0]`.
    /// Slots hold `commitment_to_scalar(L2 child)`.
    pub level1: HashMap<u8, Node<F, VC>>,

    /// Level 2 inner nodes, keyed by `(key[0], key[1])`.
    /// Slots hold `commitment_to_scalar(leaf child)`.
    pub level2: HashMap<[u8; 2], Node<F, VC>>,

    /// Leaf nodes, keyed by `stem = key\[0..31\]`.
    /// Slots hold actual values.
    pub leaves: HashMap<[u8; 31], Node<F, VC>>,

    /// Number of live (non-zero-value) entries in the tree.
    live_count: usize,
}

//
// ============================================================
// Proof Types
// ============================================================
//

#[derive(Clone)]
pub struct Proof<F: PrimeField, VC: VectorCommitment<F>> {
    /// Batched multi-proof covering all 4 levels (leaf + L2 + L1 + root).
    pub proof: VC::MultiProof,

    /// Intermediate commitments along the path (leaf, L2, L1).
    /// These are included so the verifier doesn't need the full tree state —
    /// only the root commitment is trusted. The multi-proof guarantees
    /// that these commitments are consistent with the root.
    pub leaf_commitment: VC::Commitment,
    pub l2_commitment: VC::Commitment,
    pub l1_commitment: VC::Commitment,
}

impl<F: PrimeField, VC: VectorCommitment<F>> Proof<F, VC> {
    /// Serialize the proof to a writer.
    pub fn write<W: io::Write>(&self, mut w: W) -> io::Result<()> {
        self.proof.serialize_to(&mut w)?;
        self.leaf_commitment.serialize_to(&mut w)?;
        self.l2_commitment.serialize_to(&mut w)?;
        self.l1_commitment.serialize_to(&mut w)?;
        Ok(())
    }

    /// Deserialize a proof from a reader.
    pub fn read<R: io::Read>(mut r: R) -> io::Result<Self> {
        let proof = VC::MultiProof::deserialize_from(&mut r)?;
        let leaf_commitment = VC::Commitment::deserialize_from(&mut r)?;
        let l2_commitment = VC::Commitment::deserialize_from(&mut r)?;
        let l1_commitment = VC::Commitment::deserialize_from(&mut r)?;
        Ok(Self {
            proof,
            leaf_commitment,
            l2_commitment,
            l1_commitment,
        })
    }
}

/// A key-value element for inserting raw `[u8; 32]` pairs into the tree.
///
/// The value bytes are encoded as a field element via `from_le_bytes_mod_order`.
pub struct BytesElement<F: PrimeField> {
    pub key: [u8; 32],
    pub value: F,
}

impl<F: PrimeField> BytesElement<F> {
    pub fn new(key: [u8; 32], value: [u8; 32]) -> Self {
        Self {
            key,
            value: F::from_le_bytes_mod_order(&value),
        }
    }
}

impl<F: PrimeField> CommitmentSupport<F> for BytesElement<F> {
    fn key(&self) -> [u8; 32] {
        self.key
    }
    fn value(&self) -> F {
        self.value
    }
}

//
// ============================================================
// Implementation
// ============================================================
//

impl<F: PrimeField + Copy, VC: VectorCommitment<F>> VerkleTree<F, VC> {
    pub fn new() -> Self {
        let zero_values = CsVec::empty(256);
        let root_commitment = VC::commitment(&zero_values);

        Self {
            root: Node {
                values: CsVec::empty(256),
                commitment: root_commitment,
            },
            level1: HashMap::new(),
            level2: HashMap::new(),
            leaves: HashMap::new(),
            live_count: 0,
        }
    }

    /// Reconstruct a tree from pre-built parts (used by deserialization).
    ///
    /// All nodes must have correct commitments — no recomputation is done.
    pub fn from_parts(
        root: Node<F, VC>,
        level1: HashMap<u8, Node<F, VC>>,
        level2: HashMap<[u8; 2], Node<F, VC>>,
        leaves: HashMap<[u8; 31], Node<F, VC>>,
        live_count: usize,
    ) -> Self {
        Self {
            root,
            level1,
            level2,
            leaves,
            live_count,
        }
    }

    /// Insert a raw `[u8; 32]` key-value pair, updating the live entry count.
    ///
    /// This is the preferred API when working with byte-level keys and values
    /// (e.g. `SHA-256(tx_id)` → `content_hash(tx)`). The value bytes are
    /// converted to a field element internally via `from_le_bytes_mod_order`.
    ///
    /// Inserting a zero value (`[0u8; 32]`) is treated as removal — the
    /// `live_count` is decremented if the slot previously held a non-zero
    /// value.
    ///
    /// Returns the updated root commitment.
    pub fn append_bytes(&mut self, key: [u8; 32], value: [u8; 32]) -> VC::Commitment {
        let is_zero_value = value == [0u8; 32];

        // Check current state of this leaf slot before mutation
        let stem: [u8; 31] = key[..31]
            .try_into()
            .expect("key prefix is exactly 31 bytes");
        let suffix = key[31] as usize;
        let was_nonzero = self
            .leaves
            .get(&stem)
            .map(|leaf| !csvec_get(&leaf.values, suffix).is_zero())
            .unwrap_or(false);

        // Perform the tree insertion
        let elem = BytesElement::new(key, value);
        self.append(&elem);

        // Update live count based on transition
        match (was_nonzero, is_zero_value) {
            (false, false) => self.live_count += 1, // new non-zero entry
            (true, true) => {
                self.live_count = self.live_count.saturating_sub(1); // removal
            }
            _ => {} // no change in liveness
        }

        self.root.commitment.clone()
    }

    /// Insert a key with a field element value directly, updating the live entry count.
    ///
    /// This is the preferred API when working with field elements directly
    /// (e.g. from `CommitmentSupport::value()`). No byte→field conversion occurs.
    ///
    /// Inserting `F::zero()` is treated as removal — the `live_count` is
    /// decremented if the slot previously held a non-zero value.
    ///
    /// Returns the updated root commitment.
    pub fn append_field(&mut self, key: [u8; 32], value: F) -> VC::Commitment {
        let is_zero_value = value.is_zero();

        // Check current state of this leaf slot before mutation
        let stem: [u8; 31] = key[..31]
            .try_into()
            .expect("key prefix is exactly 31 bytes");
        let suffix = key[31] as usize;
        let was_nonzero = self
            .leaves
            .get(&stem)
            .map(|leaf| !csvec_get(&leaf.values, suffix).is_zero())
            .unwrap_or(false);

        // Perform the tree insertion
        let elem = BytesElement { key, value };
        self.append(&elem);

        // Update live count based on transition
        match (was_nonzero, is_zero_value) {
            (false, false) => self.live_count += 1, // new non-zero entry
            (true, true) => {
                self.live_count = self.live_count.saturating_sub(1); // removal
            }
            _ => {} // no change in liveness
        }

        self.root.commitment.clone()
    }

    /// Update an existing element in the tree.
    ///
    /// Semantically identical to [`append`](Self::append) — the tree
    /// naturally handles overwrites by computing the delta between the
    /// old and new values. This method makes the update intent explicit.
    ///
    /// Returns the updated root commitment.
    pub fn update<E>(&mut self, element: &E) -> VC::Commitment
    where
        E: CommitmentSupport<F>,
    {
        self.append(element)
    }

    /// Remove an element by key, setting its leaf slot to zero.
    ///
    /// Verkle trees don't support true node deletion — this inserts a
    /// zero value, which changes the root commitment. A subsequent
    /// membership proof will show `value = 0`, which the verifier
    /// treats as absence (non-membership).
    ///
    /// Returns the updated root commitment.
    pub fn remove_by_key(&mut self, key: [u8; 32]) -> VC::Commitment {
        self.append_bytes(key, [0u8; 32])
    }

    /// Number of live (non-zero-value) entries in the tree.
    pub fn entry_count(&self) -> usize {
        self.live_count
    }

    /// Iterate all live (non-zero) leaf entries as raw byte pairs.
    ///
    /// Reconstructs `[u8; 32]` keys from `stem ++ [suffix]` and converts
    /// field elements back to bytes via `into_bigint().to_bytes_le()`.
    pub fn raw_entries(&self) -> Vec<([u8; 32], [u8; 32])> {
        let mut entries = Vec::with_capacity(self.live_count);
        for (stem, leaf) in &self.leaves {
            for (suffix, &value) in leaf.values.iter() {
                if !value.is_zero() {
                    let mut key = [0u8; 32];
                    key[..31].copy_from_slice(stem);
                    key[31] = suffix as u8;
                    let bigint = value.into_bigint();
                    let le_bytes = bigint.to_bytes_le();
                    let mut val_bytes = [0u8; 32];
                    val_bytes[..le_bytes.len().min(32)]
                        .copy_from_slice(&le_bytes[..le_bytes.len().min(32)]);
                    entries.push((key, val_bytes));
                }
            }
        }
        entries
    }

    /// Create a new zero node (all-zero values, committed).
    fn zero_node() -> Node<F, VC> {
        let zero_values = CsVec::empty(256);
        let commitment = VC::commitment(&zero_values);

        Node {
            values: CsVec::empty(256),
            commitment,
        }
    }

    /// Insert an element, updating the tree state and commitments.
    ///
    /// Returns the updated root commitment. Use `prove_membership` separately
    /// to generate a proof.
    pub fn append<E>(&mut self, element: &E) -> VC::Commitment
    where
        E: CommitmentSupport<F>,
    {
        let key = element.key();
        let value = element.value();

        let p0 = key[0];
        let p1 = key[1];
        let p2 = key[2];
        let suffix = key[31] as usize;
        let stem: [u8; 31] = key[..31]
            .try_into()
            .expect("key prefix is exactly 31 bytes");
        let l2_key = [p0, p1];

        // === Ensure all nodes on the path exist ===

        // Ensure L1 node exists
        if !self.level1.contains_key(&p0) {
            let node = Self::zero_node();
            let scalar = node.commitment.as_scalar_field();
            self.level1.insert(p0, node);

            let old = csvec_get(&self.root.values, p0 as usize);
            self.root.values = csvec_set(&self.root.values, p0 as usize, scalar);
            self.root.commitment =
                VC::update_commitment(&self.root.commitment, p0 as usize, old, scalar);
        }

        // Ensure L2 node exists
        if !self.level2.contains_key(&l2_key) {
            let node = Self::zero_node();
            let scalar = node.commitment.as_scalar_field();
            self.level2.insert(l2_key, node);

            let l1 = self.level1.get_mut(&p0).expect("L1 node was just inserted");
            let old = csvec_get(&l1.values, p1 as usize);
            l1.values = csvec_set(&l1.values, p1 as usize, scalar);
            l1.commitment = VC::update_commitment(&l1.commitment, p1 as usize, old, scalar);

            // Propagate L1 change → root
            let new_l1_scalar = l1.commitment.as_scalar_field();
            let old_root_val = csvec_get(&self.root.values, p0 as usize);
            self.root.values = csvec_set(&self.root.values, p0 as usize, new_l1_scalar);
            self.root.commitment = VC::update_commitment(
                &self.root.commitment,
                p0 as usize,
                old_root_val,
                new_l1_scalar,
            );
        }

        // Ensure leaf node exists
        if !self.leaves.contains_key(&stem) {
            let node = Self::zero_node();
            let scalar = node.commitment.as_scalar_field();
            self.leaves.insert(stem, node);

            let l2 = self
                .level2
                .get_mut(&l2_key)
                .expect("L2 node was just inserted");
            let old = csvec_get(&l2.values, p2 as usize);
            l2.values = csvec_set(&l2.values, p2 as usize, scalar);
            l2.commitment = VC::update_commitment(&l2.commitment, p2 as usize, old, scalar);

            // Propagate L2 change → L1 → root
            self.propagate_up(p0, p1);
        }

        // === Update leaf value ===

        let leaf = self
            .leaves
            .get_mut(&stem)
            .expect("leaf node was just ensured to exist");
        let old_value = csvec_get(&leaf.values, suffix);
        leaf.values = csvec_set(&leaf.values, suffix, value);
        leaf.commitment = VC::update_commitment(&leaf.commitment, suffix, old_value, value);

        // === Propagate leaf change up through L2 → L1 → root ===

        let new_leaf_scalar = leaf.commitment.as_scalar_field();

        let l2 = self
            .level2
            .get_mut(&l2_key)
            .expect("L2 node must exist for this key path");
        let old_l2_val = csvec_get(&l2.values, p2 as usize);
        l2.values = csvec_set(&l2.values, p2 as usize, new_leaf_scalar);
        l2.commitment =
            VC::update_commitment(&l2.commitment, p2 as usize, old_l2_val, new_leaf_scalar);

        self.propagate_up(p0, p1);

        self.root.commitment.clone()
    }

    /// Propagate a change in L2 node `[p0, p1]` upward through L1 → root.
    fn propagate_up(&mut self, p0: u8, p1: u8) {
        let l2_key = [p0, p1];
        let l2 = self
            .level2
            .get(&l2_key)
            .expect("L2 node must exist when propagating up");
        let new_l2_scalar = l2.commitment.as_scalar_field();

        let l1 = self
            .level1
            .get_mut(&p0)
            .expect("L1 node must exist when propagating up");
        let old_l1_val = csvec_get(&l1.values, p1 as usize);
        l1.values = csvec_set(&l1.values, p1 as usize, new_l2_scalar);
        l1.commitment =
            VC::update_commitment(&l1.commitment, p1 as usize, old_l1_val, new_l2_scalar);

        let new_l1_scalar = l1.commitment.as_scalar_field();

        let old_root_val = csvec_get(&self.root.values, p0 as usize);
        self.root.values = csvec_set(&self.root.values, p0 as usize, new_l1_scalar);
        self.root.commitment = VC::update_commitment(
            &self.root.commitment,
            p0 as usize,
            old_root_val,
            new_l1_scalar,
        );
    }

    /// Insert an element and return (root_commitment, membership_proof).
    pub fn insert_with_proof<E>(&mut self, element: &E) -> (VC::Commitment, Proof<F, VC>)
    where
        E: CommitmentSupport<F>,
    {
        let key = element.key();
        self.append(element);
        let proof = self
            .prove_membership(key)
            .expect("proof must exist for just-inserted key");
        (self.root.commitment.clone(), proof)
    }

    //
    // ========================================================
    // Membership Proof
    // ========================================================
    //

    pub fn prove_membership(&self, key: [u8; 32]) -> Option<Proof<F, VC>> {
        let p0 = key[0];
        let p1 = key[1];
        let p2 = key[2];
        let suffix = key[31] as usize;
        let stem: [u8; 31] = key[..31].try_into().ok()?;
        let l2_key = [p0, p1];

        let leaf = self.leaves.get(&stem)?;
        let l2 = self.level2.get(&l2_key)?;
        let l1 = self.level1.get(&p0)?;

        // Pass sparse vector references directly — no conversion needed.
        let queries = [
            ProofQuery {
                commitment: &leaf.commitment,
                values: &leaf.values,
                index: suffix,
            },
            ProofQuery {
                commitment: &l2.commitment,
                values: &l2.values,
                index: p2 as usize,
            },
            ProofQuery {
                commitment: &l1.commitment,
                values: &l1.values,
                index: p1 as usize,
            },
            ProofQuery {
                commitment: &self.root.commitment,
                values: &self.root.values,
                index: p0 as usize,
            },
        ];

        let multi = VC::proof(&queries);

        Some(Proof {
            proof: multi,
            leaf_commitment: leaf.commitment.clone(),
            l2_commitment: l2.commitment.clone(),
            l1_commitment: l1.commitment.clone(),
        })
    }

    /// Verify a membership proof for the given key and value against a root commitment.
    ///
    /// This is **stateless** — it uses only the root commitment, the key/value
    /// claim, and the proof (which carries intermediate commitments). No tree
    /// state is accessed.
    pub fn verify_membership<E>(
        &self,
        element: &E,
        proof: &Proof<F, VC>,
        root: &VC::Commitment,
    ) -> bool
    where
        E: CommitmentSupport<F>,
    {
        Self::verify_proof(element, proof, root)
    }

    /// Stateless proof verification — can be called without a tree instance.
    ///
    /// Only requires the VC scheme, the key/value claim, the proof
    /// (containing intermediate commitments), and the trusted root commitment.
    pub fn verify_proof<E>(element: &E, proof: &Proof<F, VC>, root: &VC::Commitment) -> bool
    where
        E: CommitmentSupport<F>,
    {
        let key = element.key();
        let value = element.value();

        let p0 = key[0];
        let p1 = key[1];
        let p2 = key[2];
        let suffix = key[31] as usize;

        // Derive intermediate scalars from the commitments in the proof
        let leaf_scalar = proof.leaf_commitment.as_scalar_field();
        let l2_scalar = proof.l2_commitment.as_scalar_field();
        let l1_scalar = proof.l1_commitment.as_scalar_field();

        // Batch-verify all 4 openings:
        //   leaf[suffix] == value
        //   l2[p2]       == commitment_to_scalar(leaf)
        //   l1[p1]       == commitment_to_scalar(l2)
        //   root[p0]     == commitment_to_scalar(l1)
        let queries = [
            VerifyQuery {
                commitment: &proof.leaf_commitment,
                index: suffix,
                value,
            },
            VerifyQuery {
                commitment: &proof.l2_commitment,
                index: p2 as usize,
                value: leaf_scalar,
            },
            VerifyQuery {
                commitment: &proof.l1_commitment,
                index: p1 as usize,
                value: l2_scalar,
            },
            VerifyQuery {
                commitment: root,
                index: p0 as usize,
                value: l1_scalar,
            },
        ];

        VC::verify(&queries, &proof.proof)
    }
}

pub(crate) mod sparse {
    use ark_ff::PrimeField;
    use sprs::CsVec;

    /// Get the value at `index`, returning `F::zero()` if absent.
    #[inline]
    pub fn csvec_get<F: PrimeField>(v: &CsVec<F>, index: usize) -> F {
        v.get(index).copied().unwrap_or_else(F::zero)
    }

    /// Set the value at `index` in a CsVec, returning a new CsVec.
    ///
    /// Removes the entry if `value` is zero to maintain the sparsity invariant.
    /// Rebuilds the CsVec since sprs only supports append-in-order.
    pub fn csvec_set<F: PrimeField>(v: &CsVec<F>, index: usize, value: F) -> CsVec<F> {
        debug_assert!(index < v.dim());

        let mut indices: Vec<usize> = Vec::with_capacity(v.nnz() + 1);
        let mut data: Vec<F> = Vec::with_capacity(v.nnz() + 1);
        let mut inserted = false;

        for (i, &val) in v.iter() {
            if i == index {
                if !value.is_zero() {
                    indices.push(i);
                    data.push(value);
                }
                inserted = true;
            } else {
                if !inserted && i > index && !value.is_zero() {
                    indices.push(index);
                    data.push(value);
                    inserted = true;
                }
                indices.push(i);
                data.push(val);
            }
        }

        if !inserted && !value.is_zero() {
            indices.push(index);
            data.push(value);
        }

        CsVec::new(v.dim(), indices, data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kzg::KzgVectorCommitment;
    #[cfg(feature = "bls12_381")]
    use ark_bls12_381::{Bls12_381, Fr};
    #[cfg(feature = "bn254")]
    use ark_bn254::Bn254;

    #[cfg(feature = "bn254")]
    type Bn254Fr = ark_bn254::Fr;

    /// Generic test element, parameterized over field type.
    struct TestElement<F: PrimeField> {
        key: [u8; 32],
        value: F,
    }

    impl<F: PrimeField> CommitmentSupport<F> for TestElement<F> {
        fn key(&self) -> [u8; 32] {
            self.key
        }
        fn value(&self) -> F {
            self.value
        }
    }

    /// Create a test element with explicit path bytes and suffix.
    fn make_element<F: PrimeField>(p0: u8, p1: u8, p2: u8, suffix: u8, val: u64) -> TestElement<F> {
        let mut key = [0u8; 32];
        key[0] = p0;
        key[1] = p1;
        key[2] = p2;
        key[31] = suffix;
        TestElement {
            key,
            value: F::from(val),
        }
    }

    /// Integration tests for VerkleTree, parameterized over VC backend.
    ///
    /// Each invocation generates a submodule with 9 tests that exercise
    /// insert, verify, overwrite, stateless verify, and capacity.
    macro_rules! verkle_tree_tests {
        ($mod_name:ident, $field:ty, $tree_ty:ty) => {
            mod $mod_name {
                use super::*;

                #[test]
                fn insert_and_verify_single() {
                    let mut tree = <$tree_ty>::new();
                    let elem = make_element::<$field>(1, 0, 0, 0, 42);

                    let (root, proof) = tree.insert_with_proof(&elem);
                    let ok = tree.verify_membership(&elem, &proof, &root);
                    assert!(ok, "Single insert proof must verify");
                }

                #[test]
                fn insert_same_leaf_multiple_suffixes() {
                    let mut tree = <$tree_ty>::new();

                    let e1 = make_element::<$field>(1, 2, 3, 0, 100);
                    let e2 = make_element::<$field>(1, 2, 3, 1, 200);
                    let e3 = make_element::<$field>(1, 2, 3, 2, 300);

                    let _ = tree.insert_with_proof(&e1);
                    let _ = tree.insert_with_proof(&e2);
                    let (root, proof3) = tree.insert_with_proof(&e3);

                    assert!(tree.verify_membership(&e3, &proof3, &root));

                    let proof1 = tree.prove_membership(e1.key()).unwrap();
                    let proof2 = tree.prove_membership(e2.key()).unwrap();
                    assert!(tree.verify_membership(&e1, &proof1, &root));
                    assert!(tree.verify_membership(&e2, &proof2, &root));
                }

                #[test]
                fn insert_different_leaves_same_l2() {
                    let mut tree = <$tree_ty>::new();

                    let e1 = make_element::<$field>(1, 2, 3, 0, 100);
                    let e2 = make_element::<$field>(1, 2, 4, 0, 200);

                    let _ = tree.insert_with_proof(&e1);
                    let (root, proof2) = tree.insert_with_proof(&e2);

                    assert!(tree.verify_membership(&e2, &proof2, &root));

                    let proof1 = tree.prove_membership(e1.key()).unwrap();
                    assert!(tree.verify_membership(&e1, &proof1, &root));
                }

                #[test]
                fn insert_different_l1_nodes() {
                    let mut tree = <$tree_ty>::new();

                    let e1 = make_element::<$field>(1, 0, 0, 0, 100);
                    let e2 = make_element::<$field>(2, 0, 0, 0, 200);

                    let _ = tree.insert_with_proof(&e1);
                    let (root, proof2) = tree.insert_with_proof(&e2);

                    assert!(tree.verify_membership(&e2, &proof2, &root));

                    let proof1 = tree.prove_membership(e1.key()).unwrap();
                    assert!(tree.verify_membership(&e1, &proof1, &root));
                }

                #[test]
                fn overwrite_value() {
                    let mut tree = <$tree_ty>::new();

                    let e1 = make_element::<$field>(1, 2, 3, 0, 100);
                    let (root1, _) = tree.insert_with_proof(&e1);

                    let e2 = make_element::<$field>(1, 2, 3, 0, 999);
                    let (root2, proof2) = tree.insert_with_proof(&e2);

                    assert_ne!(root1.as_scalar_field(), root2.as_scalar_field(),);

                    assert!(tree.verify_membership(&e2, &proof2, &root2));
                    assert!(!tree.verify_membership(&e1, &proof2, &root2));
                }

                #[test]
                fn wrong_value_fails_verification() {
                    let mut tree = <$tree_ty>::new();
                    let elem = make_element::<$field>(1, 2, 3, 0, 42);
                    let elem_1 = make_element::<$field>(1, 2, 3, 0, 43);

                    let (root, proof) = tree.insert_with_proof(&elem);

                    assert!(!tree.verify_membership(&elem_1, &proof, &root));
                }

                #[test]
                fn root_changes_on_insert() {
                    let mut tree = <$tree_ty>::new();
                    let root_before = tree.root.commitment.clone();

                    let elem = make_element::<$field>(1, 2, 3, 0, 42);
                    let (root_after, _) = tree.insert_with_proof(&elem);

                    assert_ne!(root_before.as_scalar_field(), root_after.as_scalar_field());
                }

                #[test]
                fn capacity_beyond_256() {
                    let mut tree = <$tree_ty>::new();

                    for i in 0..300u16 {
                        let p0 = (i / 256) as u8;
                        let p2 = (i % 256) as u8;
                        let elem = make_element::<$field>(p0, 0, p2, 0, i as u64 + 1);
                        let _ = tree.append(&elem);
                    }

                    let e_first = make_element::<$field>(0, 0, 0, 0, 1);
                    let e_last = make_element::<$field>(1, 0, 43, 0, 300);

                    let proof_first = tree.prove_membership(e_first.key()).unwrap();
                    let proof_last = tree.prove_membership(e_last.key()).unwrap();

                    let root = tree.root.commitment.clone();
                    assert!(tree.verify_membership(&e_first, &proof_first, &root));
                    assert!(tree.verify_membership(&e_last, &proof_last, &root));
                }

                #[test]
                fn stateless_verify_without_tree() {
                    let mut tree = <$tree_ty>::new();
                    let elem = make_element::<$field>(5, 10, 15, 20, 12345);
                    let elem_1 = make_element::<$field>(5, 10, 15, 20, 12346);
                    let (root, proof) = tree.insert_with_proof(&elem);

                    let ok = <$tree_ty>::verify_proof(&elem, &proof, &root);
                    assert!(ok, "Stateless verification must succeed");

                    let bad = <$tree_ty>::verify_proof(&elem_1, &proof, &root);
                    assert!(!bad, "Wrong value must fail stateless verification");
                }
            }
        };
    }

    #[cfg(feature = "bls12_381")]
    verkle_tree_tests!(kzg_bls12_381, Fr, VerkleTree<Fr, KzgVectorCommitment<Bls12_381>>);
    #[cfg(feature = "bn254")]
    verkle_tree_tests!(kzg_bn254, Bn254Fr, VerkleTree<Bn254Fr, KzgVectorCommitment<Bn254>>);
}
