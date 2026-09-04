//! Variable-depth Verkle stem tree (RFC-0011).
//!
//! ```text
//! internal node   256 slots, slot b = scalar(commitment of the child at path ‖ b), 0 when empty
//! leaf (stem s)   C_v = Commit(values[0..256])                 values indexed by key[31]
//!                 E   = Commit([1, stem_fe(s), scalar(C_v)])     the node's commitment
//! path            key[0], key[1], … until the first slot that is empty or holds a leaf
//! ```
//!
//! A leaf sits as high as its 31-byte stem is unique; inserting a key whose
//! path meets a leaf with another stem pushes that leaf down under a new
//! internal node. Every key therefore has its own leaf slot (no two keys
//! ever compete for a link, the RFC-0003 layout's stem-collision hazard),
//! and every key has a proof: membership through its leaf, or absence
//! through an empty slot, a leaf with another stem, or a zero slot.

use ark_ff::{BigInteger, PrimeField};
use hashbrown::HashMap;
use sprs::CsVec;
use std::io;

use bdp_sync_commitment::CommitmentSupport;
use sparse::{csvec_get, csvec_set};

/// Slots per node.
pub const NODE_WIDTH: usize = 256;
/// Bytes of a key that select the leaf (`key[..31]`); the last byte selects
/// the slot inside the leaf.
pub const STEM_LEN: usize = 31;
/// Deepest internal node: two stems agreeing on 30 bytes still differ in
/// the 31st, so a leaf is never deeper than `MAX_DEPTH`, and a proof never
/// carries more than `MAX_DEPTH - 1` internal nodes below the root (the
/// deepest internal node is at path length 30).
pub const MAX_DEPTH: usize = STEM_LEN;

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
    fn proof(queries: &[ProofQuery<'_, F, Self>]) -> Self::MultiProof;

    /// Batch-verify a multi-proof against multiple queries.
    fn verify(queries: &[VerifyQuery<'_, F, Self>], proof: &Self::MultiProof) -> bool;

    /// The fixed nothing-up-my-sleeve point `H` that separates extension
    /// commitments from internal nodes (RFC-0011 revision 2): a leaf's
    /// `E = Commit([1, stem_fe, scalar(C_v)]) + H`. Because `H` has no known
    /// discrete log with respect to the SRS, `E` has no known polynomial and
    /// cannot be opened at any index, so a prover cannot present a leaf as
    /// one more internal node (or an internal node as a leaf) on a proof
    /// path. Must be the same point on every backend.
    fn extension_offset() -> Self::Commitment;

    /// Group addition of two commitments.
    fn add(a: &Self::Commitment, b: &Self::Commitment) -> Self::Commitment;

    /// Group subtraction `a - b`.
    fn sub(a: &Self::Commitment, b: &Self::Commitment) -> Self::Commitment;
}

/// `E = C_E + H`: what the parent slot links to.
fn mark_extension<F: PrimeField, VC: VectorCommitment<F>>(c_e: &VC::Commitment) -> VC::Commitment {
    VC::add(c_e, &VC::extension_offset())
}

/// `C_E = E - H`: the commitment the extension vector actually opens.
fn unmark_extension<F: PrimeField, VC: VectorCommitment<F>>(e: &VC::Commitment) -> VC::Commitment {
    VC::sub(e, &VC::extension_offset())
}

// ── Nodes ────────────────────────────────────────────────────────────────

/// A committed 256-slot vector (an internal node, or a leaf's value vector).
///
/// Values are stored sparsely — only non-zero entries consume memory.
#[derive(Clone)]
pub struct Node<F: PrimeField, VC: VectorCommitment<F>> {
    pub values: CsVec<F>,
    pub commitment: VC::Commitment,
}

/// A leaf: one stem, 256 value slots, and the extension commitment `E`.
#[derive(Clone)]
pub struct Leaf<F: PrimeField, VC: VectorCommitment<F>> {
    pub stem: [u8; STEM_LEN],
    /// `C_v`: the values, indexed by `key[31]`.
    pub values: Node<F, VC>,
    /// `E = Commit([1, stem_fe, scalar(C_v)]) + H`: what the parent slot
    /// links to. `H` is [`VectorCommitment::extension_offset`]; the vector
    /// itself opens under `E - H`.
    pub ext: VC::Commitment,
}

/// What a path prefix resolves to.
#[derive(Clone)]
pub enum Child<F: PrimeField, VC: VectorCommitment<F>> {
    Internal(Node<F, VC>),
    Leaf(Leaf<F, VC>),
}

#[derive(Clone)]
pub struct VerkleTree<F: PrimeField + Copy, VC: VectorCommitment<F>> {
    /// The internal node at the empty path.
    pub root: Node<F, VC>,
    /// Every other node, by the path (`key[..=depth]`) that reaches it.
    pub children: HashMap<Vec<u8>, Child<F, VC>>,
    /// Number of live (non-zero-value) entries in the tree.
    live_count: usize,
}

/// The 31-byte stem as a field element (injective: 248 bits < the modulus).
pub fn stem_to_field<F: PrimeField>(stem: &[u8; STEM_LEN]) -> F {
    F::from_le_bytes_mod_order(stem)
}

fn stem_of(key: &[u8; 32]) -> [u8; STEM_LEN] {
    key[..STEM_LEN]
        .try_into()
        .expect("key prefix is exactly 31 bytes")
}

/// `[1, stem_fe, cv_scalar]` as a node vector.
fn ext_values<F: PrimeField>(stem: &[u8; STEM_LEN], cv_scalar: F) -> CsVec<F> {
    CsVec::new(
        NODE_WIDTH,
        vec![0, 1, 2],
        vec![F::one(), stem_to_field(stem), cv_scalar],
    )
}

// ── Proof ────────────────────────────────────────────────────────────────

/// How the path ends.
#[derive(Clone)]
pub enum Terminal<F: PrimeField, VC: VectorCommitment<F>> {
    /// The last slot is empty (opens to zero).
    Empty,
    /// The key's own leaf: `E` and `C_v`.
    Leaf {
        ext: VC::Commitment,
        values: VC::Commitment,
    },
    /// A leaf with another stem occupies the end of the path.
    OtherStem {
        ext: VC::Commitment,
        stem: [u8; STEM_LEN],
    },
}

const TAG_EMPTY: u8 = 0;
const TAG_LEAF: u8 = 1;
const TAG_OTHER_STEM: u8 = 2;

/// A membership or non-membership proof for one key.
#[derive(Clone)]
pub struct Proof<F: PrimeField, VC: VectorCommitment<F>> {
    /// Commitments of the internal nodes below the root along the path
    /// (`N₁ … N_d`); the verifier holds the root.
    pub internals: Vec<VC::Commitment>,
    pub terminal: Terminal<F, VC>,
    /// Batched multi-proof over every opening on the path.
    pub proof: VC::MultiProof,
}

impl<F: PrimeField, VC: VectorCommitment<F>> Proof<F, VC> {
    /// Serialize: `u8 d ‖ N₁ … N_d ‖ u8 tag ‖ terminal ‖ multiproof`.
    pub fn write<W: io::Write>(&self, mut w: W) -> io::Result<()> {
        let d = u8::try_from(self.internals.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "path too deep"))?;
        w.write_all(&[d])?;
        for c in &self.internals {
            c.serialize_to(&mut w)?;
        }
        match &self.terminal {
            Terminal::Empty => w.write_all(&[TAG_EMPTY])?,
            Terminal::Leaf { ext, values } => {
                w.write_all(&[TAG_LEAF])?;
                ext.serialize_to(&mut w)?;
                values.serialize_to(&mut w)?;
            }
            Terminal::OtherStem { ext, stem } => {
                w.write_all(&[TAG_OTHER_STEM])?;
                ext.serialize_to(&mut w)?;
                w.write_all(stem)?;
            }
        }
        self.proof.serialize_to(&mut w)?;
        Ok(())
    }

    /// Deserialize a proof written by [`Self::write`].
    pub fn read<R: io::Read>(mut r: R) -> io::Result<Self> {
        let mut byte = [0u8; 1];
        r.read_exact(&mut byte)?;
        let d = byte[0] as usize;
        if d >= MAX_DEPTH {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "path too deep"));
        }
        let mut internals = Vec::with_capacity(d);
        for _ in 0..d {
            internals.push(VC::Commitment::deserialize_from(&mut r)?);
        }
        r.read_exact(&mut byte)?;
        let terminal = match byte[0] {
            TAG_EMPTY => Terminal::Empty,
            TAG_LEAF => Terminal::Leaf {
                ext: VC::Commitment::deserialize_from(&mut r)?,
                values: VC::Commitment::deserialize_from(&mut r)?,
            },
            TAG_OTHER_STEM => {
                let ext = VC::Commitment::deserialize_from(&mut r)?;
                let mut stem = [0u8; STEM_LEN];
                r.read_exact(&mut stem)?;
                Terminal::OtherStem { ext, stem }
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unknown proof terminal",
                ))
            }
        };
        let proof = VC::MultiProof::deserialize_from(&mut r)?;
        Ok(Self {
            internals,
            terminal,
            proof,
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

// ── Implementation ───────────────────────────────────────────────────────

impl<F: PrimeField + Copy, VC: VectorCommitment<F>> Default for VerkleTree<F, VC> {
    fn default() -> Self {
        Self::new()
    }
}

impl<F: PrimeField + Copy, VC: VectorCommitment<F>> VerkleTree<F, VC> {
    pub fn new() -> Self {
        Self {
            root: Self::zero_node(),
            children: HashMap::new(),
            live_count: 0,
        }
    }

    /// Reconstruct a tree from pre-built parts (used by deserialization).
    ///
    /// All nodes must have correct commitments — no recomputation is done.
    pub fn from_parts(
        root: Node<F, VC>,
        children: HashMap<Vec<u8>, Child<F, VC>>,
        live_count: usize,
    ) -> Self {
        Self {
            root,
            children,
            live_count,
        }
    }

    fn zero_node() -> Node<F, VC> {
        let values = CsVec::empty(NODE_WIDTH);
        let commitment = VC::commitment(&values);
        Node { values, commitment }
    }

    fn new_leaf(stem: [u8; STEM_LEN]) -> Leaf<F, VC> {
        let values = Self::zero_node();
        let ext = mark_extension::<F, VC>(&VC::commitment(&ext_values(
            &stem,
            values.commitment.as_scalar_field(),
        )));
        Leaf { stem, values, ext }
    }

    /// The leaf holding `key`'s stem, if any.
    pub fn leaf(&self, key: &[u8; 32]) -> Option<&Leaf<F, VC>> {
        let stem = stem_of(key);
        for depth in 0..MAX_DEPTH {
            match self.children.get(&key[..=depth]) {
                None => return None,
                Some(Child::Internal(_)) => continue,
                Some(Child::Leaf(leaf)) => return (leaf.stem == stem).then_some(leaf),
            }
        }
        None
    }

    /// The value at `key` (zero when absent).
    pub fn get(&self, key: &[u8; 32]) -> F {
        self.leaf(key)
            .map(|leaf| csvec_get(&leaf.values.values, key[31] as usize))
            .unwrap_or_else(F::zero)
    }

    /// Insert a raw `[u8; 32]` key-value pair, updating the live entry count.
    ///
    /// Inserting a zero value (`[0u8; 32]`) is treated as removal.
    /// Returns the updated root commitment.
    pub fn append_bytes(&mut self, key: [u8; 32], value: [u8; 32]) -> VC::Commitment {
        self.append(&BytesElement::new(key, value))
    }

    /// Insert a key with a field element value directly, updating the live
    /// entry count. Inserting `F::zero()` is treated as removal.
    /// Returns the updated root commitment.
    pub fn append_field(&mut self, key: [u8; 32], value: F) -> VC::Commitment {
        self.append(&BytesElement { key, value })
    }

    /// Update an existing element in the tree (same as [`Self::append`]).
    pub fn update<E>(&mut self, element: &E) -> VC::Commitment
    where
        E: CommitmentSupport<F>,
    {
        self.append(element)
    }

    /// Remove an element by key, setting its leaf slot to zero.
    ///
    /// The slot stays in the tree at zero; a proof for the key then opens
    /// to zero, which verifies as absence.
    pub fn remove_by_key(&mut self, key: [u8; 32]) -> VC::Commitment {
        self.append_bytes(key, [0u8; 32])
    }

    /// Number of live (non-zero-value) entries in the tree.
    pub fn entry_count(&self) -> usize {
        self.live_count
    }

    /// Iterate all live (non-zero) leaf entries as raw byte pairs.
    pub fn raw_entries(&self) -> Vec<([u8; 32], [u8; 32])> {
        let mut entries = Vec::with_capacity(self.live_count);
        for child in self.children.values() {
            let Child::Leaf(leaf) = child else {
                continue;
            };
            for (suffix, &value) in leaf.values.values.iter() {
                if value.is_zero() {
                    continue;
                }
                let mut key = [0u8; 32];
                key[..STEM_LEN].copy_from_slice(&leaf.stem);
                key[31] = suffix as u8;
                let le_bytes = value.into_bigint().to_bytes_le();
                let mut val_bytes = [0u8; 32];
                let n = le_bytes.len().min(32);
                val_bytes[..n].copy_from_slice(&le_bytes[..n]);
                entries.push((key, val_bytes));
            }
        }
        entries
    }

    /// Insert an element, updating the tree state and commitments.
    ///
    /// Returns the updated root commitment. Use [`Self::prove_key`] separately
    /// to generate a proof.
    pub fn append<E>(&mut self, element: &E) -> VC::Commitment
    where
        E: CommitmentSupport<F>,
    {
        let key = element.key();
        let value = element.value();
        let stem = stem_of(&key);
        let suffix = key[31] as usize;

        // Find or make the key's leaf, pushing a foreign leaf down as needed.
        let mut depth = 0usize;
        loop {
            let path = key[..=depth].to_vec();
            match self.children.get(&path) {
                None => {
                    self.children
                        .insert(path, Child::Leaf(Self::new_leaf(stem)));
                    break;
                }
                Some(Child::Internal(_)) => depth += 1,
                Some(Child::Leaf(leaf)) if leaf.stem == stem => break,
                Some(Child::Leaf(_)) => {
                    // Replace the slot with an internal node holding the
                    // foreign leaf one level down, then keep descending.
                    let Some(Child::Leaf(other)) = self.children.remove(&path) else {
                        unreachable!("just matched a leaf");
                    };
                    let other_byte = other.stem[depth + 1] as usize;
                    let other_scalar = other.ext.as_scalar_field();
                    let values = CsVec::new(NODE_WIDTH, vec![other_byte], vec![other_scalar]);
                    let commitment = VC::commitment(&values);
                    let mut other_path = path.clone();
                    other_path.push(other.stem[depth + 1]);
                    self.children.insert(other_path, Child::Leaf(other));
                    self.children
                        .insert(path, Child::Internal(Node { values, commitment }));
                    depth += 1;
                }
            }
            debug_assert!(depth < MAX_DEPTH, "stems are distinct within 31 bytes");
        }

        // Set the value in the leaf.
        let leaf_path = key[..=depth].to_vec();
        let Some(Child::Leaf(leaf)) = self.children.get_mut(&leaf_path) else {
            unreachable!("leaf ensured above");
        };
        let old_value = csvec_get(&leaf.values.values, suffix);
        leaf.values.values = csvec_set(&leaf.values.values, suffix, value);
        leaf.values.commitment =
            VC::update_commitment(&leaf.values.commitment, suffix, old_value, value);
        // E is a three-term vector; recommitting it is as cheap as a delta.
        let new_cv_scalar = leaf.values.commitment.as_scalar_field();
        leaf.ext = mark_extension::<F, VC>(&VC::commitment(&ext_values(&leaf.stem, new_cv_scalar)));

        match (old_value.is_zero(), value.is_zero()) {
            (true, false) => self.live_count += 1,
            (false, true) => self.live_count = self.live_count.saturating_sub(1),
            _ => {}
        }

        // Propagate the new child commitments up to the root.
        self.propagate_up(&key, depth);
        self.root.commitment.clone()
    }

    /// Re-link every node on `key[..=depth]` into its parent, bottom up.
    fn propagate_up(&mut self, key: &[u8; 32], depth: usize) {
        for i in (0..=depth).rev() {
            let child_scalar = match self.children.get(&key[..=i]).expect("path node exists") {
                Child::Internal(n) => n.commitment.as_scalar_field(),
                Child::Leaf(l) => l.ext.as_scalar_field(),
            };
            let slot = key[i] as usize;
            let parent = if i == 0 {
                &mut self.root
            } else {
                match self.children.get_mut(&key[..i]).expect("parent exists") {
                    Child::Internal(n) => n,
                    Child::Leaf(_) => unreachable!("a leaf has no children"),
                }
            };
            let old = csvec_get(&parent.values, slot);
            if old == child_scalar {
                // Nothing above changes either.
                return;
            }
            parent.values = csvec_set(&parent.values, slot, child_scalar);
            parent.commitment = VC::update_commitment(&parent.commitment, slot, old, child_scalar);
        }
    }

    /// Insert an element and return (root_commitment, membership_proof).
    pub fn insert_with_proof<E>(&mut self, element: &E) -> (VC::Commitment, Proof<F, VC>)
    where
        E: CommitmentSupport<F>,
    {
        let key = element.key();
        self.append(element);
        (self.root.commitment.clone(), self.prove_key(&key))
    }

    // ── Proofs ─────────────────────────────────────────────────────────

    /// Prove `key`'s value, or its absence. Never fails: every key has a
    /// path that ends in its leaf, an empty slot, or another stem's leaf.
    pub fn prove_key(&self, key: &[u8; 32]) -> Proof<F, VC> {
        let stem = stem_of(key);
        let mut queries: Vec<ProofQuery<'_, F, VC>> = Vec::with_capacity(8);
        let mut internals = Vec::new();
        let mut parent: &Node<F, VC> = &self.root;
        let mut depth = 0usize;
        let terminal;
        let leaf_ext_values;
        let leaf_ext_c;
        loop {
            queries.push(ProofQuery {
                commitment: &parent.commitment,
                values: &parent.values,
                index: key[depth] as usize,
            });
            match self.children.get(&key[..=depth]) {
                None => {
                    terminal = Terminal::Empty;
                    break;
                }
                Some(Child::Internal(node)) => {
                    internals.push(node.commitment.clone());
                    parent = node;
                    depth += 1;
                }
                Some(Child::Leaf(leaf)) => {
                    leaf_ext_values =
                        ext_values(&leaf.stem, leaf.values.commitment.as_scalar_field());
                    // The extension vector opens under `E - H`.
                    leaf_ext_c = unmark_extension::<F, VC>(&leaf.ext);
                    if leaf.stem == stem {
                        queries.push(ProofQuery {
                            commitment: &leaf_ext_c,
                            values: &leaf_ext_values,
                            index: 0,
                        });
                        queries.push(ProofQuery {
                            commitment: &leaf_ext_c,
                            values: &leaf_ext_values,
                            index: 1,
                        });
                        queries.push(ProofQuery {
                            commitment: &leaf_ext_c,
                            values: &leaf_ext_values,
                            index: 2,
                        });
                        queries.push(ProofQuery {
                            commitment: &leaf.values.commitment,
                            values: &leaf.values.values,
                            index: key[31] as usize,
                        });
                        terminal = Terminal::Leaf {
                            ext: leaf.ext.clone(),
                            values: leaf.values.commitment.clone(),
                        };
                    } else {
                        queries.push(ProofQuery {
                            commitment: &leaf_ext_c,
                            values: &leaf_ext_values,
                            index: 0,
                        });
                        queries.push(ProofQuery {
                            commitment: &leaf_ext_c,
                            values: &leaf_ext_values,
                            index: 1,
                        });
                        terminal = Terminal::OtherStem {
                            ext: leaf.ext.clone(),
                            stem: leaf.stem,
                        };
                    }
                    break;
                }
            }
        }
        let proof = VC::proof(&queries);
        Proof {
            internals,
            terminal,
            proof,
        }
    }

    /// Membership proof for a key whose leaf exists (compatibility helper;
    /// prefer [`Self::prove_key`]).
    pub fn prove_membership(&self, key: [u8; 32]) -> Option<Proof<F, VC>> {
        self.leaf(&key).map(|_| self.prove_key(&key))
    }

    /// Verify a membership proof for the given element against a root.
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

    /// Stateless membership verification for an element.
    pub fn verify_proof<E>(element: &E, proof: &Proof<F, VC>, root: &VC::Commitment) -> bool
    where
        E: CommitmentSupport<F>,
    {
        Self::verify_key(&element.key(), Some(element.value()), proof, root)
    }

    /// Stateless verification: `Some(v)` checks that `key` holds `v`;
    /// `None` checks that `key` is absent (a zero slot, a foreign stem at
    /// the end of the path, or an empty slot).
    pub fn verify_key(
        key: &[u8; 32],
        value: Option<F>,
        proof: &Proof<F, VC>,
        root: &VC::Commitment,
    ) -> bool {
        let d = proof.internals.len();
        if d >= MAX_DEPTH {
            return false;
        }
        let stem = stem_of(key);

        // The chain: root[key[0]] = scalar(N₁), …, N_d[key[d]] = terminal.
        let terminal_scalar = match &proof.terminal {
            Terminal::Empty => F::zero(),
            Terminal::Leaf { ext, .. } | Terminal::OtherStem { ext, .. } => ext.as_scalar_field(),
        };
        let mut queries: Vec<VerifyQuery<'_, F, VC>> = Vec::with_capacity(d + 5);
        let mut commitment: &VC::Commitment = root;
        for (i, next) in proof.internals.iter().enumerate() {
            queries.push(VerifyQuery {
                commitment,
                index: key[i] as usize,
                value: next.as_scalar_field(),
            });
            commitment = next;
        }
        queries.push(VerifyQuery {
            commitment,
            index: key[d] as usize,
            value: terminal_scalar,
        });

        // The terminal. The chain links to `E` (the parent slot holds
        // `scalar(E)`), but the extension vector opens under `E - H`: a
        // commitment that is really an internal node has no polynomial there.
        let ext_c;
        match (&proof.terminal, value) {
            (Terminal::Leaf { ext, values }, v) => {
                ext_c = unmark_extension::<F, VC>(ext);
                queries.push(VerifyQuery {
                    commitment: &ext_c,
                    index: 0,
                    value: F::one(),
                });
                queries.push(VerifyQuery {
                    commitment: &ext_c,
                    index: 1,
                    value: stem_to_field(&stem),
                });
                queries.push(VerifyQuery {
                    commitment: &ext_c,
                    index: 2,
                    value: values.as_scalar_field(),
                });
                queries.push(VerifyQuery {
                    commitment: values,
                    index: key[31] as usize,
                    value: v.unwrap_or_else(F::zero),
                });
            }
            (Terminal::OtherStem { ext, stem: other }, None) => {
                if *other == stem {
                    return false;
                }
                ext_c = unmark_extension::<F, VC>(ext);
                queries.push(VerifyQuery {
                    commitment: &ext_c,
                    index: 0,
                    value: F::one(),
                });
                queries.push(VerifyQuery {
                    commitment: &ext_c,
                    index: 1,
                    value: stem_to_field(other),
                });
            }
            (Terminal::Empty, None) => {}
            // A value cannot be proven present by an absence terminal.
            (Terminal::OtherStem { .. } | Terminal::Empty, Some(_)) => return false,
        }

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

    fn element_with_key<F: PrimeField>(key: [u8; 32], val: u64) -> TestElement<F> {
        TestElement {
            key,
            value: F::from(val),
        }
    }

    /// Integration tests for VerkleTree, parameterized over VC backend.
    macro_rules! verkle_tree_tests {
        ($mod_name:ident, $field:ty, $tree_ty:ty) => {
            mod $mod_name {
                use super::*;

                fn roundtrip(
                    proof: &Proof<$field, <$tree_ty as TreeVc>::Vc>,
                ) -> Proof<$field, <$tree_ty as TreeVc>::Vc> {
                    let mut bytes = Vec::new();
                    proof.write(&mut bytes).unwrap();
                    Proof::read(std::io::Cursor::new(&bytes)).unwrap()
                }

                #[test]
                fn insert_and_verify_single() {
                    let mut tree = <$tree_ty>::new();
                    let elem = make_element::<$field>(1, 0, 0, 0, 42);

                    let (root, proof) = tree.insert_with_proof(&elem);
                    assert!(tree.verify_membership(&elem, &proof, &root));
                    assert_eq!(proof.internals.len(), 0, "a lone stem sits at depth 1");
                    assert!(tree.verify_membership(&elem, &roundtrip(&proof), &root));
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
                    assert_eq!(tree.entry_count(), 3);
                }

                #[test]
                fn overwrite_value() {
                    let mut tree = <$tree_ty>::new();
                    let e1 = make_element::<$field>(7, 7, 7, 7, 1);
                    let e2 = make_element::<$field>(7, 7, 7, 7, 2);
                    let (root1, _) = tree.insert_with_proof(&e1);
                    let (root2, proof) = tree.insert_with_proof(&e2);
                    assert_ne!(root1.as_scalar_field(), root2.as_scalar_field());
                    assert!(tree.verify_membership(&e2, &proof, &root2));
                    assert!(!tree.verify_membership(&e1, &proof, &root2));
                    assert_eq!(tree.entry_count(), 1);
                }

                #[test]
                fn wrong_value_fails_verification() {
                    let mut tree = <$tree_ty>::new();
                    let elem = make_element::<$field>(3, 3, 3, 3, 10);
                    let wrong = make_element::<$field>(3, 3, 3, 3, 11);
                    let (root, proof) = tree.insert_with_proof(&elem);
                    assert!(!tree.verify_membership(&wrong, &proof, &root));
                }

                /// Regression for the absence-proof forgery (review of
                /// RFC-0011): without the extension offset, a leaf's
                /// `E = Commit([1, stem, scalar(C_v)])` could be appended to
                /// the chain as one more internal node and opened to zero at
                /// any index >= 3, proving a present key absent. With `E =
                /// C_E + H` the forger has no polynomial for `E` and the
                /// multiproof over it fails.
                #[test]
                fn a_leaf_extension_cannot_pose_as_an_internal_node() {
                    type Vc = <$tree_ty as TreeVc>::Vc;
                    let mut tree = <$tree_ty>::new();
                    let mut key = [0u8; 32];
                    key[0] = 0x11;
                    key[1] = 0x22; // >= 3: a slot the extension vector leaves at zero
                    key[31] = 5;
                    let elem = element_with_key::<$field>(key, 42);
                    let (root, honest) = tree.insert_with_proof(&elem);
                    assert!(tree.verify_membership(&elem, &honest, &root));
                    let leaf = tree.leaf(&key).expect("present");
                    let d = honest.internals.len();
                    assert_eq!(d, 0, "a lone stem sits at depth 1");

                    // The forger knows every polynomial an honest prover
                    // knows, including the extension vector.
                    let ext_vals = ext_values(&leaf.stem, leaf.values.commitment.as_scalar_field());
                    let mut queries: Vec<ProofQuery<'_, $field, Vc>> = vec![ProofQuery {
                        commitment: &tree.root.commitment,
                        values: &tree.root.values,
                        index: key[0] as usize,
                    }];
                    queries.push(ProofQuery {
                        commitment: &leaf.ext,
                        values: &ext_vals,
                        index: key[1] as usize,
                    });
                    let forged = Proof {
                        internals: vec![leaf.ext.clone()],
                        terminal: Terminal::Empty,
                        proof: Vc::proof(&queries),
                    };
                    assert!(
                        !<$tree_ty>::verify_key(&key, None, &forged, &root),
                        "a present key was proven absent through its own extension"
                    );

                    // Through C_v: E[2] = scalar(C_v), then an empty value slot.
                    let mut key2 = [0u8; 32];
                    key2[0] = 0x33;
                    key2[1] = 2;
                    key2[2] = 9;
                    key2[31] = 5;
                    let elem2 = element_with_key::<$field>(key2, 7);
                    let (root2, honest2) = tree.insert_with_proof(&elem2);
                    assert_eq!(honest2.internals.len(), 0);
                    let leaf2 = tree.leaf(&key2).expect("present");
                    let ext_vals2 =
                        ext_values(&leaf2.stem, leaf2.values.commitment.as_scalar_field());
                    let queries2: Vec<ProofQuery<'_, $field, Vc>> = vec![
                        ProofQuery {
                            commitment: &tree.root.commitment,
                            values: &tree.root.values,
                            index: key2[0] as usize,
                        },
                        ProofQuery {
                            commitment: &leaf2.ext,
                            values: &ext_vals2,
                            index: 2,
                        },
                        ProofQuery {
                            commitment: &leaf2.values.commitment,
                            values: &leaf2.values.values,
                            index: key2[2] as usize,
                        },
                    ];
                    let forged2 = Proof {
                        internals: vec![leaf2.ext.clone(), leaf2.values.commitment.clone()],
                        terminal: Terminal::Empty,
                        proof: Vc::proof(&queries2),
                    };
                    assert!(
                        !<$tree_ty>::verify_key(&key2, None, &forged2, &root2),
                        "a present key was proven absent through its value vector"
                    );
                    assert!(tree.verify_membership(&elem2, &honest2, &root2));
                }

                #[test]
                fn root_changes_on_insert() {
                    let mut tree = <$tree_ty>::new();
                    let r0 = tree.root.commitment.clone();
                    let (r1, _) = tree.insert_with_proof(&make_element::<$field>(1, 1, 1, 1, 1));
                    let (r2, _) = tree.insert_with_proof(&make_element::<$field>(2, 2, 2, 2, 2));
                    assert_ne!(r0.as_scalar_field(), r1.as_scalar_field());
                    assert_ne!(r1.as_scalar_field(), r2.as_scalar_field());
                }

                #[test]
                fn stateless_verify_without_tree() {
                    let mut tree = <$tree_ty>::new();
                    let elem = make_element::<$field>(5, 10, 15, 20, 12345);
                    let elem_1 = make_element::<$field>(5, 10, 15, 20, 12346);
                    let (root, proof) = tree.insert_with_proof(&elem);
                    assert!(<$tree_ty>::verify_proof(&elem, &proof, &root));
                    assert!(!<$tree_ty>::verify_proof(&elem_1, &proof, &root));
                }

                /// The RFC-0003 layout lost the first of two keys sharing a
                /// 3-byte prefix; here both keep verifying.
                #[test]
                fn keys_sharing_a_prefix_both_survive() {
                    let mut tree = <$tree_ty>::new();
                    let mut k1 = [0u8; 32];
                    k1[..3].copy_from_slice(&[9, 9, 9]);
                    k1[3] = 1;
                    k1[31] = 5;
                    let mut k2 = k1;
                    k2[3] = 2;
                    let e1 = element_with_key::<$field>(k1, 111);
                    let e2 = element_with_key::<$field>(k2, 222);
                    tree.append(&e1);
                    let root = tree.append(&e2);
                    let p1 = tree.prove_key(&k1);
                    let p2 = tree.prove_key(&k2);
                    assert_eq!(p1.internals.len(), 3, "pushed down to depth 4");
                    assert!(<$tree_ty>::verify_proof(&e1, &p1, &root));
                    assert!(<$tree_ty>::verify_proof(&e2, &p2, &root));
                    assert_eq!(tree.entry_count(), 2);
                    assert_eq!(tree.raw_entries().len(), 2);
                }

                /// A leaf pushed down several levels, and the values it
                /// held, still verify; a new key landing on the vacated
                /// internal path does too.
                #[test]
                fn push_down_keeps_values() {
                    let mut tree = <$tree_ty>::new();
                    let mut k1 = [1u8; 32];
                    k1[31] = 0;
                    let mut k1b = k1;
                    k1b[31] = 7;
                    let e1 = element_with_key::<$field>(k1, 1);
                    let e1b = element_with_key::<$field>(k1b, 2);
                    tree.append(&e1);
                    tree.append(&e1b);
                    // Shares 5 bytes with k1.
                    let mut k2 = k1;
                    k2[5] = 0xEE;
                    let e2 = element_with_key::<$field>(k2, 3);
                    let root = tree.append(&e2);
                    for (e, k) in [(&e1, &k1), (&e1b, &k1b), (&e2, &k2)] {
                        let p = tree.prove_key(k);
                        assert_eq!(p.internals.len(), 5);
                        assert!(<$tree_ty>::verify_proof(e, &p, &root));
                    }
                    assert_eq!(tree.entry_count(), 3);
                }

                #[test]
                fn absence_in_all_three_terminal_forms() {
                    let mut tree = <$tree_ty>::new();
                    let present = make_element::<$field>(1, 2, 3, 4, 5);
                    let root = tree.append(&present);

                    // Empty slot at the root.
                    let mut empty_key = [0u8; 32];
                    empty_key[0] = 200;
                    let p = tree.prove_key(&empty_key);
                    assert!(matches!(p.terminal, Terminal::Empty));
                    assert!(<$tree_ty>::verify_key(&empty_key, None, &p, &root));
                    assert!(!<$tree_ty>::verify_key(
                        &empty_key,
                        Some(<$field>::from(1u64)),
                        &p,
                        &root
                    ));

                    // Another stem at the end of the path.
                    let mut other = present.key();
                    other[10] = 0xAA;
                    let p = tree.prove_key(&other);
                    assert!(matches!(p.terminal, Terminal::OtherStem { .. }));
                    assert!(<$tree_ty>::verify_key(&other, None, &roundtrip(&p), &root));
                    assert!(!<$tree_ty>::verify_key(
                        &other,
                        Some(<$field>::from(5u64)),
                        &p,
                        &root
                    ));
                    // The same proof does not prove the present key absent.
                    assert!(!<$tree_ty>::verify_key(&present.key(), None, &p, &root));

                    // Zero slot in the key's own leaf.
                    let mut sibling = present.key();
                    sibling[31] = 9;
                    let p = tree.prove_key(&sibling);
                    assert!(matches!(p.terminal, Terminal::Leaf { .. }));
                    assert!(<$tree_ty>::verify_key(&sibling, None, &p, &root));
                    assert!(!<$tree_ty>::verify_key(
                        &sibling,
                        Some(<$field>::from(5u64)),
                        &p,
                        &root
                    ));

                    // A membership proof is not an absence proof.
                    let p = tree.prove_key(&present.key());
                    assert!(<$tree_ty>::verify_key(
                        &present.key(),
                        Some(<$field>::from(5u64)),
                        &p,
                        &root
                    ));
                    assert!(!<$tree_ty>::verify_key(&present.key(), None, &p, &root));

                    // Removal turns membership into a zero-slot absence.
                    let root2 = tree.remove_by_key(present.key());
                    let p = tree.prove_key(&present.key());
                    assert!(<$tree_ty>::verify_key(&present.key(), None, &p, &root2));
                    assert!(!<$tree_ty>::verify_key(&present.key(), None, &p, &root));
                    assert_eq!(tree.entry_count(), 0);
                }

                /// F3: a proof carrying `MAX_DEPTH` (or more) internal-node
                /// commitments claims a path deeper than any real 31-byte
                /// stem can produce (the deepest internal node sits at path
                /// length `MAX_DEPTH - 1`; see `MAX_DEPTH`'s doc comment).
                /// Both `Proof::read` and `verify_key` must refuse it, not
                /// just one of the two.
                #[test]
                fn proof_with_max_depth_internals_is_rejected() {
                    let mut tree = <$tree_ty>::new();
                    let elem = make_element::<$field>(1, 0, 0, 0, 42);
                    let (root, honest) = tree.insert_with_proof(&elem);
                    let filler = root.clone();

                    let over_deep = Proof {
                        internals: vec![filler; MAX_DEPTH],
                        terminal: honest.terminal.clone(),
                        proof: honest.proof.clone(),
                    };
                    assert!(
                        !<$tree_ty>::verify_key(&elem.key(), Some(elem.value()), &over_deep, &root),
                        "verify_key must reject a proof with MAX_DEPTH internal nodes"
                    );

                    let mut bytes = Vec::new();
                    over_deep.write(&mut bytes).unwrap();
                    let read_result = Proof::<$field, <$tree_ty as TreeVc>::Vc>::read(
                        std::io::Cursor::new(&bytes),
                    );
                    match read_result {
                        Ok(_) => panic!(
                            "Proof::read must reject MAX_DEPTH internal nodes, not just verify_key"
                        ),
                        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::InvalidData),
                    }
                }

                /// The one-shallower proof, `MAX_DEPTH - 1` internal nodes,
                /// is the deepest a real path can produce and must still
                /// parse (whether it verifies depends on the terminal and
                /// multiproof matching that depth, not exercised here).
                #[test]
                fn proof_at_max_depth_minus_one_still_parses() {
                    let mut tree = <$tree_ty>::new();
                    let elem = make_element::<$field>(1, 0, 0, 0, 42);
                    let (root, honest) = tree.insert_with_proof(&elem);
                    let filler = root.clone();

                    let deep = Proof {
                        internals: vec![filler; MAX_DEPTH - 1],
                        terminal: honest.terminal.clone(),
                        proof: honest.proof.clone(),
                    };
                    let mut bytes = Vec::new();
                    deep.write(&mut bytes).unwrap();
                    let parsed = Proof::<$field, <$tree_ty as TreeVc>::Vc>::read(
                        std::io::Cursor::new(&bytes),
                    )
                    .expect("a MAX_DEPTH - 1 internals proof must still parse");
                    assert_eq!(parsed.internals.len(), MAX_DEPTH - 1);
                }

                #[test]
                fn many_random_keys() {
                    use sha2::{Digest, Sha256};
                    let mut tree = <$tree_ty>::new();
                    let keys: Vec<[u8; 32]> = (0..2000u32)
                        .map(|i| Sha256::digest(i.to_le_bytes()).into())
                        .collect();
                    let mut root = tree.root.commitment.clone();
                    for (i, k) in keys.iter().enumerate() {
                        root = tree.append(&element_with_key::<$field>(*k, i as u64 + 1));
                    }
                    assert_eq!(tree.entry_count(), keys.len());
                    assert_eq!(tree.raw_entries().len(), keys.len());
                    for (i, k) in keys.iter().enumerate().step_by(97) {
                        let p = tree.prove_key(k);
                        assert!(<$tree_ty>::verify_proof(
                            &element_with_key::<$field>(*k, i as u64 + 1),
                            &p,
                            &root
                        ));
                    }
                    let absent: [u8; 32] = Sha256::digest(b"absent").into();
                    assert!(<$tree_ty>::verify_key(
                        &absent,
                        None,
                        &tree.prove_key(&absent),
                        &root
                    ));
                }
            }
        };
    }

    /// Lets the macro name the backend type of a tree alias.
    trait TreeVc {
        type Vc;
    }
    impl<F: PrimeField + Copy, VC: VectorCommitment<F>> TreeVc for VerkleTree<F, VC> {
        type Vc = VC;
    }

    #[cfg(feature = "bls12_381")]
    verkle_tree_tests!(kzg_bls12_381, Fr, VerkleTree<Fr, KzgVectorCommitment<Bls12_381>>);
    #[cfg(feature = "bn254")]
    verkle_tree_tests!(kzg_bn254, Bn254Fr, VerkleTree<Bn254Fr, KzgVectorCommitment<Bn254>>);
}
