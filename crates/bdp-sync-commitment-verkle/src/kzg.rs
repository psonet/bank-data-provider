//! # KZG Vector Commitments for Verkle Trees
//!
//! This module implements a **KZG (Kate-Zaverucha-Goldberg) polynomial commitment
//! scheme** as a [`VectorCommitment`] backend for the Verkle tree. It is generic
//! over any pairing-friendly elliptic curve that implements arkworks' [`Pairing`]
//! trait, with concrete instantiations gated by feature flags:
//!
//! - **`bls12_381`** (default): enables KZG over the BLS12-381 curve
//!
//! ## What is KZG?
//!
//! KZG is a polynomial commitment scheme introduced by Kate, Zaverucha, and
//! Goldberg (2010). It allows a prover to:
//!
//! 1. **Commit** to a polynomial `f(X)` with a single elliptic curve point.
//! 2. **Open** the commitment at any point `z`, revealing `y = f(z)` together
//!    with a short proof (one curve point).
//! 3. **Verify** the opening in constant time using an elliptic curve pairing.
//!
//! ### Core idea
//!
//! A polynomial `f(X)` of degree `d` is committed by evaluating it "in the
//! exponent" of a group generator `G₁`:
//!
//! ```text
//! C = f(τ) · G₁
//! ```
//!
//! where `τ` is a secret scalar from a trusted setup. The prover never learns
//! `τ` — only the **Structured Reference String (SRS)** `{τⁱ · G₁}` is
//! published.
//!
//! To prove that `f(z) = y`, the prover computes the **quotient polynomial**:
//!
//! ```text
//! q(X) = (f(X) - y) / (X - z)
//! ```
//!
//! This division is exact if and only if `f(z) = y` (by the polynomial
//! remainder theorem). The proof is the commitment to `q`:
//!
//! ```text
//! π = q(τ) · G₁
//! ```
//!
//! The verifier checks the pairing equation:
//!
//! ```text
//! e(C - y·G₁, G₂) = e(π, τ·G₂ - z·G₂)
//! ```
//!
//! which holds iff `f(τ) - y = q(τ) · (τ - z)`, i.e., the quotient relationship
//! is correct. This is a single pairing check with no knowledge of `τ`.
//!
//! ## Security Guarantees
//!
//! KZG provides the following cryptographic properties under the
//! **d-Strong Diffie-Hellman (d-SDH)** assumption on the pairing group:
//!
//! - **Binding**: once committed, the prover cannot open the same commitment
//!   to two different polynomials (or two different values at the same point).
//!   Formally, no efficient adversary can produce `(C, z, y₁, π₁, y₂, π₂)`
//!   where `y₁ ≠ y₂` and both proofs verify.
//!
//! - **Evaluation binding**: the prover cannot lie about any evaluation.
//!   Given commitment `C` for polynomial `f`, producing a valid proof for
//!   `f(z) = y'` where `y' ≠ f(z)` is computationally infeasible.
//!
//! - **Extractability** (under the algebraic group model): if an adversary
//!   produces a valid commitment, there exists an extractor that can recover
//!   the committed polynomial from the adversary's internal state.
//!
//! **Note**: plain KZG is *not* hiding — the commitment leaks information about
//! the polynomial. This is acceptable for Verkle trees, where the committed
//! values (tree node contents) are public. If hiding is needed, one can add
//! randomness (Pedersen-style blinding), but this implementation omits it
//! for simplicity and performance.
//!
//! ## Lagrange Basis & Why It Matters
//!
//! In a Verkle tree, each node commits to a **vector of 256 field elements**
//! `(v₀, v₁, ..., v₂₅₅)`. We treat these as evaluations of a degree-255
//! polynomial on the domain `{0, 1, ..., 255}`:
//!
//! ```text
//! f(i) = vᵢ   for i ∈ {0, 1, ..., 255}
//! ```
//!
//! Instead of interpolating to coefficient form and committing with the
//! monomial SRS `{τⁱ·G₁}` (which costs O(n²)), we precompute a
//! **Lagrange-basis SRS**:
//!
//! ```text
//! SRS_lagrange[i] = Lᵢ(τ) · G₁
//! ```
//!
//! where `Lᵢ(X)` is the i-th Lagrange basis polynomial. This lets us commit
//! directly from evaluation form:
//!
//! ```text
//! C = Σᵢ vᵢ · SRS_lagrange[i]  =  Σᵢ vᵢ · Lᵢ(τ) · G₁  =  f(τ) · G₁
//! ```
//!
//! This is a **multi-scalar multiplication (MSM)**, which is O(n) and heavily
//! optimized in practice (Pippenger's algorithm). For sparse vectors (few
//! non-zero entries), we skip zero entries entirely.
//!
//! ### Delta updates
//!
//! When a single slot `i` changes from `v_old` to `v_new`, the commitment
//! update is O(1):
//!
//! ```text
//! C_new = C_old + (v_new - v_old) · SRS_lagrange[i]
//! ```
//!
//! This is critical for Verkle tree performance — inserting a leaf only
//! touches 4 nodes (one per level), and each update is a single scalar-mul.
//!
//! ## Barycentric Lagrange Weights
//!
//! For proof generation, we need the quotient polynomial
//! `q(X) = (f(X) - y) / (X - z)` evaluated at every domain point. The
//! **barycentric Lagrange weights** allow computing these quotient evaluations
//! in O(n) without interpolation:
//!
//! ```text
//! wᵢ = 1 / Π_{j≠i} (i - j)
//! ```
//!
//! For `j ≠ z`:  `q(j) = (f(j) - y) / (j - z)`
//! For `j = z`:  `q(z) = Σ_{j≠z} (f(j) - y) · wⱼ / ((j - z) · wz)`
//!
//! The second formula is the barycentric derivative, giving the quotient
//! at the opening point without requiring L'Hôpital-style limits.
//!
//! These weights are precomputed once per curve and stored statically via
//! [`KzgCurveConfig`].
//!
//! ## Batched Multi-Proofs
//!
//! A Verkle proof opens one commitment per node on the key's path (the
//! root, `d` internal nodes, and the leaf's `E` and `C_v`; RFC-0011).
//! Instead of separate proofs, we aggregate them using a random linear
//! combination (Fiat-Shamir challenge `γ`):
//!
//! ```text
//! W     = Σᵢ γⁱ · πᵢ           (aggregated quotient)
//! W'    = Σᵢ γⁱ · zᵢ · πᵢ      (aggregated shifted quotient)
//! ```
//!
//! The verifier reconstructs the same `γ` from the transcript and checks:
//!
//! ```text
//! e(-W, τ·G₂) · e(W' + Σᵢ γⁱ·Cᵢ - Σᵢ γⁱ·yᵢ·G₁, G₂) = 1
//! ```
//!
//! This collapses one pairing check per opening into a **single pairing** (plus MSM),
//! making verification ~4× cheaper than individual checks.
//!
//! ## Fiat-Shamir Transform
//!
//! The multi-proof protocol is made non-interactive via the **Fiat-Shamir
//! heuristic**: the random challenge `γ` is derived by hashing all public
//! inputs (commitments, opening points, claimed values) into a SHA-256
//! transcript. Both prover and verifier compute the same `γ`, making the
//! protocol non-interactive while preserving soundness in the random oracle
//! model.
//!
//! ## Trusted Setup
//!
//! KZG requires a **Structured Reference String (SRS)** containing
//! `{τⁱ · G₁}` and `τ · G₂` for a secret `τ`. The security assumption
//! is that `τ` is destroyed after generation (toxic waste). In production,
//! this is achieved via multi-party computation (MPC) ceremonies where
//! `τ` is the sum of independent contributions — as long as at least one
//! participant is honest, `τ` remains unknown.
//!
//! **This crate uses a deterministic dev SRS** derived from
//! `SHA-256("verkle-kzg-dev-srs")`. This is **insecure for production** —
//! anyone can compute `τ` and forge proofs. It is suitable only for
//! development, testing, and benchmarking. For production use, replace with
//! an SRS from a proper ceremony (e.g., Ethereum's KZG ceremony).
//!
//! ## Key Types
//!
//! - `P::ScalarField` — the scalar field of the pairing curve (𝔽ᵣ).
//! - `P::G1` / `P::G1Affine` — the commitment group (G₁ points).
//! - `P::G2Affine` — used in the SRS for pairing-based verification.
//! - [`KzgSrs`] — the Structured Reference String (Lagrange + monomial bases).
//! - [`KZGCommitment`] — a committed polynomial (single G₁ point).
//! - [`KzgMultiProof`] — an aggregated multi-point opening proof (two G₁ points).
//! - [`KzgVectorCommitment`] — zero-sized type implementing [`VectorCommitment`].

use crate::tree::{
    sparse::csvec_get, IntoScalarField, ProofQuery, Serializable, VectorCommitment, VerifyQuery,
};
#[cfg(feature = "bls12_381")]
use ark_bls12_381::Bls12_381;
use ark_ec::{pairing::Pairing, AffineRepr, CurveGroup, PrimeGroup, VariableBaseMSM};
use ark_ff::{Field, One, PrimeField, Zero};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use sha2::{Digest, Sha256};
use sprs::CsVec;
use std::collections::HashMap;
use std::marker::PhantomData;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex, OnceLock};

/// Width of each node (number of slots per commitment).
pub(crate) const NODE_WIDTH: usize = 256;

/// Threshold: when ≤ this many non-zero values, use manual loop instead of MSM.
/// For very sparse vectors (1-4 non-zero), individual scalar-muls are faster
/// than Pippenger's overhead.
const SPARSE_THRESHOLD: usize = 8;

// ═══════════════════════════════════════════════════════════════════════════
// KZG SRS (Structured Reference String)
// ═══════════════════════════════════════════════════════════════════════════

/// Trait providing static curve-specific constants (SRS + Lagrange weights).
///
/// Implemented per-curve via concrete `KzgVectorCommitment<P>` specializations.
/// This makes the entire vector commitment scheme stateless — no instance
/// data is needed, only the type parameter.
///
/// The SRS provides `{Lᵢ(τ)·G₁}` for commitment and `{τⁱ·G₁, τ·G₂}` for
/// verification. The Lagrange weights provide `{wᵢ}` for O(n) quotient
/// polynomial evaluation during proof generation.
pub trait KzgCurveConfig<P: Pairing> {
    /// Return the Structured Reference String for this curve.
    fn srs() -> &'static KzgSrs<P>;
    /// The per-query opening cache shared by every proof on this curve.
    fn openings() -> &'static OpeningCache<P::G1>;
    /// Return the precomputed barycentric Lagrange weights `wᵢ = 1/Π_{j≠i}(i-j)`.
    fn weights() -> &'static [P::ScalarField];
    /// The extension-commitment offset `H` (see
    /// [`VectorCommitment::extension_offset`]): a point derived from a fixed
    /// string with no known discrete log with respect to the SRS.
    fn extension_offset() -> &'static P::G1Affine;
}

/// Cache of per-query quotient commitments `πᵢ` (see
/// [`create_kzg_multi_proof`]).
///
/// `πᵢ` depends on the opened node's values and the index only — not on the
/// Fiat-Shamir challenge — so proofs that open the same node at the same
/// index share it: every key of a batch with the same first byte opens the
/// root there. The key is the commitment's bytes, which bind the values, so
/// a node that changed has a new key and nothing needs invalidating; the
/// cache is bounded by clearing it once it is full.
pub struct OpeningCache<Pt> {
    inner: Mutex<HashMap<(Vec<u8>, usize), Pt>>,
}

/// Entries kept before the cache is cleared (a few megabytes at most).
const OPENING_CACHE_MAX: usize = 8192;

impl<Pt: Clone> OpeningCache<Pt> {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }

    /// `πᵢ` for `(commitment, index)`, computed by `compute` on a miss.
    pub fn get_or_compute(
        &self,
        commitment: Vec<u8>,
        index: usize,
        compute: impl FnOnce() -> Pt,
    ) -> Pt {
        let key = (commitment, index);
        if let Some(pi) = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&key)
        {
            return pi.clone();
        }
        let pi = compute();
        let mut map = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.len() >= OPENING_CACHE_MAX {
            map.clear();
        }
        map.insert(key, pi.clone());
        pi
    }

    /// Entries held.
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl<Pt: Clone> Default for OpeningCache<Pt> {
    fn default() -> Self {
        Self::new()
    }
}

/// The string the extension offset is derived from, on every curve.
pub const EXTENSION_OFFSET_MESSAGE: &[u8] = b"bdp-verkle-extension-commitment-v1";
/// The RFC 9380 domain separation tag of the BLS12-381 derivation.
pub const EXTENSION_OFFSET_DST: &[u8] = b"BDP-VERKLE-EXT-V1_XMD:SHA-256_SSWU_RO_";

/// `H` on BLS12-381: `hash_to_curve_G1(EXTENSION_OFFSET_MESSAGE)` under
/// `EXTENSION_OFFSET_DST` (RFC 9380 SSWU, random-oracle variant), so any
/// implementation of the standard suite reproduces the same point.
#[cfg(feature = "bls12_381")]
pub static BLS12_381_EXTENSION_OFFSET: LazyLock<ark_bls12_381::G1Affine> = LazyLock::new(|| {
    use ark_ec::hashing::curve_maps::wb::WBMap;
    use ark_ec::hashing::map_to_curve_hasher::MapToCurveBasedHasher;
    use ark_ec::hashing::HashToCurve;
    use ark_ff::field_hashers::DefaultFieldHasher;
    let hasher = MapToCurveBasedHasher::<
        ark_bls12_381::G1Projective,
        DefaultFieldHasher<Sha256, 128>,
        WBMap<ark_bls12_381::g1::Config>,
    >::new(EXTENSION_OFFSET_DST)
    .expect("hash-to-curve setup");
    hasher
        .hash(EXTENSION_OFFSET_MESSAGE)
        .expect("hash-to-curve of a fixed message")
});

/// KZG Structured Reference String (SRS) for width-256 Verkle tree.
///
/// Contains two representations of the secret `τ` encoded in group elements:
///
/// - **Lagrange basis** (`g1_powers`): used for commitment from evaluation form.
///   `C = Σᵢ vᵢ · g1_powers[i]` commits to the polynomial that evaluates to
///   `vᵢ` at domain point `i`.
///
/// - **Monomial basis** (`g1_monomial`): used in tests to verify Lagrange-basis
///   commitments are correct, and for quotient commitment via coefficient form.
///
/// - **G₂ elements** (`tau_g2`, `g2_gen`): used in the pairing check. The
///   verifier computes `e(π, τ·G₂ - z·G₂)` and `e(C - y·G₁, G₂)` and checks
///   they are equal.
///
/// ## Security
///
/// The SRS embeds a secret `τ` such that given only the group elements, no
/// one can recover `τ` (discrete log assumption). This is what makes KZG
/// binding — without `τ`, the prover cannot forge quotient polynomials.
pub struct KzgSrs<P: Pairing> {
    /// Lagrange-basis SRS: `[L₀(τ)·G₁, L₁(τ)·G₁, ..., L₂₅₅(τ)·G₁]`
    ///
    /// Committing to evaluations `(v₀, ..., v₂₅₅)` is a single MSM:
    /// `C = Σᵢ vᵢ · g1_powers[i] = f(τ)·G₁`
    pub g1_powers: Vec<P::G1Affine>,
    /// Monomial-basis SRS: `[G₁, τ·G₁, τ²·G₁, ..., τ²⁵⁵·G₁]`
    ///
    /// Used for committing to polynomials in coefficient form:
    /// `C = Σᵢ cᵢ · g1_monomial[i]` where `f(X) = Σᵢ cᵢ Xⁱ`
    pub g1_monomial: Vec<P::G1Affine>,
    /// `τ · G₂` — the secret evaluation point in G₂, used in the pairing check
    /// `e(π, τ·G₂ - z·G₂)`.
    pub tau_g2: P::G2Affine,
    /// The G₂ generator — used as the second pairing argument for the
    /// commitment side: `e(C - y·G₁, G₂)`.
    pub g2_gen: P::G2Affine,
    /// `SHA-256(canonical_bytes)`, computed on first request and kept: the
    /// runtime manifest and every proof ask for it, and the SRS never
    /// changes after construction.
    digest: OnceLock<[u8; 32]>,
}

impl<P: Pairing> KzgSrs<P> {
    /// Build an SRS from the monomial powers `[G₁, τ·G₁, …, τ²⁵⁵·G₁]`, `τ·G₂`
    /// and `G₂` — what a trusted-setup ceremony publishes — deriving the
    /// Lagrange basis over the domain `{0..255}` by a change of basis:
    /// `Lᵢ(τ)·G₁ = Σₖ cᵢ,ₖ · τᵏ·G₁` where `Lᵢ(X) = Σₖ cᵢ,ₖ Xᵏ`.
    ///
    /// No knowledge of `τ` is needed; tests check the result is
    /// bit-identical to the directly computed dev SRS.
    pub fn from_monomial(
        g1_monomial: Vec<P::G1Affine>,
        tau_g2: P::G2Affine,
        g2_gen: P::G2Affine,
    ) -> Result<Self, SrsError> {
        if g1_monomial.len() != NODE_WIDTH {
            return Err(SrsError::WrongLength {
                what: "G1 monomial powers",
                expected: NODE_WIDTH,
                actual: g1_monomial.len(),
            });
        }
        let coeffs = lagrange_coefficients::<P::ScalarField>();
        let mut g1_powers = Vec::with_capacity(NODE_WIDTH);
        for c in &coeffs {
            let point = P::G1::msm(&g1_monomial, c)
                .map_err(|_| SrsError::Malformed("MSM length mismatch".into()))?;
            g1_powers.push(point.into_affine());
        }
        Ok(Self {
            g1_powers,
            g1_monomial,
            tau_g2,
            g2_gen,
            digest: OnceLock::new(),
        })
    }

    /// Canonical bytes: `[256 × G1 lagrange] [256 × G1 monomial] [tau_g2] [g2_gen]`,
    /// arkworks compressed. The same layout as the embedded data files.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        serialize_srs(self)
    }

    /// `SHA-256(canonical_bytes)` — the value the runtime manifest discloses.
    /// Hashed once per SRS; later calls return the kept value.
    pub fn digest(&self) -> [u8; 32] {
        *self
            .digest
            .get_or_init(|| Sha256::digest(self.canonical_bytes()).into())
    }

    /// Parse canonical bytes (the embedded / `bdp-srs-bin` format).
    ///
    /// The Lagrange basis carried must be the one the monomial powers
    /// derive: only the monomials are checked against `τ·G₂`.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, SrsError> {
        let parsed = try_deserialize_srs::<P>(bytes)?;
        if !parsed.lagrange_basis_matches_monomials() {
            return Err(SrsError::Malformed(
                "Lagrange basis is not the one the monomial powers derive".into(),
            ));
        }
        Ok(parsed)
    }

    /// `g1_powers[i] = Σₖ cᵢ,ₖ · g1_monomial[k]` for every `i`, checked at
    /// once over a random combination of the rows (see [`Self::halves_share_tau`]).
    fn lagrange_basis_matches_monomials(&self) -> bool {
        let seed = self.digest();
        let row_weights: Vec<P::ScalarField> = (0..self.g1_powers.len())
            .map(|i| setup_challenge(b"bdp-srs-lagrange-v1", &seed, i))
            .collect();
        let mut monomial_weights = vec![P::ScalarField::zero(); self.g1_monomial.len()];
        for (weight, row) in row_weights
            .iter()
            .zip(lagrange_coefficients::<P::ScalarField>())
        {
            for (acc, c) in monomial_weights.iter_mut().zip(row) {
                *acc += *weight * c;
            }
        }
        match (
            P::G1::msm(&self.g1_powers, &row_weights),
            P::G1::msm(&self.g1_monomial, &monomial_weights),
        ) {
            (Ok(lagrange), Ok(monomial)) => lagrange == monomial,
            _ => false,
        }
    }

    /// The setup is a genuine `(G₁, τ·G₁, …, G₂, τ·G₂)` over the standard
    /// generators: `g1_monomial[0]` and `g2_gen` must be the curve's
    /// generators, `τ` must be neither 0 nor 1, and
    /// `e(τᵏ⁺¹·G₁, G₂) = e(τᵏ·G₁, τ·G₂)` must hold for every `k` so the G₁
    /// powers are those of the `τ` in the G₂ half.
    ///
    /// The generator check matters for the extension offset `H` of
    /// RFC-0011: `H` is hashed to the curve independently of the setup, and
    /// its nothing-up-my-sleeve property assumes the basis is built on the
    /// standard `G₁`. A setup whose base point is `s·G₁` for a known `s`
    /// would pass the pairing check alone while making `H` the commitment
    /// to a known constant polynomial.
    pub fn is_consistent(&self) -> bool {
        self.has_standard_generators() && self.tau_is_not_trivial() && self.halves_share_tau()
    }

    /// `τ·G₂` is neither the identity nor `G₂`: a setup over `τ = 0` or
    /// `τ = 1` passes the pairing checks with a trapdoor anyone knows.
    pub fn tau_is_not_trivial(&self) -> bool {
        !self.tau_g2.is_zero() && self.tau_g2 != self.g2_gen
    }

    /// `g1_monomial[0] == G₁` and `g2_gen == G₂` (the standard generators).
    pub fn has_standard_generators(&self) -> bool {
        matches!(self.g1_monomial.first(), Some(g) if *g == P::G1Affine::generator())
            && self.g2_gen == P::G2Affine::generator()
    }

    /// `e(τᵏ⁺¹·G₁, G₂) = e(τᵏ·G₁, τ·G₂)` for every `k`, checked at once over
    /// a random combination whose coefficients hash the whole setup, so no
    /// setup can be chosen to cancel a wrong power against another.
    pub fn halves_share_tau(&self) -> bool {
        let n = self.g1_monomial.len();
        if n < 2 {
            return false;
        }
        let seed = self.digest();
        let coefficients: Vec<P::ScalarField> = (0..n - 1)
            .map(|k| setup_challenge(b"bdp-srs-powers-v1", &seed, k))
            .collect();
        let (Ok(higher), Ok(lower)) = (
            P::G1::msm(&self.g1_monomial[1..], &coefficients),
            P::G1::msm(&self.g1_monomial[..n - 1], &coefficients),
        ) else {
            return false;
        };
        P::pairing(higher.into_affine(), self.g2_gen)
            == P::pairing(lower.into_affine(), self.tau_g2)
    }
}

/// The `index`-th coefficient of a check over a setup whose digest is `seed`.
fn setup_challenge<F: PrimeField>(label: &[u8], seed: &[u8; 32], index: usize) -> F {
    let hash = Sha256::new()
        .chain_update(label)
        .chain_update(seed)
        .chain_update((index as u64).to_le_bytes())
        .finalize();
    F::from_le_bytes_mod_order(&hash)
}

/// Coefficient vectors of the Lagrange basis polynomials over `{0..255}`:
/// `Lᵢ(X) = wᵢ · V(X) / (X − i)` with `V(X) = Π_j (X − j)`.
fn lagrange_coefficients<F: PrimeField>() -> Vec<Vec<F>> {
    let weights = compute_lagrange_weights::<F>();
    // V(X) coefficients, low to high degree.
    let mut vanishing = vec![F::one()];
    for j in 0..NODE_WIDTH {
        let root = F::from(j as u64);
        let mut next = vec![F::zero(); vanishing.len() + 1];
        for (k, c) in vanishing.iter().enumerate() {
            next[k + 1] += *c;
            next[k] -= *c * root;
        }
        vanishing = next;
    }
    (0..NODE_WIDTH)
        .map(|i| {
            // Synthetic division of V(X) by (X − i), then scale by wᵢ.
            let root = F::from(i as u64);
            let n = vanishing.len() - 1; // degree of V
            let mut quotient = vec![F::zero(); n];
            let mut carry = F::zero();
            for k in (0..n).rev() {
                carry = vanishing[k + 1] + carry * root;
                quotient[k] = carry;
            }
            for c in &mut quotient {
                *c *= weights[i];
            }
            quotient
        })
        .collect()
}

// ── SrsError ──────────────────────────────────────────────────────────────

/// Why an SRS could not be built, parsed, or installed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SrsError {
    /// A point list has the wrong length.
    #[error("{what}: expected {expected} entries, got {actual}")]
    WrongLength {
        what: &'static str,
        expected: usize,
        actual: usize,
    },
    /// Bytes or text do not parse as an SRS.
    #[error("malformed SRS: {0}")]
    Malformed(String),
    /// The G₁ and G₂ halves do not share the same τ, or the setup is not
    /// built on the standard generators.
    #[error(
        "SRS is inconsistent: e(τ·G₁, G₂) ≠ e(G₁, τ·G₂), or its base points are not the \
         standard generators"
    )]
    Inconsistent,
    /// No SRS was explicitly installed; the process must not verify.
    #[error(
        "no KZG SRS installed: call install_srs_from_spec (or install_embedded_dev_srs) first"
    )]
    NotInstalled,
    /// The fetched bytes do not match the pinned SHA-256.
    #[error("SRS digest mismatch: expected {expected}, fetched bytes hash to {actual}")]
    PinMismatch { expected: String, actual: String },
    /// An SRS was already installed in this process.
    #[error("an SRS is already installed in this process (digest {0})")]
    AlreadyInstalled(String),
    /// The source could not be read.
    #[error("cannot load SRS from {location}: {reason}")]
    Source { location: String, reason: String },
}

// ── Embedded pre-generated binary data ────────────────────────────────────
//
// Generated by `cargo run --bin generate-srs`. These files contain the SRS
// and Lagrange weights serialized with arkworks' `CanonicalSerialize`.
// To regenerate: `cargo run --bin generate-srs --release`

#[cfg(feature = "bls12_381")]
pub(crate) static BLS12_381_SRS_BYTES: &[u8] = include_bytes!("../data/bls12_381_srs.bin");
#[cfg(feature = "bls12_381")]
pub(crate) static BLS12_381_WEIGHTS_BYTES: &[u8] = include_bytes!("../data/bls12_381_weights.bin");

// ── Per-curve SRS statics ────────────────────────────────────────────────

/// The process-wide BLS12-381 SRS (RFC-0010).
///
/// Installed once at startup by [`install_bls12_381_srs`] from a pinned
/// trusted source. If nothing was installed by the time the first
/// commitment is computed, the **embedded development SRS** — whose `τ`
/// is public, so proofs under it are forgeable — is installed with a
/// warning. Its digest ([`dev_srs_digest`]) is what a verifier sees in the
/// runtime manifest, so a production source policy rejects it.
#[cfg(feature = "bls12_381")]
static BLS12_381_SRS: OnceLock<KzgSrs<Bls12_381>> = OnceLock::new();

/// Whether the installed SRS was chosen by a caller ([`install_bls12_381_srs`]
/// or [`install_embedded_dev_srs`]) rather than defaulted to on first use.
/// Verifiers refuse to check proofs until this is set, so a library
/// consumer that skipped the install does not silently verify under the
/// development SRS.
#[cfg(feature = "bls12_381")]
static BLS12_381_SRS_EXPLICIT: AtomicBool = AtomicBool::new(false);

/// The BLS12-381 SRS in use, installing the embedded dev SRS on first use
/// if none was installed.
#[cfg(feature = "bls12_381")]
pub fn bls12_381_srs() -> &'static KzgSrs<Bls12_381> {
    BLS12_381_SRS.get_or_init(|| {
        tracing::warn!(
            "no KZG SRS installed: using the embedded DEVELOPMENT SRS whose trapdoor is public; \
             proofs are forgeable and the runtime manifest will disclose the dev SRS digest"
        );
        deserialize_srs::<Bls12_381>(BLS12_381_SRS_BYTES)
    })
}

/// Install the BLS12-381 SRS for this process. Must run before any
/// commitment, proof or verification; fails if one is already installed.
#[cfg(feature = "bls12_381")]
pub fn install_bls12_381_srs(srs: KzgSrs<Bls12_381>) -> Result<[u8; 32], SrsError> {
    if !srs.is_consistent() {
        return Err(SrsError::Inconsistent);
    }
    let digest = srs.digest();
    BLS12_381_SRS
        .set(srs)
        .map_err(|_| SrsError::AlreadyInstalled(hex::encode(bls12_381_srs().digest())))?;
    BLS12_381_SRS_EXPLICIT.store(true, Ordering::Release);
    Ok(digest)
}

/// Explicitly install the embedded development SRS for this process.
///
/// Unlike [`install_bls12_381_srs`] this succeeds when the dev SRS is
/// already in use (it was defaulted to on first use, or installed by an
/// earlier call): the point is to record that the caller chose it, so
/// verification is allowed. Fails only if another SRS is installed.
///
/// [`bls12_381_srs`] installs the dev SRS if nothing is installed yet, so
/// asking it for the SRS in use is both the install and the check — and it
/// emits the "no KZG SRS installed" warning on that path, which a
/// deployment running under the dev SRS wants in its log anyway.
#[cfg(feature = "bls12_381")]
pub fn install_embedded_dev_srs() -> Result<[u8; 32], SrsError> {
    let installed = bls12_381_srs().digest();
    if installed != dev_srs_digest() {
        return Err(SrsError::AlreadyInstalled(hex::encode(installed)));
    }
    BLS12_381_SRS_EXPLICIT.store(true, Ordering::Release);
    Ok(installed)
}

/// Digest of the SRS currently in use (installing the dev SRS if none is).
///
/// Provers use this; verifiers should call [`explicit_srs_digest`] so a
/// missing install is an error rather than a silent dev SRS.
#[cfg(feature = "bls12_381")]
pub fn installed_srs_digest() -> [u8; 32] {
    bls12_381_srs().digest()
}

/// Digest of the explicitly installed SRS, or `None` when nothing was
/// installed by a caller (see [`install_bls12_381_srs`],
/// [`install_embedded_dev_srs`]). Never installs anything.
#[cfg(feature = "bls12_381")]
pub fn explicit_srs_digest() -> Option<[u8; 32]> {
    if BLS12_381_SRS_EXPLICIT.load(Ordering::Acquire) {
        Some(bls12_381_srs().digest())
    } else {
        None
    }
}

/// The embedded development SRS, parsed fresh (not the installed one).
#[cfg(feature = "bls12_381")]
pub fn embedded_dev_srs() -> KzgSrs<Bls12_381> {
    deserialize_srs::<Bls12_381>(BLS12_381_SRS_BYTES)
}

/// Digest of the embedded development SRS: verifiers treat a manifest
/// carrying it as "proofs are not evidence".
#[cfg(feature = "bls12_381")]
pub fn dev_srs_digest() -> [u8; 32] {
    static DIGEST: OnceLock<[u8; 32]> = OnceLock::new();
    *DIGEST.get_or_init(|| embedded_dev_srs().digest())
}

// ── Per-curve Lagrange weight statics ────────────────────────────────────

/// Precomputed barycentric Lagrange weights for BLS12-381.
#[cfg(feature = "bls12_381")]
pub static BLS12_381_WEIGHTS: LazyLock<Vec<ark_bls12_381::Fr>> =
    LazyLock::new(|| deserialize_weights::<ark_bls12_381::Fr>(BLS12_381_WEIGHTS_BYTES));

/// Compute barycentric Lagrange weights for the domain `{0, 1, ..., 255}`.
///
/// The i-th weight is `wᵢ = 1 / Π_{j≠i} (i - j)`.
///
/// These weights are central to the efficiency of KZG in evaluation form:
/// - They allow computing **quotient polynomial evaluations** in O(n) via
///   the barycentric formula, completely avoiding the O(n²) Lagrange
///   interpolation to coefficient form.
/// - They are used in `quotient_evals_sparse` to evaluate
///   `q(j) = (f(j) - y) / (j - z)` for all domain points `j`, and to
///   derive the value at the opening point `z` via the barycentric
///   derivative formula.
///
/// Computed once per curve and cached in a `Lazy` static.
pub fn compute_lagrange_weights<F: PrimeField>() -> Vec<F> {
    (0..NODE_WIDTH)
        .map(|i| {
            let mut w = F::one();
            for j in 0..NODE_WIDTH {
                if i != j {
                    w *= F::from(i as u64) - F::from(j as u64);
                }
            }
            w.inverse().expect("Lagrange weight cannot be zero")
        })
        .collect()
}

// ── Serialization / deserialization helpers ──────────────────────────────

/// Serialize an SRS to bytes using arkworks compressed encoding.
///
/// Layout: `[256 × G1 lagrange] [256 × G1 monomial] [tau_g2] [g2_gen]`
///
/// Used by the `generate-srs` binary to produce the embedded data files.
pub fn serialize_srs<P: Pairing>(srs: &KzgSrs<P>) -> Vec<u8> {
    let mut buf = Vec::new();
    for pt in &srs.g1_powers {
        pt.serialize_compressed(&mut buf)
            .expect("G1 serialization cannot fail");
    }
    for pt in &srs.g1_monomial {
        pt.serialize_compressed(&mut buf)
            .expect("G1 serialization cannot fail");
    }
    srs.tau_g2
        .serialize_compressed(&mut buf)
        .expect("G2 serialization cannot fail");
    srs.g2_gen
        .serialize_compressed(&mut buf)
        .expect("G2 serialization cannot fail");
    buf
}

/// Serialize Lagrange weights to bytes using arkworks compressed encoding.
///
/// Layout: `[256 × Fr]`
///
/// Used by the `generate-srs` binary to produce the embedded data files.
pub fn serialize_weights<F: PrimeField>(weights: &[F]) -> Vec<u8> {
    let mut buf = Vec::new();
    for w in weights {
        w.serialize_compressed(&mut buf)
            .expect("scalar serialization cannot fail");
    }
    buf
}

/// Fallible deserialization of the canonical layout.
pub(crate) fn try_deserialize_srs<P: Pairing>(bytes: &[u8]) -> Result<KzgSrs<P>, SrsError> {
    let mut cursor = std::io::Cursor::new(bytes);
    let mut g1_powers = Vec::with_capacity(NODE_WIDTH);
    for _ in 0..NODE_WIDTH {
        g1_powers.push(
            P::G1Affine::deserialize_compressed(&mut cursor)
                .map_err(|e| SrsError::Malformed(format!("G1 lagrange: {e}")))?,
        );
    }
    let mut g1_monomial = Vec::with_capacity(NODE_WIDTH);
    for _ in 0..NODE_WIDTH {
        g1_monomial.push(
            P::G1Affine::deserialize_compressed(&mut cursor)
                .map_err(|e| SrsError::Malformed(format!("G1 monomial: {e}")))?,
        );
    }
    let tau_g2 = P::G2Affine::deserialize_compressed(&mut cursor)
        .map_err(|e| SrsError::Malformed(format!("tau G2: {e}")))?;
    let g2_gen = P::G2Affine::deserialize_compressed(&mut cursor)
        .map_err(|e| SrsError::Malformed(format!("G2 generator: {e}")))?;
    if cursor.position() != bytes.len() as u64 {
        return Err(SrsError::Malformed("trailing bytes".into()));
    }
    Ok(KzgSrs {
        g1_powers,
        g1_monomial,
        tau_g2,
        g2_gen,
        digest: OnceLock::new(),
    })
}

/// Deserialize an SRS from bytes produced by [`serialize_srs`].
pub(crate) fn deserialize_srs<P: Pairing>(bytes: &[u8]) -> KzgSrs<P> {
    let mut cursor = std::io::Cursor::new(bytes);

    let mut g1_powers = Vec::with_capacity(NODE_WIDTH);
    for _ in 0..NODE_WIDTH {
        g1_powers.push(
            P::G1Affine::deserialize_compressed(&mut cursor).expect("invalid G1 point in SRS data"),
        );
    }

    let mut g1_monomial = Vec::with_capacity(NODE_WIDTH);
    for _ in 0..NODE_WIDTH {
        g1_monomial.push(
            P::G1Affine::deserialize_compressed(&mut cursor).expect("invalid G1 point in SRS data"),
        );
    }

    let tau_g2 =
        P::G2Affine::deserialize_compressed(&mut cursor).expect("invalid G2 point in SRS data");
    let g2_gen =
        P::G2Affine::deserialize_compressed(&mut cursor).expect("invalid G2 point in SRS data");

    KzgSrs {
        g1_powers,
        g1_monomial,
        tau_g2,
        g2_gen,
        digest: OnceLock::new(),
    }
}

/// Deserialize Lagrange weights from bytes produced by [`serialize_weights`].
pub(crate) fn deserialize_weights<F: PrimeField>(bytes: &[u8]) -> Vec<F> {
    let mut cursor = std::io::Cursor::new(bytes);
    let mut weights = Vec::with_capacity(NODE_WIDTH);
    for _ in 0..NODE_WIDTH {
        weights
            .push(F::deserialize_compressed(&mut cursor).expect("invalid scalar in weights data"));
    }
    weights
}

/// Generate a deterministic dev SRS from `SHA-256("verkle-kzg-dev-srs")`.
///
/// **⚠️ INSECURE — for development/testing only.**
///
/// In production, `τ` must come from a multi-party computation (MPC) ceremony
/// where no single party learns the full secret. Here, `τ` is publicly
/// derivable from the seed, so anyone can forge proofs.
///
/// ## Construction
///
/// 1. Derive `τ` from a fixed seed hash.
/// 2. Compute Lagrange-basis SRS: `g1_powers[i] = Lᵢ(τ) · G₁` where
///    `Lᵢ(τ) = wᵢ · V(τ) / (τ - i)` and `V(X) = Π(X - j)` is the
///    vanishing polynomial of the domain.
/// 3. Compute monomial-basis SRS: `g1_monomial[i] = τⁱ · G₁`.
/// 4. Compute `τ · G₂` for the pairing verification.
pub fn generate_dev_srs<P: Pairing>() -> KzgSrs<P> {
    let hash = Sha256::digest(b"verkle-kzg-dev-srs");
    let tau = P::ScalarField::from_le_bytes_mod_order(&hash);

    let g1_gen = P::G1::generator();
    let g2_gen = P::G2::generator();

    // We need the Lagrange weights for this field. Compute them inline
    // (can't reference the statics generically).
    let weights = compute_lagrange_weights::<P::ScalarField>();

    // Compute vanishing polynomial at τ: V(τ) = Π_{j=0}^{255} (τ - j)
    let mut vanishing_at_tau = P::ScalarField::one();
    for j in 0..NODE_WIDTH {
        vanishing_at_tau *= tau - P::ScalarField::from(j as u64);
    }

    // Lagrange-basis SRS: L_i(τ) · G1
    let mut g1_powers_proj = Vec::with_capacity(NODE_WIDTH);
    for (i, weight) in weights.iter().enumerate().take(NODE_WIDTH) {
        let tau_minus_i = tau - P::ScalarField::from(i as u64);
        let prod_without_i = vanishing_at_tau
            * tau_minus_i
                .inverse()
                .expect("τ should not equal any domain point");
        let li_tau = prod_without_i * *weight;
        g1_powers_proj.push(g1_gen * li_tau);
    }

    let g1_powers: Vec<P::G1Affine> = g1_powers_proj.iter().map(|p| p.into_affine()).collect();

    let tau_g2 = (g2_gen * tau).into_affine();

    // Monomial-basis SRS: [G1, τ·G1, τ²·G1, ..., τ^255·G1]
    let mut g1_monomial_proj = Vec::with_capacity(NODE_WIDTH);
    let mut tau_power = P::ScalarField::one();
    for _ in 0..NODE_WIDTH {
        g1_monomial_proj.push(g1_gen * tau_power);
        tau_power *= tau;
    }
    let g1_monomial: Vec<P::G1Affine> = g1_monomial_proj.iter().map(|p| p.into_affine()).collect();

    KzgSrs {
        g1_powers,
        g1_monomial,
        tau_g2,
        g2_gen: g2_gen.into_affine(),
        digest: OnceLock::new(),
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Polynomial helpers
// ═══════════════════════════════════════════════════════════════════════════

/// Convert evaluations at {0, 1, ..., n-1} to polynomial coefficients
/// using barycentric Lagrange interpolation.
///
/// O(n²) — only used in tests to verify the Lagrange-basis quotient path.
#[cfg(test)]
fn evals_to_coeffs<F: PrimeField>(evals: &CsVec<F>, n: usize, weights: &[F]) -> Vec<F> {
    assert!(n <= NODE_WIDTH);

    let mut coeffs = vec![F::zero(); n];

    for (i, &eval_i) in evals.iter() {
        if eval_i.is_zero() || i >= n {
            continue;
        }

        let mut basis = vec![F::zero(); n];
        basis[0] = F::one();
        let mut degree = 0;

        for j in 0..n {
            if j == i {
                continue;
            }
            let j_fr = F::from(j as u64);
            degree += 1;
            for k in (1..=degree).rev() {
                basis[k] = basis[k - 1] - j_fr * basis[k];
            }
            basis[0] = -j_fr * basis[0];
        }

        let scale = weights[i] * eval_i;
        for k in 0..n {
            coeffs[k] += scale * basis[k];
        }
    }

    coeffs
}

/// Compute the quotient polynomial `q(X) = (f(X) - y) / (X - z)`.
///
/// O(n) in coefficient form — only used in tests to verify the Lagrange path.
#[cfg(test)]
fn quotient_poly<F: PrimeField>(coeffs: &[F], z: F, y: F) -> Vec<F> {
    let n = coeffs.len();
    if n == 0 {
        return vec![];
    }

    let mut dividend = coeffs.to_vec();
    dividend[0] -= y;

    let mut quotient = vec![F::zero(); n - 1];
    let mut carry = F::zero();

    for i in (0..n).rev() {
        let coeff = dividend[i] + carry;
        if i > 0 {
            quotient[i - 1] = coeff;
            carry = coeff * z;
        } else {
            debug_assert!(
                coeff.is_zero(),
                "quotient_poly: (X - z) does not divide (f(X) - y) exactly"
            );
        }
    }

    quotient
}

/// Commit to a polynomial in coefficient form using the monomial SRS.
#[cfg(test)]
fn commit_poly<P: Pairing>(coeffs: &[P::ScalarField], srs: &KzgSrs<P>) -> P::G1 {
    let bases = &srs.g1_monomial[..coeffs.len()];
    P::G1::msm(bases, coeffs).expect("MSM cannot fail with matching lengths")
}

/// Sparse MSM: iterates only non-zero entries from a CsVec, picks the
/// corresponding SRS bases, and runs MSM on the dense subset.
///
/// For typical Verkle inserts, most of the 256 slots are zero. For very
/// sparse vectors (≤ SPARSE_THRESHOLD non-zero), falls back to a simple
/// accumulator loop which avoids Pippenger overhead.
fn sparse_msm<P: Pairing>(all_bases: &[P::G1Affine], scalars: &CsVec<P::ScalarField>) -> P::G1 {
    let nnz = scalars.nnz();

    if nnz == 0 {
        return P::G1::zero();
    }

    if nnz <= SPARSE_THRESHOLD {
        let mut acc = P::G1::zero();
        for (i, s) in scalars.iter() {
            acc += P::G1::from(all_bases[i]) * s;
        }
        return acc;
    }

    let mut bases = Vec::with_capacity(nnz);
    let mut vals = Vec::with_capacity(nnz);
    for (i, &s) in scalars.iter() {
        bases.push(all_bases[i]);
        vals.push(s);
    }
    P::G1::msm(&bases, &vals).expect("MSM: length mismatch")
}

/// Compute quotient polynomial evaluations in Lagrange basis from a sparse
/// evaluation vector.
///
/// Given sparse evaluations `f` at domain {0, 1, ..., n-1}, an opening
/// point `z` (integer index), and the claimed value `y = f(z)`, computes
/// evaluations of the quotient `q(X) = (f(X) - y) / (X - z)` at every
/// domain point.
///
/// For `j ≠ z`: `q(j) = (f(j) - y) / (j - z)`
/// For `j = z`: `q(z) = f'(z)` via the barycentric derivative formula.
///
/// Returns a dense `Vec<F>` (quotient is generally not sparse even when
/// input is sparse, because subtracting `y` makes most entries non-zero).
fn quotient_evals_sparse<F: PrimeField>(
    evals: &CsVec<F>,
    dim: usize,
    z_index: usize,
    y: F,
    weights: &[F],
) -> Vec<F> {
    debug_assert!(z_index < dim);

    let mut q_evals = vec![F::zero(); dim];
    let mut derivative_sum = F::zero();

    let z = F::from(z_index as u64);
    let wz = weights[z_index];
    let wz_inv = wz.inverse().expect("Lagrange weight at z cannot be zero");

    for j in 0..dim {
        if j == z_index {
            continue;
        }
        let fj = evals.get(j).copied().unwrap_or_else(F::zero);
        let diff = fj - y;
        let j_fr = F::from(j as u64);
        let denom_inv = (j_fr - z).inverse().expect("j ≠ z so j - z ≠ 0");
        q_evals[j] = diff * denom_inv;

        derivative_sum -= diff * weights[j] * denom_inv * wz_inv;
    }

    q_evals[z_index] = derivative_sum;
    q_evals
}

// ═══════════════════════════════════════════════════════════════════════════
// Fiat-Shamir Transcript
// ═══════════════════════════════════════════════════════════════════════════

/// SHA-256-based Fiat-Shamir transcript for deriving non-interactive challenges.
///
/// The Fiat-Shamir heuristic converts an interactive proof protocol into a
/// non-interactive one by replacing the verifier's random challenges with
/// hash outputs. Both prover and verifier feed the same public data into
/// the transcript and derive identical challenges.
///
/// The transcript absorbs:
/// 1. A domain-separation label (`"vt-kzg-multi"`)
/// 2. Each query's commitment (G₁ point), opening index, and claimed value
/// 3. Produces challenge `γ` used to aggregate multiple opening claims
///
/// Security relies on SHA-256 behaving as a random oracle — any change to
/// the absorbed data produces an unpredictable challenge, preventing the
/// prover from choosing `γ` to make an invalid proof verify.
struct KzgTranscript {
    hasher: Sha256,
}

impl KzgTranscript {
    fn new(label: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(label);
        Self { hasher }
    }

    fn append_point<P: Pairing>(&mut self, point: &P::G1Affine) {
        let mut buf = Vec::with_capacity(64);
        point
            .serialize_compressed(&mut buf)
            .expect("G1 serialization cannot fail");
        self.hasher.update(&buf);
    }

    fn append_scalar<F: PrimeField>(&mut self, scalar: &F) {
        let mut buf = Vec::with_capacity(32);
        scalar
            .serialize_compressed(&mut buf)
            .expect("scalar serialization cannot fail");
        self.hasher.update(&buf);
    }

    fn challenge_scalar<F: PrimeField>(&mut self) -> F {
        let hash = self.hasher.clone().finalize();
        self.hasher.update(b"challenge");
        self.hasher.update(hash);
        F::from_le_bytes_mod_order(&hash)
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// KZG Multi-Proof
// ═══════════════════════════════════════════════════════════════════════════

/// Aggregated KZG multi-point opening proof.
///
/// Batches multiple polynomial opening claims `{(Cᵢ, zᵢ, yᵢ)}` into a
/// single proof using random linear combination. The Fiat-Shamir challenge
/// `γ` is derived from all query metadata, and the two proof elements are:
///
/// - `W  = Σᵢ γⁱ · πᵢ`       — aggregated quotient commitments
/// - `W' = Σᵢ γⁱ · zᵢ · πᵢ`  — aggregated shifted quotient commitments
///
/// where `πᵢ = qᵢ(τ)·G₁` is the individual KZG proof for query `i`.
///
/// The verifier checks the single pairing equation:
/// ```text
/// e(-W, τ·G₂) · e(W' + Σᵢ γⁱ·Cᵢ - Σᵢ γⁱ·yᵢ·G₁, G₂) = 1
/// ```
///
/// This reduces 4 pairing checks (one per tree level) to a single pairing
/// plus one MSM, providing ~4× verification speedup.
#[derive(Debug, Clone)]
pub struct KzgMultiProof<P: Pairing> {
    /// `W = Σᵢ γⁱ · πᵢ` — aggregated quotient commitment.
    pub w: P::G1Affine,
    /// `W' = Σᵢ γⁱ · zᵢ · πᵢ` — aggregated shifted quotient.
    pub w_prime: P::G1Affine,
}

impl<P: Pairing> KzgMultiProof<P> {
    /// Serialize the multi-proof (two compressed G1 points) to a writer.
    pub fn serialize_to<W: std::io::Write>(&self, mut w: W) -> std::io::Result<()> {
        self.w
            .serialize_compressed(&mut w)
            .map_err(std::io::Error::other)?;
        self.w_prime
            .serialize_compressed(&mut w)
            .map_err(std::io::Error::other)
    }

    /// Deserialize a multi-proof from a reader.
    pub fn deserialize_from<R: std::io::Read>(mut r: R) -> std::io::Result<Self> {
        let w = P::G1Affine::deserialize_compressed(&mut r)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let w_prime = P::G1Affine::deserialize_compressed(&mut r)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        Ok(Self { w, w_prime })
    }
}

/// Create an aggregated KZG multi-proof from multiple opening queries.
///
/// ## Algorithm
///
/// For each query `(Cᵢ, valsᵢ, zᵢ)`:
/// 1. Look up `yᵢ = valsᵢ[zᵢ]` (the claimed evaluation).
/// 2. Compute quotient evaluations `qᵢ(j) = (fᵢ(j) - yᵢ) / (j - zᵢ)` for all
///    domain points `j`, using the barycentric formula (O(n) per query).
/// 3. Commit to the quotient in Lagrange basis: `πᵢ = Σⱼ qᵢ(j) · SRS[j]`.
/// 4. Aggregate: `W += γⁱ · πᵢ`, `W' += γⁱ · zᵢ · πᵢ`.
///
/// The result is two G₁ points `(W, W')` that together prove all openings.
fn create_kzg_multi_proof<
    P: Pairing,
    K: KzgCurveConfig<P> + VectorCommitment<P::ScalarField, Commitment = KZGCommitment<P>> + ?Sized,
>(
    queries: &[ProofQuery<'_, P::ScalarField, K>],
) -> KzgMultiProof<P> {
    let srs = K::srs();
    let weights = K::weights();
    let openings = K::openings();
    let mut transcript = KzgTranscript::new(b"vt-kzg-multi");

    // Absorb all query metadata for Fiat-Shamir
    let affines: Vec<P::G1Affine> = queries
        .iter()
        .map(|q| q.commitment.inner().into_affine())
        .collect();
    for (q, affine) in queries.iter().zip(&affines) {
        transcript.append_point::<P>(affine);
        transcript.append_scalar(&P::ScalarField::from(q.index as u64));
        transcript.append_scalar(&csvec_get(q.values, q.index));
    }

    let gamma: P::ScalarField = transcript.challenge_scalar();

    let mut w_agg = P::G1::zero();
    let mut w_prime_agg = P::G1::zero();
    let mut gamma_power = P::ScalarField::one();

    for (q, affine) in queries.iter().zip(&affines) {
        let mut commitment_bytes = Vec::with_capacity(96);
        affine
            .serialize_uncompressed(&mut commitment_bytes)
            .expect("serializing an affine point to a Vec cannot fail");
        let pi = openings.get_or_compute(commitment_bytes, q.index, || {
            let y = csvec_get(q.values, q.index);
            // Compute quotient evaluations in Lagrange basis — O(n), not O(n²)
            let q_evals = quotient_evals_sparse(q.values, NODE_WIDTH, q.index, y, weights);
            // Convert dense quotient to CsVec for sparse_msm
            let q_csv = dense_to_csvec(&q_evals);
            // Commit using Lagrange-basis SRS (with sparse optimization)
            sparse_msm::<P>(&srs.g1_powers, &q_csv)
        });
        let z = P::ScalarField::from(q.index as u64);

        w_agg += pi * gamma_power;
        w_prime_agg += pi * (z * gamma_power);
        gamma_power *= gamma;
    }

    KzgMultiProof {
        w: w_agg.into_affine(),
        w_prime: w_prime_agg.into_affine(),
    }
}

/// Convert a dense slice to a CsVec, filtering out zeros.
fn dense_to_csvec<F: PrimeField>(dense: &[F]) -> CsVec<F> {
    let mut indices = Vec::new();
    let mut data = Vec::new();
    for (i, &v) in dense.iter().enumerate() {
        if !v.is_zero() {
            indices.push(i);
            data.push(v);
        }
    }
    CsVec::new(dense.len(), indices, data)
}

/// Verify an aggregated KZG multi-point opening proof.
///
/// ## Algorithm
///
/// 1. Replay the Fiat-Shamir transcript to recover challenge `γ`.
/// 2. Compute `RHS = W' + Σᵢ γⁱ·Cᵢ - (Σᵢ γⁱ·yᵢ)·G₁` via MSM.
/// 3. Check the pairing equation `e(-W, τ·G₂) · e(RHS, G₂) = 1`.
///
/// The pairing check verifies that for each query `i`, the prover knows
/// a quotient polynomial `qᵢ` satisfying `fᵢ(X) - yᵢ = qᵢ(X)·(X - zᵢ)`,
/// which is true iff `fᵢ(zᵢ) = yᵢ`. The random aggregation via `γ`
/// ensures that cheating on any single query is detectable with
/// overwhelming probability.
fn verify_kzg_multi_proof<
    P: Pairing,
    K: KzgCurveConfig<P> + VectorCommitment<P::ScalarField, Commitment = KZGCommitment<P>> + ?Sized,
>(
    queries: &[VerifyQuery<'_, P::ScalarField, K>],
    proof: &KzgMultiProof<P>,
) -> bool {
    let srs = K::srs();
    let mut transcript = KzgTranscript::new(b"vt-kzg-multi");

    // Replay Fiat-Shamir transcript
    for q in queries {
        transcript.append_point::<P>(&q.commitment.inner().into_affine());
        transcript.append_scalar(&P::ScalarField::from(q.index as u64));
        transcript.append_scalar(&q.value);
    }

    let gamma: P::ScalarField = transcript.challenge_scalar();

    let w_proj = P::G1::from(proof.w);
    let wp_proj = P::G1::from(proof.w_prime);

    let n = queries.len();
    let mut bases = Vec::with_capacity(n + 1);
    let mut scalars = Vec::with_capacity(n + 1);
    let mut g1_scalar = P::ScalarField::zero();

    let mut gamma_power = P::ScalarField::one();
    for q in queries {
        bases.push(q.commitment.inner().into_affine());
        scalars.push(gamma_power);

        g1_scalar -= q.value * gamma_power;
        gamma_power *= gamma;
    }

    // Add G1 generator with accumulated scalar
    bases.push(srs.g1_monomial[0]);
    scalars.push(g1_scalar);

    let msm_result = P::G1::msm(&bases, &scalars).expect("MSM: length mismatch");
    let rhs = wp_proj + msm_result;

    // Final pairing check: e(-W, τ·G₂) · e(RHS, G₂) == 1
    //
    // This verifies the aggregated KZG equation. Expanding:
    //   e(-W, τ·G₂) · e(W' + Σγⁱ·Cᵢ - (Σγⁱ·yᵢ)·G₁, G₂) = 1
    //
    // Which, by bilinearity of the pairing, confirms that for each query i:
    //   fᵢ(zᵢ) = yᵢ  (the claimed evaluation is correct)
    let result = P::multi_pairing(
        [(-w_proj).into_affine(), rhs.into_affine()],
        [srs.tau_g2, srs.g2_gen],
    );

    result.is_zero()
}

// ═══════════════════════════════════════════════════════════════════════════
// VectorCommitment implementation
// ═══════════════════════════════════════════════════════════════════════════

/// A KZG polynomial commitment — a single G₁ elliptic curve point.
///
/// Represents `C = f(τ)·G₁` where `f` is the committed polynomial and `τ`
/// is the SRS secret. The commitment is **binding** (cannot be opened to
/// two different polynomials) and **compact** (one group element regardless
/// of polynomial degree).
///
/// In the Verkle tree context, each 256-slot node has one commitment
/// computed from its evaluation vector: `C = Σᵢ vᵢ · SRS_lagrange[i]`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KZGCommitment<P: Pairing>(P::G1, PhantomData<P>);

impl<P: Pairing> KZGCommitment<P> {
    pub fn new(commitment: P::G1) -> Self {
        Self(commitment, Default::default())
    }

    pub fn inner(&self) -> P::G1 {
        self.0
    }

    /// Serialize the commitment (compressed G1 point) to a writer.
    pub fn serialize_to<W: std::io::Write>(&self, mut w: W) -> std::io::Result<()> {
        let affine = self.0.into_affine();
        affine
            .serialize_compressed(&mut w)
            .map_err(std::io::Error::other)
    }

    /// Deserialize a commitment from a reader.
    pub fn deserialize_from<R: std::io::Read>(mut r: R) -> std::io::Result<Self> {
        let affine = P::G1Affine::deserialize_compressed(&mut r)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        Ok(Self(P::G1::from(affine), Default::default()))
    }
}

impl<P: Pairing> Serializable for KZGCommitment<P> {
    fn serialize_to<W: std::io::Write>(&self, w: W) -> std::io::Result<()> {
        KZGCommitment::serialize_to(self, w)
    }
    fn deserialize_from<R: std::io::Read>(r: R) -> std::io::Result<Self> {
        KZGCommitment::deserialize_from(r)
    }
}

impl<P: Pairing> Serializable for KzgMultiProof<P> {
    fn serialize_to<W: std::io::Write>(&self, w: W) -> std::io::Result<()> {
        KzgMultiProof::serialize_to(self, w)
    }
    fn deserialize_from<R: std::io::Read>(r: R) -> std::io::Result<Self> {
        KzgMultiProof::deserialize_from(r)
    }
}

/// Map a G₁ commitment to a scalar field element for use as a parent-node value.
///
/// In the Verkle tree, inner nodes store `H(child_commitment)` as field elements.
/// This hash-to-scalar bridges the commitment type (G₁ point) with the vector
/// element type (field scalar). The mapping is:
/// `scalar = SHA-256(compress(C)) mod r`
///
/// This must be collision-resistant — if two different commitments mapped to
/// the same scalar, the tree would conflate distinct subtrees.
impl<P: Pairing> IntoScalarField<P::ScalarField> for KZGCommitment<P> {
    fn as_scalar_field(&self) -> P::ScalarField {
        let affine = self.0.into_affine();
        let mut bytes = Vec::with_capacity(64);
        affine
            .serialize_compressed(&mut bytes)
            .expect("G1 serialization cannot fail");
        P::ScalarField::from_le_bytes_mod_order(&Sha256::digest(&bytes))
    }
}

/// KZG-based vector commitment scheme, generic over any pairing curve.
///
/// This is a **zero-sized type** — all curve-specific data (SRS, Lagrange
/// weights) is provided statically through the [`KzgCurveConfig`] trait.
/// No instance data is needed; the curve is selected purely via the type
/// parameter at compile time.
///
/// ## How it implements VectorCommitment
///
/// - **`commitment`**: MSM over the Lagrange-basis SRS. `C = Σᵢ vᵢ · Lᵢ(τ)·G₁`.
///   Sparse optimization: only non-zero `vᵢ` contribute to the sum.
///
/// - **`update_commitment`**: single scalar-mul delta. `C' = C + Δv · Lᵢ(τ)·G₁`.
///   O(1) regardless of vector size.
///
/// - **`proof`**: for each opening query, compute quotient evaluations via
///   the barycentric formula (O(n)), commit via Lagrange-basis MSM, and
///   aggregate with Fiat-Shamir challenge `γ`.
///
/// - **`verify`**: replay Fiat-Shamir, reconstruct the aggregated check, and
///   verify with a single pairing equation.
#[derive(Clone)]
pub struct KzgVectorCommitment<P: Pairing>(PhantomData<P>);

impl<P: Pairing> KzgVectorCommitment<P> {
    pub fn new() -> Self
    where
        Self: KzgCurveConfig<P>,
    {
        Self(PhantomData)
    }
}

impl<P: Pairing> Default for KzgVectorCommitment<P>
where
    Self: KzgCurveConfig<P>,
{
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "bls12_381")]
static BLS12_381_OPENINGS: LazyLock<OpeningCache<ark_bls12_381::G1Projective>> =
    LazyLock::new(OpeningCache::new);

impl KzgCurveConfig<Bls12_381> for KzgVectorCommitment<Bls12_381> {
    fn srs() -> &'static KzgSrs<Bls12_381> {
        bls12_381_srs()
    }
    fn openings() -> &'static OpeningCache<ark_bls12_381::G1Projective> {
        &BLS12_381_OPENINGS
    }
    fn weights() -> &'static [ark_bls12_381::Fr] {
        &BLS12_381_WEIGHTS
    }
    fn extension_offset() -> &'static ark_bls12_381::G1Affine {
        &BLS12_381_EXTENSION_OFFSET
    }
}

impl<P: Pairing> VectorCommitment<P::ScalarField> for KzgVectorCommitment<P>
where
    Self: KzgCurveConfig<P>,
{
    type Commitment = KZGCommitment<P>;
    type MultiProof = KzgMultiProof<P>;

    fn extension_offset() -> Self::Commitment {
        KZGCommitment::new((*<Self as KzgCurveConfig<P>>::extension_offset()).into())
    }

    fn add(a: &Self::Commitment, b: &Self::Commitment) -> Self::Commitment {
        KZGCommitment::new(a.0 + b.0)
    }

    fn sub(a: &Self::Commitment, b: &Self::Commitment) -> Self::Commitment {
        KZGCommitment::new(a.0 - b.0)
    }

    /// Commit to a sparse 256-element evaluation vector.
    ///
    /// `C = Σᵢ vᵢ · SRS_lagrange[i]` via sparse MSM (skips zero entries).
    fn commitment(values: &CsVec<P::ScalarField>) -> Self::Commitment {
        let srs = Self::srs();
        KZGCommitment(sparse_msm::<P>(&srs.g1_powers, values), Default::default())
    }

    /// Update commitment after a single slot change: O(1) scalar-mul.
    ///
    /// `C_new = C_old + (v_new - v_old) · SRS_lagrange[index]`
    ///
    /// This is the key to Verkle tree efficiency — inserting a value only
    /// requires one scalar-mul per tree level, not a full MSM.
    fn update_commitment(
        commitment: &Self::Commitment,
        index: usize,
        old_value: P::ScalarField,
        new_value: P::ScalarField,
    ) -> Self::Commitment {
        let delta = new_value - old_value;
        if delta.is_zero() {
            return commitment.clone();
        }

        let srs = Self::srs();
        let updated = commitment.0 + P::G1::from(srs.g1_powers[index]) * delta;
        KZGCommitment(updated, Default::default())
    }

    /// Generate aggregated multi-proof for multiple opening queries.
    ///
    /// Uses Fiat-Shamir to derive `γ`, computes quotient polynomials in
    /// Lagrange basis, and aggregates into `(W, W')`.
    fn proof(queries: &[ProofQuery<'_, P::ScalarField, Self>]) -> KzgMultiProof<P> {
        create_kzg_multi_proof::<P, Self>(queries)
    }

    /// Verify aggregated multi-proof via a single pairing check.
    ///
    /// `e(-W, τ·G₂) · e(W' + Σᵢ γⁱ·Cᵢ - (Σᵢ γⁱ·yᵢ)·G₁, G₂) = 1`
    fn verify(queries: &[VerifyQuery<'_, P::ScalarField, Self>], proof: &KzgMultiProof<P>) -> bool {
        verify_kzg_multi_proof::<P, Self>(queries, proof)
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Tests
// ═══════════════════════════════════════════════════════════════════════════

#[cfg(test)]
mod tests {
    use super::*;
    /// Helper: build a CsVec<F> from (index, value) pairs.
    fn make_csvec<F: PrimeField>(dim: usize, entries: &[(usize, F)]) -> CsVec<F> {
        let mut sorted = entries.to_vec();
        sorted.sort_by_key(|(i, _)| *i);
        let (indices, data): (Vec<_>, Vec<_>) = sorted.into_iter().unzip();
        CsVec::new(dim, indices, data)
    }

    /// KZG unit tests, parameterized over pairing curve.
    ///
    /// Each invocation generates a submodule with 8 tests covering SRS
    /// validation, commitment, delta-update, multi-proof, sparse MSM,
    /// quotient evaluation, Lagrange interpolation, and basis equivalence.
    macro_rules! kzg_unit_tests {
        ($mod_name:ident, $pairing:ty, $fr:ty, $srs:expr, $weights:expr) => {
            mod $mod_name {
                use super::*;

                #[test]
                fn srs_generators_nonzero() {
                    let srs = &*$srs;
                    assert!(!srs.g1_powers.is_empty());
                    assert!(!srs.g1_monomial.is_empty());
                    for (i, g) in srs.g1_powers.iter().enumerate() {
                        assert!(
                            !<$pairing as Pairing>::G1::from(*g).is_zero(),
                            "SRS Lagrange basis point {i} is zero"
                        );
                    }
                }

                #[test]
                fn commit_zero_vector_is_identity() {
                    let values = CsVec::empty(NODE_WIDTH);
                    let c = KzgVectorCommitment::<$pairing>::commitment(&values);
                    assert!(c.inner().is_zero());
                }

                #[test]
                fn delta_update_matches_full_commit() {
                    let values = make_csvec(NODE_WIDTH, &[(10, <$fr>::from(42u64))]);
                    let c1 = KzgVectorCommitment::<$pairing>::commitment(&values);

                    let c_zero = <$pairing as Pairing>::G1::zero();
                    let c_zero = KZGCommitment(c_zero, Default::default());
                    let c2 = KzgVectorCommitment::<$pairing>::update_commitment(
                        &c_zero,
                        10,
                        <$fr>::zero(),
                        <$fr>::from(42u64),
                    );

                    assert_eq!(c1, c2);
                }

                #[test]
                fn multi_proof_two_vectors() {
                    type VC = KzgVectorCommitment<$pairing>;

                    let vals1 = make_csvec(
                        NODE_WIDTH,
                        &[(10, <$fr>::from(111u64)), (20, <$fr>::from(222u64))],
                    );
                    let c1 = VC::commitment(&vals1);

                    let vals2 = make_csvec(NODE_WIDTH, &[(30, <$fr>::from(333u64))]);
                    let c2 = VC::commitment(&vals2);

                    let queries = [
                        ProofQuery {
                            commitment: &c1,
                            values: &vals1,
                            index: 10,
                        },
                        ProofQuery {
                            commitment: &c2,
                            values: &vals2,
                            index: 30,
                        },
                    ];
                    let multi = VC::proof(&queries);

                    let vqs = [
                        VerifyQuery {
                            commitment: &c1,
                            index: 10,
                            value: <$fr>::from(111u64),
                        },
                        VerifyQuery {
                            commitment: &c2,
                            index: 30,
                            value: <$fr>::from(333u64),
                        },
                    ];
                    assert!(
                        KzgVectorCommitment::<$pairing>::verify(&vqs, &multi),
                        "multi-proof must verify"
                    );

                    let bad_vqs = [
                        VerifyQuery {
                            commitment: &c1,
                            index: 10,
                            value: <$fr>::from(999u64),
                        },
                        VerifyQuery {
                            commitment: &c2,
                            index: 30,
                            value: <$fr>::from(333u64),
                        },
                    ];
                    assert!(
                        !KzgVectorCommitment::<$pairing>::verify(&bad_vqs, &multi),
                        "tampered multi-proof must fail"
                    );
                }

                #[test]
                fn evals_to_coeffs_roundtrip() {
                    let evals = make_csvec(
                        NODE_WIDTH,
                        &[
                            (0, <$fr>::from(1u64)),
                            (1, <$fr>::from(3u64)),
                            (2, <$fr>::from(7u64)),
                        ],
                    );

                    let coeffs = evals_to_coeffs(&evals, NODE_WIDTH, &$weights);

                    for (x, expected) in [(0u64, 1u64), (1, 3), (2, 7)] {
                        let x_fr = <$fr>::from(x);
                        let mut val = <$fr>::zero();
                        let mut x_power = <$fr>::one();
                        for c in &coeffs {
                            val += *c * x_power;
                            x_power *= x_fr;
                        }
                        assert_eq!(val, <$fr>::from(expected), "eval mismatch at x={x}");
                    }
                }

                #[test]
                fn lagrange_basis_commit_matches_monomial() {
                    let evals = make_csvec(
                        NODE_WIDTH,
                        &[(5, <$fr>::from(123u64)), (100, <$fr>::from(456u64))],
                    );

                    let c_lagrange = KzgVectorCommitment::<$pairing>::commitment(&evals);

                    let coeffs = evals_to_coeffs(&evals, NODE_WIDTH, &$weights);
                    let c_monomial = commit_poly::<$pairing>(&coeffs, &$srs);
                    let c_monomial = KZGCommitment(c_monomial, Default::default());

                    assert_eq!(
                        c_lagrange, c_monomial,
                        "Lagrange and monomial commits must match"
                    );
                }

                #[test]
                fn quotient_evals_matches_monomial_path() {
                    let evals = make_csvec(
                        NODE_WIDTH,
                        &[
                            (10, <$fr>::from(111u64)),
                            (20, <$fr>::from(222u64)),
                            (50, <$fr>::from(333u64)),
                        ],
                    );

                    let z_index = 10;
                    let y = csvec_get(&evals, z_index);
                    let z = <$fr>::from(z_index as u64);

                    let coeffs = evals_to_coeffs(&evals, NODE_WIDTH, &$weights);
                    let q_coeffs = quotient_poly(&coeffs, z, y);
                    let c_old = commit_poly::<$pairing>(&q_coeffs, &$srs);

                    let q_evals = quotient_evals_sparse(&evals, NODE_WIDTH, z_index, y, &$weights);
                    let q_csv = dense_to_csvec(&q_evals);
                    let c_new = sparse_msm::<$pairing>(&$srs.g1_powers, &q_csv);

                    assert_eq!(
                        c_old, c_new,
                        "Lagrange quotient must match monomial quotient"
                    );
                }

                #[test]
                fn sparse_msm_matches_dense() {
                    let values = make_csvec(
                        NODE_WIDTH,
                        &[(3, <$fr>::from(42u64)), (200, <$fr>::from(99u64))],
                    );

                    let mut dense = vec![<$fr>::zero(); NODE_WIDTH];
                    for (i, &v) in values.iter() {
                        dense[i] = v;
                    }
                    let dense_result =
                        <$pairing as Pairing>::G1::msm(&$srs.g1_powers, &dense).unwrap();
                    let sparse_result = sparse_msm::<$pairing>(&$srs.g1_powers, &values);

                    assert_eq!(
                        dense_result, sparse_result,
                        "Sparse MSM must match dense MSM"
                    );
                }
            }
        };
    }

    #[cfg(feature = "bls12_381")]
    kzg_unit_tests!(
        bls12_381,
        Bls12_381,
        ark_bls12_381::Fr,
        bls12_381_srs(),
        BLS12_381_WEIGHTS
    );

    // ── Regression: embedded data matches freshly generated data ──────────

    /// Verify that the embedded SRS data files match freshly generated SRS.
    ///
    /// If this test fails, regenerate the data files with:
    /// `cargo run --bin generate-srs --release`
    macro_rules! srs_regression_test {
        ($test_name:ident, $pairing:ty, $fr:ty, $srs_static:expr, $weights_static:expr) => {
            #[test]
            fn $test_name() {
                let generated_srs = generate_dev_srs::<$pairing>();
                let loaded_srs: &KzgSrs<$pairing> = $srs_static;
                assert_eq!(
                    generated_srs.g1_powers, loaded_srs.g1_powers,
                    "Embedded SRS g1_powers mismatch — regenerate with: cargo run --bin generate-srs"
                );
                assert_eq!(
                    generated_srs.g1_monomial, loaded_srs.g1_monomial,
                    "Embedded SRS g1_monomial mismatch — regenerate with: cargo run --bin generate-srs"
                );
                assert_eq!(
                    generated_srs.tau_g2, loaded_srs.tau_g2,
                    "Embedded SRS tau_g2 mismatch — regenerate with: cargo run --bin generate-srs"
                );
                assert_eq!(
                    generated_srs.g2_gen, loaded_srs.g2_gen,
                    "Embedded SRS g2_gen mismatch — regenerate with: cargo run --bin generate-srs"
                );

                let generated_weights = compute_lagrange_weights::<$fr>();
                let loaded_weights: &[$fr] = &*$weights_static;
                assert_eq!(
                    generated_weights.as_slice(),
                    loaded_weights,
                    "Embedded weights mismatch — regenerate with: cargo run --bin generate-srs"
                );
            }
        };
    }

    #[cfg(feature = "bls12_381")]
    srs_regression_test!(
        embedded_srs_matches_generated_bls12_381,
        Bls12_381,
        ark_bls12_381::Fr,
        bls12_381_srs(),
        BLS12_381_WEIGHTS
    );
}

#[cfg(all(test, feature = "bls12_381"))]
mod srs_provenance_tests {
    use super::*;

    /// The change of basis reproduces the directly computed Lagrange SRS
    /// bit for bit, so a ceremony's monomial powers are all we need.
    #[test]
    fn test_from_monomial_matches_dev_srs_exactly() {
        let dev = embedded_dev_srs();
        let rebuilt =
            KzgSrs::<Bls12_381>::from_monomial(dev.g1_monomial.clone(), dev.tau_g2, dev.g2_gen)
                .expect("from_monomial");
        assert_eq!(rebuilt.g1_powers, dev.g1_powers);
        assert_eq!(rebuilt.canonical_bytes(), dev.canonical_bytes());
        assert_eq!(rebuilt.digest(), dev.digest());
    }

    #[test]
    fn test_dev_srs_is_consistent_and_round_trips() {
        let dev = embedded_dev_srs();
        assert!(dev.is_consistent());
        let again =
            KzgSrs::<Bls12_381>::from_canonical_bytes(&dev.canonical_bytes()).expect("parse");
        assert_eq!(again.digest(), dev.digest());
        assert_eq!(dev.digest(), dev_srs_digest());
        assert!(matches!(
            KzgSrs::<Bls12_381>::from_canonical_bytes(&dev.canonical_bytes()[..100]),
            Err(SrsError::Malformed(_))
        ));
    }

    #[test]
    fn test_wrong_length_and_inconsistent_setup_are_rejected() {
        let dev = embedded_dev_srs();
        assert!(matches!(
            KzgSrs::<Bls12_381>::from_monomial(
                dev.g1_monomial[..10].to_vec(),
                dev.tau_g2,
                dev.g2_gen
            ),
            Err(SrsError::WrongLength { .. })
        ));
        // Swap tau_g2 for the generator: the two halves no longer agree.
        let broken =
            KzgSrs::<Bls12_381>::from_monomial(dev.g1_monomial.clone(), dev.g2_gen, dev.g2_gen)
                .expect("builds");
        assert!(!broken.is_consistent());
    }

    /// A setup whose G₁ powers are not all powers of one `τ` is refused
    /// even when its first two are.
    #[test]
    fn test_a_wrong_higher_power_is_rejected() {
        let dev = embedded_dev_srs();
        let mut monomial = dev.g1_monomial.clone();
        monomial[5] = (<Bls12_381 as Pairing>::G1::from(monomial[5])
            + <Bls12_381 as Pairing>::G1::generator())
        .into_affine();
        let srs =
            KzgSrs::<Bls12_381>::from_monomial(monomial, dev.tau_g2, dev.g2_gen).expect("builds");
        assert!(srs.has_standard_generators());
        assert!(!srs.halves_share_tau());
        assert!(!srs.is_consistent());
    }

    /// A setup over `τ = 1` or `τ = 0` passes the pairing checks with a
    /// trapdoor anyone knows; it is refused.
    #[test]
    fn test_a_trivial_tau_is_rejected() {
        let g1 = <Bls12_381 as Pairing>::G1Affine::generator();
        let g2 = <Bls12_381 as Pairing>::G2Affine::generator();
        let one = KzgSrs::<Bls12_381>::from_monomial(vec![g1; NODE_WIDTH], g2, g2).expect("builds");
        assert!(one.has_standard_generators() && one.halves_share_tau());
        assert!(!one.is_consistent());

        let mut powers = vec![<Bls12_381 as Pairing>::G1Affine::zero(); NODE_WIDTH];
        powers[0] = g1;
        let zero = KzgSrs::<Bls12_381>::from_monomial(
            powers,
            <Bls12_381 as Pairing>::G2Affine::zero(),
            g2,
        )
        .expect("builds");
        assert!(zero.has_standard_generators() && zero.halves_share_tau());
        assert!(!zero.is_consistent());
    }

    /// The canonical bytes carry the Lagrange basis; one that is not the
    /// monomials' is refused on load.
    #[test]
    fn test_canonical_bytes_with_a_foreign_lagrange_basis_are_rejected() {
        let mut bytes = embedded_dev_srs().canonical_bytes();
        let point = bytes[3 * 48..4 * 48].to_vec();
        bytes.copy_within(4 * 48..5 * 48, 3 * 48);
        bytes[4 * 48..5 * 48].copy_from_slice(&point);
        assert!(matches!(
            KzgSrs::<Bls12_381>::from_canonical_bytes(&bytes),
            Err(SrsError::Malformed(_))
        ));
    }

    #[test]
    fn test_setup_on_a_scaled_base_point_is_rejected() {
        // Scale the whole G₁ half by a known `s`: e(s·τ·G₁, G₂) = e(s·G₁, τ·G₂)
        // still holds, so the pairing check alone would accept a setup whose
        // base point is not the generator (and under which the RFC-0011
        // offset `H` would be the commitment to a known polynomial).
        let dev = embedded_dev_srs();
        let s = ark_bls12_381::Fr::from(7u64);
        let scaled: Vec<_> = dev
            .g1_monomial
            .iter()
            .map(|p| (<Bls12_381 as Pairing>::G1::from(*p) * s).into_affine())
            .collect();
        let srs =
            KzgSrs::<Bls12_381>::from_monomial(scaled, dev.tau_g2, dev.g2_gen).expect("builds");
        assert!(srs.halves_share_tau());
        assert!(!srs.has_standard_generators());
        assert!(!srs.is_consistent());
        assert!(matches!(
            install_bls12_381_srs(srs),
            Err(SrsError::Inconsistent)
        ));
        // The other generator, too.
        let g2_scaled = (<Bls12_381 as Pairing>::G2::from(dev.g2_gen) * s).into_affine();
        let tau_scaled = (<Bls12_381 as Pairing>::G2::from(dev.tau_g2) * s).into_affine();
        let srs =
            KzgSrs::<Bls12_381>::from_monomial(dev.g1_monomial.clone(), tau_scaled, g2_scaled)
                .expect("builds");
        assert!(srs.halves_share_tau());
        assert!(!srs.is_consistent());
    }

    #[test]
    fn test_explicit_install_of_the_dev_srs_is_recorded() {
        // The process-global SRS may already be the dev SRS (other tests
        // touch the tree); recording the choice must still succeed, and a
        // second explicit install of a different SRS must fail.
        let digest = install_embedded_dev_srs().expect("dev SRS");
        assert_eq!(digest, dev_srs_digest());
        assert_eq!(explicit_srs_digest(), Some(digest));
        assert!(matches!(
            install_bls12_381_srs(embedded_dev_srs()),
            Err(SrsError::AlreadyInstalled(_))
        ));
    }
}

/// Both G₁ decode paths must accept exactly the same encodings.
///
/// A point that satisfies the curve equation but sits outside the
/// prime-order subgroup is the classic small-subgroup input: arkworks'
/// `deserialize_compressed` rejects it, and `blst_p1_uncompress` alone does
/// not, so the blst backend adds an explicit `blst_p1_affine_in_g1` check.
/// Without this test the two backends could drift apart and disagree on
/// whether a commitment or a proof is well formed.
#[cfg(all(test, feature = "bls12_381"))]
mod point_decoding_tests {
    use super::*;
    use ark_bls12_381::{Fq, G1Affine};

    /// Curve constant `b` of BLS12-381 G₁: `y² = x³ + 4`.
    const CURVE_B: u64 = 4;

    /// How many `x` values to try before giving up.
    const CANDIDATE_X_LIMIT: u64 = 1_000;

    /// An on-curve G₁ point outside the prime-order subgroup.
    ///
    /// The G₁ cofactor is roughly `2^126`, so only a vanishing fraction of
    /// on-curve points lie in the subgroup: trying successive small `x`
    /// until `x³ + 4` is a square finds one within a few attempts.
    fn on_curve_off_subgroup_g1() -> Option<G1Affine> {
        (1..CANDIDATE_X_LIMIT).find_map(|i| {
            let x = Fq::from(i);
            let y = (x * x * x + Fq::from(CURVE_B)).sqrt()?;
            // `new_unchecked` skips both the curve and the subgroup check;
            // the curve equation holds by construction of `y`.
            let p = G1Affine::new_unchecked(x, y);
            (p.is_on_curve() && !p.is_in_correct_subgroup_assuming_on_curve()).then_some(p)
        })
    }

    /// Compressed encoding of a point, as arkworks writes it (no validation).
    fn compress(point: &G1Affine) -> [u8; 48] {
        let mut bytes = [0u8; 48];
        point
            .serialize_compressed(&mut bytes[..])
            .expect("compressed serialization");
        bytes
    }

    /// Both backends read the same 48-byte Zcash-standard encoding, so a
    /// rejection below is about the subgroup and not about the layout.
    #[test]
    fn test_a_generator_encoding_is_accepted_by_every_backend() {
        let bytes = compress(&G1Affine::generator());
        assert!(G1Affine::deserialize_compressed(&bytes[..]).is_ok());
        assert!(KZGCommitment::<Bls12_381>::deserialize_from(&bytes[..]).is_ok());
        #[cfg(feature = "blst")]
        {
            use crate::blst_backend::BlstCommitment;
            use crate::tree::Serializable;
            assert!(BlstCommitment::deserialize_from(&bytes[..]).is_ok());
        }
    }

    #[test]
    fn test_on_curve_off_subgroup_g1_is_rejected_by_every_backend() {
        let point = on_curve_off_subgroup_g1().expect("an off-subgroup G₁ point exists");
        // arkworks serializes without validating, which is what lets us
        // produce the hostile encoding in the first place.
        let bytes = compress(&point);

        // arkworks decode path.
        assert!(
            G1Affine::deserialize_compressed(&bytes[..]).is_err(),
            "arkworks must reject an off-subgroup point"
        );
        assert!(
            KZGCommitment::<Bls12_381>::deserialize_from(&bytes[..]).is_err(),
            "the arkworks commitment decoder must reject an off-subgroup point"
        );

        // blst decode path — `g1_affine_from_bytes` through its public wrapper.
        #[cfg(feature = "blst")]
        {
            use crate::blst_backend::BlstCommitment;
            use crate::tree::Serializable;
            assert!(
                BlstCommitment::deserialize_from(&bytes[..]).is_err(),
                "the blst commitment decoder must reject the same bytes"
            );
        }
    }
}
