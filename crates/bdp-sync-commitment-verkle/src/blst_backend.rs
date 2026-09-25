//! BLST-accelerated KZG vector commitment backend.
//!
//! Uses the `blst` crate for EC operations (MSM, scalar multiplication,
//! pairing) while keeping `ark_bls12_381::Fr` for scalar field arithmetic.
//! This hybrid avoids reimplementing the `PrimeField` trait while getting
//! blst's optimised assembly for the expensive group operations.
//!
//! Point serialization is Zcash-standard compressed format (48 bytes for G1,
//! 96 bytes for G2), compatible with the arkworks serialization used in
//! the existing SRS binary data.

use std::io;
use std::sync::LazyLock;

use ark_ff::{Field, One, PrimeField, Zero};
use blst::{
    blst_final_exp, blst_fp12, blst_fp12_mul, blst_miller_loop, blst_p1, blst_p1_affine,
    blst_p1_cneg, blst_p1_from_affine, blst_p1_mult, blst_p1_to_affine, blst_p1s_mult_pippenger,
    blst_p2_affine, blst_scalar, BLST_ERROR,
};
use sha2::{Digest, Sha256};
use sprs::CsVec;

use crate::kzg::NODE_WIDTH;
use crate::tree::{IntoScalarField, ProofQuery, Serializable, VectorCommitment, VerifyQuery};

type Fr = ark_bls12_381::Fr;

// ── Scalar conversion ─────────────────────────────────────────────────

/// Convert an arkworks scalar to a blst scalar.
///
/// Uses `into_bigint()` to exit Montgomery form, then copies the 4×u64
/// limbs directly (both are little-endian).
#[inline]
fn fr_to_blst_scalar(f: &Fr) -> blst_scalar {
    let bigint = f.into_bigint();
    let mut out = blst_scalar::default();
    // arkworks BigInt<4> stores 4 × u64 little-endian limbs = 32 bytes LE
    let limbs = bigint.0;
    out.b[0..8].copy_from_slice(&limbs[0].to_le_bytes());
    out.b[8..16].copy_from_slice(&limbs[1].to_le_bytes());
    out.b[16..24].copy_from_slice(&limbs[2].to_le_bytes());
    out.b[24..32].copy_from_slice(&limbs[3].to_le_bytes());
    out
}

// ── G1 point wrappers ─────────────────────────────────────────────────

/// Compressed G1 point (48 bytes, Zcash format).
fn g1_affine_to_bytes(p: &blst_p1_affine) -> [u8; 48] {
    let mut out = [0u8; 48];
    unsafe {
        blst::blst_p1_affine_compress(out.as_mut_ptr(), p);
    }
    out
}

/// Decode a compressed G1 point and check it lies in the prime-order
/// subgroup. `blst_p1_uncompress` only checks the point is on the curve;
/// arkworks' `deserialize_compressed` rejects non-subgroup points, and
/// both backends must accept exactly the same encodings.
fn g1_affine_from_bytes(bytes: &[u8; 48]) -> Result<blst_p1_affine, BLST_ERROR> {
    let mut out = blst_p1_affine::default();
    let err = unsafe { blst::blst_p1_uncompress(&mut out, bytes.as_ptr()) };
    if err != BLST_ERROR::BLST_SUCCESS {
        return Err(err);
    }
    if !unsafe { blst::blst_p1_affine_in_g1(&out) } {
        return Err(BLST_ERROR::BLST_POINT_NOT_IN_GROUP);
    }
    Ok(out)
}

fn g1_to_affine(p: &blst_p1) -> blst_p1_affine {
    let mut out = blst_p1_affine::default();
    unsafe { blst_p1_to_affine(&mut out, p) };
    out
}

fn g1_from_affine(p: &blst_p1_affine) -> blst_p1 {
    let mut out = blst_p1::default();
    unsafe { blst_p1_from_affine(&mut out, p) };
    out
}

/// Scalar multiplication: point * scalar.
fn g1_mul(p: &blst_p1, s: &blst_scalar) -> blst_p1 {
    let mut out = blst_p1::default();
    unsafe { blst_p1_mult(&mut out, p, s.b.as_ptr(), 255) };
    out
}

/// Add two G1 points.
fn g1_add(a: &blst_p1, b: &blst_p1) -> blst_p1 {
    let mut out = blst_p1::default();
    unsafe { blst::blst_p1_add_or_double(&mut out, a, b) };
    out
}

/// Negate a G1 point.
fn g1_neg(p: &blst_p1) -> blst_p1 {
    let mut out = *p;
    unsafe { blst_p1_cneg(&mut out, true) };
    out
}

/// G1 identity (point at infinity).
fn g1_zero() -> blst_p1 {
    // The default blst_p1 is NOT the identity. Use the generator and subtract.
    // Actually, blst_p1_affine::default is all zeros, which when converted
    // represents the point at infinity. Let's just set it explicitly.
    // blst_p1 with z = 0 is the point at infinity; spell out all three
    // coordinates in one initializer so the value is never briefly something
    // else.
    blst_p1 {
        x: blst::blst_fp::default(),
        y: blst::blst_fp::default(),
        z: blst::blst_fp::default(),
    }
}

fn g1_is_zero(p: &blst_p1) -> bool {
    unsafe { blst::blst_p1_is_inf(p) }
}

// Thread-local scratch buffer for Pippenger MSM.
// Sized for up to 256 points (the maximum per node commitment).
std::thread_local! {
    static MSM_SCRATCH: std::cell::RefCell<Vec<u64>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Multi-scalar multiplication using blst's Pippenger implementation.
fn g1_msm(bases: &[blst_p1_affine], scalars: &[blst_scalar]) -> blst_p1 {
    assert_eq!(bases.len(), scalars.len());
    if bases.is_empty() {
        return g1_zero();
    }

    let n = bases.len();
    let base_ptrs: Vec<*const blst_p1_affine> = bases.iter().map(|b| b as *const _).collect();
    let scalar_ptrs: Vec<*const u8> = scalars.iter().map(|s| s.b.as_ptr()).collect();

    let mut out = blst_p1::default();
    MSM_SCRATCH.with(|scratch_cell| {
        let mut scratch = scratch_cell.borrow_mut();
        let needed = unsafe { blst::blst_p1s_mult_pippenger_scratch_sizeof(n) } / 8 + 1;
        if scratch.len() < needed {
            scratch.resize(needed, 0);
        }
        unsafe {
            blst_p1s_mult_pippenger(
                &mut out,
                base_ptrs.as_ptr(),
                n,
                scalar_ptrs.as_ptr(),
                256,
                scratch.as_mut_ptr() as *mut _,
            );
        }
    });
    out
}

// ── G2 point helpers ──────────────────────────────────────────────────

/// Decode a compressed G2 point with the subgroup check (see
/// [`g1_affine_from_bytes`]).
fn g2_affine_from_bytes(bytes: &[u8; 96]) -> Result<blst_p2_affine, BLST_ERROR> {
    let mut out = blst_p2_affine::default();
    let err = unsafe { blst::blst_p2_uncompress(&mut out, bytes.as_ptr()) };
    if err != BLST_ERROR::BLST_SUCCESS {
        return Err(err);
    }
    if !unsafe { blst::blst_p2_affine_in_g2(&out) } {
        return Err(BLST_ERROR::BLST_POINT_NOT_IN_GROUP);
    }
    Ok(out)
}

// ── Pairing ───────────────────────────────────────────────────────────

/// Check: e(a1, b1) * e(a2, b2) == 1 (identity in GT).
fn multi_pairing_check(
    a1: &blst_p1_affine,
    b1: &blst_p2_affine,
    a2: &blst_p1_affine,
    b2: &blst_p2_affine,
) -> bool {
    unsafe {
        let mut ml1 = blst_fp12::default();
        blst_miller_loop(&mut ml1, b1, a1);
        let mut ml2 = blst_fp12::default();
        blst_miller_loop(&mut ml2, b2, a2);
        let mut product = blst_fp12::default();
        blst_fp12_mul(&mut product, &ml1, &ml2);
        let mut result = blst_fp12::default();
        blst_final_exp(&mut result, &product);
        // Check if result == 1 (GT identity)
        blst::blst_fp12_is_one(&result)
    }
}

// ── SRS ───────────────────────────────────────────────────────────────

/// BLST SRS: pre-deserialized G1/G2 points in blst format.
pub struct BlstSrs {
    pub g1_powers: Vec<blst_p1_affine>,
    pub g1_monomial: Vec<blst_p1_affine>,
    pub tau_g2: blst_p2_affine,
    pub g2_gen: blst_p2_affine,
}

/// Lagrange weights (reuse arkworks Fr — field arithmetic stays in arkworks).
pub static BLST_WEIGHTS: LazyLock<Vec<Fr>> =
    LazyLock::new(|| crate::kzg::deserialize_weights::<Fr>(crate::kzg::BLS12_381_WEIGHTS_BYTES));

/// The SRS in blst format, converted from the process-wide installed
/// arkworks SRS (RFC-0010): whatever `install_bls12_381_srs` installed, or
/// the embedded development SRS if nothing was.
pub static BLST_SRS: LazyLock<BlstSrs> = LazyLock::new(|| srs_to_blst(crate::kzg::bls12_381_srs()));

/// Per-query opening cache (see [`crate::kzg::OpeningCache`]).
static BLST_OPENINGS: LazyLock<crate::kzg::OpeningCache<blst_p1>> =
    LazyLock::new(crate::kzg::OpeningCache::new);

/// Convert an arkworks SRS into blst types via the Zcash-standard
/// compressed representation (shared by both libraries).
fn srs_to_blst(ark_srs: &crate::kzg::KzgSrs<ark_bls12_381::Bls12_381>) -> BlstSrs {
    use ark_serialize::CanonicalSerialize;

    let convert_g1 = |p: &ark_bls12_381::G1Affine| -> blst_p1_affine {
        let mut bytes = [0u8; 48];
        p.serialize_compressed(&mut bytes[..])
            .expect("G1 serialize");
        g1_affine_from_bytes(&bytes).expect("blst G1 deserialize")
    };

    let convert_g2 = |p: &ark_bls12_381::G2Affine| -> blst_p2_affine {
        let mut bytes = [0u8; 96];
        p.serialize_compressed(&mut bytes[..])
            .expect("G2 serialize");
        g2_affine_from_bytes(&bytes).expect("blst G2 deserialize")
    };

    BlstSrs {
        g1_powers: ark_srs.g1_powers.iter().map(convert_g1).collect(),
        g1_monomial: ark_srs.g1_monomial.iter().map(convert_g1).collect(),
        tau_g2: convert_g2(&ark_srs.tau_g2),
        g2_gen: convert_g2(&ark_srs.g2_gen),
    }
}

// ── Sparse MSM with blst ──────────────────────────────────────────────

const SPARSE_THRESHOLD: usize = 8;

fn blst_sparse_msm(all_bases: &[blst_p1_affine], scalars: &CsVec<Fr>) -> blst_p1 {
    let nnz = scalars.nnz();
    if nnz == 0 {
        return g1_zero();
    }

    if nnz <= SPARSE_THRESHOLD {
        let mut acc = g1_zero();
        for (i, s) in scalars.iter() {
            let p = g1_from_affine(&all_bases[i]);
            let sc = fr_to_blst_scalar(s);
            let prod = g1_mul(&p, &sc);
            acc = g1_add(&acc, &prod);
        }
        return acc;
    }

    let mut bases = Vec::with_capacity(nnz);
    let mut blst_scalars = Vec::with_capacity(nnz);
    for (i, s) in scalars.iter() {
        bases.push(all_bases[i]);
        blst_scalars.push(fr_to_blst_scalar(s));
    }
    g1_msm(&bases, &blst_scalars)
}

// ── Fiat-Shamir transcript (reuses arkworks Fr for challenge derivation) ──

struct BlstTranscript {
    hasher: Sha256,
}

impl BlstTranscript {
    fn new(label: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(label);
        Self { hasher }
    }

    fn append_g1(&mut self, p: &blst_p1_affine) {
        self.hasher.update(g1_affine_to_bytes(p));
    }

    fn append_scalar(&mut self, s: &Fr) {
        let mut buf = Vec::with_capacity(32);
        ark_serialize::CanonicalSerialize::serialize_compressed(s, &mut buf)
            .expect("scalar serialization");
        self.hasher.update(&buf);
    }

    fn challenge_scalar(&mut self) -> Fr {
        let hash = self.hasher.clone().finalize();
        self.hasher.update(b"challenge");
        self.hasher.update(hash);
        Fr::from_le_bytes_mod_order(&hash)
    }
}

// ── Quotient polynomial (reuses arkworks field arithmetic) ────────────

fn quotient_evals_sparse(
    evals: &CsVec<Fr>,
    dim: usize,
    z_index: usize,
    y: Fr,
    weights: &[Fr],
) -> Vec<Fr> {
    debug_assert!(z_index < dim);
    let mut q_evals = vec![Fr::zero(); dim];
    let mut derivative_sum = Fr::zero();
    let z = Fr::from(z_index as u64);
    let wz = weights[z_index];
    let wz_inv = wz.inverse().expect("Lagrange weight at z cannot be zero");

    for j in 0..dim {
        if j == z_index {
            continue;
        }
        let fj = evals.get(j).copied().unwrap_or_else(Fr::zero);
        let diff = fj - y;
        let j_fr = Fr::from(j as u64);
        let denom_inv = (j_fr - z).inverse().expect("j != z so j - z != 0");
        q_evals[j] = diff * denom_inv;
        derivative_sum -= diff * weights[j] * denom_inv * wz_inv;
    }
    q_evals[z_index] = derivative_sum;
    q_evals
}

fn dense_to_csvec(dense: &[Fr]) -> CsVec<Fr> {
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

// ── Commitment and proof types ────────────────────────────────────────

/// A KZG commitment backed by a blst G1 point.
#[derive(Clone, Debug)]
pub struct BlstCommitment(blst_p1);

impl BlstCommitment {
    pub fn inner(&self) -> &blst_p1 {
        &self.0
    }
}

impl PartialEq for BlstCommitment {
    fn eq(&self, other: &Self) -> bool {
        g1_affine_to_bytes(&g1_to_affine(&self.0)) == g1_affine_to_bytes(&g1_to_affine(&other.0))
    }
}
impl Eq for BlstCommitment {}

impl Serializable for BlstCommitment {
    fn serialize_to<W: io::Write>(&self, mut w: W) -> io::Result<()> {
        w.write_all(&g1_affine_to_bytes(&g1_to_affine(&self.0)))
    }
    fn deserialize_from<R: io::Read>(mut r: R) -> io::Result<Self> {
        let mut buf = [0u8; 48];
        r.read_exact(&mut buf)?;
        let affine = g1_affine_from_bytes(&buf)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid G1 point"))?;
        Ok(Self(g1_from_affine(&affine)))
    }
}

impl IntoScalarField<Fr> for BlstCommitment {
    fn as_scalar_field(&self) -> Fr {
        let bytes = g1_affine_to_bytes(&g1_to_affine(&self.0));
        Fr::from_le_bytes_mod_order(&Sha256::digest(bytes))
    }
}

/// Aggregated KZG multi-proof backed by blst G1 points.
#[derive(Clone, Debug)]
pub struct BlstMultiProof {
    pub w: blst_p1_affine,
    pub w_prime: blst_p1_affine,
}

impl Serializable for BlstMultiProof {
    fn serialize_to<W: io::Write>(&self, mut w: W) -> io::Result<()> {
        w.write_all(&g1_affine_to_bytes(&self.w))?;
        w.write_all(&g1_affine_to_bytes(&self.w_prime))
    }
    fn deserialize_from<R: io::Read>(mut r: R) -> io::Result<Self> {
        let mut buf1 = [0u8; 48];
        let mut buf2 = [0u8; 48];
        r.read_exact(&mut buf1)?;
        r.read_exact(&mut buf2)?;
        let w = g1_affine_from_bytes(&buf1)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid W point"))?;
        let w_prime = g1_affine_from_bytes(&buf2)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid W' point"))?;
        Ok(Self { w, w_prime })
    }
}

// ── Multi-proof creation ──────────────────────────────────────────────

fn create_multi_proof(queries: &[ProofQuery<'_, Fr, BlstVectorCommitment>]) -> BlstMultiProof {
    let srs = &*BLST_SRS;
    let weights = &*BLST_WEIGHTS;
    let mut transcript = BlstTranscript::new(b"vt-kzg-multi");

    let affines: Vec<blst_p1_affine> = queries
        .iter()
        .map(|q| g1_to_affine(q.commitment.inner()))
        .collect();
    for (q, affine) in queries.iter().zip(&affines) {
        transcript.append_g1(affine);
        transcript.append_scalar(&Fr::from(q.index as u64));
        transcript.append_scalar(&crate::tree::sparse::csvec_get(q.values, q.index));
    }

    let gamma: Fr = transcript.challenge_scalar();

    let mut w_agg = g1_zero();
    let mut w_prime_agg = g1_zero();
    let mut gamma_power = Fr::one();

    for (q, affine) in queries.iter().zip(&affines) {
        let pi = BLST_OPENINGS.get_or_compute(g1_affine_to_bytes(affine).to_vec(), q.index, || {
            let y = crate::tree::sparse::csvec_get(q.values, q.index);
            let q_evals = quotient_evals_sparse(q.values, NODE_WIDTH, q.index, y, weights);
            let q_csv = dense_to_csvec(&q_evals);
            blst_sparse_msm(&srs.g1_powers, &q_csv)
        });

        let gp_scalar = fr_to_blst_scalar(&gamma_power);
        let z = Fr::from(q.index as u64);
        let z_gp = z * gamma_power;
        let z_gp_scalar = fr_to_blst_scalar(&z_gp);

        w_agg = g1_add(&w_agg, &g1_mul(&pi, &gp_scalar));
        w_prime_agg = g1_add(&w_prime_agg, &g1_mul(&pi, &z_gp_scalar));
        gamma_power *= gamma;
    }

    BlstMultiProof {
        w: g1_to_affine(&w_agg),
        w_prime: g1_to_affine(&w_prime_agg),
    }
}

// ── Multi-proof verification ──────────────────────────────────────────

fn verify_multi_proof(
    queries: &[VerifyQuery<'_, Fr, BlstVectorCommitment>],
    proof: &BlstMultiProof,
) -> bool {
    let srs = &*BLST_SRS;
    let mut transcript = BlstTranscript::new(b"vt-kzg-multi");

    for q in queries {
        transcript.append_g1(&g1_to_affine(q.commitment.inner()));
        transcript.append_scalar(&Fr::from(q.index as u64));
        transcript.append_scalar(&q.value);
    }

    let gamma: Fr = transcript.challenge_scalar();

    let w_proj = g1_from_affine(&proof.w);
    let wp_proj = g1_from_affine(&proof.w_prime);

    // MSM: rhs_msm = Σ γⁱ·Cᵢ + (Σ -γⁱ·yᵢ)·G₁
    let n = queries.len();
    let mut bases = Vec::with_capacity(n + 1);
    let mut scalars = Vec::with_capacity(n + 1);
    let mut g1_scalar = Fr::zero();
    let mut gamma_power = Fr::one();

    for q in queries {
        bases.push(g1_to_affine(q.commitment.inner()));
        scalars.push(fr_to_blst_scalar(&gamma_power));
        g1_scalar -= q.value * gamma_power;
        gamma_power *= gamma;
    }

    bases.push(srs.g1_monomial[0]);
    scalars.push(fr_to_blst_scalar(&g1_scalar));

    let msm_result = g1_msm(&bases, &scalars);
    let rhs = g1_add(&wp_proj, &msm_result);

    // Pairing check: e(-W, τ·G₂) · e(RHS, G₂) = 1
    let neg_w = g1_neg(&w_proj);
    let neg_w_affine = g1_to_affine(&neg_w);
    let rhs_affine = g1_to_affine(&rhs);

    multi_pairing_check(&neg_w_affine, &srs.tau_g2, &rhs_affine, &srs.g2_gen)
}

// ── VectorCommitment implementation ───────────────────────────────────

/// BLST-accelerated KZG vector commitment scheme for BLS12-381.
///
/// Drop-in replacement for `KzgVectorCommitment<Bls12_381>`.
/// Uses blst's assembly-optimised MSM and pairing while keeping
/// arkworks `Fr` for field arithmetic.
#[derive(Clone)]
pub struct BlstVectorCommitment;

impl VectorCommitment<Fr> for BlstVectorCommitment {
    type Commitment = BlstCommitment;

    /// The same point as the arkworks backend's, taken from its bytes so the
    /// two backends can never disagree on a root.
    fn extension_offset() -> Self::Commitment {
        static OFFSET: LazyLock<blst_p1> = LazyLock::new(|| {
            use ark_serialize::CanonicalSerialize;
            let mut bytes = [0u8; 48];
            crate::kzg::BLS12_381_EXTENSION_OFFSET
                .serialize_compressed(&mut bytes[..])
                .expect("48-byte compressed G1");
            let affine = g1_affine_from_bytes(&bytes).expect("offset is a valid G1 point");
            g1_from_affine(&affine)
        });
        BlstCommitment(*OFFSET)
    }

    fn add(a: &Self::Commitment, b: &Self::Commitment) -> Self::Commitment {
        BlstCommitment(g1_add(&a.0, &b.0))
    }

    fn sub(a: &Self::Commitment, b: &Self::Commitment) -> Self::Commitment {
        BlstCommitment(g1_add(&a.0, &g1_neg(&b.0)))
    }
    type MultiProof = BlstMultiProof;

    fn commitment(values: &CsVec<Fr>) -> BlstCommitment {
        let srs = &*BLST_SRS;
        BlstCommitment(blst_sparse_msm(&srs.g1_powers, values))
    }

    fn update_commitment(
        commitment: &BlstCommitment,
        index: usize,
        old_value: Fr,
        new_value: Fr,
    ) -> BlstCommitment {
        let delta = new_value - old_value;
        if delta.is_zero() {
            return commitment.clone();
        }
        let srs = &*BLST_SRS;
        let base = g1_from_affine(&srs.g1_powers[index]);
        let delta_scalar = fr_to_blst_scalar(&delta);
        let updated = g1_add(&commitment.0, &g1_mul(&base, &delta_scalar));
        BlstCommitment(updated)
    }

    fn proof(queries: &[ProofQuery<'_, Fr, Self>]) -> BlstMultiProof {
        create_multi_proof(queries)
    }

    fn verify(queries: &[VerifyQuery<'_, Fr, Self>], proof: &BlstMultiProof) -> bool {
        verify_multi_proof(queries, proof)
    }
}

// ── Tests ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::VerkleTree;
    use sha2::{Digest, Sha256};

    fn hash_key(s: &str) -> [u8; 32] {
        Sha256::digest(s.as_bytes()).into()
    }

    fn make_value(n: u8) -> Fr {
        let mut bytes = [0u8; 32];
        bytes[0] = n;
        Fr::from_le_bytes_mod_order(&bytes)
    }

    #[test]
    fn commitment_roundtrip() {
        let mut entries = CsVec::empty(256);
        entries.append(0, Fr::from(42u64));
        entries.append(10, Fr::from(99u64));
        let c = BlstVectorCommitment::commitment(&entries);

        let mut buf = Vec::new();
        c.serialize_to(&mut buf).unwrap();
        let c2 = BlstCommitment::deserialize_from(&buf[..]).unwrap();
        assert_eq!(c, c2);
    }

    #[test]
    fn update_commitment_matches_full() {
        let mut entries = CsVec::empty(256);
        entries.append(5, Fr::from(10u64));
        let c1 = BlstVectorCommitment::commitment(&entries);

        // Update index 5 from 10 to 20
        let c2 = BlstVectorCommitment::update_commitment(&c1, 5, Fr::from(10u64), Fr::from(20u64));

        // Full commitment with updated value
        let mut entries2 = CsVec::empty(256);
        entries2.append(5, Fr::from(20u64));
        let c3 = BlstVectorCommitment::commitment(&entries2);

        assert_eq!(c2, c3);
    }

    #[test]
    fn proof_and_verify() {
        let mut entries = CsVec::empty(256);
        entries.append(3, Fr::from(42u64));
        entries.append(7, Fr::from(99u64));
        let c = BlstVectorCommitment::commitment(&entries);

        let query = ProofQuery {
            commitment: &c,
            values: &entries,
            index: 3,
        };
        let proof = BlstVectorCommitment::proof(&[query]);

        let vq = VerifyQuery {
            commitment: &c,
            index: 3,
            value: Fr::from(42u64),
        };
        assert!(BlstVectorCommitment::verify(&[vq], &proof));
    }

    #[test]
    fn verify_rejects_wrong_value() {
        let mut entries = CsVec::empty(256);
        entries.append(3, Fr::from(42u64));
        let c = BlstVectorCommitment::commitment(&entries);

        let query = ProofQuery {
            commitment: &c,
            values: &entries,
            index: 3,
        };
        let proof = BlstVectorCommitment::proof(&[query]);

        let vq = VerifyQuery {
            commitment: &c,
            index: 3,
            value: Fr::from(99u64), // wrong
        };
        assert!(!BlstVectorCommitment::verify(&[vq], &proof));
    }

    #[test]
    fn blst_tree_insert_and_prove() {
        type BlstTree = VerkleTree<Fr, BlstVectorCommitment>;

        let mut tree = BlstTree::new();
        let k = hash_key("tx-1");
        tree.append_field(k, make_value(1));

        let proof = tree.prove_membership(k);
        assert!(proof.is_some());
    }

    #[test]
    fn blst_tree_same_inserts_same_root() {
        type BlstTree = VerkleTree<Fr, BlstVectorCommitment>;

        let (k1, k2) = (hash_key("tx-1"), hash_key("tx-2"));
        let (v1, v2) = (make_value(1), make_value(2));

        let mut t1 = BlstTree::new();
        t1.append_field(k1, v1);
        t1.append_field(k2, v2);

        let mut t2 = BlstTree::new();
        t2.append_field(k1, v1);
        t2.append_field(k2, v2);

        // Roots should match (both use blst)
        let r1 = t1.root.commitment.as_scalar_field();
        let r2 = t2.root.commitment.as_scalar_field();
        assert_eq!(r1, r2);
    }
}
