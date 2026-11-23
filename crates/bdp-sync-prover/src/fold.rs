//! The fold a batch seal declares over the fingerprints it won (RFC-0015).
//!
//! A seal proposal states two things about a batch that the fingerprint
//! service can check against its own finalized claims: how many distinct
//! fingerprints the batch won under a context, and the **fold** of those
//! fingerprints. The fold is the one aggregate on the request the service can
//! recompute — it holds every finalized `F` — so a proposal whose fold does
//! not match the service's pool for the cursor is refused rather than sealed.
//!
//! ```text
//! f_fold = Σ Poseidon2( domain, F[0..16], F[16..32], ctx[0..16], ctx[16..32] )
//! domain = Fr( SHA-256("PSO-FP-v1-DEDUP-LEAF")[0..31] )
//! ```
//!
//! over the BN254 scalar field, serialised as 32 bytes big-endian. Each 32-byte
//! value is absorbed as two 16-byte limbs so every limb is below the field
//! modulus whatever the raw bytes are — a context is opaque and need not be a
//! canonical field element. The sum is commutative, so the fold does not depend
//! on the order records were claimed in, which is what lets both sides compute
//! it from a set.
//!
//! `(F, ctx)` pairs are folded, not `F` alone: the cursor is inside every leaf,
//! so the fold states not merely which fingerprints the batch claims but that
//! they were claimed under *this* cursor.
//!
//! # Why this module has its own arkworks
//!
//! This is the fingerprint service's accumulator
//! (`pso-transaction-fingerprinting-research`, `fp-state`'s
//! `dedup::accumulator`, over `fp-core`'s `PsoFpV1` suite), reproduced
//! bit-exactly: a difference of one bit refuses every seal. It is therefore
//! pinned to the same primitives the service uses — `pso-poseidon`'s BN254
//! Poseidon2 — which are built on arkworks 0.6, a major ahead of the BLS12-381
//! stack the rest of this crate verifies handles with. The two coexist as
//! separate crates; every 0.6 import is confined to this module and no type
//! from it appears in a public signature, so the split cannot spread.

use ark_bn254::Fr;
use ark_ff_bn254::{BigInteger, PrimeField};
use pso_poseidon::{Poseidon2, PoseidonHasher};
use sha2::{Digest, Sha256};

/// Preimage of the leaf domain tag, as the service names it.
const DEDUP_LEAF_DST: &[u8] = b"PSO-FP-v1-DEDUP-LEAF";

/// Bytes of one absorbed limb: half of a 32-byte value, so the limb is below
/// the field modulus whatever the bytes are.
const LIMB: usize = 16;

/// `Fr(SHA-256(dst)[0..31])` — the domain tag a hash is made under.
///
/// 31 bytes, not 32: the truncation is what guarantees the tag is below the
/// modulus without a reduction that could differ between implementations.
fn domain_tag(dst: &[u8]) -> Fr {
    Fr::from_be_bytes_mod_order(&Sha256::digest(dst)[0..31])
}

/// A field element from big-endian bytes, reduced modulo the field.
fn field_of(bytes: &[u8]) -> Fr {
    Fr::from_be_bytes_mod_order(bytes)
}

/// A field element as 32 bytes big-endian, left zero-padded — the wire form of
/// `f_fold`.
fn field_to_be32(f: &Fr) -> [u8; 32] {
    let be = f.into_bigint().to_bytes_be();
    let mut out = [0u8; 32];
    let n = be.len().min(32);
    out[32 - n..].copy_from_slice(&be[be.len() - n..]);
    out
}

/// `Poseidon2(domain_tag(dst), limbs…)`, each limb a big-endian value
/// reduced modulo the field.
fn tagged_hash(dst: &[u8], limbs: &[&[u8]]) -> Fr {
    let inputs: Vec<Fr> = std::iter::once(domain_tag(dst))
        .chain(limbs.iter().map(|limb| field_of(limb)))
        .collect();
    Poseidon2::new()
        .hash(&inputs)
        // The sponge is total for a fixed arity, so there is no input a
        // caller could get wrong; the service says the same at the same
        // calls.
        .expect("poseidon2 over a fixed number of field elements is infallible")
}

/// [`tagged_hash`] as 32 bytes big-endian: the service's `H2`, which
/// finalizes an unblinded OPRF point into a fingerprint
/// ([`crate::oprf`]) with this module's Poseidon2 instance.
pub(crate) fn tagged_hash_bytes(dst: &[u8], limbs: &[&[u8]]) -> [u8; 32] {
    field_to_be32(&tagged_hash(dst, limbs))
}

/// The leaf one won record contributes: `Poseidon2(domain, f_hi, f_lo, ctx_hi,
/// ctx_lo)`.
fn leaf(fingerprint: &[u8; 32], ctx: &[u8; 32]) -> Fr {
    tagged_hash(
        DEDUP_LEAF_DST,
        &[
            &fingerprint[..LIMB],
            &fingerprint[LIMB..],
            &ctx[..LIMB],
            &ctx[LIMB..],
        ],
    )
}

/// The fold of a batch's won fingerprints, accumulated one record at a time.
///
/// Order-independent and O(1) per record: adding the same set in any order
/// yields the same [`root_bytes`](Self::root_bytes). Adding a fingerprint
/// twice adds its leaf twice, so the caller folds a *set* — the service counts
/// a re-claim of a record it already holds once, and a fold that double-counts
/// one does not match its pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FoldAccumulator {
    sum: Fr,
}

impl FoldAccumulator {
    /// An empty fold: the field zero, which is what an empty batch declares.
    pub fn new() -> Self {
        Self {
            sum: Fr::from(0u64),
        }
    }

    /// Fold one won record's `(fingerprint, ctx)` leaf in.
    pub fn add(&mut self, fingerprint: &[u8; 32], ctx: &[u8; 32]) {
        self.sum += leaf(fingerprint, ctx);
    }

    /// The fold as the 32 big-endian bytes the seal request carries.
    pub fn root_bytes(&self) -> [u8; 32] {
        field_to_be32(&self.sum)
    }
}

/// The fold of a batch sealed in several pools: the sum of the pools'
/// folds in the field, as 32 bytes big-endian.
///
/// The fold is a sum of leaves, so the batch's is the sum of its pools',
/// and this is what a settlement states over its seals (RFC-0015) and L2
/// checks them against. Each input is a fold this module produced, so a
/// field element; one that is not would be reduced, as L2 reduces the sum.
pub fn sum_folds<'a>(folds: impl IntoIterator<Item = &'a [u8; 32]>) -> [u8; 32] {
    let sum = folds.into_iter().map(|f| field_of(f)).sum::<Fr>();
    field_to_be32(&sum)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CTX: [u8; 32] = [0xC7; 32];

    fn fold(entries: &[([u8; 32], [u8; 32])]) -> [u8; 32] {
        let mut acc = FoldAccumulator::new();
        for (f, ctx) in entries {
            acc.add(f, ctx);
        }
        acc.root_bytes()
    }

    /// **Cross-repo vectors.** The fold is a wire contract with the fingerprint
    /// service: a proposal whose fold differs by a bit is refused, so these
    /// bytes are pinned here rather than left to agree by construction.
    ///
    /// They were produced by the service's own accumulator — a throwaway crate
    /// path-depending on `pso-transaction-fingerprinting-research`'s `fp-state`
    /// and `fp-core`, calling `SumAccumulator::<PsoFpV1>::add` /
    /// `root_bytes` on exactly these `(F, ctx)` sets under that repo's
    /// committed `Cargo.lock` (`pso-poseidon` v0.4.0, arkworks 0.6). Nothing
    /// in this crate was consulted to obtain them.
    #[test]
    fn test_the_fold_matches_the_fingerprint_service_vectors() {
        assert_eq!(
            hex::encode(fold(&[])),
            "0000000000000000000000000000000000000000000000000000000000000000",
            "an empty batch folds to the field zero",
        );
        assert_eq!(
            hex::encode(fold(&[([0x11; 32], CTX)])),
            "0a8b4bafe0e957560923ce81b942e03477423198cba97a1d03a498681c5073fa"
        );
        assert_eq!(
            hex::encode(fold(&[([0x22; 32], CTX)])),
            "0f3e2e8ba47350293ce3970a61a12369bef1102cd99a4c149292afae027e61c6"
        );
        assert_eq!(
            hex::encode(fold(&[([0x11; 32], CTX), ([0x22; 32], CTX)])),
            "19c97a3b855ca77f4607658c1ae4039e363341c5a543c631963748161eced5c0"
        );
        assert_eq!(
            hex::encode(fold(&[([0x11; 32], [0xC8; 32])])),
            "200cd990d6ed80beb929e369fdfe01e4d2c1376651f963b81ce881584cabb792",
            "the context is inside the leaf: the same F under another cursor \
             is another fold",
        );
    }

    #[test]
    fn test_the_fold_is_order_independent_and_binds_every_input() {
        let a = ([0x11; 32], CTX);
        let b = ([0x22; 32], CTX);
        assert_eq!(
            fold(&[a, b]),
            fold(&[b, a]),
            "the sum is commutative, so a batch folds the same however it was claimed",
        );
        // Both halves of both values are absorbed, so a change anywhere moves
        // the fold — a leaf that ignored the low limb would not.
        let mut low_bit_of_f = [0x11; 32];
        low_bit_of_f[31] ^= 1;
        assert_ne!(fold(&[a]), fold(&[(low_bit_of_f, CTX)]));
        let mut low_bit_of_ctx = CTX;
        low_bit_of_ctx[31] ^= 1;
        assert_ne!(fold(&[a]), fold(&[(a.0, low_bit_of_ctx)]));
    }

    /// The batch fold of the cross-repo settlement fixture: two pools whose
    /// folds sum past the modulus, so the sum wraps, as L2's `addmod` does.
    #[test]
    fn test_the_settlement_fixture_batch_fold_wraps_the_modulus() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../bdp-seal-codec/tests/fixtures/settlement_parity.json"
        ))
        .unwrap();
        let be32 = |v: &serde_json::Value| -> [u8; 32] {
            hex::decode(v.as_str().unwrap().trim_start_matches("0x"))
                .unwrap()
                .try_into()
                .unwrap()
        };
        let r = be32(&fixture["bn254_r"]);
        assert_eq!(field_of(&r), Fr::from(0u64), "bn254_r is the field order");
        let batch = &fixture["batch"];
        let folds: Vec<[u8; 32]> = batch["seals"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| be32(&s["f_fold"]))
            .collect();
        let sum = sum_folds(&folds);
        assert_eq!(sum, be32(&batch["f_fold"]));
        assert!(
            folds.iter().all(|f| sum < *f),
            "the integer sum exceeds the modulus, so the field sum wraps below both"
        );
    }

    #[test]
    fn test_folds_sum_like_one_accumulator() {
        let a = ([0x11; 32], CTX);
        let b = ([0x22; 32], CTX);
        assert_eq!(sum_folds(&[fold(&[a]), fold(&[b])]), fold(&[a, b]));
        assert_eq!(sum_folds(&[]), fold(&[]), "no pools fold to zero");
    }

    #[test]
    fn test_the_same_record_folded_twice_is_not_the_same_fold() {
        // Why the tally dedups before folding: the service counts a re-claim
        // of a record it already holds once, so a fold that added it twice
        // would not match the pool it is checked against.
        let one = fold(&[([0x11; 32], CTX)]);
        let twice = fold(&[([0x11; 32], CTX), ([0x11; 32], CTX)]);
        assert_ne!(one, twice);
    }
}
