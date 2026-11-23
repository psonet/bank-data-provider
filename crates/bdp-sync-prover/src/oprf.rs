//! The client half of the fingerprint OPRF (RFC-0020).
//!
//! A record's fingerprint is the fingerprint service's epoch key applied to
//! the record, hashed:
//!
//! ```text
//! P = H1(canonical(tx))                  RFC 9380 hash-to-G1 under DST_H2C
//! B = [ρ]P                               ρ a fresh non-zero scalar per record
//! σ = [k_e]B                             the service's evaluation of B
//! U = [ρ⁻¹]σ                             = [k_e]P
//! F = Poseidon2(DOMAIN_F, U_hi, U_lo)    over the two halves of U compressed
//! ```
//!
//! The enclave computes every line but the third, so the service is sent one
//! blinded point per record and none of the record's fields. `B` is uniform
//! in the group whatever `P` is, which is what hides the record from the
//! service; `ρ` is therefore drawn from the operating system's generator for
//! every blinding and never reused.
//!
//! `U` never leaves [`Blinding::finalize`]: with `U` and the committee's
//! public key anyone could test a candidate transaction offline, so only the
//! hashed `F` is returned. `ρ` is wiped when its [`Blinding`] is dropped.
//!
//! # A cross-repo contract
//!
//! This is `fp-core`'s `PsoFpV1` suite (`h1`, `blind`, `unblind`,
//! `finalize`) of the fingerprint service, reproduced on arkworks: the same
//! hash-to-curve tag, the same 48-byte compressed point encoding, the same
//! finalization tag and the same BN254 Poseidon2 ([`crate::fold`]). A
//! fingerprint that differs by a bit deduplicates against nothing and raises
//! no error, so the module is pinned to the service's frozen vectors.

use ark_bls12_381::{Fr, G1Affine};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{Field, UniformRand, Zero};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use rand_core::OsRng;
use zeroize::Zeroize;

use crate::fold::tagged_hash_bytes;
use crate::seal::hash_to_g1;

/// The RFC 9380 hash-to-curve tag of `H1`: the service's `DST_H2C`.
const DST_H2C: &[u8] = b"PSO-FP-v1-H2C_BLS12381G1_XMD:SHA-256_SSWU_RO_";

/// Preimage of the finalization domain tag: the service's `DST_F`.
const DST_F: &[u8] = b"PSO-FP-v1-F";

/// Length of a blinded or evaluated point: BLS12-381 G1, compressed.
pub const POINT_LEN: usize = 48;

/// Why an evaluation cannot be unblinded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OprfError {
    /// Not the length of a compressed G1 point.
    #[error("an evaluation of {len} bytes, not a compressed G1 point of {POINT_LEN}")]
    Length {
        /// The length received.
        len: usize,
    },
    /// Not an encoding of a point of the prime-order subgroup: malformed,
    /// off the curve, or on the curve outside the subgroup.
    #[error("an evaluation that is not a point of the prime-order subgroup")]
    NotInSubgroup,
    /// The identity, which is the evaluation of no blinded point.
    #[error("an evaluation that is the identity")]
    Identity,
}

/// `H1`: a canonical preimage hashed to the group.
fn h1(preimage: &[u8]) -> G1Affine {
    hash_to_g1(preimage, DST_H2C).expect("RFC 9380 hash-to-G1 is total under a well-formed tag")
}

/// The 48-byte compressed encoding of a point, as the service encodes it.
fn compress(point: &G1Affine) -> [u8; POINT_LEN] {
    let mut out = [0u8; POINT_LEN];
    point
        .serialize_compressed(&mut out[..])
        .expect("a G1 point compresses to 48 bytes");
    out
}

/// Decode a point the service returned.
///
/// `deserialize_compressed` refuses bytes that are not on the curve and
/// points outside the prime-order subgroup; the identity is a valid
/// encoding to it, so it is refused here.
fn decode(bytes: &[u8]) -> Result<G1Affine, OprfError> {
    if bytes.len() != POINT_LEN {
        return Err(OprfError::Length { len: bytes.len() });
    }
    let point = G1Affine::deserialize_compressed(bytes).map_err(|_| OprfError::NotInSubgroup)?;
    if point.is_zero() {
        return Err(OprfError::Identity);
    }
    Ok(point)
}

/// `F = Poseidon2(DOMAIN_F, U_hi, U_lo)`: the compressed point split in two
/// halves, so each absorbed limb is below the field modulus.
fn finalize(unblinded: &G1Affine) -> [u8; 32] {
    let bytes = compress(unblinded);
    let (hi, lo) = bytes.split_at(POINT_LEN / 2);
    tagged_hash_bytes(DST_F, &[hi, lo])
}

/// One record's blinded point and the scalar that unblinds its evaluation.
///
/// Consumed by [`finalize`](Self::finalize), so a scalar unblinds one
/// evaluation and is gone; dropped unused, it is wiped all the same.
pub struct Blinding {
    point: [u8; POINT_LEN],
    rho: Fr,
}

impl std::fmt::Debug for Blinding {
    // The scalar is the record's privacy; it is never printed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Blinding").finish_non_exhaustive()
    }
}

impl Drop for Blinding {
    fn drop(&mut self) {
        self.rho.zeroize();
    }
}

/// Blind one canonical preimage: `B = [ρ]·H1(preimage)` under a fresh
/// non-zero `ρ`.
pub fn blind(preimage: &[u8]) -> Blinding {
    let rho = loop {
        let rho = Fr::rand(&mut OsRng);
        if !rho.is_zero() {
            break rho;
        }
    };
    Blinding {
        point: compress(&(h1(preimage) * rho).into_affine()),
        rho,
    }
}

impl Blinding {
    /// The blinded point `B`, compressed: what the service is sent.
    pub fn point(&self) -> &[u8; POINT_LEN] {
        &self.point
    }

    /// Unblind the service's evaluation of [`point`](Self::point) and
    /// finalize it into the record's fingerprint, 32 bytes big-endian.
    ///
    /// # Errors
    ///
    /// When `evaluated` is not a non-identity point of the prime-order
    /// subgroup in its 48-byte compressed encoding.
    pub fn finalize(self, evaluated: &[u8]) -> Result<[u8; 32], OprfError> {
        let sigma = decode(evaluated)?;
        let inverse = self
            .rho
            .inverse()
            .expect("a blinding scalar is non-zero by construction");
        Ok(finalize(&(sigma * inverse).into_affine()))
    }
}

/// A stand-in for the service's half, for tests: one fixed key evaluates
/// every epoch.
#[cfg(any(test, feature = "test-util"))]
pub mod stand_in {
    use ark_bls12_381::Fr;
    use ark_ec::CurveGroup;
    use ark_ff::PrimeField;

    use super::{compress, decode, finalize, h1, OprfError, POINT_LEN};

    /// `P = H1(preimage)`, compressed: the point a blinded point hides, and
    /// so the one value a blinded point must not be.
    pub fn unblinded_point(preimage: &[u8]) -> [u8; POINT_LEN] {
        compress(&h1(preimage))
    }

    /// A fixed OPRF key `k`.
    pub struct StandInKey {
        k: Fr,
    }

    impl StandInKey {
        /// The key derived from `seed`.
        pub fn new(seed: u64) -> Self {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&seed.to_le_bytes());
            Self {
                k: Fr::from_le_bytes_mod_order(&bytes),
            }
        }

        /// `σ = [k]B`, refusing what the service refuses: a point that is
        /// malformed, outside the subgroup or the identity.
        pub fn evaluate(&self, blinded: &[u8]) -> Result<[u8; POINT_LEN], OprfError> {
            Ok(compress(&(decode(blinded)? * self.k).into_affine()))
        }

        /// The fingerprint of `preimage` under this key, computed without
        /// blinding: what a client's blind, evaluate and finalize must
        /// arrive at.
        pub fn fingerprint(&self, preimage: &[u8]) -> [u8; 32] {
            finalize(&(h1(preimage) * self.k).into_affine())
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // test code: a panic is the report

    use ark_bls12_381::Fq;

    use super::stand_in::StandInKey;
    use super::*;

    /// The fingerprint service's frozen vectors (`fp-core`,
    /// `tests/vectors.rs`): `(canonical preimage, P = H1(preimage), [k]P,
    /// F)`, points compressed, everything hex.
    const VECTORS: &[(&str, &str, &str, &str)] = &[
        (
            "50534f2d46502d763101000b6462633a47423a4e57424b033a000000000000000c04b7ec32d7a20000010000000068d28bc0",
            "919bd3ecc99128b2a37f9bb2d867d7216ee227262d5403d6d86ebdbb4cf94512d63ce0939af0131756c8102c7662b496",
            "95f41663c1915b5de1fa8107466acc15d481e504368af3cfd72e266b409e0e80266b9980d13ed98fb45e96cbafd0620a",
            "263c6ae70b52127b94e5edc4316809e38d7a52ffe6e7f9e68d063a818fd3fb4a",
        ),
        (
            "50534f2d46502d7631010018636c6162653a30303230313030373737373737373737373101e400000000000000010de0b6b3a763ffff010000000069551040",
            "9551ae0f37bf9008bdd47b3b1ff673dd94b866a417e68c07638072766e8aedc48514216ffe5fc47fe10f618dec5315cd",
            "a701c016813e59acf16353f6b3d78b8148234ce912a6502e8023f601593aabf3572f9e149f39296acbac4618d937a6c9",
            "1224960aee118628bd2989b9e2487a238609a693872fb77ec70a5e853102b1d3",
        ),
    ];

    /// **The cross-repo pin of the whole client half.** For each of the
    /// service's vectors: the preimage hashes to the frozen `P`, byte for
    /// byte in the service's compression; blinded under a random `ρ` and
    /// evaluated under the vectors' key, it unblinds and finalizes to the
    /// frozen `F`.
    ///
    /// The vectors publish `[k]P` and not `k`, so the evaluation of
    /// `B = [ρ]P` is computed as `[ρ]([k]P)`, which is the same point
    /// `[k]B`.
    #[test]
    fn test_the_client_half_reproduces_the_service_vectors() {
        for (preimage, p, kp, f) in VECTORS {
            let preimage = hex::decode(preimage).unwrap();
            assert_eq!(hex::encode(compress(&h1(&preimage))), *p, "P");

            let blinding = blind(&preimage);
            assert_ne!(
                hex::encode(blinding.point()),
                *p,
                "the point sent is blinded"
            );
            let kp = decode(&hex::decode(kp).unwrap()).unwrap();
            assert_eq!(hex::encode(finalize(&kp)), *f, "F of the frozen [k]P");
            let evaluated = compress(&(kp * blinding.rho).into_affine());
            assert_eq!(hex::encode(blinding.finalize(&evaluated).unwrap()), *f, "F");
        }
    }

    /// The fingerprint does not depend on the blinding: two blindings of one
    /// record send two points and arrive at one `F`, the one the key yields
    /// unblinded.
    #[test]
    fn test_a_fingerprint_is_the_same_under_every_blinding() {
        let key = StandInKey::new(7);
        let one = blind(b"record");
        let two = blind(b"record");
        assert_ne!(one.point(), two.point());
        let (evaluated_one, evaluated_two) = (
            key.evaluate(one.point()).unwrap(),
            key.evaluate(two.point()).unwrap(),
        );
        let f_one = one.finalize(&evaluated_one).unwrap();
        let f_two = two.finalize(&evaluated_two).unwrap();
        assert_eq!(f_one, f_two);
        assert_eq!(f_one, key.fingerprint(b"record"));
        assert_ne!(f_one, key.fingerprint(b"another record"));
        assert_ne!(f_one, StandInKey::new(8).fingerprint(b"record"));
    }

    /// A point of the curve outside the prime-order subgroup, compressed.
    fn outside_the_subgroup() -> [u8; POINT_LEN] {
        (1u64..)
            .filter_map(|x| G1Affine::get_point_from_x_unchecked(Fq::from(x), false))
            .find(|point| !point.is_in_correct_subgroup_assuming_on_curve())
            .map(|point| compress(&point))
            .unwrap()
    }

    /// What the service refuses to evaluate, the enclave refuses to unblind:
    /// the identity, bytes off the curve, a point outside the subgroup and a
    /// point of the wrong length.
    #[test]
    fn test_an_evaluation_that_is_not_a_subgroup_point_is_refused() {
        let good = StandInKey::new(7)
            .evaluate(blind(b"record").point())
            .unwrap();
        assert!(blind(b"record").finalize(&good).is_ok());

        // Compressed infinity: the compression and infinity bits, then zeros.
        let mut identity = [0u8; POINT_LEN];
        identity[0] = 0xC0;
        // The compression bit over an x with no point on the curve.
        let mut off_curve = [0u8; POINT_LEN];
        off_curve[0] = 0x80;
        off_curve[POINT_LEN - 1] = 0x01;
        assert!(G1Affine::get_point_from_x_unchecked(Fq::from(1u64), false).is_none());

        for (evaluated, refused) in [
            (identity.to_vec(), OprfError::Identity),
            (off_curve.to_vec(), OprfError::NotInSubgroup),
            (vec![0xFF; POINT_LEN], OprfError::NotInSubgroup),
            (outside_the_subgroup().to_vec(), OprfError::NotInSubgroup),
            (
                good[..POINT_LEN - 1].to_vec(),
                OprfError::Length { len: 47 },
            ),
            (
                [good.as_slice(), &[0]].concat(),
                OprfError::Length { len: 49 },
            ),
            (Vec::new(), OprfError::Length { len: 0 }),
        ] {
            assert_eq!(blind(b"record").finalize(&evaluated), Err(refused));
        }
    }

    /// The stand-in key refuses the same points on the way in.
    #[test]
    fn test_the_stand_in_refuses_a_blinded_point_outside_the_subgroup() {
        let key = StandInKey::new(7);
        assert_eq!(
            key.evaluate(&outside_the_subgroup()),
            Err(OprfError::NotInSubgroup)
        );
        assert_eq!(key.evaluate(&[0u8; 47]), Err(OprfError::Length { len: 47 }));
    }

    #[test]
    fn test_a_blinding_prints_nothing_of_its_scalar() {
        assert_eq!(format!("{:?}", blind(b"record")), "Blinding { .. }");
    }
}
