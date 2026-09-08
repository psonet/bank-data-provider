//! The committee key a seal discloses: a compressed BLS12-381 G2 point of
//! the prime-order subgroup, and not the identity.
//!
//! The enclave decodes it before it verifies the handle, and a verifier
//! decodes it before it trusts `settle_sig` over it: the signature covers
//! the key's *bytes*, and only decoding tells whether those bytes could ever
//! have verified a committee signature. Both sides decode here, so a key
//! the enclave would refuse is one no verifier accepts.

use ark_bls12_381::G2Affine;
use ark_ec::AffineRepr;
use ark_serialize::CanonicalDeserialize;

/// A committee key is a compressed BLS12-381 G2 point.
pub const GROUP_KEY_LEN: usize = 96;

/// Decode a committee key.
///
/// `deserialize_compressed` rejects bytes that are not on the curve and
/// points outside the prime-order subgroup, so the only degenerate point
/// that can reach a pairing is the identity — refused here. Do not reach
/// for `deserialize_compressed_unchecked`: it drops both checks.
///
/// # Errors
///
/// A message naming what is wrong with the key — its length, its encoding,
/// its subgroup, or that it is the identity — suitable for display next to
/// the seal.
pub fn decode_group_key(bytes: &[u8]) -> Result<G2Affine, String> {
    if bytes.len() != GROUP_KEY_LEN {
        return Err(format!(
            "committee key is {} bytes, not the {GROUP_KEY_LEN} of a compressed BLS12-381 G2 point",
            bytes.len()
        ));
    }
    let pk = G2Affine::deserialize_compressed(bytes)
        .map_err(|e| format!("committee key is not a compressed BLS12-381 G2 point: {e}"))?;
    if pk.is_zero() {
        return Err("committee key is the identity element".into());
    }
    Ok(pk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ec::CurveGroup;
    use ark_serialize::CanonicalSerialize;

    fn key(scalar: u64) -> Vec<u8> {
        let mut out = Vec::new();
        (G2Affine::generator() * ark_bls12_381::Fr::from(scalar))
            .into_affine()
            .serialize_compressed(&mut out)
            .expect("a G2 point serializes");
        out
    }

    #[test]
    fn test_a_subgroup_point_decodes() {
        assert!(decode_group_key(&key(7)).is_ok());
    }

    #[test]
    fn test_the_identity_is_refused() {
        // Compressed G2 infinity: the infinity flag set, everything else zero.
        let mut identity = Vec::new();
        G2Affine::zero()
            .serialize_compressed(&mut identity)
            .expect("the identity serializes");
        assert_eq!(identity.len(), GROUP_KEY_LEN);
        let err = decode_group_key(&identity).expect_err("the identity is not a key");
        assert!(err.contains("identity"), "{err}");
    }

    #[test]
    fn test_wrong_length_and_non_points_are_refused() {
        let good = key(7);
        for bad in [
            Vec::new(),
            vec![0u8; 48],
            vec![0xAA; 96],
            good[..95].to_vec(),
        ] {
            let err = decode_group_key(&bad).expect_err("not a usable committee key");
            assert!(err.contains("committee key"), "{err}");
        }
    }
}
