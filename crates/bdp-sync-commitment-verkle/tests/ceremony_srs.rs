//! The Ethereum KZG ceremony setup drives commit / prove / verify.
//!
//! The SRS is process-global and installed once, so this lives in its own
//! test binary: nothing else in this process may touch the tree first.
//! `srs_digest` is pinned as well — the digest covers the Lagrange basis
//! this crate derives from the ceremony's monomial points, so a change to
//! that derivation would silently rotate the SRS every verifier pins.

use ark_bls12_381::Fr;
use bdp_sync_commitment_verkle::kzg::KzgVectorCommitment;
use bdp_sync_commitment_verkle::srs_source::parse_ethereum_kzg_json;
use bdp_sync_commitment_verkle::tree::{BytesElement, VerkleTree};
use bdp_sync_commitment_verkle::{
    dev_srs_digest, explicit_srs_digest, install_bls12_381_srs, install_embedded_dev_srs, SrsError,
};
use sha2::{Digest, Sha256};

/// The first 256 monomial G₁ points and the first two G₂ points of the
/// ceremony's `trusted_setup_4096.json` — exactly what the tree needs.
const CEREMONY_HEAD: &[u8] = include_bytes!("../data/ethereum_kzg_4096_head.json");

/// `srs_digest` of the ceremony setup as this crate derives it. Verifiers
/// pin this value (`accepted_srs_digests`); see the ops guide §7.
const CEREMONY_SRS_DIGEST: &str =
    "21395a905fe4ee9f089b2330d5198e159e436164452f64be195d93f80468ff47";

type Tree = VerkleTree<Fr, KzgVectorCommitment<ark_bls12_381::Bls12_381>>;

fn key(s: &str) -> [u8; 32] {
    Sha256::digest(s.as_bytes()).into()
}

fn value(n: u8) -> [u8; 32] {
    let mut v = [0u8; 32];
    v[0] = n;
    v
}

#[test]
fn ceremony_setup_commits_proves_and_verifies() {
    let srs = parse_ethereum_kzg_json(CEREMONY_HEAD).expect("ceremony head parses");
    assert!(srs.is_consistent());
    let digest = install_bls12_381_srs(srs).expect("installs first");
    assert_ne!(digest, dev_srs_digest());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, CEREMONY_SRS_DIGEST);
    assert_eq!(explicit_srs_digest(), Some(digest));
    // Once installed, the dev SRS cannot displace it.
    assert!(matches!(
        install_embedded_dev_srs(),
        Err(SrsError::AlreadyInstalled(_))
    ));

    let mut tree = Tree::new();
    let a = BytesElement::<Fr>::new(key("tx-a"), value(1));
    let b = BytesElement::<Fr>::new(key("tx-b"), value(2));
    let (_, proof_a) = tree.insert_with_proof(&a);
    let (root, proof_b) = tree.insert_with_proof(&b);

    // Membership, absence and the extension offset all check out under the
    // real setup.
    let fresh_a = tree.prove_key(&a.key);
    assert!(Tree::verify_proof(&a, &fresh_a, &root));
    assert!(Tree::verify_proof(&b, &proof_b, &root));
    assert!(
        !Tree::verify_proof(&a, &proof_a, &root),
        "a proof against the earlier root does not open the final one"
    );
    let wrong = BytesElement::<Fr>::new(a.key, value(9));
    assert!(!Tree::verify_proof(&wrong, &fresh_a, &root));
    let absent = key("tx-c");
    let absence = tree.prove_key(&absent);
    assert!(Tree::verify_key(&absent, None, &absence, &root));
    assert!(!Tree::verify_key(
        &absent,
        Some(Fr::from(1u64)),
        &absence,
        &root
    ));
}
