#![allow(clippy::print_stdout)] // CLI tool — stdout output is the intended interface

//! Generator binary for KZG SRS and Lagrange weight data files.
//!
//! Produces binary files in `crates/bdp-sync-commitment-verkle/data/` that are embedded into
//! the library via `include_bytes!()`. Run this binary whenever the SRS
//! generation logic or `NODE_WIDTH` changes:
//!
//! ```bash
//! cargo run --bin generate-srs --release --features bn254,bls12_381
//! ```
//!
//! The current dev SRS is derived from `SHA-256("verkle-kzg-dev-srs")` and
//! is **insecure for production**. For production use, replace the call to
//! `generate_dev_srs()` with loading from a trusted MPC ceremony output.

use std::fs;
use std::path::PathBuf;

use ark_bls12_381::Bls12_381;
use ark_bn254::Bn254;

use bdp_sync_commitment_verkle::kzg::{
    compute_lagrange_weights, generate_dev_srs, serialize_srs, serialize_weights,
};

fn main() {
    let data_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("data");
    fs::create_dir_all(&data_dir).expect("Failed to create data directory");

    // ── BLS12-381 ────────────────────────────────────────────────────────

    println!("Generating BLS12-381 SRS...");
    let bls_srs = generate_dev_srs::<Bls12_381>();
    let bls_srs_bytes = serialize_srs(&bls_srs);
    let bls_srs_path = data_dir.join("bls12_381_srs.bin");
    fs::write(&bls_srs_path, &bls_srs_bytes).expect("Failed to write BLS12-381 SRS");
    println!(
        "  {} ({} bytes)",
        bls_srs_path.display(),
        bls_srs_bytes.len()
    );

    println!("Generating BLS12-381 Lagrange weights...");
    let bls_weights = compute_lagrange_weights::<ark_bls12_381::Fr>();
    let bls_weights_bytes = serialize_weights(&bls_weights);
    let bls_weights_path = data_dir.join("bls12_381_weights.bin");
    fs::write(&bls_weights_path, &bls_weights_bytes).expect("Failed to write BLS12-381 weights");
    println!(
        "  {} ({} bytes)",
        bls_weights_path.display(),
        bls_weights_bytes.len()
    );

    // ── BN254 ────────────────────────────────────────────────────────────

    println!("Generating BN254 SRS...");
    let bn254_srs = generate_dev_srs::<Bn254>();
    let bn254_srs_bytes = serialize_srs(&bn254_srs);
    let bn254_srs_path = data_dir.join("bn254_srs.bin");
    fs::write(&bn254_srs_path, &bn254_srs_bytes).expect("Failed to write BN254 SRS");
    println!(
        "  {} ({} bytes)",
        bn254_srs_path.display(),
        bn254_srs_bytes.len()
    );

    println!("Generating BN254 Lagrange weights...");
    let bn254_weights = compute_lagrange_weights::<ark_bn254::Fr>();
    let bn254_weights_bytes = serialize_weights(&bn254_weights);
    let bn254_weights_path = data_dir.join("bn254_weights.bin");
    fs::write(&bn254_weights_path, &bn254_weights_bytes).expect("Failed to write BN254 weights");
    println!(
        "  {} ({} bytes)",
        bn254_weights_path.display(),
        bn254_weights_bytes.len()
    );

    // ── Summary ──────────────────────────────────────────────────────────

    let total = bls_srs_bytes.len()
        + bls_weights_bytes.len()
        + bn254_srs_bytes.len()
        + bn254_weights_bytes.len();
    println!(
        "\nAll SRS and weight files generated ({} bytes total)",
        total
    );
}
