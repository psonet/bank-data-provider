//! Criterion benchmarks for verkle-tree KZG backends.
//!
//! Benchmark groups are generated via macros to avoid duplicating logic
//! across VC backends — mirroring the approach used in integration tests.
//!
//! Enable features to benchmark specific curves:
//! - `bn254` (default): benchmarks KZG over BN254
//! - `bls12_381`: benchmarks KZG over BLS12-381

#[cfg(feature = "bls12_381")]
use ark_bls12_381::Bls12_381;
#[cfg(feature = "bn254")]
use ark_bn254::Bn254;
use ark_ff::PrimeField;
use bdp_sync_commitment_verkle::kzg::KzgVectorCommitment;
use bdp_sync_commitment_verkle::tree::VerkleTree;
use bdp_sync_commitment_verkle::CommitmentSupport;
use criterion::{black_box, criterion_group, criterion_main, BatchSize, Criterion};
use sha2::{Digest, Sha256};

#[cfg(feature = "bls12_381")]
type BlsFr = ark_bls12_381::Fr;
#[cfg(feature = "bn254")]
type Bn254Fr = ark_bn254::Fr;

// ── Generic benchmark element ────────────────────────────────────────

struct BenchElement<F: PrimeField> {
    key: [u8; 32],
    value: F,
}

impl<F: PrimeField> CommitmentSupport<F> for BenchElement<F> {
    fn key(&self) -> [u8; 32] {
        self.key
    }
    fn value(&self) -> F {
        self.value
    }
}

/// Deterministic key — each `i` gets a unique stem with spread across path bytes.
fn key_distinct(i: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"distinct-stem-");
    hasher.update(i.to_le_bytes());
    hasher.finalize().into()
}

fn make_elem<F: PrimeField>(i: u64) -> BenchElement<F> {
    BenchElement {
        key: key_distinct(i),
        value: F::from(i + 1),
    }
}

// ── Insert benchmark macro ───────────────────────────────────────────

macro_rules! bench_insert {
    ($fn_name:ident, $group_name:expr, $field:ty, $tree_ty:ty) => {
        fn $fn_name(c: &mut Criterion) {
            let mut group = c.benchmark_group($group_name);
            group.significance_level(0.1).sample_size(10);

            group.bench_function("insert_1", |b| {
                b.iter_batched(
                    || <$tree_ty>::new(),
                    |mut tree| {
                        let _ = tree.append(&black_box(make_elem::<$field>(0)));
                        tree
                    },
                    BatchSize::SmallInput,
                );
            });

            group.bench_function("insert_100_distinct", |b| {
                b.iter_batched(
                    || <$tree_ty>::new(),
                    |mut tree| {
                        for i in 0..100u64 {
                            let _ = tree.append(&make_elem::<$field>(i));
                        }
                        tree
                    },
                    BatchSize::SmallInput,
                );
            });

            group.finish();
        }
    };
}

// ── Proof benchmark macro ────────────────────────────────────────────

macro_rules! bench_proof {
    ($fn_name:ident, $group_name:expr, $field:ty, $tree_ty:ty) => {
        fn $fn_name(c: &mut Criterion) {
            let mut group = c.benchmark_group($group_name);
            group.significance_level(0.1).sample_size(10);

            let mut tree = <$tree_ty>::new();

            let mut keys = Vec::new();
            for i in 0..100u64 {
                let e = make_elem::<$field>(i);
                keys.push(e.key());
                let _ = tree.append(&e);
            }

            let target_key = keys[50];
            let target_elem = make_elem::<$field>(50);

            group.bench_function("prove_membership", |b| {
                b.iter(|| black_box(tree.prove_membership(black_box(target_key)).unwrap()));
            });

            let proof = tree.prove_membership(target_key).unwrap();
            let root = tree.root.commitment.clone();

            group.bench_function("verify_membership", |b| {
                b.iter(|| {
                    black_box(tree.verify_membership(
                        black_box(&target_elem),
                        black_box(&proof),
                        black_box(&root),
                    ))
                });
            });

            group.finish();
        }
    };
}

// ── Instantiate per backend ──────────────────────────────────────────

#[cfg(feature = "bls12_381")]
bench_insert!(bench_kzg_bls_insert, "kzg_bls12_381_insert", BlsFr, VerkleTree<BlsFr, KzgVectorCommitment<Bls12_381>>);
#[cfg(feature = "bn254")]
bench_insert!(bench_kzg_bn254_insert, "kzg_bn254_insert", Bn254Fr, VerkleTree<Bn254Fr, KzgVectorCommitment<Bn254>>);

#[cfg(feature = "bls12_381")]
bench_proof!(bench_kzg_bls_proof, "kzg_bls12_381_proof", BlsFr, VerkleTree<BlsFr, KzgVectorCommitment<Bls12_381>>);
#[cfg(feature = "bn254")]
bench_proof!(bench_kzg_bn254_proof, "kzg_bn254_proof", Bn254Fr, VerkleTree<Bn254Fr, KzgVectorCommitment<Bn254>>);

/// Collects benchmark functions based on enabled curve features.
fn all_benches(c: &mut Criterion) {
    #[cfg(feature = "bls12_381")]
    {
        bench_kzg_bls_insert(c);
        bench_kzg_bls_proof(c);
    }
    #[cfg(feature = "bn254")]
    {
        bench_kzg_bn254_insert(c);
        bench_kzg_bn254_proof(c);
    }
}

criterion_group!(benches, all_benches);
criterion_main!(benches);
