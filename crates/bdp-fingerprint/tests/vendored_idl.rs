//! The vendored IDL is pinned: every file under `proto/` must hash to the
//! value recorded here, which is the hash of the upstream file at the
//! revision `proto/VENDORED.md` names. A resync that changes a file changes
//! its pin in the same commit, so the API change is reviewable as what it
//! is; an edit made here by hand fails this test.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// Every file under `proto/`, as `(path relative to proto/, sha256 hex)`,
/// sorted by path — the order `proto_files` walks in.
const PINNED: &[(&str, &str)] = &[
    (
        "net/pso/transaction_fingerprinting/common/v1/currency.proto",
        "93c06983130a673b0f0921a246226d928cb32bba0e92c6b42bdc0afd60ec348d",
    ),
    (
        "net/pso/transaction_fingerprinting/common/v1/errors.proto",
        "0fc8e39172a00fd426a68f39c583d547a9d7b50508dfc82f9c09c41b5f8161f3",
    ),
    (
        "net/pso/transaction_fingerprinting/common/v1/money.proto",
        "f21e47a6fb65a8f6bfcf0d7b0b6329d8bf699a50b6e35aab0c131ab8ac27abab",
    ),
    // `EpochEntry`, `GetEpoch`, and the entry on both seal answers (fields
    // 8 and 14); `group_key` is the epoch's attestation key.
    (
        "net/pso/transaction_fingerprinting/fingerprint/v2/external_service.proto",
        "1751136b3d9f081d3117ae4aadc4ad52810ed4e48fb45214ca5f456834b41482",
    ),
];

fn proto_files(root: &Path) -> Vec<String> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).expect("readable proto directory") {
            let path = entry.expect("directory entry").path();
            if path.is_dir() {
                walk(root, &path, out);
            } else if path.extension().is_some_and(|ext| ext == "proto") {
                let rel = path.strip_prefix(root).expect("under the proto root");
                out.push(
                    rel.iter()
                        .map(|c| c.to_string_lossy())
                        .collect::<Vec<_>>()
                        .join("/"),
                );
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

#[test]
fn test_the_vendored_idl_matches_its_pins() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("proto");
    let actual: Vec<(String, String)> = proto_files(&root)
        .into_iter()
        .map(|rel| {
            let bytes = std::fs::read(root.join(&rel)).expect("readable proto file");
            (rel, hex::encode(Sha256::digest(&bytes)))
        })
        .collect();
    let expected: Vec<(String, String)> = PINNED
        .iter()
        .map(|&(p, h)| (p.to_string(), h.to_string()))
        .collect();
    assert_eq!(
        actual, expected,
        "crates/bdp-fingerprint/proto/ differs from its pins: the IDL is copied verbatim from \
         the fingerprint service (proto/VENDORED.md); resync from upstream and update PINNED in \
         the same commit"
    );
}
