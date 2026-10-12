//! Prints a Local-profile sync vector for verifiers in other languages to
//! test against: a `LocalEnclave` identity report, its runtime manifest, a
//! signed `SyncCommitment` and two signed `TransactionChange`s.
//!
//! cargo test -p bdp-sync-validator --test dump_local_vector -- --ignored --nocapture

use bdp_integration::transaction::{Transaction, TransactionStatus};
use bdp_integration::types::{Currency, Money};
use bdp_sync_prover::enclave::EnclaveOperations;
use bdp_sync_prover::identity::SigningTag;
use bdp_sync_prover::manifest::{BuildProfile, RuntimeManifest};
use bdp_sync_validator::attestation::verify_local_attestation;
use bdp_sync_validator::domain::session_context;
use bdp_sync_validator::manifest::ManifestFields;
use bdp_sync_validator::signature::{
    build_change_signing_message, build_commitment_signing_message, build_signing_payload,
    compute_content_hash, compute_id_hash, verify_change_signature, verify_commitment_signature,
    ChangeFields, CommitmentFields,
};
use bdp_tee_local::LocalEnclave;
use chrono::DateTime;

const CONSENT: &str = "consent-1";
const ACCOUNT: &str = "account-1";

fn sign_change(enclave: &LocalEnclave, change: &ChangeFields<'_>) -> [u8; 64] {
    let mut body = session_context(CONSENT, ACCOUNT).to_vec();
    body.extend_from_slice(&build_signing_payload(
        change.change_type,
        change.id_hash,
        change.content_hash,
        change.prev_proof,
        change.curr_proof,
    ));
    let signature: [u8; 64] = enclave
        .sign_tagged(SigningTag::SyncChange, &body)
        .expect("sign")
        .try_into()
        .expect("64 bytes");
    verify_change_signature(CONSENT, ACCOUNT, change, &signature, &enclave.public_key())
        .expect("change signature");
    signature
}

#[test]
#[ignore = "prints a test vector; run explicitly"]
fn dump_local_vector() {
    let peers = vec![vec![0xABu8; 48]];
    let pins = vec![[0xCAu8; 32]];
    let manifest = RuntimeManifest {
        provider: "plaid".into(),
        build_profile: BuildProfile::Release,
        effective_base_url: "https://sandbox.plaid.com".into(),
        provider_environment: "US".into(),
        bank_identifier_scheme: "aba".into(),
        credential_id: "client-123".into(),
        sealing_key_is_zero: false,
        peer_measurements: peers.clone(),
        srs_digest: [0xD1; 32],
        jurisdiction: "US".into(),
        upstream_pins: pins.clone(),
    };
    let enclave = LocalEnclave::new([42u8; 32].into(), manifest.clone()).expect("enclave");
    let report = enclave.identity_report();
    let version = enclave.enclave_type().version;
    let pk = enclave.public_key();
    let rm = manifest.digest();
    let fields = ManifestFields {
        schema_version: 6,
        provider: "plaid",
        build_profile: "release",
        effective_base_url: "https://sandbox.plaid.com",
        provider_environment: "US",
        bank_identifier_scheme: "aba",
        credential_id: "client-123",
        sealing_key_is_zero: false,
        peer_measurements: &peers,
        srs_digest: &[0xD1; 32],
        jurisdiction: "US",
        upstream_pins: &pins,
    };
    assert_eq!(fields.digest(), rm);
    let summary = verify_local_attestation(&report.report, &version, &pk, &rm).expect("report");

    let prev_root = vec![0x01u8; 48];
    let root = vec![0x02u8; 48];
    let commitment = CommitmentFields {
        prev_commitment_root: &prev_root,
        commitment_root: &root,
        next_cursor: "cursor-1",
        transaction_count: 7,
        sync_timestamp_secs: 1_760_000_000,
        rm_digest: &rm,
        sequence: 3,
    };
    let message = build_commitment_signing_message(CONSENT, ACCOUNT, &commitment);
    let signature: [u8; 64] = enclave
        .sign(&message)
        .expect("sign")
        .try_into()
        .expect("64 bytes");
    verify_commitment_signature(CONSENT, ACCOUNT, &commitment, &signature, &pk)
        .expect("commitment");

    let currency: Currency = "USD".parse().expect("USD");
    let added = Transaction::new(
        "txn-1".into(),
        "bic:TESTBANK".into(),
        Money {
            currency,
            base: 100,
            atto: 5,
        },
        DateTime::from_timestamp(1_759_990_000, 0),
        DateTime::from_timestamp(1_759_993_600, 0),
        "Coffee Shop".into(),
        TransactionStatus::TransactionStatusPosted,
        true,
        false,
    );
    assert_eq!(
        compute_content_hash(
            "txn-1",
            "bic:TESTBANK",
            "Coffee Shop",
            2,
            currency as u16,
            100,
            5,
            1_759_990_000,
            1_759_993_600,
            true,
        ),
        added.content_hash
    );
    let added_curr = vec![0x0Cu8; 16];
    let added_change = ChangeFields {
        change_type: 1,
        id_hash: &added.id_hash,
        content_hash: &added.content_hash,
        prev_proof: &[],
        curr_proof: &added_curr,
    };
    let added_sig = sign_change(&enclave, &added_change);

    let removed_id_hash = compute_id_hash("txn-0");
    let removed_prev = vec![0x0Au8; 8];
    let removed_curr = vec![0x0Bu8; 8];
    let removed_change = ChangeFields {
        change_type: 3,
        id_hash: &removed_id_hash,
        content_hash: &[0u8; 32],
        prev_proof: &removed_prev,
        curr_proof: &removed_curr,
    };
    let removed_sig = sign_change(&enclave, &removed_change);

    println!("VERSION={version}");
    println!("CANONICAL={}", hex::encode(fields.canonical_bytes()));
    println!("RM_DIGEST={}", hex::encode(rm));
    println!("PK={}", hex::encode(pk));
    println!("LOCAL_KEY={}", hex::encode(&summary.signing_key));
    println!("REPORT={}", hex::encode(&report.report));
    println!("REPORT_DATA={}", hex::encode(report.report_data));
    println!("MESSAGE={}", hex::encode(&message));
    println!("SIG={}", hex::encode(signature));
    println!("CURRENCY={}", currency as u16);
    println!("ADDED_CONTENT_HASH={}", hex::encode(added.content_hash));
    println!(
        "ADDED_MESSAGE={}",
        hex::encode(build_change_signing_message(
            CONSENT,
            ACCOUNT,
            &added_change
        ))
    );
    println!("ADDED_SIG={}", hex::encode(added_sig));
    println!(
        "REMOVED_MESSAGE={}",
        hex::encode(build_change_signing_message(
            CONSENT,
            ACCOUNT,
            &removed_change
        ))
    );
    println!("REMOVED_SIG={}", hex::encode(removed_sig));
}
