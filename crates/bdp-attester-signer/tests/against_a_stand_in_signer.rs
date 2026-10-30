//! [`PopSigner`] against a stand-in Pop Signer REST API: the requests it
//! makes, and what it makes of the answers.

#![allow(clippy::unwrap_used)] // test code: a panic is the report

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use bdp_attester_signer::{ConnectError, PopSigner, SignError, SignerConfig};
use bdp_metrics::{Metrics, OutcomeLabel};
use bdp_sync_prover::{attester_prehash, AttesterKey, AttesterSigner};
use k256::ecdsa::SigningKey;
use serde_json::{json, Value};
use wiremock::matchers::{body_partial_json, header, method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const KEY_ID: &str = "6f1c2a51-3f0e-4d3c-9a0b-6a2f9e8d7c41";
const API_KEY: &str = "psk_test_bound_to_one_key";
const SEED: [u8; 32] = [0x11; 32];

fn attester() -> AttesterKey {
    AttesterKey::from_seed(SEED).unwrap()
}

fn config(server: &MockServer) -> SignerConfig {
    SignerConfig::new(&server.uri(), KEY_ID, API_KEY, true, 2).unwrap()
}

/// `GET /v1/keys/{id}` as the control plane answers it: the public key in
/// hex, wrapped in `data`.
fn key_body(algorithm: &str) -> Value {
    json!({ "data": {
        "id": KEY_ID,
        "name": "sra-attester",
        "namespace_id": "0b8e6f0e-0000-4000-8000-000000000001",
        "public_key": hex::encode(attester().public_key()),
        "address": "celestia1unused",
        "algorithm": algorithm,
        "exportable": false,
        "created_at": "2026-10-17T00:00:00Z",
    }})
}

/// `POST /v1/keys/{id}/sign`: signs the posted bytes with the attester key
/// and answers `r ‖ s` in base64, as the secp256k1 plugin does. With
/// `rehash`, it hashes the bytes first, the way a control plane that drops
/// `prehashed` does.
struct Signs {
    rehash: bool,
}

impl Respond for Signs {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        let data = base64::engine::general_purpose::STANDARD
            .decode(body["data"].as_str().unwrap())
            .unwrap();
        let digest: [u8; 32] = if self.rehash {
            attester_prehash(&data)
        } else {
            data.as_slice().try_into().unwrap()
        };
        let signing = SigningKey::from_bytes(&SEED.into()).unwrap();
        let (sig, _) = signing.sign_prehash_recoverable(&digest).unwrap();
        ResponseTemplate::new(200).set_body_json(json!({ "data": {
            "key_id": KEY_ID,
            "signature": base64::engine::general_purpose::STANDARD.encode(sig.to_bytes()),
            "public_key": hex::encode(attester().public_key()),
        }}))
    }
}

async fn signer_server(algorithm: &str, signs: Signs) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/v1/keys/{KEY_ID}")))
        .and(header(
            "authorization",
            format!("Bearer {API_KEY}").as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(key_body(algorithm)))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/v1/keys/{KEY_ID}/sign")))
        .and(header(
            "authorization",
            format!("Bearer {API_KEY}").as_str(),
        ))
        .and(body_partial_json(json!({ "prehashed": true })))
        .respond_with(signs)
        .mount(&server)
        .await;
    server
}

#[tokio::test]
async fn connect_reads_the_attester_from_the_signer() {
    let server = signer_server("secp256k1", Signs { rehash: false }).await;
    let signer = PopSigner::connect(&config(&server)).await.unwrap();

    assert_eq!(signer.address(), attester().address());
    assert_eq!(signer.public_key(), attester().public_key());
    assert_eq!(signer.key_id().to_string(), KEY_ID);
    assert!(
        !format!("{signer:?}").contains(API_KEY),
        "the API key is not printed"
    );
}

#[tokio::test]
async fn a_remote_signature_is_the_one_the_key_makes() {
    let server = signer_server("secp256k1", Signs { rehash: false }).await;
    let metrics = Arc::new(Metrics::new());
    let signer = PopSigner::connect(&config(&server))
        .await
        .unwrap()
        .with_metrics(Arc::clone(&metrics));

    let message = b"pso-fp-seal-request-v2 and the rest";
    let remote = signer
        .sign_prehash(attester_prehash(message))
        .await
        .unwrap();
    assert_eq!(remote, attester().sign_message(message), "byte for byte");

    let ok = OutcomeLabel {
        outcome: "ok".into(),
    };
    assert_eq!(
        metrics
            .attester_signer_requests_total
            .get_or_create(&ok)
            .get(),
        1
    );
}

#[tokio::test]
async fn a_signer_that_hashes_again_is_caught_here() {
    // The signed digest is keccak(prehash), not prehash: a valid signature
    // that recovers somebody else, refused before any verifier sees it.
    let server = signer_server("secp256k1", Signs { rehash: true }).await;
    let metrics = Arc::new(Metrics::new());
    let signer = PopSigner::connect(&config(&server))
        .await
        .unwrap()
        .with_metrics(Arc::clone(&metrics));

    let err = signer
        .sign_prehash(attester_prehash(b"anything"))
        .await
        .unwrap_err();
    assert!(matches!(err, SignError::Signature(_)), "{err}");
    let error = OutcomeLabel {
        outcome: "error".into(),
    };
    assert_eq!(
        metrics
            .attester_signer_requests_total
            .get_or_create(&error)
            .get(),
        1
    );
}

#[tokio::test]
async fn a_key_that_is_not_secp256k1_is_refused_at_connect() {
    let server = signer_server("ed25519", Signs { rehash: false }).await;
    let err = PopSigner::connect(&config(&server)).await.unwrap_err();
    assert!(matches!(err, ConnectError::Algorithm { .. }), "{err}");
}

#[tokio::test]
async fn a_refused_api_key_fails_connect() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error": { "code": "unauthorized", "message": "invalid API key" }
        })))
        .mount(&server)
        .await;
    let err = PopSigner::connect(&config(&server)).await.unwrap_err();
    assert!(matches!(err, ConnectError::Unreadable { .. }), "{err}");
}

#[tokio::test]
async fn a_signer_slower_than_its_deadline_is_an_error() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(key_body("secp256k1")))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(5)))
        .mount(&server)
        .await;
    let signer = PopSigner::connect(&config(&server)).await.unwrap();

    let err = signer
        .sign_prehash(attester_prehash(b"slow"))
        .await
        .unwrap_err();
    assert!(matches!(err, SignError::Remote(_)), "{err}");
}
