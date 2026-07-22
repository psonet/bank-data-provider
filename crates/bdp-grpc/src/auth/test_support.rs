//! Shared helpers for the auth tests: deterministic secp256k1 keys, JWKS
//! documents, and hand-minted ES256K tokens.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use k256::ecdsa::signature::Signer;
use k256::ecdsa::{Signature, SigningKey, VerifyingKey};
use k256::elliptic_curve::sec1::ToEncodedPoint;

use crate::config::AuthConfig;

pub(super) const TEST_ISSUER: &str = "http://issuer.test";
pub(super) const JWKS_PATH: &str = "/.well-known/jwks.json";

pub(super) fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_slice(&[seed; 32]).expect("test seed should be a valid scalar")
}

pub(super) fn jwk_entry(kid: &str, verifying_key: &VerifyingKey) -> serde_json::Value {
    let point = verifying_key.to_encoded_point(false);
    serde_json::json!({
        "kty": "EC",
        "crv": "secp256k1",
        "kid": kid,
        "use": "sig",
        "alg": "ES256K",
        "x": URL_SAFE_NO_PAD.encode(point.x().expect("uncompressed point has x")),
        "y": URL_SAFE_NO_PAD.encode(point.y().expect("uncompressed point has y")),
    })
}

pub(super) fn jwks_body(entries: &[(&str, &VerifyingKey)]) -> serde_json::Value {
    let keys: Vec<_> = entries
        .iter()
        .map(|(kid, key)| jwk_entry(kid, key))
        .collect();
    serde_json::json!({ "keys": keys })
}

pub(super) fn mint_token(
    signing_key: &SigningKey,
    header: &serde_json::Value,
    claims: &serde_json::Value,
) -> String {
    let header_b64 = URL_SAFE_NO_PAD.encode(header.to_string());
    let claims_b64 = URL_SAFE_NO_PAD.encode(claims.to_string());
    let signing_input = format!("{header_b64}.{claims_b64}");
    let signature: Signature = signing_key.sign(signing_input.as_bytes());
    let signature_b64 = URL_SAFE_NO_PAD.encode(signature.to_bytes());
    format!("{signing_input}.{signature_b64}")
}

/// A token that passes every check: known kid, allowed issuer, future expiry.
pub(super) fn valid_token(signing_key: &SigningKey, kid: &str) -> String {
    mint_token(
        signing_key,
        &serde_json::json!({ "alg": "ES256K", "typ": "JWT", "kid": kid }),
        &serde_json::json!({
            "iss": TEST_ISSUER,
            "sub": "test-client",
            "exp": chrono::Utc::now().timestamp() + 60,
        }),
    )
}

pub(super) fn auth_config(jwks_url: String) -> AuthConfig {
    AuthConfig {
        jwks_url,
        allowed_issuers: vec![TEST_ISSUER.to_string()],
        ..AuthConfig::default()
    }
}
