//! [`PopSigner`]: the attester signature, made by the remote signer.

use std::fmt;
use std::sync::Arc;
use std::time::Instant;

use base64::Engine as _;
use bdp_metrics::{Metrics, OutcomeLabel};
use bdp_sync_prover::registration::{ATTESTER_PUBLIC_KEY_LEN, SIGNATURE_LEN};
use bdp_sync_prover::{AttesterAddress, AttesterSigner};
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use popsigner::{Client, ClientConfig, POPSignerError};
use uuid::Uuid;

use crate::SignerConfig;

/// The only algorithm an attester key can be: secp256k1, Ethereum's.
const SECP256K1: &str = "secp256k1";

/// What a recovery id is offset by to become the `v` byte: `v ∈ {27, 28}`.
const V_OFFSET: u8 = 27;

/// Why the signer could not be used at all.
#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    /// The key could not be read: the signer is unreachable, the API key is
    /// refused, or no key has this id.
    #[error("cannot read attester key {key_id} from the signer: {source}")]
    Unreadable {
        key_id: Uuid,
        #[source]
        source: POPSignerError,
    },
    /// The key is not an Ethereum key.
    #[error("attester key {key_id} is {algorithm}, not secp256k1")]
    Algorithm { key_id: Uuid, algorithm: String },
    /// The public key the signer reports is not a secp256k1 point.
    #[error("attester key {key_id}: {reason}")]
    PublicKey { key_id: Uuid, reason: String },
}

/// Why one signature was not produced.
#[derive(Debug, thiserror::Error)]
pub enum SignError {
    /// The signer did not answer, or refused.
    #[error("{0}")]
    Remote(#[from] POPSignerError),
    /// The signer answered with something that is not this key's signature
    /// over this prehash.
    #[error("{0}")]
    Signature(String),
}

/// The attester key held by a Pop Signer: an [`AttesterSigner`] that sends
/// each prehash to the signer and never holds the key.
///
/// The public key is read once, at [`connect`](Self::connect); every
/// signature is checked to recover it before it is returned, so a signer
/// that hashed the prehash again, or signed with another key, is a
/// [`SignError`] here rather than a refusal from a verifier.
#[derive(Clone)]
pub struct PopSigner {
    client: Client,
    key_id: Uuid,
    verifying_key: VerifyingKey,
    address: AttesterAddress,
    metrics: Option<Arc<Metrics>>,
}

// Manual: the derived form would print the client, and the client holds the
// API key.
impl fmt::Debug for PopSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PopSigner")
            .field("key_id", &self.key_id)
            .field("address", &self.address.to_checksum())
            .finish_non_exhaustive()
    }
}

impl PopSigner {
    /// Read the key from the signer: one authenticated request, so a wrong
    /// URL, API key or key id fails here rather than on the first signature.
    ///
    /// # Errors
    ///
    /// The key is unreadable, not secp256k1, or its public key is not a
    /// point.
    pub async fn connect(cfg: &SignerConfig) -> Result<Self, ConnectError> {
        let key_id = cfg.key_id();
        let client = Client::with_config(
            cfg.api_key(),
            ClientConfig {
                base_url: Some(cfg.url().as_str().trim_end_matches('/').to_owned()),
                timeout: Some(cfg.timeout()),
                user_agent: None,
            },
        );
        let key = client
            .keys()
            .get(&key_id)
            .await
            .map_err(|source| ConnectError::Unreadable { key_id, source })?;
        if key.algorithm != SECP256K1 {
            return Err(ConnectError::Algorithm {
                key_id,
                algorithm: key.algorithm,
            });
        }
        let verifying_key = parse_public_key(&key.public_key)
            .map_err(|reason| ConnectError::PublicKey { key_id, reason })?;
        Ok(Self {
            client,
            key_id,
            address: AttesterAddress::of(&verifying_key),
            verifying_key,
            metrics: None,
        })
    }

    /// The same signer, counting its requests in `metrics`
    /// (`attester_signer_requests`, `attester_signer_duration_seconds`).
    #[must_use]
    pub fn with_metrics(mut self, metrics: Arc<Metrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// The attester key's id in the signer.
    pub fn key_id(&self) -> Uuid {
        self.key_id
    }

    async fn sign_remote(&self, prehash: [u8; 32]) -> Result<[u8; SIGNATURE_LEN], SignError> {
        // prehashed: the signer signs these 32 bytes as they are. Hashed
        // again, they would be a digest no verifier recomputes.
        let answer = self
            .client
            .sign()
            .sign(&self.key_id, &prehash, true)
            .await?;
        recoverable(&answer.signature, &prehash, &self.verifying_key).map_err(SignError::Signature)
    }

    fn record(&self, started: Instant, ok: bool) {
        if let Some(metrics) = &self.metrics {
            metrics
                .attester_signer_duration_seconds
                .observe(started.elapsed().as_secs_f64());
            metrics
                .attester_signer_requests_total
                .get_or_create(&OutcomeLabel {
                    outcome: if ok { "ok" } else { "error" }.to_string(),
                })
                .inc();
        }
    }
}

impl AttesterSigner for PopSigner {
    type Error = SignError;

    fn address(&self) -> AttesterAddress {
        self.address
    }

    fn public_key(&self) -> [u8; ATTESTER_PUBLIC_KEY_LEN] {
        compressed(&self.verifying_key)
    }

    async fn sign_prehash(&self, prehash: [u8; 32]) -> Result<[u8; SIGNATURE_LEN], SignError> {
        let started = Instant::now();
        let signature = self.sign_remote(prehash).await;
        self.record(started, signature.is_ok());
        signature
    }
}

/// The key the signer reports. Its REST API hex-encodes it, its SDK docs
/// say base64; either is accepted, compressed or not.
fn parse_public_key(text: &str) -> Result<VerifyingKey, String> {
    let bytes = hex::decode(text.strip_prefix("0x").unwrap_or(text))
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(text))
        .map_err(|_| "the signer's public key is neither hex nor base64".to_string())?;
    VerifyingKey::from_sec1_bytes(&bytes)
        .map_err(|e| format!("the signer's public key is not a secp256k1 point: {e}"))
}

fn compressed(key: &VerifyingKey) -> [u8; ATTESTER_PUBLIC_KEY_LEN] {
    let point = key.to_encoded_point(true);
    let mut out = [0u8; ATTESTER_PUBLIC_KEY_LEN];
    out.copy_from_slice(point.as_bytes());
    out
}

/// `r ‖ s ‖ v` from the signer's `r ‖ s`: low-s, and the recovery id that
/// recovers `key` from `prehash`. A signature over anything else, or by
/// any other key, recovers no id and is refused.
fn recoverable(
    raw: &[u8],
    prehash: &[u8; 32],
    key: &VerifyingKey,
) -> Result<[u8; SIGNATURE_LEN], String> {
    if raw.len() != SIGNATURE_LEN - 1 {
        return Err(format!(
            "the signer answered {} bytes, not a 64-byte r || s",
            raw.len()
        ));
    }
    let signature =
        Signature::from_slice(raw).map_err(|e| format!("the signer's r || s is malformed: {e}"))?;
    // Verifiers refuse high-s: it is the same signature a second time.
    let signature = signature.normalize_s().unwrap_or(signature);
    for id in [0u8, 1] {
        let recovery_id = RecoveryId::from_byte(id).expect("0 and 1 are recovery ids");
        if VerifyingKey::recover_from_prehash(prehash, &signature, recovery_id).ok() == Some(*key) {
            let mut out = [0u8; SIGNATURE_LEN];
            out[..SIGNATURE_LEN - 1].copy_from_slice(&signature.to_bytes());
            out[SIGNATURE_LEN - 1] = id + V_OFFSET;
            return Ok(out);
        }
    }
    Err(format!(
        "the signature does not recover the attester {}: the signer signed another \
         digest (a control plane that ignores prehashed) or with another key",
        AttesterAddress::of(key).to_checksum()
    ))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // test code: a panic is the report

    use super::*;
    use bdp_sync_prover::{attester_prehash, AttesterKey};
    use k256::ecdsa::SigningKey;

    fn key() -> AttesterKey {
        AttesterKey::from_seed([0x11; 32]).unwrap()
    }

    fn verifying(key: &AttesterKey) -> VerifyingKey {
        VerifyingKey::from_sec1_bytes(&key.public_key()).unwrap()
    }

    /// What a Pop Signer answers: `r ‖ s` with no recovery id.
    fn raw_rs(key: &AttesterKey, prehash: &[u8; 32]) -> Vec<u8> {
        let signing = SigningKey::from_bytes(&(*key.seed()).into()).unwrap();
        let (sig, _) = signing.sign_prehash_recoverable(prehash).unwrap();
        sig.to_bytes().to_vec()
    }

    #[test]
    fn test_the_recovered_signature_is_the_one_the_key_makes() {
        let key = key();
        let message = b"seal request";
        let prehash = attester_prehash(message);
        let rebuilt = recoverable(&raw_rs(&key, &prehash), &prehash, &verifying(&key)).unwrap();
        assert_eq!(
            rebuilt,
            key.sign_message(message),
            "byte for byte, v included"
        );
    }

    #[test]
    fn test_a_high_s_answer_is_normalised() {
        let key = key();
        let prehash = attester_prehash(b"high s");
        let low = Signature::from_slice(&raw_rs(&key, &prehash)).unwrap();
        let (r, s) = low.split_scalars();
        let high = Signature::from_scalars(r, -*s).unwrap();
        assert!(high.normalize_s().is_some(), "the test signature is high-s");

        let rebuilt = recoverable(&high.to_bytes(), &prehash, &verifying(&key)).unwrap();
        assert_eq!(rebuilt, key.sign_message(b"high s"));
    }

    #[test]
    fn test_another_digest_or_key_is_refused() {
        let key = key();
        let prehash = attester_prehash(b"signed");
        // The signer hashed the prehash again: a valid signature over the
        // wrong digest.
        let rehashed = attester_prehash(&prehash);
        let err = recoverable(&raw_rs(&key, &rehashed), &prehash, &verifying(&key)).unwrap_err();
        assert!(err.contains("does not recover"), "{err}");

        let other = AttesterKey::from_seed([0x22; 32]).unwrap();
        assert!(recoverable(&raw_rs(&other, &prehash), &prehash, &verifying(&key)).is_err());
        assert!(recoverable(&[0u8; 63], &prehash, &verifying(&key)).is_err());
        assert!(recoverable(&[0u8; 65], &prehash, &verifying(&key)).is_err());
    }

    #[test]
    fn test_the_public_key_is_read_as_hex_or_base64() {
        let key = key();
        let compressed = key.public_key();
        let uncompressed = verifying(&key).to_encoded_point(false);
        for text in [
            hex::encode(compressed),
            format!("0x{}", hex::encode(compressed)),
            hex::encode(uncompressed.as_bytes()),
            base64::engine::general_purpose::STANDARD.encode(compressed),
        ] {
            let parsed = parse_public_key(&text).unwrap();
            assert_eq!(AttesterAddress::of(&parsed), key.address(), "{text}");
            assert_eq!(super::compressed(&parsed), compressed);
        }
        assert!(parse_public_key("not a key!").is_err());
        assert!(parse_public_key(&hex::encode([0u8; 33])).is_err());
    }
}
