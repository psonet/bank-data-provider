//! The enclave's authorisation of the requests it sends the deduplication
//! service: a seal proposal (`0x17`, laid out in `bdp_seal_codec::request`),
//! a page of blinded points to evaluate (`0x18`) and a claim of the
//! fingerprints it computed from the answer (`0x19`; both laid out by the
//! service's own `fp-canonical`, RFC-0020).
//!
//! The service verifies each signature under the request's `enclave_pk` and
//! then requires that key to be an active L2 `EnclaveRegistry` deployment of
//! the attester the request declares. So a request from an enclave that is
//! **not registered** — or registered under another attester — is refused on
//! its merits, and a refusal is final for what it carried: a refused page is
//! served without fingerprints and its records can never be claimed again, a
//! refused seal delivers its pool unsealed. [`RequestSigner`] therefore signs
//! nothing until a registration for the configured attester is installed,
//! and says so as [`RequestSignError::Unregistered`], which the callers turn
//! into a retryable failure of the sync instead. An enclave's key exists only
//! once it has booted, and is registered after that, so a deployment
//! necessarily runs unregistered for a while; during that window the stream
//! is unavailable and nothing is spent.
//!
//! The slot is the one the startup code installs the configured registration
//! into (`tee.deployment_registration_file`), so the check is local and
//! costs nothing; whether L2 holds the same registration is the service's
//! question, answered there.

use std::fmt;
use std::sync::Arc;

use bdp_seal_codec::request::SealRequestFields;

use crate::enclave::EnclaveOperations;
use crate::identity::SigningTag;
use crate::registration::RegistrationSlot;

/// Length of an Ed25519 signature.
pub const REQUEST_SIGNATURE_LEN: usize = 64;

/// An enclave signature over one request, with the key it verifies under.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RequestSignature {
    /// The enclave's Ed25519 public key: the request's `enclave_pk`.
    pub enclave_pk: [u8; 32],
    /// `Ed25519(DST ‖ tag ‖ body)`.
    pub signature: [u8; REQUEST_SIGNATURE_LEN],
}

impl fmt::Debug for RequestSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestSignature")
            .field("enclave_pk", &hex::encode(self.enclave_pk))
            .finish_non_exhaustive()
    }
}

/// Why a request was not signed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RequestSignError {
    /// No deployment registration is installed: the service would refuse the
    /// request, so it is not sent. Retryable — the operator registers the
    /// deployment and restarts it.
    #[error(
        "the deployment is not registered (no tee.deployment_registration_file): \
         the deduplication service accepts requests only from a registered enclave"
    )]
    Unregistered,
    /// The installed registration names another attester than the one the
    /// requests are sent for (`fingerprint.attester`): the service would
    /// refuse every request, so none is sent.
    #[error(
        "the installed registration is for attester {registered}, \
         but requests are sent for fingerprint.attester {configured}"
    )]
    AnotherAttester {
        registered: String,
        configured: String,
    },
    /// The enclave could not sign.
    #[error("enclave signing: {0}")]
    Enclave(String),
}

impl RequestSignError {
    /// A short stable label, for metric dimensions.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Unregistered => "unregistered",
            Self::AnotherAttester { .. } => "registered_for_another_attester",
            Self::Enclave(_) => "enclave_signing",
        }
    }
}

/// Signs the requests this deployment sends the deduplication service, as
/// its enclave, once the deployment is registered (see the module docs).
///
/// A narrow seam over [`EnclaveOperations`]: it signs under the three request
/// tags and nothing else, so the stages that send requests hold no general
/// signing capability over the enclave key.
#[derive(Clone)]
pub struct RequestSigner {
    enclave: Arc<dyn EnclaveOperations>,
    registration: RegistrationSlot,
    attester: [u8; 20],
}

impl fmt::Debug for RequestSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestSigner")
            .field("attester", &hex::encode(self.attester))
            .field("enclave_pk", &hex::encode(self.enclave.public_key()))
            .field("registered", &self.ready().is_ok())
            .finish_non_exhaustive()
    }
}

impl RequestSigner {
    /// A signer for requests on behalf of `attester` (`fingerprint.attester`),
    /// with `enclave`'s key, gated on `registration`.
    pub fn new(
        enclave: Arc<dyn EnclaveOperations>,
        registration: RegistrationSlot,
        attester: [u8; 20],
    ) -> Self {
        Self {
            enclave,
            registration,
            attester,
        }
    }

    /// The attester every request is sent for.
    pub fn attester(&self) -> [u8; 20] {
        self.attester
    }

    /// The key every request is signed with.
    pub fn enclave_pk(&self) -> [u8; 32] {
        self.enclave.public_key()
    }

    /// Whether requests can be signed now: a registration for
    /// [`Self::attester`] is installed.
    pub fn ready(&self) -> Result<(), RequestSignError> {
        let registration = self
            .registration
            .current()
            .ok_or(RequestSignError::Unregistered)?;
        // The slot only installs a registration whose signature verified, so
        // the embedded key's address is the signer's.
        match registration.attester_address() {
            Some(address) if *address.as_bytes() == self.attester => Ok(()),
            other => Err(RequestSignError::AnotherAttester {
                registered: other.map_or_else(|| "(unreadable)".into(), |a| a.to_string()),
                configured: hex::encode(self.attester),
            }),
        }
    }

    /// Sign one page of blinded points: `body` is what follows the tag in
    /// the service's `evaluate_page_message`, which the fingerprint client
    /// rebuilds from the request it is about to send.
    pub fn sign_evaluate_page(&self, body: &[u8]) -> Result<RequestSignature, RequestSignError> {
        self.sign(SigningTag::EvaluatePage, body)
    }

    /// Sign one claim of computed fingerprints: `body` is what follows the
    /// tag in the service's `fingerprint_claim_message`, likewise rebuilt
    /// from the request.
    pub fn sign_fingerprint_claim(
        &self,
        body: &[u8],
    ) -> Result<RequestSignature, RequestSignError> {
        self.sign(SigningTag::FingerprintClaim, body)
    }

    /// Sign one seal proposal.
    pub fn sign_seal_request(
        &self,
        fields: &SealRequestFields<'_>,
    ) -> Result<RequestSignature, RequestSignError> {
        self.sign(SigningTag::SealRequest, &fields.to_bytes())
    }

    fn sign(&self, tag: SigningTag, body: &[u8]) -> Result<RequestSignature, RequestSignError> {
        self.ready()?;
        let signature = self
            .enclave
            .sign_tagged(tag, body)
            .map_err(|e| RequestSignError::Enclave(e.to_string()))?;
        let signature =
            <[u8; REQUEST_SIGNATURE_LEN]>::try_from(signature.as_slice()).map_err(|_| {
                RequestSignError::Enclave(format!(
                    "a {}-byte signature, not Ed25519's {REQUEST_SIGNATURE_LEN}",
                    signature.len()
                ))
            })?;
        Ok(RequestSignature {
            enclave_pk: self.enclave.public_key(),
            signature,
        })
    }
}

/// An enclave and its registration for tests of dependants: a signer that
/// signs from the first request, as a registered deployment's does.
#[cfg(any(test, feature = "test-util"))]
pub mod test_util {
    use std::sync::Arc;

    use ed25519_dalek::{Signer, SigningKey};

    use super::RequestSigner;
    use crate::attestation::{AttestationReport, EnclaveType, PolicyFlags, TeePlatform};
    use crate::enclave::{derive_key_from_seed, EnclaveError, EnclaveOperations};
    use crate::identity::identity_report_data;
    use crate::manifest::{BuildProfile, ReferenceMode, RuntimeManifest};
    use crate::registration::{
        AttesterKey, RegistrationPayload, RegistrationSlot, ATTESTER_PUBLIC_KEY_LEN,
    };

    /// A software enclave with a real Ed25519 key, so what it signs verifies:
    /// what a test needs that checks a request the way the deduplication
    /// service does. It attests nothing.
    pub struct StandInEnclave {
        key: SigningKey,
        manifest: RuntimeManifest,
        rm_digest: [u8; 32],
        identity: AttestationReport,
    }

    impl StandInEnclave {
        /// An enclave whose key derives from `seed`.
        pub fn new(seed: [u8; 32]) -> Self {
            let key = SigningKey::from_bytes(&seed);
            let manifest = RuntimeManifest {
                provider: "stand-in".into(),
                build_profile: BuildProfile::Release,
                effective_base_url: String::new(),
                provider_environment: "stand-in".into(),
                bank_identifier_scheme: "dbc".into(),
                credential_id: String::new(),
                sealing_key_is_zero: false,
                peer_measurements: Vec::new(),
                srs_digest: [0u8; 32],
                jurisdiction: String::new(),
                upstream_pins: Vec::new(),
                exchange_rate_endpoint: String::new(),
                exchange_rate_pins: Vec::new(),
                reference_sources: Vec::new(),
                max_deviation_bps: 500,
                reference_mode: ReferenceMode::Warn,
                lookback_days: 10,
                fingerprint_genesis_secs: 1_767_225_600,
                fingerprint_day_secs: 86_400,
            };
            let rm_digest = manifest.digest();
            let public_key = key.verifying_key().to_bytes();
            Self {
                key,
                manifest,
                rm_digest,
                identity: AttestationReport {
                    platform: TeePlatform::Local,
                    enclave_type: EnclaveType {
                        id: "stand-in-enclave".into(),
                        version: "0.1.0".into(),
                    },
                    report: Vec::new(),
                    measurement: vec![0xAA; 32],
                    platform_tcb: vec![],
                    policy_bits: PolicyFlags::LOCAL_DEVELOPMENT,
                    report_data: identity_report_data(&public_key, &rm_digest),
                    cert_chain: vec![],
                },
            }
        }
    }

    impl EnclaveOperations for StandInEnclave {
        fn enclave_type(&self) -> EnclaveType {
            self.identity.enclave_type.clone()
        }

        fn identity_report(&self) -> &AttestationReport {
            &self.identity
        }

        fn runtime_manifest(&self) -> &RuntimeManifest {
            &self.manifest
        }

        fn rm_digest(&self) -> &[u8; 32] {
            &self.rm_digest
        }

        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, EnclaveError> {
            Ok(self.key.sign(message).to_bytes().to_vec())
        }

        fn public_key(&self) -> [u8; 32] {
            self.key.verifying_key().to_bytes()
        }

        fn derive_key(&self, label: &[u8]) -> Result<[u8; 32], EnclaveError> {
            derive_key_from_seed(&self.key.to_bytes(), label)
        }
    }

    /// A slot holding `attester`'s registration of `enclave`, as the startup
    /// code installs a configured one.
    ///
    /// # Panics
    ///
    /// If the registration does not certify `enclave`, which would be a bug
    /// here.
    pub fn registered_slot(
        enclave: &dyn EnclaveOperations,
        attester: &AttesterKey,
    ) -> RegistrationSlot {
        let slot = RegistrationSlot::empty();
        let registration = attester.sign(RegistrationPayload {
            enclave_public_key: enclave.public_key(),
            measurements: vec![enclave.identity_report().measurement.clone()],
            platform_tcb: vec![],
            rm_digest: *enclave.rm_digest(),
            attester_public_key: [0; ATTESTER_PUBLIC_KEY_LEN],
            enclave_attester_sig: None,
        });
        slot.install(registration, enclave)
            .expect("a registration of this enclave certifies it");
        slot
    }

    /// A signer over `enclave`, registered under `attester`'s key and
    /// sending requests for its address.
    pub fn registered_signer(
        enclave: Arc<dyn EnclaveOperations>,
        attester: &AttesterKey,
    ) -> RequestSigner {
        let slot = registered_slot(enclave.as_ref(), attester);
        RequestSigner::new(enclave, slot, *attester.address().as_bytes())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // test code: a panic is the report

    use ed25519_dalek::{Signature, VerifyingKey};

    use bdp_seal_codec::domain::{
        tagged_message, TAG_EVALUATE_PAGE, TAG_FINGERPRINT_CLAIM, TAG_SEAL_REQUEST,
    };
    use bdp_seal_codec::request::SealRequestFields;

    use super::test_util::{registered_signer, registered_slot, StandInEnclave};
    use super::*;
    use crate::registration::AttesterKey;

    fn enclave() -> Arc<dyn EnclaveOperations> {
        Arc::new(StandInEnclave::new([0x21; 32]))
    }

    fn attester() -> AttesterKey {
        AttesterKey::from_seed([0x11; 32]).unwrap()
    }

    fn seal_fields(attester: &[u8; 20]) -> SealRequestFields<'_> {
        SealRequestFields {
            attester,
            ctx: &[0xC7; 32],
            seal_id: &[0x51; 32],
            count: 42,
            f_fold: &[0xF0; 32],
            pool_epoch: 9,
        }
    }

    /// The signature verifies, under the key the request names, over exactly
    /// the bytes the service rebuilds: `DST ‖ 0x17 ‖ body` for a seal,
    /// `DST ‖ 0x18 ‖ body` for an evaluate page and `DST ‖ 0x19 ‖ body` for
    /// a fingerprint claim.
    #[test]
    fn test_signatures_verify_over_the_service_bytes() {
        let signer = registered_signer(enclave(), &attester());
        let address = signer.attester();

        let fields = seal_fields(&address);
        let sig = signer.sign_seal_request(&fields).unwrap();
        let key = VerifyingKey::from_bytes(&sig.enclave_pk).unwrap();
        key.verify_strict(
            &fields.signing_message(),
            &Signature::from_bytes(&sig.signature),
        )
        .unwrap();

        let page = signer.sign_evaluate_page(b"body").unwrap();
        key.verify_strict(
            &tagged_message(TAG_EVALUATE_PAGE, b"body"),
            &Signature::from_bytes(&page.signature),
        )
        .unwrap();
        let claim = signer.sign_fingerprint_claim(b"body").unwrap();
        key.verify_strict(
            &tagged_message(TAG_FINGERPRINT_CLAIM, b"body"),
            &Signature::from_bytes(&claim.signature),
        )
        .unwrap();
        // The tags keep the statements apart: a page signature is neither a
        // claim nor a seal signature over the same body.
        for other in [TAG_FINGERPRINT_CLAIM, TAG_SEAL_REQUEST] {
            assert!(key
                .verify_strict(
                    &tagged_message(other, b"body"),
                    &Signature::from_bytes(&page.signature)
                )
                .is_err());
        }
    }

    /// Unregistered, nothing is signed: the service would refuse it, and a
    /// refusal spends what the request carried.
    #[test]
    fn test_an_unregistered_deployment_signs_nothing() {
        let address = *attester().address().as_bytes();
        let signer = RequestSigner::new(enclave(), RegistrationSlot::empty(), address);
        assert_eq!(signer.ready(), Err(RequestSignError::Unregistered));
        assert_eq!(
            signer.sign_seal_request(&seal_fields(&address)),
            Err(RequestSignError::Unregistered)
        );
        assert_eq!(
            signer.sign_evaluate_page(b"page"),
            Err(RequestSignError::Unregistered)
        );
        assert_eq!(
            signer.sign_fingerprint_claim(b"claim"),
            Err(RequestSignError::Unregistered)
        );
    }

    /// A registration under another attester than the configured one is as
    /// good as none: L2 records that attester, and the service compares.
    #[test]
    fn test_a_registration_for_another_attester_signs_nothing() {
        let enclave = enclave();
        let slot = registered_slot(enclave.as_ref(), &attester());
        let configured = [0xB0; 20];
        let signer = RequestSigner::new(enclave, slot, configured);
        assert!(matches!(
            signer.sign_seal_request(&seal_fields(&configured)),
            Err(RequestSignError::AnotherAttester { .. })
        ));
    }

    /// A slot filled after the signer was built takes effect at once: the
    /// signer reads the slot the startup code installs into.
    #[test]
    fn test_the_signer_follows_its_slot() {
        let enclave = enclave();
        let slot = RegistrationSlot::empty();
        let signer = RequestSigner::new(
            Arc::clone(&enclave),
            slot.clone(),
            *attester().address().as_bytes(),
        );
        assert!(signer.ready().is_err());
        let filled = registered_slot(enclave.as_ref(), &attester());
        slot.install(filled.current().unwrap(), enclave.as_ref())
            .unwrap();
        assert_eq!(signer.ready(), Ok(()));
    }
}
