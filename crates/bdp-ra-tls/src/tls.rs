//! rustls glue: verifiers that accept only attested peers, and configs.

use std::sync::{Arc, Mutex};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::crypto::{ring, verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    ClientConfig, CommonState, DigitallySignedStruct, DistinguishedName, ServerConfig,
    SignatureScheme,
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use tracing::debug;

use crate::cert::TlsIdentity;
use crate::verify::{verify_peer_certificate, PeerIdentity, PeerPolicy};
use crate::RaTlsError;

/// A rustls certificate verifier that trusts no CA: a peer is accepted iff
/// its certificate carries evidence that verifies under the [`PeerPolicy`].
///
/// What the handshake verified is kept, keyed by the certificate, so that
/// the code running after the handshake can read the peer's identity
/// without verifying the chain a second time
/// ([`RaTlsVerifier::verified_identity`]).
pub struct RaTlsVerifier {
    policy: PeerPolicy,
    algorithms: WebPkiSupportedAlgorithms,
    /// Identities the handshake verified, oldest first; taken by
    /// `verified_identity`. Bounded so handshakes that fail after the
    /// certificate check cannot grow it.
    verified: Mutex<Vec<(Vec<u8>, PeerIdentity)>>,
}

/// Verified identities kept for post-handshake pickup.
const VERIFIED_CAPACITY: usize = 64;

impl std::fmt::Debug for RaTlsVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RaTlsVerifier")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl RaTlsVerifier {
    /// A verifier for `policy` using the ring provider's signature schemes.
    pub fn new(policy: PeerPolicy) -> Self {
        Self {
            policy,
            algorithms: provider().signature_verification_algorithms,
            verified: Mutex::new(Vec::new()),
        }
    }

    /// The policy this verifier enforces.
    pub fn policy(&self) -> &PeerPolicy {
        &self.policy
    }

    /// After a handshake on `conn`, what the peer proved.
    ///
    /// Returns the identity the handshake verified for the presented
    /// certificate, once. When none is held (a resumed session, or a
    /// connection this verifier did not check) the certificate is verified
    /// here, so the answer is the same either way.
    pub fn verified_identity(&self, conn: &CommonState) -> Result<PeerIdentity, RaTlsError> {
        let certs = conn.peer_certificates().ok_or(RaTlsError::NoEvidence)?;
        let end_entity = certs.first().ok_or(RaTlsError::NoEvidence)?;
        if let Some(identity) = self.take_verified(end_entity.as_ref()) {
            return Ok(identity);
        }
        verify_peer_certificate(end_entity, &self.policy)
    }

    fn remember(&self, end_entity: &[u8], identity: PeerIdentity) {
        let mut verified = self
            .verified
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        verified.retain(|(cert, _)| cert != end_entity);
        if verified.len() >= VERIFIED_CAPACITY {
            verified.remove(0);
        }
        verified.push((end_entity.to_vec(), identity));
    }

    fn take_verified(&self, end_entity: &[u8]) -> Option<PeerIdentity> {
        let mut verified = self
            .verified
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let at = verified.iter().position(|(cert, _)| cert == end_entity)?;
        Some(verified.remove(at).1)
    }

    fn check(&self, end_entity: &CertificateDer<'_>) -> Result<(), rustls::Error> {
        match verify_peer_certificate(end_entity, &self.policy) {
            Ok(identity) => {
                debug!(
                    platform = ?identity.platform,
                    enclave_type = %identity.enclave_type,
                    "RA-TLS peer accepted"
                );
                self.remember(end_entity.as_ref(), identity);
                Ok(())
            }
            Err(e) => {
                debug!(error = %e, "RA-TLS peer rejected");
                Err(rustls::Error::General(format!("RA-TLS: {e}")))
            }
        }
    }
}

impl ServerCertVerifier for RaTlsVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.check(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

impl ClientCertVerifier for RaTlsVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.check(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn provider() -> CryptoProvider {
    ring::default_provider()
}

/// A client configuration presenting `identity` and accepting only servers
/// that satisfy `policy`.
pub fn client_config(
    identity: &TlsIdentity,
    policy: PeerPolicy,
) -> Result<ClientConfig, RaTlsError> {
    client_config_with_verifier(identity, policy).map(|(config, _)| config)
}

/// [`client_config`], also handing back the verifier so the caller can
/// read what the handshake verified ([`RaTlsVerifier::verified_identity`]).
pub fn client_config_with_verifier(
    identity: &TlsIdentity,
    policy: PeerPolicy,
) -> Result<(ClientConfig, Arc<RaTlsVerifier>), RaTlsError> {
    let verifier = Arc::new(RaTlsVerifier::new(policy));
    let config = ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::<RaTlsVerifier>::clone(&verifier))
        .with_client_auth_cert(
            vec![identity.certificate.clone()],
            identity.private_key.clone_key(),
        )?;
    Ok((config, verifier))
}

/// A server configuration presenting `identity` and requiring clients that
/// satisfy `policy`.
pub fn server_config(
    identity: &TlsIdentity,
    policy: PeerPolicy,
) -> Result<ServerConfig, RaTlsError> {
    server_config_with_verifier(identity, policy).map(|(config, _)| config)
}

/// [`server_config`], also handing back the verifier so the caller can
/// read what the handshake verified ([`RaTlsVerifier::verified_identity`]).
pub fn server_config_with_verifier(
    identity: &TlsIdentity,
    policy: PeerPolicy,
) -> Result<(ServerConfig, Arc<RaTlsVerifier>), RaTlsError> {
    let verifier = Arc::new(RaTlsVerifier::new(policy));
    let config = ServerConfig::builder_with_provider(Arc::new(provider()))
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(Arc::<RaTlsVerifier>::clone(&verifier))
        .with_single_cert(
            vec![identity.certificate.clone()],
            identity.private_key.clone_key(),
        )?;
    Ok((config, verifier))
}

/// After a handshake, what the peer proved. Re-runs the certificate
/// verification on the presented certificate under `policy`; a caller
/// holding the verifier reads the handshake's own result instead
/// ([`RaTlsVerifier::verified_identity`]).
pub fn peer_identity(conn: &CommonState, policy: &PeerPolicy) -> Result<PeerIdentity, RaTlsError> {
    let certs = conn.peer_certificates().ok_or(RaTlsError::NoEvidence)?;
    let end_entity = certs.first().ok_or(RaTlsError::NoEvidence)?;
    verify_peer_certificate(end_entity, policy)
}
