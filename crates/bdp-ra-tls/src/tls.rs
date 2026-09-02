//! rustls glue: verifiers that accept only attested peers, and configs.

use std::sync::Arc;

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
pub struct RaTlsVerifier {
    policy: PeerPolicy,
    algorithms: WebPkiSupportedAlgorithms,
}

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
        }
    }

    /// The policy this verifier enforces.
    pub fn policy(&self) -> &PeerPolicy {
        &self.policy
    }

    fn check(&self, end_entity: &CertificateDer<'_>) -> Result<(), rustls::Error> {
        match verify_peer_certificate(end_entity, &self.policy) {
            Ok(identity) => {
                debug!(
                    platform = ?identity.platform,
                    enclave_type = %identity.enclave_type,
                    "RA-TLS peer accepted"
                );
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
    let config = ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(RaTlsVerifier::new(policy)))
        .with_client_auth_cert(
            vec![identity.certificate.clone()],
            identity.private_key.clone_key(),
        )?;
    Ok(config)
}

/// A server configuration presenting `identity` and requiring clients that
/// satisfy `policy`.
pub fn server_config(
    identity: &TlsIdentity,
    policy: PeerPolicy,
) -> Result<ServerConfig, RaTlsError> {
    let config = ServerConfig::builder_with_provider(Arc::new(provider()))
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(Arc::new(RaTlsVerifier::new(policy)))
        .with_single_cert(
            vec![identity.certificate.clone()],
            identity.private_key.clone_key(),
        )?;
    Ok(config)
}

/// After a handshake, what the peer proved. Re-runs the certificate
/// verification on the presented certificate under `policy`.
pub fn peer_identity(conn: &CommonState, policy: &PeerPolicy) -> Result<PeerIdentity, RaTlsError> {
    let certs = conn.peer_certificates().ok_or(RaTlsError::NoEvidence)?;
    let end_entity = certs.first().ok_or(RaTlsError::NoEvidence)?;
    verify_peer_certificate(end_entity, policy)
}
