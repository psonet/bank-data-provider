//! Issuing an attested certificate for a fresh TLS key.

use rcgen::{CertificateParams, CustomExtension, KeyPair};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::{ra_tls_report_data, Attester, Evidence, RaTlsError, EVIDENCE_EXTENSION_OID};

/// Subject alternative name every enclave certificate carries. Peers are
/// not identified by name — the evidence is the identity — but rustls
/// requires one for the server side.
pub const ENCLAVE_SAN: &str = "bdp-enclave";

/// A self-issued certificate, its private key, and the evidence embedded in
/// it.
pub struct TlsIdentity {
    /// The DER certificate to present.
    pub certificate: CertificateDer<'static>,
    /// The PKCS#8 private key.
    pub private_key: PrivateKeyDer<'static>,
    /// The evidence the certificate carries.
    pub evidence: Evidence,
}

impl std::fmt::Debug for TlsIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsIdentity")
            .field("certificate_len", &self.certificate.len())
            .field("evidence", &self.evidence)
            .finish_non_exhaustive()
    }
}

/// Generate a P-256 TLS key, bind it with a fresh report from `attester`,
/// and wrap both in a self-signed certificate carrying the evidence.
pub fn issue_identity(attester: &dyn Attester) -> Result<TlsIdentity, RaTlsError> {
    let key_pair = KeyPair::generate().map_err(|e| RaTlsError::Issuance(e.to_string()))?;
    let rm_digest = attester.manifest().digest();
    let report_data = ra_tls_report_data(key_pair.public_key_raw(), &rm_digest);
    let evidence = attester.evidence(&report_data)?;

    let mut params = CertificateParams::new(vec![ENCLAVE_SAN.to_string()])
        .map_err(|e| RaTlsError::Issuance(e.to_string()))?;
    params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            EVIDENCE_EXTENSION_OID,
            evidence.to_bytes(),
        ));
    let certificate = params
        .self_signed(&key_pair)
        .map_err(|e| RaTlsError::Issuance(e.to_string()))?;

    Ok(TlsIdentity {
        certificate: certificate.der().clone(),
        private_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der())),
        evidence,
    })
}
