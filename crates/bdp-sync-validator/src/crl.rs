//! Revocation of the SEV-SNP certificate chain (RFC-0016 stage 3).
//!
//! AMD publishes, per product, a CRL signed by the ARK that lists revoked
//! ASK (and ARK) certificates. A verifier that holds it checks the chain's
//! ASK and ARK serial numbers against it before trusting the report; a
//! verifier that does not hold one cannot know, and the production policy
//! says so ([`crate::policy::PolicyViolation::NoRevocationList`]).
//!
//! The CRL is matched to a chain by issuer: its `issuer` must equal the
//! ARK's subject, and its signature must verify under the ARK's key. A
//! CRL that names another issuer is ignored; one that names this ARK but
//! does not verify is an error, never a pass.

use std::fmt;
use std::time::{Duration, SystemTime};

use rsa::pkcs8::DecodePublicKey as _;
use rsa::signature::Verifier as _;
use sha2::{Sha256, Sha384};
use x509_cert::crl::CertificateList;
use x509_cert::der::{Decode as _, Encode as _};
use x509_cert::Certificate;

use crate::policy::RevocationFacts;

/// Why a revocation check could not be made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrlError {
    /// A certificate of the chain did not parse.
    InvalidCertificate(String),
    /// A CRL did not parse (neither PEM nor DER).
    InvalidCrl(String),
    /// A CRL names this chain's ARK as issuer but its signature does not
    /// verify under the ARK's key.
    BadSignature,
    /// The CRL's signature algorithm is not one this verifier implements.
    UnsupportedAlgorithm(String),
    /// The CRL carries a critical extension this verifier does not
    /// implement (RFC 5280 §5.2). A partitioned or delta list covers less
    /// than the whole issuer, so "not on it" would not mean "not revoked".
    UnsupportedCriticalExtension(String),
}

impl fmt::Display for CrlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCertificate(e) => write!(f, "chain certificate: {e}"),
            Self::InvalidCrl(e) => write!(f, "CRL: {e}"),
            Self::BadSignature => {
                f.write_str("CRL signature does not verify under the chain's ARK")
            }
            Self::UnsupportedAlgorithm(oid) => {
                write!(f, "CRL signature algorithm {oid} not supported")
            }
            Self::UnsupportedCriticalExtension(ext) => {
                write!(
                    f,
                    "CRL has a critical extension this verifier does not implement: {ext}"
                )
            }
        }
    }
}

impl std::error::Error for CrlError {}

/// What the CRL check found for a chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationCheck {
    pub facts: RevocationFacts,
    /// The matching CRL's `nextUpdate`, if it states one: after this time
    /// the list should be refreshed.
    pub next_update: Option<SystemTime>,
}

/// Normalize a CRL given as PEM (`-----BEGIN X509 CRL-----`) or DER to DER.
pub fn crl_der(bytes: &[u8]) -> Result<Vec<u8>, CrlError> {
    let text = String::from_utf8_lossy(bytes);
    if text.contains("-----BEGIN") {
        let body: String = text
            .lines()
            .map(str::trim)
            .skip_while(|l| !l.starts_with("-----BEGIN"))
            .skip(1)
            .take_while(|l| !l.starts_with("-----END"))
            .collect();
        use base64::Engine as _;
        return base64::engine::general_purpose::STANDARD
            .decode(body.as_bytes())
            .map_err(|e| CrlError::InvalidCrl(format!("PEM body is not base64: {e}")));
    }
    Ok(bytes.to_vec())
}

/// Check the chain `[VEK, ASK, ARK]` (DER) against `crls` (DER).
///
/// The chain must already be verified to a trusted root — this function
/// only asks whether its issuer revoked it, and it authenticates the CRL
/// under the ARK **the chain itself carries**. On an unverified chain
/// that is an attacker's ARK saying nothing is revoked.
///
/// Returns `RevocationFacts::NotChecked` when no CRL names this ARK, so
/// the policy decides whether that is acceptable.
pub fn check_revocation(
    chain_der: &[Vec<u8>],
    crls: &[Vec<u8>],
) -> Result<RevocationCheck, CrlError> {
    let [_, ask_der, ark_der] = chain_der else {
        return Err(CrlError::InvalidCertificate(format!(
            "chain must be [VEK, ASK, ARK], got {} certificates",
            chain_der.len()
        )));
    };
    let ask =
        Certificate::from_der(ask_der).map_err(|e| CrlError::InvalidCertificate(e.to_string()))?;
    let ark =
        Certificate::from_der(ark_der).map_err(|e| CrlError::InvalidCertificate(e.to_string()))?;
    let ark_subject = ark
        .tbs_certificate
        .subject
        .to_der()
        .map_err(|e| CrlError::InvalidCertificate(e.to_string()))?;
    let ark_spki = ark
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|e| CrlError::InvalidCertificate(e.to_string()))?;
    let ark_key = rsa::RsaPublicKey::from_public_key_der(&ark_spki)
        .map_err(|e| CrlError::InvalidCertificate(format!("ARK key is not RSA: {e}")))?;

    for der in crls {
        let crl =
            CertificateList::from_der(der).map_err(|e| CrlError::InvalidCrl(e.to_string()))?;
        let issuer = crl
            .tbs_cert_list
            .issuer
            .to_der()
            .map_err(|e| CrlError::InvalidCrl(e.to_string()))?;
        if issuer != ark_subject {
            continue;
        }
        verify_crl_signature(&crl, &ark_key)?;
        check_crl_extensions(&crl)?;

        let next_update = crl
            .tbs_cert_list
            .next_update
            .map(|t| SystemTime::UNIX_EPOCH + Duration::from_secs(t.to_unix_duration().as_secs()));
        let revoked: Vec<Vec<u8>> = crl
            .tbs_cert_list
            .revoked_certificates
            .unwrap_or_default()
            .into_iter()
            .map(|r| r.serial_number.as_bytes().to_vec())
            .collect();
        for (which, cert) in [("ASK", &ask), ("ARK", &ark)] {
            let serial = cert.tbs_certificate.serial_number.as_bytes();
            if revoked.iter().any(|r| r == serial) {
                return Ok(RevocationCheck {
                    facts: RevocationFacts::Revoked {
                        which: which.to_string(),
                        serial: hex::encode(serial),
                    },
                    next_update,
                });
            }
        }
        return Ok(RevocationCheck {
            facts: RevocationFacts::Checked,
            next_update,
        });
    }
    Ok(RevocationCheck {
        facts: RevocationFacts::NotChecked,
        next_update: None,
    })
}

// AMD signs with RSASSA-PSS/SHA-384; the PKCS#1 v1.5 forms are accepted
// for a mirror that re-signs, and refused otherwise.
const OID_RSASSA_PSS: &str = "1.2.840.113549.1.1.10";
const OID_SHA256_WITH_RSA: &str = "1.2.840.113549.1.1.11";
const OID_SHA384_WITH_RSA: &str = "1.2.840.113549.1.1.12";

/// RFC 5280 §5.2: a CRL with a critical extension the verifier does not
/// implement must be rejected. This verifier implements none, so any
/// critical extension is refused — a delta CRL (`2.5.29.27`) or one
/// scoped by an issuing distribution point (`2.5.29.28`) does not cover
/// the whole issuer, and "not on this list" would not mean "not revoked".
/// The extensions AMD's own lists carry (authority key identifier, CRL
/// number) are non-critical and pass.
fn check_crl_extensions(crl: &CertificateList) -> Result<(), CrlError> {
    let Some(extensions) = crl.tbs_cert_list.crl_extensions.as_ref() else {
        return Ok(());
    };
    for extension in extensions {
        if extension.critical {
            let oid = extension.extn_id.to_string();
            let name = match oid.as_str() {
                OID_DELTA_CRL_INDICATOR => "delta CRL indicator",
                OID_ISSUING_DISTRIBUTION_POINT => "issuing distribution point",
                _ => "unrecognised",
            };
            return Err(CrlError::UnsupportedCriticalExtension(format!(
                "{oid} ({name})"
            )));
        }
    }
    Ok(())
}

const OID_DELTA_CRL_INDICATOR: &str = "2.5.29.27";
const OID_ISSUING_DISTRIBUTION_POINT: &str = "2.5.29.28";

fn verify_crl_signature(
    crl: &CertificateList,
    ark_key: &rsa::RsaPublicKey,
) -> Result<(), CrlError> {
    let tbs = crl
        .tbs_cert_list
        .to_der()
        .map_err(|e| CrlError::InvalidCrl(e.to_string()))?;
    let sig = crl
        .signature
        .as_bytes()
        .ok_or_else(|| CrlError::InvalidCrl("signature has unused bits".into()))?;
    let oid = crl.signature_algorithm.oid.to_string();
    let ok = match oid.as_str() {
        OID_RSASSA_PSS => {
            let key = rsa::pss::VerifyingKey::<Sha384>::new(ark_key.clone());
            rsa::pss::Signature::try_from(sig)
                .map(|s| key.verify(&tbs, &s).is_ok())
                .unwrap_or(false)
        }
        OID_SHA256_WITH_RSA => {
            let key = rsa::pkcs1v15::VerifyingKey::<Sha256>::new(ark_key.clone());
            rsa::pkcs1v15::Signature::try_from(sig)
                .map(|s| key.verify(&tbs, &s).is_ok())
                .unwrap_or(false)
        }
        OID_SHA384_WITH_RSA => {
            let key = rsa::pkcs1v15::VerifyingKey::<Sha384>::new(ark_key.clone());
            rsa::pkcs1v15::Signature::try_from(sig)
                .map(|s| key.verify(&tbs, &s).is_ok())
                .unwrap_or(false)
        }
        other => return Err(CrlError::UnsupportedAlgorithm(other.to_string())),
    };
    if ok {
        Ok(())
    } else {
        Err(CrlError::BadSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_pki::TestPki;

    fn pki() -> &'static TestPki {
        TestPki::get()
    }

    #[test]
    fn test_crl_naming_the_ask_revokes_the_chain() {
        let crl = pki().crl(&[2]);
        let check = check_revocation(&pki().chain, &[crl]).unwrap();
        assert_eq!(
            check.facts,
            RevocationFacts::Revoked {
                which: "ASK".into(),
                serial: "02".into()
            }
        );
        assert!(check.next_update.is_some());
    }

    #[test]
    fn test_crl_without_the_chain_passes_and_a_foreign_crl_is_ignored() {
        let crl = pki().crl(&[77, 78]);
        let check = check_revocation(&pki().chain, std::slice::from_ref(&crl)).unwrap();
        assert_eq!(check.facts, RevocationFacts::Checked);

        // A CRL by an unrelated issuer says nothing about this chain.
        let foreign = pki().crl_by_other_root(&[2]);
        let check = check_revocation(&pki().chain, std::slice::from_ref(&foreign)).unwrap();
        assert_eq!(check.facts, RevocationFacts::NotChecked);

        // Order does not matter: the matching one is found.
        let check = check_revocation(&pki().chain, &[foreign, crl]).unwrap();
        assert_eq!(check.facts, RevocationFacts::Checked);

        assert_eq!(
            check_revocation(&pki().chain, &[]).unwrap().facts,
            RevocationFacts::NotChecked
        );
    }

    #[test]
    fn test_crl_that_names_the_ark_but_is_not_signed_by_it_is_refused() {
        let forged = pki().forged_crl(&[]);
        assert_eq!(
            check_revocation(&pki().chain, &[forged]),
            Err(CrlError::BadSignature)
        );
        assert!(matches!(
            check_revocation(&pki().chain, &[b"garbage".to_vec()]),
            Err(CrlError::InvalidCrl(_))
        ));
    }

    /// RFC 5280 §5.2: a list this verifier cannot interpret in full is not
    /// evidence that a serial is unrevoked.
    #[test]
    fn test_a_crl_with_a_critical_extension_is_refused() {
        let partitioned = pki().crl_with_critical_extension(&[]);
        assert_eq!(
            check_revocation(&pki().chain, &[partitioned]),
            Err(CrlError::UnsupportedCriticalExtension(
                "2.5.29.28 (issuing distribution point)".into()
            ))
        );

        // The non-critical extensions a real list carries are fine.
        let numbered = pki().crl_with_crl_number(&[]);
        assert_eq!(
            check_revocation(&pki().chain, &[numbered])
                .expect("a non-critical extension is accepted")
                .facts,
            RevocationFacts::Checked
        );
    }

    #[test]
    fn test_pem_and_der_are_both_accepted() {
        use base64::Engine as _;
        let der = pki().crl(&[]);
        assert_eq!(crl_der(&der).unwrap(), der);
        let pem = format!(
            "-----BEGIN X509 CRL-----\n{}\n-----END X509 CRL-----\n",
            base64::engine::general_purpose::STANDARD.encode(&der)
        );
        assert_eq!(crl_der(pem.as_bytes()).unwrap(), der);
    }
}
