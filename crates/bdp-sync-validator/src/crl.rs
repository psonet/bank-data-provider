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

/// The only PEM block type a revocation list is carried in (RFC 5280).
const CRL_PEM_LABEL: &str = "X509 CRL";

/// Normalize a file holding one DER CRL, or one or more PEM CRL blocks
/// (`-----BEGIN X509 CRL-----`), to a list of DER CRLs.
///
/// Every result parses as a `CertificateList`, so a file that is not a
/// revocation list — a certificate, an empty body, anything else — is an
/// error here rather than a check that quietly finds nothing later. A PEM
/// input must carry `X509 CRL` blocks; another block type is refused
/// naming what was found.
pub fn crl_ders(bytes: &[u8]) -> Result<Vec<Vec<u8>>, CrlError> {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Err(CrlError::InvalidCrl("input is empty".into()));
    }
    let text = String::from_utf8_lossy(bytes);
    let out = if text.contains("-----BEGIN") {
        pem_crl_ders(&text)?
    } else {
        vec![bytes.to_vec()]
    };
    for der in &out {
        CertificateList::from_der(der)
            .map_err(|e| CrlError::InvalidCrl(format!("not a certificate revocation list: {e}")))?;
    }
    Ok(out)
}

/// The `X509 CRL` blocks of a PEM input, as DER.
fn pem_crl_ders(text: &str) -> Result<Vec<Vec<u8>>, CrlError> {
    use base64::Engine as _;
    let mut out = Vec::new();
    let mut body: Option<String> = None;
    for line in text.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("-----BEGIN ") {
            let label = rest.trim_end_matches('-').trim();
            if label != CRL_PEM_LABEL {
                return Err(CrlError::InvalidCrl(format!(
                    "expected -----BEGIN {CRL_PEM_LABEL}----- blocks, found '{label}'"
                )));
            }
            body = Some(String::new());
        } else if line.starts_with("-----END") {
            if let Some(b) = body.take() {
                out.push(
                    base64::engine::general_purpose::STANDARD
                        .decode(b.as_bytes())
                        .map_err(|e| {
                            CrlError::InvalidCrl(format!("PEM body is not base64: {e}"))
                        })?,
                );
            }
        } else if let Some(b) = body.as_mut() {
            b.push_str(line);
        }
    }
    if out.is_empty() {
        return Err(CrlError::InvalidCrl("no CRL block in PEM input".into()));
    }
    Ok(out)
}

/// The first CRL of [`crl_ders`]; for inputs known to hold one.
pub fn crl_der(bytes: &[u8]) -> Result<Vec<u8>, CrlError> {
    crl_ders(bytes).map(|mut v| v.swap_remove(0))
}

/// Check the chain `[VEK, ASK, ARK]` (DER) against `crls` (DER).
///
/// Every CRL whose issuer is the chain's ARK is verified under the ARK and
/// consulted: the chain is revoked if **any** of them names its ASK or ARK
/// (a stale list kept next to a fresh one cannot shadow it). `current` is
/// true only if at least one consulted list is not past its `nextUpdate`
/// at `now`. Returns `RevocationFacts::NotChecked` when no CRL names this
/// ARK, so the policy decides whether that is acceptable.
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
    now: SystemTime,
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

    let mut consulted = 0usize;
    let mut any_current = false;
    let mut latest_next_update: Option<SystemTime> = None;
    let mut revoked_hit: Option<RevocationFacts> = None;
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
        consulted += 1;
        check_crl_extensions(&crl)?;

        let next_update = crl
            .tbs_cert_list
            .next_update
            .map(|t| SystemTime::UNIX_EPOCH + Duration::from_secs(t.to_unix_duration().as_secs()));
        match next_update {
            // A list without a next update never expires by its own terms.
            None => any_current = true,
            Some(t) => {
                if t > now {
                    any_current = true;
                }
                if latest_next_update.is_none_or(|l| t > l) {
                    latest_next_update = Some(t);
                }
            }
        }
        let revoked: Vec<Vec<u8>> = crl
            .tbs_cert_list
            .revoked_certificates
            .unwrap_or_default()
            .into_iter()
            .map(|r| r.serial_number.as_bytes().to_vec())
            .collect();
        for (which, cert) in [("ASK", &ask), ("ARK", &ark)] {
            let serial = cert.tbs_certificate.serial_number.as_bytes();
            if revoked.iter().any(|r| r == serial) && revoked_hit.is_none() {
                revoked_hit = Some(RevocationFacts::Revoked {
                    which: which.to_string(),
                    serial: hex::encode(serial),
                });
            }
        }
    }
    if consulted == 0 {
        return Ok(RevocationCheck {
            facts: RevocationFacts::NotChecked,
            next_update: None,
        });
    }
    Ok(RevocationCheck {
        facts: revoked_hit.unwrap_or(RevocationFacts::Checked {
            current: any_current,
        }),
        next_update: latest_next_update,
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
        let check = check_revocation(&pki().chain, &[crl], SystemTime::now()).unwrap();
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
        let check =
            check_revocation(&pki().chain, std::slice::from_ref(&crl), SystemTime::now()).unwrap();
        assert_eq!(check.facts, RevocationFacts::Checked { current: true });

        // A CRL by an unrelated issuer says nothing about this chain.
        let foreign = pki().crl_by_other_root(&[2]);
        let check = check_revocation(
            &pki().chain,
            std::slice::from_ref(&foreign),
            SystemTime::now(),
        )
        .unwrap();
        assert_eq!(check.facts, RevocationFacts::NotChecked);

        // Order does not matter: the matching one is found.
        let check = check_revocation(&pki().chain, &[foreign, crl], SystemTime::now()).unwrap();
        assert_eq!(check.facts, RevocationFacts::Checked { current: true });

        assert_eq!(
            check_revocation(&pki().chain, &[], SystemTime::now())
                .unwrap()
                .facts,
            RevocationFacts::NotChecked
        );
    }

    #[test]
    fn test_crl_that_names_the_ark_but_is_not_signed_by_it_is_refused() {
        let forged = pki().forged_crl(&[]);
        assert_eq!(
            check_revocation(&pki().chain, &[forged], SystemTime::now()),
            Err(CrlError::BadSignature)
        );
        assert!(matches!(
            check_revocation(&pki().chain, &[b"garbage".to_vec()], SystemTime::now()),
            Err(CrlError::InvalidCrl(_))
        ));
    }

    /// RFC 5280 §5.2: a list this verifier cannot interpret in full is not
    /// evidence that a serial is unrevoked.
    #[test]
    fn test_a_crl_with_a_critical_extension_is_refused() {
        let partitioned = pki().crl_with_critical_extension(&[]);
        assert_eq!(
            check_revocation(&pki().chain, &[partitioned], SystemTime::now()),
            Err(CrlError::UnsupportedCriticalExtension(
                "2.5.29.28 (issuing distribution point)".into()
            ))
        );

        // The non-critical extensions a real list carries are fine.
        let numbered = pki().crl_with_crl_number(&[]);
        assert_eq!(
            check_revocation(&pki().chain, &[numbered], SystemTime::now())
                .expect("a non-critical extension is accepted")
                .facts,
            RevocationFacts::Checked { current: true }
        );
    }

    #[test]
    fn test_every_matching_crl_is_consulted_and_staleness_is_reported() {
        // A stale, clean list next to a fresh one naming the ASK: revoked,
        // whatever the order.
        let clean = pki().crl(&[]);
        let revoking = pki().crl(&[2]);
        for order in [
            vec![clean.clone(), revoking.clone()],
            vec![revoking.clone(), clean.clone()],
        ] {
            let check = check_revocation(&pki().chain, &order, SystemTime::now()).unwrap();
            assert!(
                matches!(check.facts, RevocationFacts::Revoked { .. }),
                "{order:?}"
            );
        }
        // Past every list's nextUpdate: consulted but not current.
        let far_future = SystemTime::now() + std::time::Duration::from_secs(400 * 86_400);
        let check = check_revocation(&pki().chain, &[clean], far_future).unwrap();
        assert_eq!(check.facts, RevocationFacts::Checked { current: false });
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
        // Several blocks in one file all come through.
        let two = format!("{pem}{pem}");
        assert_eq!(crl_ders(two.as_bytes()).unwrap(), vec![der.clone(), der]);
    }

    /// Only revocation lists get through: not a certificate, not an empty
    /// body, not another PEM block type, not an empty file (AR-2 — the
    /// prover reads its `amd_crl_file` through this).
    #[test]
    fn test_only_crls_are_accepted() {
        use base64::Engine as _;
        let engine = base64::engine::general_purpose::STANDARD;
        let certificate = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            engine.encode(&pki().chain[2])
        );
        let err = crl_ders(certificate.as_bytes()).unwrap_err();
        assert!(
            matches!(err, CrlError::InvalidCrl(ref m) if m.contains("X509 CRL")),
            "{err}"
        );
        // The same certificate as bare DER is not a CRL either.
        assert!(matches!(
            crl_ders(&pki().chain[2]),
            Err(CrlError::InvalidCrl(_))
        ));
        for empty in [
            b"-----BEGIN X509 CRL-----\n-----END X509 CRL-----\n".as_slice(),
            b"".as_slice(),
            b"  \n".as_slice(),
        ] {
            assert!(
                matches!(crl_ders(empty), Err(CrlError::InvalidCrl(_))),
                "{}",
                String::from_utf8_lossy(empty)
            );
        }
        assert!(matches!(
            crl_ders(b"-----BEGIN NOTHING\n"),
            Err(CrlError::InvalidCrl(_))
        ));
    }
}
