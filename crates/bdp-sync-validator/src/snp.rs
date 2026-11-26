//! AMD SEV-SNP attestation verification (design §4.1–4.3, RFC-0008 Stage 4).
//!
//! The mandatory checks of design §4.3 for the SNP profile:
//!
//! 1. **AMD chain.** The presented VCEK → ASK → ARK chain is internally
//!    valid (RSA-PSS signatures) and its ARK is one of the verifier's
//!    trusted roots — AMD's Milan/Genoa/Turin roots in production, an
//!    injected root in tests. The report's ECDSA-P384 signature verifies
//!    under the VCEK. Only the VCEK is in scope (RFC-0016): a VLEK chain
//!    verifies here — its ASVK is signed by the same ARK — but the key is
//!    issued per provider, not per chip, and its certificate carries no
//!    `hwID`, so nothing in it names the machine. The production policy
//!    therefore refuses a VLEK-signed report
//!    ([`crate::policy::PolicyViolation::SigningKeyNotSupported`]).
//! 2. **Identity binding.** `REPORT_DATA` is the RFC-0008 binding of the
//!    presented `enclave_public_key` and `rm_digest`.
//! 3. **Policy.** Measurement in the accepted set, `DEBUG`/`MIGRATE_MA`
//!    off, TCB components at or above their floors —
//!    [`crate::policy::AttestationPolicy`].
//!
//! The chip a report came from is taken from the leaf certificate's
//! `hwID` extension, not from the report alone: the host can set
//! `MASK_CHIP_ID`, and the firmware then writes zeros into `CHIP_ID` in
//! every report of that platform. The certificate is AMD's statement and
//! cannot be masked, so it is what `revoked_chip_ids` is matched against
//! (RFC-0016).
//!
//! Report replay across enclaves is closed by check 2: a replayed report
//! binds a key the replayer does not hold. Freshness against a challenge
//! nonce is a session-level concern (RA-TLS, later) and not part of the
//! per-payload verification.

use std::fmt;

use sev::certs::snp::{Certificate, Chain, Verifiable};
use sev::firmware::guest::AttestationReport as SnpReport;
use sev::parser::ByteParser;
use x509_cert::der::{asn1::OctetString, Decode as _};

use crate::attestation::verify_identity_binding;
use crate::crl::{check_revocation, CrlError, RevocationCheck};
use crate::error::AttestationVerificationError;
use crate::policy::{
    AttestationPolicy, PolicyBits, PolicyViolation, ReportFacts, ReportSigningKey, RevocationFacts,
};

// ── SnpRoots ─────────────────────────────────────────────────────────────

/// The ARK certificates a verifier trusts.
#[derive(Clone)]
pub struct SnpRoots {
    arks: Vec<Certificate>,
}

impl fmt::Debug for SnpRoots {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SnpRoots")
            .field("arks", &self.arks.len())
            .finish()
    }
}

impl SnpRoots {
    /// AMD's published root keys for the Milan, Genoa and Turin product
    /// lines, as shipped with the `sev` crate.
    pub fn amd() -> Result<Self, SnpVerificationError> {
        use sev::certs::snp::builtin::{genoa, milan, turin};
        let arks = [milan::ark(), genoa::ark(), turin::ark()]
            .into_iter()
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| SnpVerificationError::InvalidCertificate(e.to_string()))?;
        Ok(Self { arks })
    }

    /// Trust exactly these DER-encoded ARKs. For tests and private roots.
    pub fn from_der(arks: &[Vec<u8>]) -> Result<Self, SnpVerificationError> {
        let arks = arks
            .iter()
            .map(|der| Certificate::from_der(der))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| SnpVerificationError::InvalidCertificate(e.to_string()))?;
        Ok(Self { arks })
    }

    fn trusts(&self, ark: &Certificate) -> bool {
        self.arks.iter().any(|trusted| trusted == ark)
    }
}

// ── SnpVerificationError ─────────────────────────────────────────────────

/// Why an SEV-SNP report was rejected. Each §4.3 check has its own variant.
#[derive(Debug, thiserror::Error)]
pub enum SnpVerificationError {
    /// The bytes do not parse as an `ATTESTATION_REPORT`.
    #[error("malformed SEV-SNP report: {0}")]
    MalformedReport(String),
    /// The chain does not have exactly VEK, ASK, ARK.
    #[error("certificate chain must be [VEK, ASK, ARK], got {0} certificates")]
    ChainLength(usize),
    /// A certificate could not be decoded.
    #[error("invalid certificate: {0}")]
    InvalidCertificate(String),
    /// The revocation check could not be made (RFC-0016): a CRL that names
    /// this chain's root did not verify or did not parse.
    #[error("revocation check: {0}")]
    Revocation(CrlError),
    /// The chain's ARK is not a trusted root.
    #[error("chain roots to an ARK this verifier does not trust")]
    UntrustedRoot,
    /// The chain or the report signature did not verify.
    #[error("chain / report signature verification failed: {0}")]
    ChainVerification(String),
    /// The VEK's issuer names no AMD product line this verifier knows.
    #[error("VEK issuer `{0}` names no known AMD product line (Milan, Genoa, Turin)")]
    UnknownProduct(String),
    /// `REPORT_DATA` is not the identity binding of the presented key.
    #[error(transparent)]
    IdentityBinding(#[from] AttestationVerificationError),
    /// The report violates the attestation policy.
    #[error("attestation policy violated: {}", .0.iter().map(ToString::to_string).collect::<Vec<_>>().join("; "))]
    Policy(Vec<PolicyViolation>),
}

// ── SnpReportSummary ─────────────────────────────────────────────────────

/// The platform-neutral facts extracted from a chain-verified report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnpReportSummary {
    /// 48-byte launch measurement.
    pub measurement: Vec<u8>,
    /// `reported_tcb` components by name.
    pub platform_tcb: Vec<(String, u32)>,
    /// Guest policy flags.
    pub policy_bits: PolicyBits,
    /// The 64-byte `REPORT_DATA`.
    pub report_data: [u8; 64],
    /// Report structure version.
    pub version: u32,
    /// VMPL the report was requested at.
    pub vmpl: u32,
    /// The 64-byte `CHIP_ID` the report states. All zero when the host set
    /// `MASK_CHIP_ID`; see [`Self::cert_chip_id`] for the id AMD certified.
    pub chip_id: [u8; 64],
    /// The 64-byte `hwID` the signing VCEK binds, when it carries AMD's
    /// extension (RFC-0016). `None` for a certificate without one (a
    /// VLEK) or when no chain was parsed.
    pub cert_chip_id: Option<[u8; 64]>,
    /// Which platform key signed the report (`KEY_INFO.SIGNING_KEY`).
    pub signing_key: ReportSigningKey,
    /// What the revocation check found (RFC-0016); `NotChecked` unless
    /// the verifier passed CRLs.
    pub revocation: RevocationFacts,
    /// The consulted CRL's `nextUpdate`, when one was.
    pub crl_next_update: Option<std::time::SystemTime>,
}

impl SnpReportSummary {
    /// View as policy facts.
    pub fn facts(&self) -> ReportFacts<'_> {
        ReportFacts {
            measurement: &self.measurement,
            platform_tcb: &self.platform_tcb,
            policy_bits: self.policy_bits,
            vmpl: Some(self.vmpl),
            chip_id: Some(&self.chip_id),
            cert_chip_id: self.cert_chip_id.as_ref().map(|id| &id[..]),
            signing_key: Some(self.signing_key),
            revocation: self.revocation.clone(),
            local_signing_key: None,
        }
    }
}

// ── SnpProduct ───────────────────────────────────────────────────────────

/// The AMD EPYC product line a VEK was issued for.
///
/// AMD runs one ASK/ARK pair per product line and names the line in the
/// issuer of every VCEK and VLEK it signs (`CN=SEV-Milan`,
/// `CN=SEV-VLEK-Genoa`, …). The L2 enclave registry keys its TCB floors by
/// product line and needs the caller to name it; reading it out of the
/// certificate keeps the operator from naming the wrong one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SnpProduct {
    Milan,
    Genoa,
    Turin,
}

impl SnpProduct {
    /// The product line the VEK's issuer names.
    pub fn from_vek(vek_der: &[u8]) -> Result<Self, SnpVerificationError> {
        let cert = x509_cert::Certificate::from_der(vek_der)
            .map_err(|e| SnpVerificationError::InvalidCertificate(e.to_string()))?;
        // RFC 4514 rendering: `CN=SEV-Milan,O=Advanced Micro Devices,…`.
        let issuer = cert.tbs_certificate.issuer.to_string();
        issuer
            .split(',')
            .find_map(|part| part.trim().strip_prefix("CN="))
            .and_then(|cn| cn.rsplit('-').next())
            .and_then(|line| match line {
                "Milan" => Some(Self::Milan),
                "Genoa" => Some(Self::Genoa),
                "Turin" => Some(Self::Turin),
                _ => None,
            })
            .ok_or(SnpVerificationError::UnknownProduct(issuer))
    }

    /// The line's name as AMD spells it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Milan => "Milan",
            Self::Genoa => "Genoa",
            Self::Turin => "Turin",
        }
    }
}

impl fmt::Display for SnpProduct {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

// ── Verification ─────────────────────────────────────────────────────────

/// Check 1: parse the report, validate the chain to a trusted root, and
/// verify the report signature under the VEK.
pub fn verify_snp_report(
    report_bytes: &[u8],
    cert_chain: &[Vec<u8>],
    roots: &SnpRoots,
) -> Result<SnpReportSummary, SnpVerificationError> {
    let report = SnpReport::from_bytes(report_bytes)
        .map_err(|e| SnpVerificationError::MalformedReport(e.to_string()))?;

    let [vek, ask, ark] = cert_chain else {
        return Err(SnpVerificationError::ChainLength(cert_chain.len()));
    };
    let chain = Chain::from_der(ark, ask, vek)
        .map_err(|e| SnpVerificationError::InvalidCertificate(e.to_string()))?;

    // Pin the root before doing any signature work: an attacker-supplied
    // chain is internally consistent by construction.
    if !roots.trusts(&chain.ca.ark) {
        return Err(SnpVerificationError::UntrustedRoot);
    }

    // ARK self-signed, ARK signs ASK, ASK signs VEK, VEK signs the report.
    (&chain, &report)
        .verify()
        .map_err(|e| SnpVerificationError::ChainVerification(e.to_string()))?;

    // The chip id AMD certified for the leaf, which the host cannot mask.
    Ok(summarise(&report, certificate_hw_id(vek)?))
}

/// AMD's `hwID` extension of a VCEK certificate (SEV-SNP KDS): the chip
/// the key was issued for.
const OID_HW_ID: &str = "1.3.6.1.4.1.3704.1.4";

/// Length of a `CHIP_ID` / `hwID`.
const HW_ID_LEN: usize = 64;

/// The `hwID` a VCEK binds, or `None` when the certificate carries none.
///
/// AMD puts the 64 bytes directly in the extension value; a re-issuing
/// mirror may wrap them in a DER `OCTET STRING`, so both are accepted.
/// A VLEK certificate has no `hwID` — the policy decides whether an
/// unbound chip is acceptable
/// ([`crate::policy::PolicyViolation::ChipIdUnknown`]). A certificate
/// carrying the extension twice names two chips and is refused rather
/// than resolved by taking the first.
fn certificate_hw_id(vek_der: &[u8]) -> Result<Option<[u8; HW_ID_LEN]>, SnpVerificationError> {
    let cert = x509_cert::Certificate::from_der(vek_der)
        .map_err(|e| SnpVerificationError::InvalidCertificate(e.to_string()))?;
    let mut found = cert
        .tbs_certificate
        .extensions
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter(|e| e.extn_id.to_string() == OID_HW_ID);
    let Some(extension) = found.next() else {
        return Ok(None);
    };
    if found.next().is_some() {
        return Err(SnpVerificationError::InvalidCertificate(
            "certificate carries more than one hwID extension".to_string(),
        ));
    }

    let value = extension.extn_value.as_bytes();
    let unwrapped;
    // AMD's encoding has no DER header, so the length alone separates the
    // two forms — and a 62-byte OCTET STRING is itself 64 bytes long, so it
    // would be read as a raw id beginning `04 3e`. AMD issues no such
    // certificate, and the id it yields disagrees with the report's
    // `CHIP_ID` (`ChipIdMismatch`) unless the host masked that too.
    let raw = if value.len() == HW_ID_LEN {
        value
    } else {
        unwrapped = OctetString::from_der(value).map_err(|e| {
            SnpVerificationError::InvalidCertificate(format!(
                "hwID extension is {} bytes and is neither {HW_ID_LEN} raw bytes \
                 nor an OCTET STRING: {e}",
                value.len()
            ))
        })?;
        unwrapped.as_bytes()
    };
    let hw_id: [u8; HW_ID_LEN] = raw.try_into().map_err(|_| {
        SnpVerificationError::InvalidCertificate(format!(
            "hwID extension is {} bytes, expected {HW_ID_LEN}",
            raw.len()
        ))
    })?;
    Ok(Some(hw_id))
}

/// Checks 1–3 together: chain, identity binding, policy, with revocation
/// (RFC-0016).
///
/// `crls` are DER certificate revocation lists; the one issued by the
/// chain's ARK is verified under the ARK and consulted for the ASK and
/// ARK serials before the policy is evaluated. Pass `&[]` when the caller
/// holds none — a policy that requires the check then rejects
/// ([`crate::policy::PolicyViolation::NoRevocationList`]).
pub fn verify_snp_attestation_with_crls(
    report_bytes: &[u8],
    cert_chain: &[Vec<u8>],
    roots: &SnpRoots,
    enclave_public_key: &[u8; 32],
    rm_digest: &[u8; 32],
    policy: &AttestationPolicy,
    crls: &[Vec<u8>],
) -> Result<SnpReportSummary, SnpVerificationError> {
    let mut summary = verify_snp_report(report_bytes, cert_chain, roots)?;
    verify_identity_binding(enclave_public_key, rm_digest, &summary.report_data)?;
    if !crls.is_empty() {
        let RevocationCheck { facts, next_update } =
            check_revocation(cert_chain, crls, std::time::SystemTime::now())
                .map_err(SnpVerificationError::Revocation)?;
        summary.revocation = facts;
        summary.crl_next_update = next_update;
    }
    policy
        .evaluate(&summary.facts())
        .map_err(SnpVerificationError::Policy)?;
    Ok(summary)
}

fn summarise(report: &SnpReport, cert_chip_id: Option<[u8; HW_ID_LEN]>) -> SnpReportSummary {
    let tcb = report.reported_tcb;
    let mut platform_tcb = Vec::with_capacity(5);
    if let Some(fmc) = tcb.fmc {
        platform_tcb.push(("fmc".to_string(), u32::from(fmc)));
    }
    platform_tcb.push(("bootloader".to_string(), u32::from(tcb.bootloader)));
    platform_tcb.push(("tee".to_string(), u32::from(tcb.tee)));
    platform_tcb.push(("snp".to_string(), u32::from(tcb.snp)));
    platform_tcb.push(("microcode".to_string(), u32::from(tcb.microcode)));

    SnpReportSummary {
        measurement: report.measurement.to_vec(),
        platform_tcb,
        policy_bits: PolicyBits {
            debug_enabled: report.policy.debug_allowed(),
            migration_enabled: report.policy.migrate_ma_allowed(),
            smt_enabled: report.policy.smt_allowed(),
        },
        report_data: report.report_data,
        version: report.version,
        vmpl: report.vmpl,
        chip_id: report.chip_id,
        cert_chip_id,
        signing_key: match report.key_info.signing_key() {
            0 => ReportSigningKey::Vcek,
            1 => ReportSigningKey::Vlek,
            other => ReportSigningKey::Other(u8::try_from(other).unwrap_or(u8::MAX)),
        },
        revocation: RevocationFacts::NotChecked,
        crl_next_update: None,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::panic)] // test code: a panic is the report

    //! Chain logic against the generated AMD-shaped PKI of
    //! [`crate::test_pki`]: the verifier's real code runs against an
    //! injected root.

    use std::collections::BTreeMap;

    use super::*;
    use crate::attestation::identity_report_data;
    use crate::test_pki::{masked_chip_id_report, unsigned_report, TestPki, TEST_HW_ID};

    const MEASUREMENT: [u8; 48] = [0x4D; 48];
    const ENCLAVE_PK: [u8; 32] = [0x42; 32];
    const RM: [u8; 32] = [0x5A; 32];

    fn pki() -> &'static TestPki {
        TestPki::get()
    }

    fn signed(debug: bool, snp_svn: u8) -> Vec<u8> {
        pki().sign_report(unsigned_report(
            identity_report_data(&ENCLAVE_PK, &RM),
            MEASUREMENT,
            debug,
            snp_svn,
        ))
    }

    fn good_report() -> Vec<u8> {
        signed(false, 21)
    }

    fn roots() -> SnpRoots {
        pki().roots()
    }

    /// The unrelated root of the generated PKI, for the AMD fixture tests.
    pub(super) fn pki_other_ark() -> Vec<u8> {
        pki().other_ark.clone()
    }

    /// The production policy requires a revocation check (RFC-0016): every
    /// full verification here consults the test PKI's CRL, which revokes
    /// nothing unless a test says so.
    fn verify_with_crl(
        report: &[u8],
        chain: &[Vec<u8>],
        roots: &SnpRoots,
        pk: &[u8; 32],
        rm: &[u8; 32],
        policy: &AttestationPolicy,
    ) -> Result<SnpReportSummary, SnpVerificationError> {
        verify_snp_attestation_with_crls(report, chain, roots, pk, rm, policy, &[pki().crl(&[])])
    }

    /// The policy violations a rejected verification reports, or a
    /// description of whatever happened instead, so that a failed
    /// assertion still says what it got.
    fn violations_of(
        result: Result<SnpReportSummary, SnpVerificationError>,
    ) -> Result<Vec<PolicyViolation>, String> {
        match result {
            Err(SnpVerificationError::Policy(violations)) => Ok(violations),
            Err(other) => Err(other.to_string()),
            Ok(_) => Err("the report was accepted".to_string()),
        }
    }

    #[test]
    fn test_revocation_is_checked_before_the_policy() {
        // The chain's ASK on the ARK's CRL: rejected, and the summary says
        // which certificate.
        let revoked_ask = pki().crl(&[2]);
        match verify_snp_attestation_with_crls(
            &good_report(),
            &pki().chain,
            &roots(),
            &ENCLAVE_PK,
            &RM,
            &production_policy(),
            &[revoked_ask],
        ) {
            Err(SnpVerificationError::Policy(v)) => assert!(matches!(
                v[..],
                [PolicyViolation::CertificateRevoked { .. }]
            )),
            other => panic!("expected CertificateRevoked, got {other:?}"),
        }

        // No CRL at all: the production policy refuses, the permissive one
        // does not.
        match verify_snp_attestation_with_crls(
            &good_report(),
            &pki().chain,
            &roots(),
            &ENCLAVE_PK,
            &RM,
            &production_policy(),
            &[],
        ) {
            Err(SnpVerificationError::Policy(v)) => {
                assert_eq!(v, vec![PolicyViolation::NoRevocationList]);
            }
            other => panic!("expected NoRevocationList, got {other:?}"),
        }
        let summary = verify_snp_attestation_with_crls(
            &good_report(),
            &pki().chain,
            &roots(),
            &ENCLAVE_PK,
            &RM,
            &AttestationPolicy::permissive(),
            &[],
        )
        .expect("permissive");
        assert_eq!(summary.revocation, RevocationFacts::NotChecked);

        // A forged CRL naming the ARK is an error, not a pass.
        assert!(matches!(
            verify_snp_attestation_with_crls(
                &good_report(),
                &pki().chain,
                &roots(),
                &ENCLAVE_PK,
                &RM,
                &AttestationPolicy::permissive(),
                &[pki().forged_crl(&[])],
            ),
            Err(SnpVerificationError::Revocation(CrlError::BadSignature))
        ));

        // The verifier's own chip revocation.
        let summary = verify_with_crl(
            &good_report(),
            &pki().chain,
            &roots(),
            &ENCLAVE_PK,
            &RM,
            &production_policy(),
        )
        .expect("good report");
        assert_eq!(
            summary.revocation,
            RevocationFacts::Checked { current: true }
        );
        assert!(summary.crl_next_update.is_some());
        let mut policy = production_policy();
        policy.revoked_chip_ids = vec![summary.chip_id.to_vec()];
        match verify_with_crl(
            &good_report(),
            &pki().chain,
            &roots(),
            &ENCLAVE_PK,
            &RM,
            &policy,
        ) {
            Err(SnpVerificationError::Policy(v)) => {
                assert!(matches!(v[..], [PolicyViolation::ChipRevoked { .. }]));
            }
            other => panic!("expected ChipRevoked, got {other:?}"),
        }
    }

    /// A host that masks the chip id must not thereby escape the
    /// verifier's chip revocation list (RFC-0016).
    #[test]
    fn test_masked_chip_id_does_not_escape_the_revocation_list() {
        let masked = pki().sign_report(masked_chip_id_report(
            identity_report_data(&ENCLAVE_PK, &RM),
            MEASUREMENT,
        ));
        let summary = verify_snp_report(&masked, &pki().chain, &roots()).expect("verify");
        assert_eq!(summary.chip_id, [0u8; 64]);
        // The certificate still says which chip it is.
        assert_eq!(summary.cert_chip_id, Some(TEST_HW_ID));

        let mut policy = AttestationPolicy::permissive();
        policy.revoked_chip_ids = vec![TEST_HW_ID.to_vec()];
        assert_eq!(
            violations_of(verify_with_crl(
                &masked,
                &pki().chain,
                &roots(),
                &ENCLAVE_PK,
                &RM,
                &policy
            )),
            Ok(vec![
                PolicyViolation::ChipIdMasked,
                PolicyViolation::ChipRevoked {
                    chip_id: TEST_HW_ID.to_vec()
                }
            ])
        );

        // The production policy refuses a masked id with no list at all.
        assert_eq!(
            violations_of(verify_with_crl(
                &masked,
                &pki().chain,
                &roots(),
                &ENCLAVE_PK,
                &RM,
                &production_policy(),
            )),
            Ok(vec![PolicyViolation::ChipIdMasked])
        );
    }

    #[test]
    fn test_hw_id_is_read_in_both_encodings() {
        // AMD's own encoding is the bare 64 bytes; a mirror may wrap them
        // in an OCTET STRING. Both name the same chip.
        for raw in [true, false] {
            let chain = pki().chain_with_hw_id(Some(TEST_HW_ID), raw);
            let summary = verify_snp_report(&good_report(), &chain, &roots()).expect("verify");
            assert_eq!(summary.cert_chip_id, Some(TEST_HW_ID), "raw={raw}");
            assert_eq!(summary.signing_key, ReportSigningKey::Vcek);
        }
    }

    /// The message a chain whose leaf carries `values` as its `hwID`
    /// extensions is refused with, or a description of whatever happened
    /// instead, so that a failed assertion still says what it got.
    fn hw_id_error(values: &[&[u8]]) -> String {
        let chain = pki().chain_with_hw_id_bytes(values);
        match verify_snp_report(&good_report(), &chain, &roots()) {
            Err(SnpVerificationError::InvalidCertificate(message)) => message,
            other => format!("expected InvalidCertificate, got {other:?}"),
        }
    }

    /// Neither encoding of the `hwID` extension may name anything but 64
    /// bytes, and a value that is no encoding at all is refused rather
    /// than truncated (RFC-0016).
    #[test]
    fn test_malformed_hw_id_extension_is_refused() {
        use x509_cert::der::Encode as _;

        // AMD's raw encoding one byte short: not 64 bytes, and not a DER
        // OCTET STRING either.
        let short: [u8; HW_ID_LEN - 1] = [0x11; HW_ID_LEN - 1];
        let message = hw_id_error(&[&short]);
        assert!(message.contains("is 63 bytes and is neither"), "{message}");

        // A mirror's OCTET STRING wrapping the wrong number of bytes.
        let wrapped = OctetString::new(short.to_vec())
            .expect("octets")
            .to_der()
            .expect("der");
        let message = hw_id_error(&[&wrapped]);
        assert!(message.contains("is 63 bytes, expected 64"), "{message}");

        // Neither form: a DER INTEGER.
        let message = hw_id_error(&[&[0x02, 0x01, 0x01]]);
        assert!(
            message.contains("neither 64 raw bytes nor an OCTET STRING"),
            "{message}"
        );
    }

    /// Two `hwID` extensions name two chips; taking the first would let
    /// whoever issued the certificate choose which one binds the report.
    #[test]
    fn test_duplicate_hw_id_extension_is_refused() {
        let other: [u8; HW_ID_LEN] = [0x22; HW_ID_LEN];
        let message = hw_id_error(&[&TEST_HW_ID, &other]);
        assert!(
            message.contains("more than one hwID extension"),
            "{message}"
        );
    }

    #[test]
    fn test_report_chip_id_must_match_the_certificate() {
        let chain = pki().chain_with_hw_id(Some([0x22; 64]), true);
        assert_eq!(
            violations_of(verify_snp_attestation_with_crls(
                &good_report(),
                &chain,
                &roots(),
                &ENCLAVE_PK,
                &RM,
                &AttestationPolicy::permissive(),
                &[],
            )),
            Ok(vec![PolicyViolation::ChipIdMismatch {
                report: TEST_HW_ID.to_vec(),
                certificate: vec![0x22; 64],
            }])
        );
    }

    /// A certificate without the extension (as a VLEK is) leaves the chip
    /// unidentified: acceptable while nothing depends on it, not under
    /// production or with a revocation list.
    #[test]
    fn test_a_certificate_without_hw_id_leaves_the_chip_unknown() {
        let chain = pki().chain_with_hw_id(None, true);
        let summary = verify_snp_report(&good_report(), &chain, &roots()).expect("verify");
        assert_eq!(summary.cert_chip_id, None);

        assert!(verify_snp_attestation_with_crls(
            &good_report(),
            &chain,
            &roots(),
            &ENCLAVE_PK,
            &RM,
            &AttestationPolicy::permissive(),
            &[],
        )
        .is_ok());

        assert_eq!(
            violations_of(verify_with_crl(
                &good_report(),
                &chain,
                &roots(),
                &ENCLAVE_PK,
                &RM,
                &production_policy(),
            )),
            Ok(vec![PolicyViolation::ChipIdUnknown])
        );
    }

    /// VLEK-signed reports are out of scope for this verifier: the chain
    /// verifies, but a VLEK is issued per provider and names no chip
    /// (RFC-0016).
    #[test]
    fn test_production_refuses_a_vlek_signed_report() {
        use sev::firmware::guest::KeyInfo;

        let mut report = unsigned_report(
            identity_report_data(&ENCLAVE_PK, &RM),
            MEASUREMENT,
            false,
            21,
        );
        // SIGNING_KEY is bits 4:2 of KEY_INFO; 1 is the VLEK.
        report.key_info = KeyInfo::from(1u32 << 2);
        let vlek_signed = pki().sign_report(report);

        let summary = verify_snp_report(&vlek_signed, &pki().chain, &roots()).expect("verify");
        assert_eq!(summary.signing_key, ReportSigningKey::Vlek);

        assert_eq!(
            violations_of(verify_with_crl(
                &vlek_signed,
                &pki().chain,
                &roots(),
                &ENCLAVE_PK,
                &RM,
                &production_policy(),
            )),
            Ok(vec![PolicyViolation::SigningKeyNotSupported {
                signing_key: ReportSigningKey::Vlek
            }])
        );
        // Permissive keeps today's behaviour.
        assert!(verify_snp_attestation_with_crls(
            &vlek_signed,
            &pki().chain,
            &roots(),
            &ENCLAVE_PK,
            &RM,
            &AttestationPolicy::permissive(),
            &[],
        )
        .is_ok());
    }

    fn production_policy() -> AttestationPolicy {
        let mut floor = BTreeMap::new();
        floor.insert("snp".to_string(), 20);
        AttestationPolicy::production(vec![MEASUREMENT.to_vec()], floor)
    }

    #[test]
    fn test_chain_and_report_signature_verify_against_injected_root() {
        let summary = verify_snp_report(&good_report(), &pki().chain, &roots()).expect("verify");
        assert_eq!(summary.measurement, MEASUREMENT.to_vec());
        assert_eq!(summary.report_data, identity_report_data(&ENCLAVE_PK, &RM));
        assert!(!summary.policy_bits.debug_enabled);
        assert!(summary.platform_tcb.contains(&("snp".to_string(), 21)));
    }

    #[test]
    fn test_full_verification_passes_production_policy() {
        verify_with_crl(
            &good_report(),
            &pki().chain,
            &roots(),
            &ENCLAVE_PK,
            &RM,
            &production_policy(),
        )
        .expect("verify");
    }

    #[test]
    fn test_untrusted_root_is_rejected_before_signature_work() {
        assert!(matches!(
            verify_snp_report(&good_report(), &pki().chain, &pki().other_roots()),
            Err(SnpVerificationError::UntrustedRoot)
        ));
    }

    #[test]
    fn test_amd_roots_load_and_reject_the_test_chain() {
        let amd = SnpRoots::amd().expect("AMD roots");
        assert!(matches!(
            verify_snp_report(&good_report(), &pki().chain, &amd),
            Err(SnpVerificationError::UntrustedRoot)
        ));
    }

    #[test]
    fn test_tampered_report_fails_signature() {
        let mut bytes = good_report();
        // Flip a byte inside the measurement.
        bytes[0x90] ^= 0x01;
        assert!(matches!(
            verify_snp_report(&bytes, &pki().chain, &roots()),
            Err(SnpVerificationError::ChainVerification(_))
        ));
    }

    #[test]
    fn test_swapped_ask_breaks_the_chain() {
        let mut chain = pki().chain.clone();
        chain[1] = pki().other_ark.clone();
        assert!(matches!(
            verify_snp_report(&good_report(), &chain, &roots()),
            Err(SnpVerificationError::ChainVerification(_))
        ));
    }

    #[test]
    fn test_wrong_chain_length_and_garbage_are_distinct_errors() {
        assert!(matches!(
            verify_snp_report(&good_report(), &pki().chain[..2], &roots()),
            Err(SnpVerificationError::ChainLength(2))
        ));
        assert!(matches!(
            verify_snp_report(&[0u8; 10], &pki().chain, &roots()),
            Err(SnpVerificationError::MalformedReport(_))
        ));
        let mut chain = pki().chain.clone();
        chain[0] = vec![0xFF; 5];
        assert!(matches!(
            verify_snp_report(&good_report(), &chain, &roots()),
            Err(SnpVerificationError::InvalidCertificate(_))
        ));
    }

    #[test]
    fn test_report_for_another_key_fails_identity_binding() {
        assert!(matches!(
            verify_with_crl(
                &good_report(),
                &pki().chain,
                &roots(),
                &[0x43; 32],
                &RM,
                &production_policy(),
            ),
            Err(SnpVerificationError::IdentityBinding(_))
        ));
    }

    #[test]
    fn test_debug_bit_fails_policy() {
        match verify_with_crl(
            &signed(true, 21),
            &pki().chain,
            &roots(),
            &ENCLAVE_PK,
            &RM,
            &production_policy(),
        ) {
            Err(SnpVerificationError::Policy(v)) => {
                assert_eq!(v, vec![PolicyViolation::DebugEnabled])
            }
            other => panic!("expected policy violation, got {other:?}"),
        }
    }

    #[test]
    fn test_tcb_below_floor_fails_policy() {
        match verify_with_crl(
            &signed(false, 19),
            &pki().chain,
            &roots(),
            &ENCLAVE_PK,
            &RM,
            &production_policy(),
        ) {
            Err(SnpVerificationError::Policy(v)) => assert_eq!(
                v,
                vec![PolicyViolation::TcbBelowFloor {
                    component: "snp".into(),
                    floor: 20,
                    actual: 19
                }]
            ),
            other => panic!("expected policy violation, got {other:?}"),
        }
    }

    #[test]
    fn test_unknown_measurement_fails_policy() {
        let mut policy = production_policy();
        policy.accepted_measurements = vec![vec![0x00; 48]];
        match verify_with_crl(
            &good_report(),
            &pki().chain,
            &roots(),
            &ENCLAVE_PK,
            &RM,
            &policy,
        ) {
            Err(SnpVerificationError::Policy(v)) => assert!(matches!(
                v[..],
                [PolicyViolation::UnknownMeasurement { .. }]
            )),
            other => panic!("expected policy violation, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod amd_fixture_tests {
    //! A genuine AMD Milan attestation report and the VCEK that signed it
    //! (`tests/fixtures/amd/`, from the `sev` crate's test data), verified
    //! against AMD's **real** ARK/ASK. The generated PKI above proves the
    //! logic; this proves it against production material.

    use std::collections::BTreeMap;

    use sev::certs::snp::builtin::milan;

    use super::*;

    const REPORT_HEX: &str = include_str!("../tests/fixtures/amd/report_milan.hex");
    const VCEK_DER: &[u8] = include_bytes!("../tests/fixtures/amd/vcek_milan.der");

    fn report() -> Vec<u8> {
        hex::decode(REPORT_HEX.trim()).expect("fixture hex")
    }

    /// `[VCEK, ASK, ARK]` DER, the ASK and ARK being AMD's published Milan
    /// certificates.
    fn chain() -> Vec<Vec<u8>> {
        vec![
            VCEK_DER.to_vec(),
            milan::ask().expect("ask").to_der().expect("der"),
            milan::ark().expect("ark").to_der().expect("der"),
        ]
    }

    /// The Milan VCEK's issuer is `CN=SEV-Milan`; the generated test PKI's
    /// issuer names no product line and is refused.
    #[test]
    fn test_product_line_is_read_from_the_vcek_issuer() {
        assert_eq!(
            SnpProduct::from_vek(VCEK_DER).expect("product"),
            SnpProduct::Milan
        );
        assert_eq!(SnpProduct::Milan.to_string(), "Milan");
        let ask = milan::ask().expect("ask").to_der().expect("der");
        assert_eq!(
            SnpProduct::from_vek(&ask).expect("the ASK is issued by ARK-Milan"),
            SnpProduct::Milan
        );
        assert!(matches!(
            SnpProduct::from_vek(b"not a certificate"),
            Err(SnpVerificationError::InvalidCertificate(_))
        ));
    }

    #[test]
    fn test_genuine_milan_report_verifies_against_amd_roots() {
        let amd = SnpRoots::amd().expect("AMD roots");
        let summary = verify_snp_report(&report(), &chain(), &amd).expect("genuine report");

        assert_eq!(summary.version, 2);
        assert_eq!(summary.measurement.len(), 48);
        assert!(summary.measurement.iter().any(|b| *b != 0));
        let names: Vec<&str> = summary
            .platform_tcb
            .iter()
            .map(|(n, _)| n.as_str())
            .collect();
        assert_eq!(names, ["bootloader", "tee", "snp", "microcode"]);
        // A production guest: the report itself says debugging was off.
        assert!(!summary.policy_bits.debug_enabled);
        // AMD's VCEK binds the chip the report came from (RFC-0016), in
        // AMD's own encoding: the 64 bytes as the extension value.
        assert_eq!(summary.signing_key, ReportSigningKey::Vcek);
        assert_eq!(summary.cert_chip_id, Some(summary.chip_id));
    }

    #[test]
    fn test_genuine_report_is_rejected_by_a_verifier_with_other_roots() {
        // Only the test PKI's root is trusted: AMD's chain must not pass.
        let other = SnpRoots::from_der(&[super::tests::pki_other_ark()]).expect("roots");
        assert!(matches!(
            verify_snp_report(&report(), &chain(), &other),
            Err(SnpVerificationError::UntrustedRoot)
        ));
    }

    #[test]
    fn test_genuine_report_tampered_fails_signature() {
        let amd = SnpRoots::amd().expect("AMD roots");
        let mut bytes = report();
        // One bit in the measurement.
        bytes[0x90] ^= 0x01;
        assert!(matches!(
            verify_snp_report(&bytes, &chain(), &amd),
            Err(SnpVerificationError::ChainVerification(_))
        ));
        // And a VCEK from a different product line does not sign it.
        let mut wrong_vek = chain();
        wrong_vek[0] = include_bytes!("../tests/fixtures/amd/vcek_milan.der")
            .iter()
            .rev()
            .copied()
            .collect();
        assert!(verify_snp_report(&report(), &wrong_vek, &amd).is_err());
    }

    #[test]
    fn test_policy_engine_runs_on_the_genuine_report() {
        let amd = SnpRoots::amd().expect("AMD roots");
        let summary = verify_snp_report(&report(), &chain(), &amd).expect("genuine report");

        // A policy pinned to exactly this report's measurement and TCB passes.
        let floor: BTreeMap<String, u32> = summary.platform_tcb.iter().cloned().collect();
        // No AMD CRL is available offline; the revocation rule is exercised
        // against the test PKI instead.
        let mut exact =
            AttestationPolicy::production(vec![summary.measurement.clone()], floor.clone());
        exact.require_revocation_check = false;
        assert_eq!(exact.evaluate(&summary.facts()), Ok(()));

        // Raising any floor by one fails on that component alone.
        let (component, version) = summary.platform_tcb[2].clone();
        let mut raised = floor;
        raised.insert(component.clone(), version + 1);
        let mut strict = AttestationPolicy::production(vec![summary.measurement.clone()], raised);
        strict.require_revocation_check = false;
        assert_eq!(
            strict.evaluate(&summary.facts()),
            Err(vec![PolicyViolation::TcbBelowFloor {
                component,
                floor: version + 1,
                actual: version,
            }])
        );
    }

    /// A genuine report is still worthless to an enclave that did not
    /// request it: its REPORT_DATA binds nobody's key.
    #[test]
    fn test_genuine_report_cannot_be_borrowed_as_an_identity() {
        let amd = SnpRoots::amd().expect("AMD roots");
        let result = verify_snp_attestation_with_crls(
            &report(),
            &chain(),
            &amd,
            &[0x42; 32],
            &[0x5A; 32],
            &AttestationPolicy::permissive(),
            &[],
        );
        assert!(matches!(
            result,
            Err(SnpVerificationError::IdentityBinding(_))
        ));
    }
}
