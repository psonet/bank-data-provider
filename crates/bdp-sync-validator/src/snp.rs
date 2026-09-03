//! AMD SEV-SNP attestation verification (design §4.1–4.3, RFC-0008 Stage 4).
//!
//! The mandatory checks of design §4.3 for the SNP profile:
//!
//! 1. **AMD chain.** The presented VCEK (or VLEK) → ASK → ARK chain is
//!    internally valid (RSA-PSS signatures) and its ARK is one of the
//!    verifier's trusted roots — AMD's Milan/Genoa/Turin roots in
//!    production, an injected root in tests. The report's ECDSA-P384
//!    signature verifies under the VCEK.
//! 2. **Identity binding.** `REPORT_DATA` is the RFC-0008 binding of the
//!    presented `enclave_public_key` and `rm_digest`.
//! 3. **Policy.** Measurement in the accepted set, `DEBUG`/`MIGRATE_MA`
//!    off, TCB components at or above their floors —
//!    [`crate::policy::AttestationPolicy`].
//!
//! Report replay across enclaves is closed by check 2: a replayed report
//! binds a key the replayer does not hold. Freshness against a challenge
//! nonce is a session-level concern (RA-TLS, later) and not part of the
//! per-payload verification.

use std::fmt;

use sev::certs::snp::{ca, Certificate, Chain, Verifiable};
use sev::firmware::guest::AttestationReport as SnpReport;
use sev::parser::ByteParser;

use crate::attestation::verify_identity_binding;
use crate::crl::{check_revocation, CrlError, RevocationCheck};
use crate::error::AttestationVerificationError;
use crate::policy::{AttestationPolicy, PolicyBits, PolicyViolation, ReportFacts, RevocationFacts};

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
    /// The 64-byte `CHIP_ID` of the hardware the report came from.
    pub chip_id: [u8; 64],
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
            chip_id: Some(&self.chip_id),
            revocation: self.revocation.clone(),
            local_signing_key: None,
        }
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
    let decode = |der: &[u8]| {
        Certificate::from_der(der)
            .map_err(|e| SnpVerificationError::InvalidCertificate(e.to_string()))
    };
    let chain = Chain {
        ca: ca::Chain {
            ark: decode(ark)?,
            ask: decode(ask)?,
        },
        vek: decode(vek)?,
    };

    // Pin the root before doing any signature work: an attacker-supplied
    // chain is internally consistent by construction.
    if !roots.trusts(&chain.ca.ark) {
        return Err(SnpVerificationError::UntrustedRoot);
    }

    // ARK self-signed, ARK signs ASK, ASK signs VEK, VEK signs the report.
    (&chain, &report)
        .verify()
        .map_err(|e| SnpVerificationError::ChainVerification(e.to_string()))?;

    Ok(summarise(&report))
}

/// Checks 1–3 together: chain, identity binding, policy. No revocation
/// list is consulted; a policy that requires the check rejects.
pub fn verify_snp_attestation(
    report_bytes: &[u8],
    cert_chain: &[Vec<u8>],
    roots: &SnpRoots,
    enclave_public_key: &[u8; 32],
    rm_digest: &[u8; 32],
    policy: &AttestationPolicy,
) -> Result<SnpReportSummary, SnpVerificationError> {
    verify_snp_attestation_with_crls(
        report_bytes,
        cert_chain,
        roots,
        enclave_public_key,
        rm_digest,
        policy,
        &[],
    )
}

/// [`verify_snp_attestation`] with revocation (RFC-0016): `crls` are DER
/// certificate revocation lists; the one issued by the chain's ARK is
/// verified under the ARK and consulted for the ASK and ARK serials
/// before the policy is evaluated.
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

/// Extract the platform-neutral facts without verifying anything.
///
/// For display and for policy evaluation on the Local profile's behalf;
/// production consumers go through [`verify_snp_attestation`].
pub fn summarise_snp_report(report_bytes: &[u8]) -> Result<SnpReportSummary, SnpVerificationError> {
    let report = SnpReport::from_bytes(report_bytes)
        .map_err(|e| SnpVerificationError::MalformedReport(e.to_string()))?;
    Ok(summarise(&report))
}

fn summarise(report: &SnpReport) -> SnpReportSummary {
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
        revocation: RevocationFacts::NotChecked,
        crl_next_update: None,
    }
}

#[cfg(test)]
mod tests {
    //! Chain logic against the generated AMD-shaped PKI of
    //! [`crate::test_pki`]: the verifier's real code runs against an
    //! injected root.

    use std::collections::BTreeMap;

    use super::*;
    use crate::attestation::identity_report_data;
    use crate::test_pki::{unsigned_report, TestPki};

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
        match verify_snp_attestation(
            &good_report(),
            &pki().chain,
            &roots(),
            &ENCLAVE_PK,
            &RM,
            &production_policy(),
        ) {
            Err(SnpVerificationError::Policy(v)) => {
                assert_eq!(v, vec![PolicyViolation::NoRevocationList]);
            }
            other => panic!("expected NoRevocationList, got {other:?}"),
        }
        let summary = verify_snp_attestation(
            &good_report(),
            &pki().chain,
            &roots(),
            &ENCLAVE_PK,
            &RM,
            &AttestationPolicy::permissive(),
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
        let result = verify_snp_attestation(
            &report(),
            &chain(),
            &amd,
            &[0x42; 32],
            &[0x5A; 32],
            &AttestationPolicy::permissive(),
        );
        assert!(matches!(
            result,
            Err(SnpVerificationError::IdentityBinding(_))
        ));
    }
}
