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
use crate::error::AttestationVerificationError;
use crate::policy::{AttestationPolicy, PolicyBits, PolicyViolation, ReportFacts};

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
}

impl SnpReportSummary {
    /// View as policy facts.
    pub fn facts(&self) -> ReportFacts<'_> {
        ReportFacts {
            measurement: &self.measurement,
            platform_tcb: &self.platform_tcb,
            policy_bits: self.policy_bits,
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

/// Checks 1–3 together: chain, identity binding, policy.
pub fn verify_snp_attestation(
    report_bytes: &[u8],
    cert_chain: &[Vec<u8>],
    roots: &SnpRoots,
    enclave_public_key: &[u8; 32],
    rm_digest: &[u8; 32],
    policy: &AttestationPolicy,
) -> Result<SnpReportSummary, SnpVerificationError> {
    let summary = verify_snp_report(report_bytes, cert_chain, roots)?;
    verify_identity_binding(enclave_public_key, rm_digest, &summary.report_data)?;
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
    }
}

#[cfg(test)]
mod tests {
    //! A complete fake AMD PKI: RSA-PSS ARK (self-signed) → RSA-PSS ASK →
    //! ECDSA-P384 VCEK, exactly the algorithms AMD uses, so the verifier's
    //! chain logic runs for real against an injected root.

    use std::collections::BTreeMap;
    use std::str::FromStr;
    use std::sync::OnceLock;

    use p384::ecdsa::signature::DigestSigner;
    use rand_core::OsRng;
    use rsa::pss::SigningKey as RsaPssSigningKey;
    use rsa::sha2::{Digest, Sha384};
    use rsa::signature::Keypair;
    use rsa::RsaPrivateKey;
    use sev::certs::snp::ecdsa::Signature as SnpSignature;
    use sev::firmware::guest::GuestPolicy;
    use x509_cert::builder::{Builder, CertificateBuilder, Profile};
    use x509_cert::der::Encode;
    use x509_cert::name::Name;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::spki::SubjectPublicKeyInfoOwned;
    use x509_cert::time::Validity;

    use super::*;
    use crate::attestation::identity_report_data;

    /// Number of bytes of the report covered by its signature.
    const SIGNED_LEN: usize = 0x2a0;

    struct FakePki {
        vcek_key: p384::ecdsa::SigningKey,
        /// DER, leaf first.
        chain: Vec<Vec<u8>>,
        /// A second, unrelated root.
        other_ark: Vec<u8>,
    }

    fn pki() -> &'static FakePki {
        static PKI: OnceLock<FakePki> = OnceLock::new();
        PKI.get_or_init(build_pki)
    }

    fn name(s: &str) -> Name {
        Name::from_str(s).expect("name")
    }

    fn validity() -> Validity {
        Validity::from_now(std::time::Duration::from_secs(3600)).expect("validity")
    }

    fn rsa_key() -> RsaPssSigningKey<Sha384> {
        // 2048 bits keeps the test fast; AMD uses 4096 but the verifier is
        // agnostic to the modulus size.
        RsaPssSigningKey::<Sha384>::new(RsaPrivateKey::new(&mut OsRng, 2048).expect("rsa key"))
    }

    fn build_pki() -> FakePki {
        let ark_key = rsa_key();
        let ask_key = rsa_key();
        let vcek_key = p384::ecdsa::SigningKey::random(&mut OsRng);

        let ark = CertificateBuilder::new(
            Profile::Root,
            SerialNumber::from(1u32),
            validity(),
            name("CN=TEST-ARK,O=BDP Test PKI"),
            SubjectPublicKeyInfoOwned::from_key(ark_key.verifying_key()).expect("spki"),
            &ark_key,
        )
        .expect("ark builder")
        .build_with_rng::<rsa::pss::Signature>(&mut OsRng)
        .expect("ark");

        let ask = CertificateBuilder::new(
            Profile::SubCA {
                issuer: name("CN=TEST-ARK,O=BDP Test PKI"),
                path_len_constraint: Some(0),
            },
            SerialNumber::from(2u32),
            validity(),
            name("CN=TEST-ASK,O=BDP Test PKI"),
            SubjectPublicKeyInfoOwned::from_key(ask_key.verifying_key()).expect("spki"),
            &ark_key,
        )
        .expect("ask builder")
        .build_with_rng::<rsa::pss::Signature>(&mut OsRng)
        .expect("ask");

        let vcek = CertificateBuilder::new(
            Profile::Leaf {
                issuer: name("CN=TEST-ASK,O=BDP Test PKI"),
                enable_key_agreement: false,
                enable_key_encipherment: false,
            },
            SerialNumber::from(3u32),
            validity(),
            name("CN=TEST-VCEK,O=BDP Test PKI"),
            SubjectPublicKeyInfoOwned::from_key(*vcek_key.verifying_key()).expect("spki"),
            &ask_key,
        )
        .expect("vcek builder")
        .build_with_rng::<rsa::pss::Signature>(&mut OsRng)
        .expect("vcek");

        let other_key = rsa_key();
        let other_ark = CertificateBuilder::new(
            Profile::Root,
            SerialNumber::from(9u32),
            validity(),
            name("CN=OTHER-ARK,O=Someone Else"),
            SubjectPublicKeyInfoOwned::from_key(other_key.verifying_key()).expect("spki"),
            &other_key,
        )
        .expect("other builder")
        .build_with_rng::<rsa::pss::Signature>(&mut OsRng)
        .expect("other ark");

        FakePki {
            vcek_key,
            chain: vec![
                vcek.to_der().expect("der"),
                ask.to_der().expect("der"),
                ark.to_der().expect("der"),
            ],
            other_ark: other_ark.to_der().expect("der"),
        }
    }

    const MEASUREMENT: [u8; 48] = [0x4D; 48];
    const ENCLAVE_PK: [u8; 32] = [0x42; 32];
    const RM: [u8; 32] = [0x5A; 32];

    fn unsigned_report(report_data: [u8; 64], debug: bool, snp_svn: u8) -> SnpReport {
        let mut report = SnpReport {
            version: 2,
            ..SnpReport::default()
        };
        report.sig_algo = 1;
        report.report_data = report_data;
        report.measurement = MEASUREMENT;
        report.chip_id = [0x11; 64];
        report.reported_tcb.bootloader = 3;
        report.reported_tcb.snp = snp_svn;
        report.reported_tcb.microcode = 209;
        let mut policy = GuestPolicy::default();
        policy.set_abi_minor(31);
        policy.set_debug_allowed(debug);
        policy.set_smt_allowed(true);
        report.policy = policy;
        report
    }

    /// Sign with the fake VCEK exactly as the firmware does: ECDSA-P384 over
    /// SHA-384 of the first 0x2a0 bytes, `r`/`s` little-endian in 72 bytes.
    fn signed_report(mut report: SnpReport) -> Vec<u8> {
        let raw = report.to_bytes().expect("encode").to_vec();
        let digest = Sha384::new_with_prefix(&raw[..SIGNED_LEN]);
        let sig: p384::ecdsa::Signature = pki().vcek_key.sign_digest(digest);
        let le72 = |be: &[u8]| {
            let mut out = [0u8; 72];
            for (i, b) in be.iter().rev().enumerate() {
                out[i] = *b;
            }
            out
        };
        report.signature = SnpSignature::new(le72(&sig.r().to_bytes()), le72(&sig.s().to_bytes()));
        report.to_bytes().expect("encode signed").to_vec()
    }

    fn good_report() -> Vec<u8> {
        signed_report(unsigned_report(
            identity_report_data(&ENCLAVE_PK, &RM),
            false,
            21,
        ))
    }

    fn roots() -> SnpRoots {
        SnpRoots::from_der(&[pki().chain[2].clone()]).expect("roots")
    }

    /// The unrelated root of the generated PKI, for the AMD fixture tests.
    pub(super) fn pki_other_ark() -> Vec<u8> {
        pki().other_ark.clone()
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
        verify_snp_attestation(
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
        let other = SnpRoots::from_der(&[pki().other_ark.clone()]).expect("roots");
        assert!(matches!(
            verify_snp_report(&good_report(), &pki().chain, &other),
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
            verify_snp_attestation(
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
        let report = signed_report(unsigned_report(
            identity_report_data(&ENCLAVE_PK, &RM),
            true,
            21,
        ));
        match verify_snp_attestation(
            &report,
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
        let report = signed_report(unsigned_report(
            identity_report_data(&ENCLAVE_PK, &RM),
            false,
            19,
        ));
        match verify_snp_attestation(
            &report,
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
        match verify_snp_attestation(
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
        let exact = AttestationPolicy::production(vec![summary.measurement.clone()], floor.clone());
        assert_eq!(exact.evaluate(&summary.facts()), Ok(()));

        // Raising any floor by one fails on that component alone.
        let (component, version) = summary.platform_tcb[2].clone();
        let mut raised = floor;
        raised.insert(component.clone(), version + 1);
        let strict = AttestationPolicy::production(vec![summary.measurement.clone()], raised);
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
