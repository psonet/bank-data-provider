//! Attestation policy engine (design §4.3, RFC-0008 Stage 4).
//!
//! The checks a verifier applies to the platform-neutral fields of an
//! attestation report, identically for every hardware profile:
//!
//! - `measurement` ∈ the accepted set (the anchored `SK_policy` list);
//! - guest policy bits: debugging and migration disabled, SMT per policy;
//! - every named TCB component ≥ its floor.
//!
//! The engine is deliberately dumb about platforms: it takes the abstract
//! facts a profile-specific verifier extracted (and, for SNP, verified the
//! signature chain of) and says yes or no with a reason per rule.

use std::collections::BTreeMap;
use std::fmt;

// ── ReportFacts ──────────────────────────────────────────────────────────

/// Guest launch policy flags as the report states them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyBits {
    /// Debugging of the guest is permitted.
    pub debug_enabled: bool,
    /// Migration by a migration agent is permitted.
    pub migration_enabled: bool,
    /// Simultaneous multithreading is permitted.
    pub smt_enabled: bool,
}

/// What a revocation check of the certificate chain found (RFC-0016).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevocationFacts {
    /// No revocation list for the chain's issuer was available.
    NotChecked,
    /// A list signed by the chain's root was consulted and names none of
    /// the chain's certificates. `current` is false when the list is past
    /// its `nextUpdate` (the issuer has published a newer one).
    Checked { current: bool },
    /// A list signed by the chain's root names one of its certificates.
    Revoked { which: String, serial: String },
}

/// Which platform key signed a report (SEV-SNP `KEY_INFO.SIGNING_KEY`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportSigningKey {
    /// The chip-unique VCEK (encoding 0). The only key RFC-0016 can bind
    /// to a chip id: its certificate carries the `hwID` extension.
    Vcek,
    /// The per-provider VLEK (encoding 1). Its ASVK is signed by the same
    /// ARK, so the chain verifies, but the key is issued per provider
    /// rather than per chip and its certificate carries no `hwID`:
    /// nothing in it names the machine the report came from.
    Vlek,
    /// Any other encoding (2–6 reserved, 7 "none").
    Other(u8),
}

impl fmt::Display for ReportSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Vcek => f.write_str("VCEK"),
            Self::Vlek => f.write_str("VLEK"),
            Self::Other(code) => write!(f, "reserved encoding {code}"),
        }
    }
}

/// The platform-neutral facts of a report the policy judges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportFacts<'a> {
    /// Launch measurement (32 bytes for Local, 48 for SEV-SNP).
    pub measurement: &'a [u8],
    /// Named TCB components with their security version numbers.
    pub platform_tcb: &'a [(String, u32)],
    /// Guest policy flags.
    pub policy_bits: PolicyBits,
    /// The VMPL the report was requested at (SEV-SNP); `None` for a
    /// platform without privilege levels.
    pub vmpl: Option<u32>,
    /// The hardware's `CHIP_ID` as the *report* states it (SEV-SNP, 64
    /// bytes); `None` for a platform without one. All zero means the host
    /// set `MASK_CHIP_ID` and the firmware suppressed the real id.
    pub chip_id: Option<&'a [u8]>,
    /// The chip id the *signing certificate* binds: the VCEK's `hwID`
    /// extension (RFC-0016). The host cannot mask it, so it is what the
    /// revocation list is matched against. `None` when the certificate
    /// carries no `hwID` (a VLEK, or a platform without one).
    pub cert_chip_id: Option<&'a [u8]>,
    /// Which platform key signed the report; `None` for a profile that
    /// has no such notion (Local).
    pub signing_key: Option<ReportSigningKey>,
    /// What a revocation check of the chain found.
    pub revocation: RevocationFacts,
    /// The local profile's document signing key (P-384 SEC1 bytes);
    /// `None` on hardware platforms.
    pub local_signing_key: Option<&'a [u8]>,
}

// ── PolicyViolation ──────────────────────────────────────────────────────

/// One reason a report fails an [`AttestationPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyViolation {
    /// The measurement is not in the accepted set.
    UnknownMeasurement { actual: Vec<u8> },
    /// Debugging is enabled on the guest.
    DebugEnabled,
    /// Migration is enabled on the guest.
    MigrationEnabled,
    /// SMT is enabled but the policy forbids it.
    SmtEnabled,
    /// The report was requested at a VMPL other than 0, i.e. by software
    /// below the guest's most privileged level.
    VmplNotZero { vmpl: u32 },
    /// A TCB component is below its floor.
    TcbBelowFloor {
        component: String,
        floor: u32,
        actual: u32,
    },
    /// The report does not carry a TCB component the policy has a floor for.
    TcbComponentMissing { component: String },
    /// The chip is on the verifier's own revocation list (RFC-0016).
    ChipRevoked { chip_id: Vec<u8> },
    /// The report's `CHIP_ID` is all zero: the host hid its chip id
    /// (`MASK_CHIP_ID`), refused under
    /// [`AttestationPolicy::require_identified_chip`] (RFC-0016). The
    /// certificate's `hwID` still binds the report to a chip, so the
    /// revocation list is enforced regardless; this rule is the separate
    /// requirement that a host not hide the machine it runs on.
    ChipIdMasked,
    /// Nothing binds this report to a chip: the signing certificate
    /// carries no `hwID` extension (RFC-0016).
    ChipIdUnknown,
    /// The report's `CHIP_ID` and the signing certificate's `hwID` name
    /// different chips (RFC-0016).
    ChipIdMismatch {
        report: Vec<u8>,
        certificate: Vec<u8>,
    },
    /// The report was signed by a key this verifier does not support
    /// (RFC-0016): only the VCEK carries a per-chip identity, so only the
    /// VCEK is in scope.
    SigningKeyNotSupported { signing_key: ReportSigningKey },
    /// The chain's issuer revoked one of its certificates (RFC-0016).
    CertificateRevoked { which: String, serial: String },
    /// The policy requires a revocation check and none could be made
    /// (RFC-0016).
    NoRevocationList,
    /// The consulted revocation list is past its `nextUpdate` and the
    /// policy requires a current one (RFC-0016).
    RevocationListStale,
    /// The policy requires an accepted-measurement list and has none: a
    /// production policy with no measurements would accept any code.
    NoAcceptedMeasurements,
    /// The policy requires TCB floors and has none.
    NoTcbFloors,
    /// The local-profile document was signed by a key the policy does not
    /// list under `local_attestation_keys` (RFC-0016).
    LocalKeyNotTrusted { key: Vec<u8> },
}

impl fmt::Display for PolicyViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownMeasurement { actual } => {
                write!(
                    f,
                    "measurement {} is not in the accepted set",
                    hex::encode(actual)
                )
            }
            Self::DebugEnabled => f.write_str("guest policy permits debugging"),
            Self::MigrationEnabled => f.write_str("guest policy permits migration"),
            Self::SmtEnabled => f.write_str("guest policy permits SMT"),
            Self::VmplNotZero { vmpl } => {
                write!(f, "report was requested at VMPL {vmpl}, only VMPL 0 is accepted")
            }
            Self::TcbBelowFloor {
                component,
                floor,
                actual,
            } => write!(
                f,
                "TCB component '{component}' is {actual}, floor is {floor}"
            ),
            Self::TcbComponentMissing { component } => {
                write!(f, "report has no TCB component '{component}'")
            }
            Self::ChipRevoked { chip_id } => {
                write!(
                    f,
                    "chip {} is revoked by this verifier",
                    hex::encode(chip_id)
                )
            }
            Self::CertificateRevoked { which, serial } => {
                write!(
                    f,
                    "the chain's {which} (serial {serial}) is revoked by its issuer"
                )
            }
            Self::ChipIdMasked => f.write_str(
                "the host hid its chip id in the report (MASK_CHIP_ID); \
                 refused under require_identified_chip",
            ),
            Self::ChipIdUnknown => f.write_str(
                "the report's signing certificate carries no hwID extension: \
                 chip revocation cannot be enforced",
            ),
            Self::ChipIdMismatch {
                report,
                certificate,
            } => write!(
                f,
                "the report's CHIP_ID {} is not the signing certificate's hwID {}",
                hex::encode(report),
                hex::encode(certificate)
            ),
            Self::SigningKeyNotSupported { signing_key } => write!(
                f,
                "the report was signed by the {signing_key}; this verifier supports the VCEK only"
            ),
            Self::NoRevocationList => f.write_str(
                "no revocation list for the chain's root was available (pass the AMD CRL)",
            ),
            Self::RevocationListStale => {
                f.write_str("the revocation list is past its next update; fetch a current one")
            }
            Self::NoAcceptedMeasurements => f.write_str(
                "the policy lists no accepted measurement (a production policy must name the code it trusts)",
            ),
            Self::NoTcbFloors => {
                f.write_str("the policy sets no TCB floor (a production policy must)")
            }
            Self::LocalKeyNotTrusted { key } => write!(
                f,
                "local signing key {} is not in local_attestation_keys",
                hex::encode(key)
            ),
        }
    }
}

// ── AttestationPolicy ────────────────────────────────────────────────────

/// What a verifier requires of an attestation report (design §4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationPolicy {
    /// Accepted launch measurements. Empty means "any" — development only.
    pub accepted_measurements: Vec<Vec<u8>>,
    /// Minimum security version per named TCB component.
    pub tcb_floor: BTreeMap<String, u32>,
    /// Reject reports whose guest policy permits debugging.
    pub require_debug_disabled: bool,
    /// Reject reports whose guest policy permits migration.
    pub require_migration_disabled: bool,
    /// Reject reports whose guest policy permits SMT.
    pub require_smt_disabled: bool,
    /// Reject SEV-SNP reports requested at a VMPL other than 0.
    pub require_vmpl0: bool,
    /// Chip ids this verifier no longer trusts (RFC-0016).
    pub revoked_chip_ids: Vec<Vec<u8>>,
    /// Reject a report whose chip is not identified: `CHIP_ID` masked to
    /// zero by the host, or a signing certificate with no `hwID` to bind
    /// it to (RFC-0016). A non-empty `revoked_chip_ids` implies this rule
    /// whatever the flag says — the list is matched against the
    /// certificate's `hwID`, so masking does not escape it, but an
    /// operator who revokes chips has said the machine must be named, and
    /// a host that hides its id (or a certificate that binds none) does
    /// not name it.
    pub require_identified_chip: bool,
    /// Reject a report signed by anything but the VCEK (RFC-0016). A VLEK
    /// chain verifies to the same ARK, but the key is issued per provider
    /// rather than per chip and its certificate carries no `hwID`: the
    /// report is then a statement about a provider, not about a machine
    /// `revoked_chip_ids` can name.
    pub require_vcek_signed: bool,
    /// Reject a chain whose revocation status could not be checked
    /// (RFC-0016).
    pub require_revocation_check: bool,
    /// Local-profile signing keys (P-384, SEC1 bytes) this verifier
    /// accepts (RFC-0016). Empty means any key, i.e. the development
    /// setting; a listed set makes the software enclave's document a
    /// statement by a known party.
    pub local_attestation_keys: Vec<Vec<u8>>,
    /// Refuse to evaluate with an empty `accepted_measurements`: an empty
    /// list means "any code", which a production policy must never mean.
    pub require_accepted_measurements: bool,
    /// Refuse to evaluate with an empty `tcb_floor`.
    pub require_tcb_floors: bool,
    /// Reject a chain whose consulted revocation list is past its
    /// `nextUpdate` (RFC-0016).
    pub reject_stale_revocation_list: bool,
}

impl AttestationPolicy {
    /// Accept any measurement and any policy bits: development only.
    pub fn permissive() -> Self {
        Self {
            accepted_measurements: Vec::new(),
            tcb_floor: BTreeMap::new(),
            require_debug_disabled: false,
            require_migration_disabled: false,
            require_smt_disabled: false,
            require_vmpl0: false,
            revoked_chip_ids: Vec::new(),
            require_identified_chip: false,
            require_vcek_signed: false,
            require_revocation_check: false,
            local_attestation_keys: Vec::new(),
            require_accepted_measurements: false,
            require_tcb_floors: false,
            reject_stale_revocation_list: false,
        }
    }

    /// The design's production baseline: named measurements only, debugging
    /// and migration disabled, SMT left to the caller, given TCB floors.
    pub fn production(
        accepted_measurements: Vec<Vec<u8>>,
        tcb_floor: BTreeMap<String, u32>,
    ) -> Self {
        Self {
            accepted_measurements,
            tcb_floor,
            require_debug_disabled: true,
            require_migration_disabled: true,
            require_smt_disabled: false,
            require_vmpl0: true,
            revoked_chip_ids: Vec::new(),
            require_identified_chip: true,
            require_vcek_signed: true,
            require_revocation_check: true,
            local_attestation_keys: Vec::new(),
            require_accepted_measurements: true,
            require_tcb_floors: true,
            reject_stale_revocation_list: true,
        }
    }

    /// Whether `key` (P-384 SEC1 bytes) may sign a local-profile document
    /// under this policy.
    pub fn accepts_local_key(&self, key: &[u8]) -> bool {
        self.local_attestation_keys.is_empty()
            || self.local_attestation_keys.iter().any(|k| k == key)
    }

    /// The chip rules of RFC-0016.
    ///
    /// The report's `CHIP_ID` is what the firmware wrote, but the host can
    /// suppress it (`MASK_CHIP_ID` zeroes it in *every* report of the
    /// platform), and the host is the party a chip revocation names. The
    /// certificate's `hwID` is issued by AMD and cannot be masked, so it
    /// is the identity the revocation list is matched against; the report
    /// id, when the host left it in place, must agree with it.
    fn evaluate_chip_identity(
        &self,
        facts: &ReportFacts<'_>,
        violations: &mut Vec<PolicyViolation>,
    ) {
        let Some(chip_id) = facts.chip_id else {
            // A platform without a chip id (Local): nothing to bind.
            return;
        };
        let masked = chip_id.iter().all(|b| *b == 0);
        let identity_required = self.require_identified_chip || !self.revoked_chip_ids.is_empty();

        if masked && identity_required {
            violations.push(PolicyViolation::ChipIdMasked);
        }
        match facts.cert_chip_id {
            Some(cert_chip_id) if !masked && cert_chip_id != chip_id => {
                violations.push(PolicyViolation::ChipIdMismatch {
                    report: chip_id.to_vec(),
                    certificate: cert_chip_id.to_vec(),
                });
            }
            Some(_) => {}
            None if identity_required => violations.push(PolicyViolation::ChipIdUnknown),
            None => {}
        }

        // Revoke on the certificate's id when there is one: a masked report
        // does not escape the list.
        let effective = facts
            .cert_chip_id
            .or(if masked { None } else { Some(chip_id) });
        if let Some(id) = effective {
            if self.revoked_chip_ids.iter().any(|c| c == id) {
                violations.push(PolicyViolation::ChipRevoked {
                    chip_id: id.to_vec(),
                });
            }
        }
    }

    /// Evaluate the policy; `Ok` means every rule passed.
    pub fn evaluate(&self, facts: &ReportFacts<'_>) -> Result<(), Vec<PolicyViolation>> {
        let mut violations = Vec::new();

        // A policy that names nothing accepts everything; a production
        // policy says so instead of passing (stack review, RFC-0008).
        if self.require_accepted_measurements && self.accepted_measurements.is_empty() {
            violations.push(PolicyViolation::NoAcceptedMeasurements);
        }
        if self.require_tcb_floors && self.tcb_floor.is_empty() {
            violations.push(PolicyViolation::NoTcbFloors);
        }
        if let Some(key) = facts.local_signing_key {
            if !self.accepts_local_key(key) {
                violations.push(PolicyViolation::LocalKeyNotTrusted { key: key.to_vec() });
            }
        }

        if !self.accepted_measurements.is_empty()
            && !self
                .accepted_measurements
                .iter()
                .any(|m| m.as_slice() == facts.measurement)
        {
            violations.push(PolicyViolation::UnknownMeasurement {
                actual: facts.measurement.to_vec(),
            });
        }

        if self.require_debug_disabled && facts.policy_bits.debug_enabled {
            violations.push(PolicyViolation::DebugEnabled);
        }
        if self.require_migration_disabled && facts.policy_bits.migration_enabled {
            violations.push(PolicyViolation::MigrationEnabled);
        }
        if self.require_smt_disabled && facts.policy_bits.smt_enabled {
            violations.push(PolicyViolation::SmtEnabled);
        }
        if let Some(vmpl) = facts.vmpl.filter(|v| self.require_vmpl0 && *v != 0) {
            violations.push(PolicyViolation::VmplNotZero { vmpl });
        }

        self.evaluate_chip_identity(facts, &mut violations);

        if self.require_vcek_signed {
            match facts.signing_key {
                // A profile without platform keys (Local) is judged by its
                // own rules; the SNP verifier always states one.
                None | Some(ReportSigningKey::Vcek) => {}
                Some(signing_key) => {
                    violations.push(PolicyViolation::SigningKeyNotSupported { signing_key });
                }
            }
        }

        match &facts.revocation {
            RevocationFacts::Revoked { which, serial } => {
                violations.push(PolicyViolation::CertificateRevoked {
                    which: which.clone(),
                    serial: serial.clone(),
                });
            }
            RevocationFacts::NotChecked if self.require_revocation_check => {
                violations.push(PolicyViolation::NoRevocationList);
            }
            RevocationFacts::Checked { current: false } if self.reject_stale_revocation_list => {
                violations.push(PolicyViolation::RevocationListStale);
            }
            _ => {}
        }

        for (component, floor) in &self.tcb_floor {
            match facts
                .platform_tcb
                .iter()
                .find(|(name, _)| name == component)
            {
                Some((_, actual)) if actual >= floor => {}
                Some((_, actual)) => violations.push(PolicyViolation::TcbBelowFloor {
                    component: component.clone(),
                    floor: *floor,
                    actual: *actual,
                }),
                None => violations.push(PolicyViolation::TcbComponentMissing {
                    component: component.clone(),
                }),
            }
        }

        if violations.is_empty() {
            Ok(())
        } else {
            Err(violations)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcb() -> Vec<(String, u32)> {
        vec![
            ("bootloader".into(), 3),
            ("tee".into(), 0),
            ("snp".into(), 21),
            ("microcode".into(), 209),
        ]
    }

    fn facts<'a>(tcb: &'a [(String, u32)], measurement: &'a [u8]) -> ReportFacts<'a> {
        ReportFacts {
            measurement,
            platform_tcb: tcb,
            policy_bits: PolicyBits {
                debug_enabled: false,
                migration_enabled: false,
                smt_enabled: true,
            },
            vmpl: Some(0),
            chip_id: Some(&[0xC1; 64]),
            cert_chip_id: Some(&[0xC1; 64]),
            signing_key: Some(ReportSigningKey::Vcek),
            revocation: RevocationFacts::Checked { current: true },
            local_signing_key: None,
        }
    }

    #[test]
    fn test_production_refuses_to_run_on_an_empty_policy() {
        let tcb = tcb();
        let f = facts(&tcb, &[0xAA; 48]);
        let mut empty = AttestationPolicy::production(Vec::new(), BTreeMap::new());
        let err = empty.evaluate(&f).unwrap_err();
        assert!(err.contains(&PolicyViolation::NoAcceptedMeasurements));
        assert!(err.contains(&PolicyViolation::NoTcbFloors));
        empty.accepted_measurements = vec![vec![0xAA; 48]];
        empty.tcb_floor.insert("snp".into(), 21);
        assert_eq!(empty.evaluate(&f), Ok(()));
        // The permissive policy is allowed to be empty.
        assert_eq!(AttestationPolicy::permissive().evaluate(&f), Ok(()));
    }

    #[test]
    fn test_local_key_and_stale_crl_rules() {
        let tcb = tcb();
        let mut f = facts(&tcb, &[0xAA; 48]);
        let mut policy = production();
        policy.accepted_measurements.clear();
        policy.require_accepted_measurements = false;

        f.local_signing_key = Some(b"k2");
        assert_eq!(policy.evaluate(&f), Ok(()), "no keys listed: any key");
        policy.local_attestation_keys = vec![b"k1".to_vec()];
        assert!(matches!(
            policy.evaluate(&f).unwrap_err()[..],
            [PolicyViolation::LocalKeyNotTrusted { .. }]
        ));
        f.local_signing_key = Some(b"k1");
        assert_eq!(policy.evaluate(&f), Ok(()));

        f.revocation = RevocationFacts::Checked { current: false };
        assert_eq!(
            policy.evaluate(&f),
            Err(vec![PolicyViolation::RevocationListStale])
        );
        policy.reject_stale_revocation_list = false;
        assert_eq!(policy.evaluate(&f), Ok(()));
    }

    #[test]
    fn test_revocation_rules() {
        let tcb = tcb();
        let mut policy = production();
        policy.accepted_measurements.clear();
        policy.require_accepted_measurements = false;
        let mut f = facts(&tcb, &[0xAA; 48]);
        assert_eq!(policy.evaluate(&f), Ok(()));

        f.revocation = RevocationFacts::NotChecked;
        assert_eq!(
            policy.evaluate(&f),
            Err(vec![PolicyViolation::NoRevocationList])
        );
        assert_eq!(AttestationPolicy::permissive().evaluate(&f), Ok(()));

        f.revocation = RevocationFacts::Revoked {
            which: "ASK".into(),
            serial: "02".into(),
        };
        assert!(matches!(
            AttestationPolicy::permissive().evaluate(&f).unwrap_err()[..],
            [PolicyViolation::CertificateRevoked { .. }]
        ));

        f.revocation = RevocationFacts::Checked { current: true };
        policy.revoked_chip_ids = vec![vec![0xC1; 64]];
        assert!(matches!(
            policy.evaluate(&f).unwrap_err()[..],
            [PolicyViolation::ChipRevoked { .. }]
        ));
        f.chip_id = None;
        f.cert_chip_id = None;
        assert_eq!(policy.evaluate(&f), Ok(()));

        assert!(policy.accepts_local_key(b"anything"));
        policy.local_attestation_keys = vec![b"k1".to_vec()];
        assert!(policy.accepts_local_key(b"k1"));
        assert!(!policy.accepts_local_key(b"k2"));
    }

    fn production() -> AttestationPolicy {
        let mut floor = BTreeMap::new();
        floor.insert("snp".to_string(), 20);
        floor.insert("microcode".to_string(), 200);
        AttestationPolicy::production(vec![vec![0x4D; 48]], floor)
    }

    #[test]
    fn test_production_accepts_conforming_report() {
        let tcb = tcb();
        assert_eq!(production().evaluate(&facts(&tcb, &[0x4D; 48])), Ok(()));
    }

    #[test]
    fn test_production_accepts_only_vmpl0_reports() {
        let tcb = tcb();
        let mut below = facts(&tcb, &[0x4D; 48]);
        below.vmpl = Some(1);
        assert_eq!(
            production().evaluate(&below),
            Err(vec![PolicyViolation::VmplNotZero { vmpl: 1 }])
        );
        assert_eq!(
            PolicyViolation::VmplNotZero { vmpl: 1 }.to_string(),
            "report was requested at VMPL 1, only VMPL 0 is accepted"
        );

        let mut no_levels = facts(&tcb, &[0x4D; 48]);
        no_levels.vmpl = None;
        assert_eq!(production().evaluate(&no_levels), Ok(()));
        assert_eq!(AttestationPolicy::permissive().evaluate(&below), Ok(()));
    }

    #[test]
    fn test_each_rule_fails_distinctly() {
        let tcb = tcb();
        let policy = production();

        assert_eq!(
            policy.evaluate(&facts(&tcb, &[0x00; 48])),
            Err(vec![PolicyViolation::UnknownMeasurement {
                actual: vec![0x00; 48]
            }])
        );

        let mut debug = facts(&tcb, &[0x4D; 48]);
        debug.policy_bits.debug_enabled = true;
        assert_eq!(
            policy.evaluate(&debug),
            Err(vec![PolicyViolation::DebugEnabled])
        );

        let mut migrate = facts(&tcb, &[0x4D; 48]);
        migrate.policy_bits.migration_enabled = true;
        assert_eq!(
            policy.evaluate(&migrate),
            Err(vec![PolicyViolation::MigrationEnabled])
        );

        let old = vec![
            ("bootloader".to_string(), 3),
            ("snp".to_string(), 19),
            ("microcode".to_string(), 209),
        ];
        assert_eq!(
            policy.evaluate(&facts(&old, &[0x4D; 48])),
            Err(vec![PolicyViolation::TcbBelowFloor {
                component: "snp".into(),
                floor: 20,
                actual: 19
            }])
        );

        let missing = vec![("snp".to_string(), 21)];
        assert_eq!(
            policy.evaluate(&facts(&missing, &[0x4D; 48])),
            Err(vec![PolicyViolation::TcbComponentMissing {
                component: "microcode".into()
            }])
        );

        let mut smt_policy = policy.clone();
        smt_policy.require_smt_disabled = true;
        assert_eq!(
            smt_policy.evaluate(&facts(&tcb, &[0x4D; 48])),
            Err(vec![PolicyViolation::SmtEnabled])
        );
    }

    /// A host that sets `MASK_CHIP_ID` gets an all-zero `CHIP_ID` in every
    /// report; it must not thereby escape `revoked_chip_ids`.
    #[test]
    fn test_masked_chip_id_is_refused_when_a_revocation_list_exists() {
        let tcb = tcb();
        let mut masked = facts(&tcb, &[0x4D; 48]);
        masked.chip_id = Some(&[0x00; 64]);
        masked.cert_chip_id = None;

        // Permissive with a list: the list alone forces the rule.
        let mut permissive = AttestationPolicy::permissive();
        permissive.revoked_chip_ids = vec![vec![0xC1; 64]];
        assert_eq!(
            permissive.evaluate(&masked),
            Err(vec![
                PolicyViolation::ChipIdMasked,
                PolicyViolation::ChipIdUnknown
            ])
        );

        // Production refuses it with no list at all.
        assert_eq!(
            production().evaluate(&masked),
            Err(vec![
                PolicyViolation::ChipIdMasked,
                PolicyViolation::ChipIdUnknown
            ])
        );

        // Permissive without a list keeps today's behaviour.
        assert_eq!(AttestationPolicy::permissive().evaluate(&masked), Ok(()));

        // Masked in the report but bound by the certificate: still masked,
        // and the revocation list bites on the certificate's id.
        masked.cert_chip_id = Some(&[0xC1; 64]);
        assert_eq!(
            permissive.evaluate(&masked),
            Err(vec![
                PolicyViolation::ChipIdMasked,
                PolicyViolation::ChipRevoked {
                    chip_id: vec![0xC1; 64]
                }
            ])
        );
    }

    #[test]
    fn test_chip_id_must_agree_with_the_certificate() {
        let tcb = tcb();
        let mut f = facts(&tcb, &[0x4D; 48]);
        f.cert_chip_id = Some(&[0xC2; 64]);
        // A mismatch is a violation under any policy.
        assert_eq!(
            AttestationPolicy::permissive().evaluate(&f),
            Err(vec![PolicyViolation::ChipIdMismatch {
                report: vec![0xC1; 64],
                certificate: vec![0xC2; 64],
            }])
        );

        // An unbound chip id is accepted while nothing depends on it.
        let mut unbound = facts(&tcb, &[0x4D; 48]);
        unbound.cert_chip_id = None;
        assert_eq!(AttestationPolicy::permissive().evaluate(&unbound), Ok(()));
        assert_eq!(
            production().evaluate(&unbound),
            Err(vec![PolicyViolation::ChipIdUnknown])
        );
    }

    #[test]
    fn test_production_refuses_a_vlek_signed_report() {
        let tcb = tcb();
        let mut f = facts(&tcb, &[0x4D; 48]);
        f.signing_key = Some(ReportSigningKey::Vlek);
        assert_eq!(
            production().evaluate(&f),
            Err(vec![PolicyViolation::SigningKeyNotSupported {
                signing_key: ReportSigningKey::Vlek
            }])
        );
        assert_eq!(AttestationPolicy::permissive().evaluate(&f), Ok(()));

        f.signing_key = Some(ReportSigningKey::Other(7));
        assert_eq!(
            production().evaluate(&f),
            Err(vec![PolicyViolation::SigningKeyNotSupported {
                signing_key: ReportSigningKey::Other(7)
            }])
        );

        // A profile with no platform key (Local) is not judged by this rule.
        f.signing_key = None;
        assert_eq!(production().evaluate(&f), Ok(()));
    }

    #[test]
    fn test_permissive_accepts_debug_report_with_unknown_measurement() {
        let tcb = tcb();
        let mut f = facts(&tcb, &[0x00; 32]);
        f.policy_bits.debug_enabled = true;
        f.chip_id = None;
        f.cert_chip_id = None;
        assert_eq!(AttestationPolicy::permissive().evaluate(&f), Ok(()));
    }
}
