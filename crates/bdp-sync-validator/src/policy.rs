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

/// The platform-neutral facts of a report the policy judges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportFacts<'a> {
    /// Launch measurement (32 bytes for Local, 48 for SEV-SNP).
    pub measurement: &'a [u8],
    /// Named TCB components with their security version numbers.
    pub platform_tcb: &'a [(String, u32)],
    /// Guest policy flags.
    pub policy_bits: PolicyBits,
    /// The hardware's `CHIP_ID` (SEV-SNP, 64 bytes); `None` for a
    /// platform without one.
    pub chip_id: Option<&'a [u8]>,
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
    /// Chip ids this verifier no longer trusts (RFC-0016).
    pub revoked_chip_ids: Vec<Vec<u8>>,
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
            revoked_chip_ids: Vec::new(),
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
            revoked_chip_ids: Vec::new(),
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

        if let Some(chip_id) = facts.chip_id {
            if self.revoked_chip_ids.iter().any(|c| c == chip_id) {
                violations.push(PolicyViolation::ChipRevoked {
                    chip_id: chip_id.to_vec(),
                });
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
            chip_id: Some(&[0xC1; 64]),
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

    #[test]
    fn test_permissive_accepts_debug_report_with_unknown_measurement() {
        let tcb = tcb();
        let mut f = facts(&tcb, &[0x00; 32]);
        f.policy_bits.debug_enabled = true;
        assert_eq!(AttestationPolicy::permissive().evaluate(&f), Ok(()));
    }
}
