//! Supported financial institution domain types.
//!
//! Each provider builds its supported-institution list from its own
//! configuration at startup; the list is served over gRPC so downstream
//! consumers can poll it instead of relying on an external
//! provider-config controller.

use std::collections::{HashMap, HashSet};

use sha2::{Digest, Sha256};

use crate::error::DomainError;

/// A financial institution supported by a bank data provider.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct FinancialInstitution {
    /// Canonical bank identifier in the composite `"{scheme}:{value}"`
    /// wire format (e.g. `"bic:NWBKGB2L"`), scheme per provider config.
    pub local_bank_id: String,
    /// Provider-native institution id the provider passes upstream during
    /// consent authorization (e.g. Plaid `"ins_3"`).
    pub provider_bank_id: String,
    /// ISO 3166-1 alpha-2 country code of the institution, from the
    /// per-institution provider configuration.
    pub country_code: String,
    /// Human-readable institution name, when the provider has one on record.
    pub bank_name: Option<String>,
}

/// Deterministic, order-independent SHA-256 hash of an institution list,
/// hex-encoded.
///
/// Used as the change-detection token in `ListSupportedInstitutions`:
/// callers echo the hash back and receive the full list only when it
/// differs. Fields are length-prefixed and options carry a presence byte
/// so distinct lists cannot collide by concatenation ambiguity.
pub fn supported_institutions_hash(institutions: &[FinancialInstitution]) -> String {
    let mut sorted: Vec<&FinancialInstitution> = institutions.iter().collect();
    sorted.sort();

    let mut hasher = Sha256::new();
    for institution in sorted {
        hash_str(&mut hasher, &institution.local_bank_id);
        hash_str(&mut hasher, &institution.provider_bank_id);
        hash_str(&mut hasher, &institution.country_code);
        hash_opt_str(&mut hasher, institution.bank_name.as_deref());
    }
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Resolves the consent-initialization bank selector to a canonical bank ID.
///
/// Consent initialization accepts either the bank ID (the institution-mapping
/// key), the provider-native institution id, or both. This resolver maps the
/// pair onto the bank ID the rest of the consent flow operates on and
/// enforces that a provided pair is consistent, so a consent requested for
/// one institution cannot be initialized against another.
pub struct InstitutionResolver {
    /// bank ID → provider-native institution id.
    bank_to_institution: HashMap<String, String>,
    /// provider-native institution id → bank ID.
    institution_to_bank: HashMap<String, String>,
    /// Institution ids mapped from more than one bank ID; resolvable only
    /// together with a bank ID.
    ambiguous_institutions: HashSet<String>,
}

impl InstitutionResolver {
    /// Build a resolver from `(bank_id, institution_id)` pairs.
    ///
    /// Institution ids are expected to be unique per provider; should two
    /// bank IDs share one, that institution id alone no longer resolves and
    /// callers must also send the bank ID.
    pub fn new(pairs: impl IntoIterator<Item = (String, String)>) -> Self {
        let mut bank_to_institution = HashMap::new();
        let mut institution_to_bank: HashMap<String, String> = HashMap::new();
        let mut ambiguous_institutions = HashSet::new();

        for (bank_id, institution_id) in pairs {
            match institution_to_bank.get(&institution_id) {
                Some(existing) if *existing != bank_id => {
                    ambiguous_institutions.insert(institution_id.clone());
                }
                _ => {
                    institution_to_bank.insert(institution_id.clone(), bank_id.clone());
                }
            }
            bank_to_institution.insert(bank_id, institution_id);
        }
        for institution_id in &ambiguous_institutions {
            institution_to_bank.remove(institution_id);
        }

        Self {
            bank_to_institution,
            institution_to_bank,
            ambiguous_institutions,
        }
    }

    /// Resolve a bank selector to the canonical bank ID.
    ///
    /// - bank ID only: passed through unchanged; provider-side validation
    ///   applies as before (legacy behavior).
    /// - institution id only: resolved through the mapping; unknown ids are
    ///   rejected as unsupported.
    /// - both: the institution id must exist and be mapped from that bank ID.
    pub fn resolve(
        &self,
        bank_id: Option<&str>,
        institution_id: Option<&str>,
    ) -> Result<String, DomainError> {
        match (bank_id, institution_id) {
            (Some(bank_id), None) => Ok(bank_id.to_string()),
            (None, Some(institution_id)) => {
                if self.ambiguous_institutions.contains(institution_id) {
                    return Err(DomainError::InvalidRequest {
                        message: format!(
                            "institution_id {institution_id} maps to multiple banks; \
                             bank_id is required"
                        ),
                    });
                }
                self.institution_to_bank
                    .get(institution_id)
                    .cloned()
                    .ok_or_else(|| DomainError::BankNotSupported {
                        bank_id: institution_id.to_string(),
                    })
            }
            (Some(bank_id), Some(institution_id)) => match self.bank_to_institution.get(bank_id) {
                Some(mapped) if mapped == institution_id => Ok(bank_id.to_string()),
                Some(_) => Err(DomainError::InvalidRequest {
                    message: format!(
                        "institution_id {institution_id} is not mapped from bank_id {bank_id}"
                    ),
                }),
                None => Err(DomainError::BankNotSupported {
                    bank_id: bank_id.to_string(),
                }),
            },
            (None, None) => Err(DomainError::InvalidRequest {
                message: "bank_id or institution_id is required".to_string(),
            }),
        }
    }
}

fn hash_str(hasher: &mut Sha256, value: &str) {
    hasher.update((value.len() as u64).to_le_bytes());
    hasher.update(value.as_bytes());
}

fn hash_opt_str(hasher: &mut Sha256, value: Option<&str>) {
    match value {
        Some(value) => {
            hasher.update([1u8]);
            hash_str(hasher, value);
        }
        None => hasher.update([0u8]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn institution(
        local_bank_id: &str,
        provider_bank_id: &str,
        country_code: &str,
        bank_name: Option<&str>,
    ) -> FinancialInstitution {
        FinancialInstitution {
            local_bank_id: local_bank_id.to_string(),
            provider_bank_id: provider_bank_id.to_string(),
            country_code: country_code.to_string(),
            bank_name: bank_name.map(str::to_string),
        }
    }

    #[test]
    fn test_hash_is_deterministic() {
        let list = vec![
            institution("bic:DEUTDEFF", "ins_3", "DE", Some("Deutsche Bank")),
            institution("bic:NWBKGB2L", "ins_5", "GB", None),
        ];
        assert_eq!(
            supported_institutions_hash(&list),
            supported_institutions_hash(&list)
        );
    }

    #[test]
    fn test_hash_is_order_independent() {
        let a = institution("bic:DEUTDEFF", "ins_3", "DE", Some("Deutsche Bank"));
        let b = institution("bic:NWBKGB2L", "ins_5", "GB", None);
        assert_eq!(
            supported_institutions_hash(&[a.clone(), b.clone()]),
            supported_institutions_hash(&[b, a])
        );
    }

    #[test]
    fn test_hash_changes_when_any_field_changes() {
        let base = institution("bic:DEUTDEFF", "ins_3", "DE", Some("Deutsche Bank"));
        let base_hash = supported_institutions_hash(std::slice::from_ref(&base));

        for changed in [
            institution("bic:NWBKGB2L", "ins_3", "DE", Some("Deutsche Bank")),
            institution("bic:DEUTDEFF", "ins_9", "DE", Some("Deutsche Bank")),
            institution("bic:DEUTDEFF", "ins_3", "US", Some("Deutsche Bank")),
            institution("bic:DEUTDEFF", "ins_3", "DE", Some("Other Bank")),
            institution("bic:DEUTDEFF", "ins_3", "DE", None),
        ] {
            assert_ne!(base_hash, supported_institutions_hash(&[changed]));
        }
    }

    #[test]
    fn test_absent_and_empty_name_hash_differently() {
        let absent = institution("bic:DEUTDEFF", "ins_3", "DE", None);
        let empty = institution("bic:DEUTDEFF", "ins_3", "DE", Some(""));
        assert_ne!(
            supported_institutions_hash(&[absent]),
            supported_institutions_hash(&[empty])
        );
    }

    #[test]
    fn test_empty_list_hashes() {
        // A provider with no configured institutions still serves a stable hash.
        assert_eq!(
            supported_institutions_hash(&[]),
            supported_institutions_hash(&[])
        );
    }

    // ── InstitutionResolver ─────────────────────────────────────────────

    fn resolver() -> InstitutionResolver {
        InstitutionResolver::new([
            ("DEUTDEFF".to_string(), "ins_3".to_string()),
            ("BNPAFRPP".to_string(), "ins_9".to_string()),
        ])
    }

    #[test]
    fn test_resolve_bank_id_only_passes_through() {
        // Even an unmapped bank ID passes through; provider-side
        // validation applies as before.
        assert_eq!(
            resolver().resolve(Some("UNKNOWN1"), None).unwrap(),
            "UNKNOWN1"
        );
        assert_eq!(
            resolver().resolve(Some("DEUTDEFF"), None).unwrap(),
            "DEUTDEFF"
        );
    }

    #[test]
    fn test_resolve_institution_id_only() {
        assert_eq!(resolver().resolve(None, Some("ins_3")).unwrap(), "DEUTDEFF");
    }

    #[test]
    fn test_resolve_unknown_institution_id_is_unsupported() {
        assert!(matches!(
            resolver().resolve(None, Some("ins_404")),
            Err(DomainError::BankNotSupported { bank_id }) if bank_id == "ins_404"
        ));
    }

    #[test]
    fn test_resolve_matching_pair() {
        assert_eq!(
            resolver().resolve(Some("DEUTDEFF"), Some("ins_3")).unwrap(),
            "DEUTDEFF"
        );
    }

    #[test]
    fn test_resolve_mismatched_pair_is_invalid() {
        assert!(matches!(
            resolver().resolve(Some("DEUTDEFF"), Some("ins_9")),
            Err(DomainError::InvalidRequest { .. })
        ));
    }

    #[test]
    fn test_resolve_pair_with_unknown_bank_is_unsupported() {
        assert!(matches!(
            resolver().resolve(Some("UNKNOWN1"), Some("ins_3")),
            Err(DomainError::BankNotSupported { bank_id }) if bank_id == "UNKNOWN1"
        ));
    }

    #[test]
    fn test_resolve_neither_is_invalid() {
        assert!(matches!(
            resolver().resolve(None, None),
            Err(DomainError::InvalidRequest { .. })
        ));
    }

    #[test]
    fn test_resolve_ambiguous_institution_requires_bank_id() {
        let resolver = InstitutionResolver::new([
            ("DEUTDEFF".to_string(), "ins_dup".to_string()),
            ("BNPAFRPP".to_string(), "ins_dup".to_string()),
        ]);
        assert!(matches!(
            resolver.resolve(None, Some("ins_dup")),
            Err(DomainError::InvalidRequest { .. })
        ));
        // With the bank ID the pair still resolves.
        assert_eq!(
            resolver.resolve(Some("DEUTDEFF"), Some("ins_dup")).unwrap(),
            "DEUTDEFF"
        );
    }
}
