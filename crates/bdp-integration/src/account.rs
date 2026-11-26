//! Account domain model and operations trait.

use std::future::Future;

use crate::error::DomainError;

/// A bank account accessible under a consent.
#[derive(Debug, Clone)]
pub struct Account {
    /// Provider-specific account ID (used for querying transactions).
    pub id: String,
    /// User-assigned or institution-assigned account name.
    pub name: Option<String>,
    /// Official name from the financial institution.
    pub official_name: Option<String>,
    /// Last 2-4 characters of the account number (may be non-unique).
    pub mask: Option<String>,
    /// Globally unique account identifier (e.g. IBAN).
    /// `None` if the provider cannot globally identify the account.
    pub urn: Option<String>,
}

/// Longest account id accepted; provider ids are a few dozen characters.
const MAX_ACCOUNT_ID_LEN: usize = 128;

/// Whether `account_id` is non-empty and bounded, and free of control
/// characters and whitespace. Institutions issue ids with `=`, `+`, `/` or `#`
/// in them, so nothing narrower is assumed.
pub fn is_well_formed_account_id(account_id: &str) -> bool {
    (1..=MAX_ACCOUNT_ID_LEN).contains(&account_id.len())
        && !account_id
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
}

/// Domain-level operations for listing accounts.
///
/// Analogous to [`ConsentOperations`](crate::consent::ConsentOperations)
/// for consents. Implementations handle auth resolution and delegate to
/// the provider.
pub trait AccountOperations: Send + Sync {
    /// List all accounts accessible under the given consent.
    fn list_accounts(
        &self,
        consent_id: &str,
    ) -> impl Future<Output = Result<Vec<Account>, DomainError>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_account_ids_are_well_formed() {
        for id in [
            "BxBXxLj1m4HMXBm9WZZmCWVbPjX16EHwv99vp",
            "acc_oiin624kqjrg2mp2ea000",
            "460cbe92-2dcc-8eae-5ad6-b37d0ec90fd9",
            "700004000000000000000005",
            "a.b~c",
            "aGVsbG8gd29ybGQ+/w==",
            "acc#1",
            "acc:1",
            &"a".repeat(128),
        ] {
            assert!(is_well_formed_account_id(id), "{id:?}");
        }
    }

    #[test]
    fn controls_whitespace_and_oversized_account_ids_are_refused() {
        for id in [
            "",
            "acc 1",
            "acc\n1",
            "acc\t1",
            "acc\u{7f}",
            "acc\u{a0}1",
            &"a".repeat(129),
        ] {
            assert!(!is_well_formed_account_id(id), "{id:?}");
        }
    }
}
