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
