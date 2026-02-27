//! Account data integration trait.
//!
//! `AccountIntegration` defines the account listing interface that
//! every bank/aggregator integration implements.

use std::future::Future;

use crate::account::Account;
use crate::error::DomainError;

/// Trait for listing bank accounts from financial integrations.
///
/// Every integration (Yapily, Plaid, TrueLayer, etc.) implements this
/// trait to provide account listing. Consent management is handled by
/// the separate `ConsentIntegration` trait.
///
/// The `consent_token` parameter is the provider-specific authentication
/// credential resolved by the service layer via
/// [`ConsentOperations::get_auth_token`](crate::consent::ConsentOperations::get_auth_token).
pub trait AccountIntegration: Send + Sync {
    /// List all accounts accessible under the given consent token.
    fn list_accounts(
        &self,
        consent_token: &str,
    ) -> impl Future<Output = Result<Vec<Account>, DomainError>> + Send;
}
