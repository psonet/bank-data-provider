//! Generic gRPC AccountService implementation.
//!
//! Wraps any [`AccountOperations`] implementor and implements the
//! generated `net::pso::sra::provider::account::v1::AccountService` gRPC trait.

use std::sync::Arc;

use bdp_core::account::AccountOperations;
use bdp_core::integration::error::DomainError;
use tracing::{info, warn};
use volo_grpc::{Request, Response, Status};

use crate::error;
use crate::net::pso::sra::provider::account::v1::{
    Account as ProtoAccount, ListAccountsRequest, ListAccountsResponse,
};

/// gRPC implementation of the Account Service.
///
/// Wraps an [`AccountOperations`] implementor to serve `ListAccounts` RPCs.
pub struct AccountServiceGrpcApi<S> {
    account_service: Arc<S>,
}

impl<S> AccountServiceGrpcApi<S> {
    pub fn new(account_service: Arc<S>) -> Self {
        Self { account_service }
    }
}

impl<S> crate::net::pso::sra::provider::account::v1::AccountService for AccountServiceGrpcApi<S>
where
    S: AccountOperations + 'static,
{
    async fn list_accounts(
        &self,
        req: Request<ListAccountsRequest>,
    ) -> Result<Response<ListAccountsResponse>, Status> {
        let consent_id = req.into_inner().consent_id;
        info!(consent_id = %consent_id, "gRPC ListAccounts");

        error::require_consent_id(&consent_id)?;

        let accounts = self
            .account_service
            .list_accounts(consent_id.as_str())
            .await
            .map_err(|e| {
                warn!(consent_id = %consent_id, error = %e, "ListAccounts failed");
                error::domain_error_to_status(e)
            })?;

        let proto_accounts: Vec<ProtoAccount> = accounts
            .into_iter()
            .map(|a| ProtoAccount {
                id: a.id.into(),
                name: a.name.map(std::convert::Into::into),
                official_name: a.official_name.map(std::convert::Into::into),
                mask: a.mask.map(std::convert::Into::into),
                urn: a.urn.map(std::convert::Into::into),
                _unknown_fields: Default::default(),
            })
            .collect();

        Ok(Response::new(ListAccountsResponse {
            accounts: proto_accounts,
            _unknown_fields: Default::default(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::pso::sra::provider::account::v1::AccountService;
    use bdp_core::account::Account;
    use std::future::Future;
    use volo_grpc::Code;

    mockall::mock! {
        AccountOps {}

        impl AccountOperations for AccountOps {
            fn list_accounts(
                &self,
                consent_id: &str,
            ) -> impl Future<Output = Result<Vec<Account>, DomainError>> + Send;
        }
    }

    #[tokio::test]
    async fn test_list_accounts_rejects_a_consent_id_that_is_not_a_uuid() {
        let api = AccountServiceGrpcApi::new(Arc::new(MockAccountOps::new()));
        let req = ListAccountsRequest {
            consent_id: "0f8fad5b-d9cb-469f-a165-70867728950e:acc_1".into(),
            ..Default::default()
        };

        let status = api.list_accounts(Request::new(req)).await.unwrap_err();
        assert_eq!(status.code(), Code::InvalidArgument);
        assert_eq!(status.message(), "consent_id is not a valid UUID");
    }
}
