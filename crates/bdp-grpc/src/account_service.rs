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

        if consent_id.is_empty() {
            return Err(error::domain_error_to_status(DomainError::InvalidRequest {
                message: "consent_id is required".into(),
            }));
        }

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
