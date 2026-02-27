use bdp_core::account::Account;
use bdp_core::integration::error::DomainError;
use bdp_core::integration::LoadingOptions;
use bdp_core::integration::{
    transaction::After, AccountIntegration, BatchInfo, DataBatch, TransactionIntegration,
};

pub mod api_client;
pub mod client;

pub use client::PlaidClient;

#[derive(Debug, Clone)]
pub struct PlaidBatchInfo;
impl BatchInfo for PlaidBatchInfo {
    fn try_from_after(_after: After) -> Result<Self, DomainError> {
        Ok(PlaidBatchInfo)
    }
}

pub struct PlaidIntegration {
    _client: PlaidClient,
}

impl PlaidIntegration {
    pub fn new(client: PlaidClient) -> Self {
        Self { _client: client }
    }
}

impl TransactionIntegration for PlaidIntegration {
    type BatchInfo = PlaidBatchInfo;
    type Summary = bdp_core::integration::transaction::Cursor;

    async fn load_batch(
        &self,
        _consent_id: &str,
        _account_id: &str,
        _consent_token: &str,
        _loading_options: LoadingOptions<PlaidBatchInfo>,
    ) -> Result<DataBatch<PlaidBatchInfo, Self::Summary>, DomainError> {
        todo!()
    }
}

impl AccountIntegration for PlaidIntegration {
    async fn list_accounts(&self, _consent_token: &str) -> Result<Vec<Account>, DomainError> {
        todo!()
    }
}
