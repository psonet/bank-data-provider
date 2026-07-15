//! Generic gRPC InstitutionService implementation.
//!
//! Serves the provider's supported-institution list with hash-based change
//! detection. The list comes from provider configuration and is fixed for
//! the process lifetime, so the response and its hash are precomputed once
//! at construction.

use bdp_core::integration::institution::{supported_institutions_hash, FinancialInstitution};
use tracing::info;
use volo_grpc::{Request, Response, Status};

use crate::net::pso::sra::provider::institution::v1::{
    list_supported_institutions_response, FinancialInstitution as ProtoFinancialInstitution,
    ListSupportedInstitutionsRequest, ListSupportedInstitutionsResponse, NothingIsChanged,
    SupportedInstitutions,
};

/// gRPC implementation of the Institution Service.
///
/// Answers `ListSupportedInstitutions` polls with `NothingIsChanged` when
/// the caller's last known data hash still matches, and the full list
/// otherwise.
pub struct InstitutionServiceGrpcApi {
    institutions: Vec<ProtoFinancialInstitution>,
    data_hash: String,
}

impl InstitutionServiceGrpcApi {
    pub fn new(mut institutions: Vec<FinancialInstitution>) -> Self {
        let data_hash = supported_institutions_hash(&institutions);
        institutions.sort();
        let institutions = institutions
            .into_iter()
            .map(|i| ProtoFinancialInstitution {
                local_bank_id: i.local_bank_id.into(),
                provider_bank_id: i.provider_bank_id.into(),
                country_code: i.country_code.into(),
                bank_name: i.bank_name.map(Into::into),
                _unknown_fields: Default::default(),
            })
            .collect();
        Self {
            institutions,
            data_hash,
        }
    }
}

impl crate::net::pso::sra::provider::institution::v1::InstitutionService
    for InstitutionServiceGrpcApi
{
    async fn list_supported_institutions(
        &self,
        req: Request<ListSupportedInstitutionsRequest>,
    ) -> Result<Response<ListSupportedInstitutionsResponse>, Status> {
        let last_known_data_hash = req.into_inner().last_known_data_hash;
        info!(last_known_data_hash = %last_known_data_hash, "gRPC ListSupportedInstitutions");

        let result = if !last_known_data_hash.is_empty() && last_known_data_hash == self.data_hash {
            list_supported_institutions_response::Result::NothingIsChanged(NothingIsChanged {
                _unknown_fields: Default::default(),
            })
        } else {
            list_supported_institutions_response::Result::SupportedInstitutions(
                SupportedInstitutions {
                    data_hash: self.data_hash.clone().into(),
                    financial_institutions: self.institutions.clone(),
                    _unknown_fields: Default::default(),
                },
            )
        };

        Ok(Response::new(ListSupportedInstitutionsResponse {
            result: Some(result),
            _unknown_fields: Default::default(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use crate::net::pso::sra::provider::institution::v1::InstitutionService;

    use super::*;

    fn institutions() -> Vec<FinancialInstitution> {
        vec![
            FinancialInstitution {
                local_bank_id: "bic:NWBKGB2L".to_string(),
                provider_bank_id: "ins_5".to_string(),
                country_code: "GB".to_string(),
                bank_name: None,
            },
            FinancialInstitution {
                local_bank_id: "bic:DEUTDEFF".to_string(),
                provider_bank_id: "ins_3".to_string(),
                country_code: "DE".to_string(),
                bank_name: Some("Deutsche Bank".to_string()),
            },
        ]
    }

    fn request(last_known_data_hash: &str) -> Request<ListSupportedInstitutionsRequest> {
        Request::new(ListSupportedInstitutionsRequest {
            last_known_data_hash: last_known_data_hash.to_string().into(),
            _unknown_fields: Default::default(),
        })
    }

    async fn call(
        api: &InstitutionServiceGrpcApi,
        last_known_data_hash: &str,
    ) -> list_supported_institutions_response::Result {
        api.list_supported_institutions(request(last_known_data_hash))
            .await
            .unwrap()
            .into_inner()
            .result
            .unwrap()
    }

    #[tokio::test]
    async fn test_empty_hash_returns_full_sorted_list() {
        let api = InstitutionServiceGrpcApi::new(institutions());
        match call(&api, "").await {
            list_supported_institutions_response::Result::SupportedInstitutions(supported) => {
                assert_eq!(
                    supported.data_hash,
                    supported_institutions_hash(&institutions())
                );
                let local_bank_ids: Vec<&str> = supported
                    .financial_institutions
                    .iter()
                    .map(|i| i.local_bank_id.as_str())
                    .collect();
                assert_eq!(local_bank_ids, vec!["bic:DEUTDEFF", "bic:NWBKGB2L"]);
                assert_eq!(
                    supported.financial_institutions[0].provider_bank_id,
                    "ins_3"
                );
                assert_eq!(
                    supported.financial_institutions[0].bank_name.as_deref(),
                    Some("Deutsche Bank")
                );
                assert_eq!(supported.financial_institutions[0].country_code, "DE");
            }
            other => panic!("expected SupportedInstitutions, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_matching_hash_returns_nothing_is_changed() {
        let api = InstitutionServiceGrpcApi::new(institutions());
        let current_hash = supported_institutions_hash(&institutions());
        match call(&api, &current_hash).await {
            list_supported_institutions_response::Result::NothingIsChanged(_) => {}
            other => panic!("expected NothingIsChanged, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_stale_hash_returns_full_list() {
        let api = InstitutionServiceGrpcApi::new(institutions());
        match call(&api, "stale-hash").await {
            list_supported_institutions_response::Result::SupportedInstitutions(supported) => {
                assert_eq!(supported.financial_institutions.len(), 2);
            }
            other => panic!("expected SupportedInstitutions, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_empty_institution_list_is_served_with_stable_hash() {
        let api = InstitutionServiceGrpcApi::new(Vec::new());
        match call(&api, "").await {
            list_supported_institutions_response::Result::SupportedInstitutions(supported) => {
                assert!(supported.financial_institutions.is_empty());
                match call(&api, supported.data_hash.as_str()).await {
                    list_supported_institutions_response::Result::NothingIsChanged(_) => {}
                    other => panic!("expected NothingIsChanged, got {other:?}"),
                }
            }
            other => panic!("expected SupportedInstitutions, got {other:?}"),
        }
    }
}
