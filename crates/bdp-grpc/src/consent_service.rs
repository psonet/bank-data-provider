//! Generic gRPC ConsentService implementation.
//!
//! Wraps any [`ConsentOperations`] implementor and implements the
//! generated `net::pso::sra::provider::consent::v1::ConsentService` gRPC trait.
//!
//! Follows the same pattern as [`TransactionGrpcApi`](crate::TransactionGrpcApi)
//! wrapping `TransactionSyncOrchestrator` for the transaction service.

use std::sync::Arc;

use crate::google::protobuf::Timestamp;
use bdp_core::consent::{
    ConsentErrorCode as DomainErrorCode, ConsentFeature as DomainConsentFeature, ConsentInfo,
    ConsentOperations,
};
use bdp_core::integration::error::DomainError;
use chrono::{DateTime, Utc};
use tracing::{info, warn};
use volo_grpc::{Request, Response, Status};

use crate::error::{
    domain_error_to_status, domain_status_to_proto, invalid_request, require_consent_id,
};
use crate::net::pso::sra::provider::consent::v1::{
    Consent, ConsentErrorCode, ConsentFeature as ProtoConsentFeature, ConsentIntegrationDetails,
    DeleteConsentRequest, DeleteConsentResponse, ExtendConsentRequest, ExtendConsentResponse,
    GetConsentRequest, GetConsentResponse, InitializeConsentRequest, InitializeConsentResponse,
    RecoverConsentRequest, RecoverConsentResponse, RevokeConsentRequest, RevokeConsentResponse,
};

// ── ConsentServiceGrpc ──────────────────────────────────────────────────────

/// Generic gRPC wrapper for any `ConsentOperations` implementation.
///
/// Analogous to `TransactionServiceImpl` for the transaction service.
/// Handles request validation, calling the consent service, and mapping
/// domain types to proto responses.
pub struct ConsentServiceGrpcApi<CS> {
    consent_service: Arc<CS>,
}

impl<CS> ConsentServiceGrpcApi<CS> {
    pub fn new(consent_service: Arc<CS>) -> Self {
        Self { consent_service }
    }
}

impl<CS> crate::net::pso::sra::provider::consent::v1::ConsentService for ConsentServiceGrpcApi<CS>
where
    CS: ConsentOperations + 'static,
{
    async fn initialize_consent(
        &self,
        req: Request<InitializeConsentRequest>,
    ) -> Result<Response<InitializeConsentResponse>, Status> {
        let req = req.into_inner();
        info!(
            institution_id = %req.institution_id,
            installation_id = %req.installation_id,
            "gRPC InitializeConsent",
        );

        // Request validation (gRPC layer responsibility)
        if req.institution_id.is_empty() {
            return Err(domain_error_to_status(DomainError::InvalidRequest {
                message: "institution_id is required".into(),
            }));
        }
        if req.country_code.is_empty() {
            return Err(domain_error_to_status(DomainError::InvalidRequest {
                message: "country_code is required".into(),
            }));
        }
        if req.installation_id.is_empty() {
            return Err(domain_error_to_status(DomainError::InvalidRequest {
                message: "installation_id is required".into(),
            }));
        }
        if req.redirect_url.is_empty() {
            return Err(domain_error_to_status(DomainError::InvalidRequest {
                message: "redirect_url is required".into(),
            }));
        }
        if !bdp_core::integration::redirect::is_valid_redirect_url(&req.redirect_url) {
            return Err(domain_error_to_status(DomainError::InvalidRequest {
                message: "redirect_url is not a valid URL".into(),
            }));
        }

        let locale = proto_locale_to_str(req.locale);

        let result = self
            .consent_service
            .initialize_consent(
                req.institution_id.as_str(),
                req.country_code.as_str(),
                req.installation_id.as_str(),
                req.redirect_url.as_str(),
                &locale,
            )
            .await
            .map_err(|e| {
                warn!(error = %e, "InitializeConsent failed");
                domain_error_to_status(e)
            })?;

        Ok(Response::new(InitializeConsentResponse {
            consent_id: result.consent_id.into(),
            authorization_url: result.authorization_url.into(),
            authorization_url_expires_at: result
                .authorization_url_expires_at
                .map(datetime_to_timestamp),
            _unknown_fields: Default::default(),
        }))
    }

    async fn get_consent(
        &self,
        req: Request<GetConsentRequest>,
    ) -> Result<Response<GetConsentResponse>, Status> {
        let req = req.into_inner();
        info!(
            consent_id = %req.consent_id,
            force_refresh = req.force_refresh,
            "gRPC GetConsent",
        );

        require_consent_id(&req.consent_id)?;

        let info = self
            .consent_service
            .get_consent(req.consent_id.as_str(), req.force_refresh)
            .await
            .map_err(|e| {
                warn!(consent_id = %req.consent_id, error = %e, "GetConsent failed");
                domain_error_to_status(e)
            })?;

        Ok(Response::new(GetConsentResponse {
            consent: Some(domain_consent_to_proto(&info)),
            _unknown_fields: Default::default(),
        }))
    }

    async fn revoke_consent(
        &self,
        req: Request<RevokeConsentRequest>,
    ) -> Result<Response<RevokeConsentResponse>, Status> {
        let consent_id = req.into_inner().consent_id;
        info!(consent_id = %consent_id, "gRPC RevokeConsent");

        require_consent_id(&consent_id)?;

        let result_id = self
            .consent_service
            .revoke_consent(consent_id.as_str())
            .await
            .map_err(|e| {
                warn!(consent_id = %consent_id, error = %e, "RevokeConsent failed");
                domain_error_to_status(e)
            })?;

        Ok(Response::new(RevokeConsentResponse {
            consent_id: result_id.into(),
            _unknown_fields: Default::default(),
        }))
    }

    async fn recover_consent(
        &self,
        req: Request<RecoverConsentRequest>,
    ) -> Result<Response<RecoverConsentResponse>, Status> {
        let req = req.into_inner();
        info!(consent_id = %req.consent_id, "gRPC RecoverConsent");

        require_consent_id(&req.consent_id)?;

        let locale = proto_locale_to_str(req.locale);

        let result = self
            .consent_service
            .recover_consent(req.consent_id.as_str(), &locale)
            .await
            .map_err(|e| {
                warn!(consent_id = %req.consent_id, error = %e, "RecoverConsent failed");
                domain_error_to_status(e)
            })?;

        Ok(Response::new(RecoverConsentResponse {
            consent_id: result.consent_id.into(),
            authorization_url: result.authorization_url.into(),
            authorization_url_expires_at: result
                .authorization_url_expires_at
                .map(datetime_to_timestamp),
            _unknown_fields: Default::default(),
        }))
    }

    async fn extend_consent(
        &self,
        req: Request<ExtendConsentRequest>,
    ) -> Result<Response<ExtendConsentResponse>, Status> {
        let req = req.into_inner();
        info!(consent_id = %req.consent_id, "gRPC ExtendConsent");

        require_consent_id(&req.consent_id)?;

        // `Status` is a large error type and this closure returns it twice; the
        // lint is about moving it around by value, which is what the `?` below
        // does exactly once.
        #[expect(
            clippy::result_large_err,
            reason = "volo_grpc::Status is the transport's own error type; \
                      boxing it here would only unbox at the `?`"
        )]
        let user_confirmed_at = req
            .user_confirmed_at
            .ok_or_else(|| invalid_request("user_confirmed_at is required"))
            .and_then(|ts| {
                // protobuf Timestamp.nanos is i32 and must be 0..=999_999_999;
                // a negative or oversized value is a malformed timestamp, which
                // is the error this already returns.
                let nanos = u32::try_from(ts.nanos).map_err(|_| {
                    invalid_request("user_confirmed_at contains an invalid timestamp")
                })?;
                DateTime::from_timestamp(ts.seconds, nanos).ok_or_else(|| {
                    invalid_request("user_confirmed_at contains an invalid timestamp")
                })
            })?;

        let result = self
            .consent_service
            .extend_consent(req.consent_id.as_str(), user_confirmed_at)
            .await
            .map_err(|e| {
                warn!(consent_id = %req.consent_id, error = %e, "ExtendConsent failed");
                domain_error_to_status(e)
            })?;

        Ok(Response::new(ExtendConsentResponse {
            consent_id: result.consent_id.into(),
            reconfirm_by: result.reconfirm_by.map(datetime_to_timestamp),
            authorization_url: result.authorization_url.map(std::convert::Into::into),
            authorization_url_expires_at: result
                .authorization_url_expires_at
                .map(datetime_to_timestamp),
            _unknown_fields: Default::default(),
        }))
    }

    async fn delete_consent(
        &self,
        req: Request<DeleteConsentRequest>,
    ) -> Result<Response<DeleteConsentResponse>, Status> {
        let consent_id = req.into_inner().consent_id;
        info!(consent_id = %consent_id, "gRPC DeleteConsent");

        require_consent_id(&consent_id)?;

        let result_id = self
            .consent_service
            .delete_consent(consent_id.as_str())
            .await
            .map_err(|e| {
                warn!(consent_id = %consent_id, error = %e, "DeleteConsent failed");
                domain_error_to_status(e)
            })?;

        Ok(Response::new(DeleteConsentResponse {
            consent_id: result_id.into(),
            _unknown_fields: Default::default(),
        }))
    }
}

// ── Domain-to-Proto mapping helpers ─────────────────────────────────────────

fn domain_error_code_to_proto(code: DomainErrorCode) -> ConsentErrorCode {
    match code {
        DomainErrorCode::Unspecified => ConsentErrorCode::CONSENT_ERROR_CODE_UNSPECIFIED,
        DomainErrorCode::Unknown => ConsentErrorCode::CONSENT_ERROR_CODE_UNKNOWN,
        DomainErrorCode::UrlExpired => ConsentErrorCode::CONSENT_ERROR_CODE_URL_EXPIRED,
        DomainErrorCode::UnexpectedBank => ConsentErrorCode::CONSENT_ERROR_CODE_UNEXPECTED_BANK,
        DomainErrorCode::ProviderError => ConsentErrorCode::CONSENT_ERROR_CODE_PROVIDER_ERROR,
        DomainErrorCode::UserActionRequired => {
            ConsentErrorCode::CONSENT_ERROR_CODE_USER_ACTION_REQUIRED
        }
        DomainErrorCode::UserCancelled => ConsentErrorCode::CONSENT_ERROR_CODE_USER_CANCELLED,
        DomainErrorCode::BankRejected => ConsentErrorCode::CONSENT_ERROR_CODE_BANK_REJECTED,
        DomainErrorCode::BankUnavailable => ConsentErrorCode::CONSENT_ERROR_CODE_BANK_UNAVAILABLE,
        DomainErrorCode::UnsupportedInstitution => {
            ConsentErrorCode::CONSENT_ERROR_CODE_UNSUPPORTED_INSTITUTION
        }
    }
}

fn domain_feature_to_proto(feature: DomainConsentFeature) -> ProtoConsentFeature {
    match feature {
        DomainConsentFeature::Extension => ProtoConsentFeature::CONSENT_FEATURE_EXTENSION,
    }
}

fn domain_consent_to_proto(info: &ConsentInfo) -> Consent {
    let integration_details = ConsentIntegrationDetails {
        error_code: info.error_code.map(domain_error_code_to_proto),
        error_detail: info.error_detail.clone().map(std::convert::Into::into),
        last_successful_transactions_update: info
            .last_successful_transactions_update
            .map(datetime_to_timestamp),
        last_failed_transactions_update: info
            .last_failed_transactions_update
            .map(datetime_to_timestamp),
        _unknown_fields: Default::default(),
    };

    Consent {
        consent_id: info.consent_id.clone().into(),
        institution_id: info.institution_id.clone().into(),
        installation_id: info.installation_id.clone().into(),
        status: domain_status_to_proto(info.status),
        integration_details: Some(integration_details),
        features: info
            .features
            .iter()
            .map(|f| domain_feature_to_proto(*f))
            .collect(),
        redirect_url: info.redirect_url.clone().into(),
        expires_at: info.expires_at.map(datetime_to_timestamp),
        bank_identifier_scheme: info.bank_identifier_scheme.map(|s| s.to_string().into()),
        _unknown_fields: Default::default(),
    }
}

fn datetime_to_timestamp(dt: DateTime<Utc>) -> Timestamp {
    Timestamp {
        seconds: dt.timestamp(),
        nanos: 0,
        ..Default::default()
    }
}

/// Convert a proto `Locale` enum to a string representation for the domain layer.
fn proto_locale_to_str(locale: crate::net::pso::sra::provider::common::v1::Locale) -> String {
    use crate::net::pso::sra::provider::common::v1::Locale;
    match locale {
        Locale::LOCALE_UNSPECIFIED => "unspecified".to_string(),
        Locale::LOCALE_ENGLISH => "en".to_string(),
        Locale::LOCALE_FRENCH => "fr".to_string(),
        Locale::LOCALE_GERMAN => "de".to_string(),
        Locale::LOCALE_ITALIAN => "it".to_string(),
        Locale::LOCALE_SPANISH => "es".to_string(),
        _ => "unspecified".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::pso::sra::provider::consent::v1::ConsentService;
    use bdp_core::consent::{
        ConsentExtendResult, ConsentInitResult, ConsentRecoverResult, ConsentStatus,
    };
    use bdp_core::integration::bank_identifier::BankIdentifier;
    use bdp_core::integration::processing_version::ProcessingVersion;
    use std::future::Future;
    use volo_grpc::Code;

    mockall::mock! {
        ConsentOps {}

        impl ConsentOperations for ConsentOps {
            fn initialize_consent(
                &self,
                institution_id: &str,
                country_code: &str,
                installation_id: &str,
                redirect_url: &str,
                locale: &str,
            ) -> impl Future<Output = Result<ConsentInitResult, DomainError>> + Send;

            fn get_consent(
                &self,
                consent_id: &str,
                force_refresh: bool,
            ) -> impl Future<Output = Result<ConsentInfo, DomainError>> + Send;

            fn revoke_consent(
                &self,
                consent_id: &str,
            ) -> impl Future<Output = Result<String, DomainError>> + Send;

            fn recover_consent(
                &self,
                consent_id: &str,
                locale: &str,
            ) -> impl Future<Output = Result<ConsentRecoverResult, DomainError>> + Send;

            fn extend_consent(
                &self,
                consent_id: &str,
                user_confirmed_at: DateTime<Utc>,
            ) -> impl Future<Output = Result<ConsentExtendResult, DomainError>> + Send;

            fn get_auth_token(
                &self,
                consent_id: &str,
            ) -> impl Future<Output = Result<Option<String>, DomainError>> + Send;

            fn get_bank_identifier(
                &self,
                consent_id: &str,
                account_id: &str,
            ) -> impl Future<Output = Result<BankIdentifier, DomainError>> + Send;

            fn get_processing_version(
                &self,
                consent_id: &str,
            ) -> impl Future<Output = Result<ProcessingVersion, DomainError>> + Send;

            fn delete_consent(
                &self,
                consent_id: &str,
            ) -> impl Future<Output = Result<String, DomainError>> + Send;
        }
    }

    fn valid_init_request() -> InitializeConsentRequest {
        InitializeConsentRequest {
            institution_id: "ins_42".into(),
            country_code: "GB".into(),
            installation_id: "inst-1".into(),
            redirect_url: "https://app.example.com/callback".into(),
            ..Default::default()
        }
    }

    fn init_result(consent_id: &str) -> ConsentInitResult {
        ConsentInitResult {
            consent_id: consent_id.to_string(),
            authorization_url: "https://auth.example.com/flow".to_string(),
            authorization_url_expires_at: None,
            features: vec![],
            provider_ref: None,
            processing_version: ProcessingVersion::current(),
            bank_identifier_scheme: None,
        }
    }

    const CONSENT_ID: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";

    /// `{consent}:{account}` is a prefix of the consent's sync-state keys.
    #[tokio::test]
    async fn test_delete_consent_rejects_a_consent_id_that_is_not_a_uuid() {
        // No expectations: any call into the consent service fails the test.
        let api = ConsentServiceGrpcApi::new(Arc::new(MockConsentOps::new()));
        for consent_id in [format!("{CONSENT_ID}:acc_1"), "c-1".to_string()] {
            let req = DeleteConsentRequest {
                consent_id: consent_id.into(),
                ..Default::default()
            };

            let status = api.delete_consent(Request::new(req)).await.unwrap_err();
            assert_eq!(status.code(), Code::InvalidArgument);
            assert_eq!(status.message(), "consent_id is not a valid UUID");
        }
    }

    #[tokio::test]
    async fn test_initialize_consent_rejects_empty_institution_id() {
        let api = ConsentServiceGrpcApi::new(Arc::new(MockConsentOps::new()));
        let req = InitializeConsentRequest {
            institution_id: "".into(),
            ..valid_init_request()
        };

        let status = api.initialize_consent(Request::new(req)).await.unwrap_err();
        assert_eq!(status.code(), Code::InvalidArgument);
        assert!(status.message().contains("institution_id"));
    }

    #[tokio::test]
    async fn test_initialize_consent_rejects_empty_country_code() {
        let api = ConsentServiceGrpcApi::new(Arc::new(MockConsentOps::new()));
        let req = InitializeConsentRequest {
            country_code: "".into(),
            ..valid_init_request()
        };

        let status = api.initialize_consent(Request::new(req)).await.unwrap_err();
        assert_eq!(status.code(), Code::InvalidArgument);
        assert!(status.message().contains("country_code"));
    }

    #[tokio::test]
    async fn test_initialize_consent_passes_institution_and_country_to_service() {
        let mut ops = MockConsentOps::new();
        ops.expect_initialize_consent()
            .withf(|institution_id, country_code, installation_id, _, _| {
                institution_id == "ins_42" && country_code == "GB" && installation_id == "inst-1"
            })
            .times(1)
            .returning(|_, _, _, _, _| Box::pin(async { Ok(init_result("c-1")) }));

        let api = ConsentServiceGrpcApi::new(Arc::new(ops));
        let resp = api
            .initialize_consent(Request::new(valid_init_request()))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(resp.consent_id, "c-1");
    }

    #[tokio::test]
    async fn test_get_consent_maps_institution_id() {
        let mut ops = MockConsentOps::new();
        ops.expect_get_consent().returning(|_, _| {
            Box::pin(async {
                Ok(ConsentInfo {
                    consent_id: "c-1".to_string(),
                    institution_id: "ins_42".to_string(),
                    installation_id: "inst-1".to_string(),
                    status: ConsentStatus::Active,
                    error_code: None,
                    error_detail: None,
                    last_successful_transactions_update: None,
                    last_failed_transactions_update: None,
                    redirect_url: "https://app.example.com/callback".to_string(),
                    features: vec![],
                    expires_at: None,
                    bank_identifier_scheme: None,
                })
            })
        });

        let api = ConsentServiceGrpcApi::new(Arc::new(ops));
        let req = GetConsentRequest {
            consent_id: CONSENT_ID.into(),
            force_refresh: false,
            ..Default::default()
        };
        let resp = api
            .get_consent(Request::new(req))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(resp.consent.unwrap().institution_id, "ins_42");
    }
}
