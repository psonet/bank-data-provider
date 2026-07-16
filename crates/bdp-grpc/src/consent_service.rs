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
use bdp_core::integration::institution::InstitutionResolver;
use chrono::{DateTime, Utc};
use tracing::{info, warn};
use volo_grpc::{Request, Response, Status};

use crate::error::{domain_error_to_status, domain_status_to_proto, invalid_request};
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
    institution_resolver: InstitutionResolver,
}

impl<CS> ConsentServiceGrpcApi<CS> {
    pub fn new(consent_service: Arc<CS>, institution_resolver: InstitutionResolver) -> Self {
        Self {
            consent_service,
            institution_resolver,
        }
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
            bank_id = %req.bank_id,
            institution_id = %req.institution_id.as_deref().unwrap_or_default(),
            installation_id = %req.installation_id,
            "gRPC InitializeConsent",
        );

        // Request validation (gRPC layer responsibility)
        // Resolve the bank selector (bank_id and/or institution_id) to the
        // canonical bank ID the consent flow operates on.
        let bank_id = self
            .institution_resolver
            .resolve(
                Some(req.bank_id.as_str()).filter(|s| !s.is_empty()),
                req.institution_id.as_deref().filter(|s| !s.is_empty()),
            )
            .map_err(domain_error_to_status)?;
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
                bank_id.as_str(),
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

        if req.consent_id.is_empty() {
            return Err(domain_error_to_status(DomainError::InvalidRequest {
                message: "consent_id is required".into(),
            }));
        }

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

        if consent_id.is_empty() {
            return Err(domain_error_to_status(DomainError::InvalidRequest {
                message: "consent_id is required".into(),
            }));
        }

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

        if req.consent_id.is_empty() {
            return Err(domain_error_to_status(DomainError::InvalidRequest {
                message: "consent_id is required".into(),
            }));
        }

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

        if req.consent_id.is_empty() {
            return Err(invalid_request("consent_id is required"));
        }

        let user_confirmed_at = req
            .user_confirmed_at
            .ok_or_else(|| invalid_request("user_confirmed_at is required"))
            .and_then(|ts| {
                DateTime::from_timestamp(ts.seconds, ts.nanos as u32).ok_or_else(|| {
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
            authorization_url: result.authorization_url.map(|s| s.into()),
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

        if consent_id.is_empty() {
            return Err(domain_error_to_status(DomainError::InvalidRequest {
                message: "consent_id is required".into(),
            }));
        }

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
        error_detail: info.error_detail.clone().map(|s| s.into()),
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
        bank_id: info.bank_id.clone().into(),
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
    use std::sync::Mutex;

    use bdp_core::consent::{
        ConsentExtendResult, ConsentInitResult, ConsentOperations, ConsentRecoverResult,
    };
    use bdp_core::integration::bank_identifier::BankIdentifier;
    use bdp_core::integration::processing_version::ProcessingVersion;

    use super::*;
    use crate::net::pso::sra::provider::common::v1::Locale;
    use crate::net::pso::sra::provider::consent::v1::ConsentService;
    use volo_grpc::Code;

    /// Records the bank ID the domain layer receives, so tests can assert on
    /// what the handler's institution resolution produced.
    struct RecordingConsentService {
        seen_bank_id: Mutex<Option<String>>,
    }

    impl RecordingConsentService {
        fn new() -> Self {
            Self {
                seen_bank_id: Mutex::new(None),
            }
        }
    }

    impl ConsentOperations for RecordingConsentService {
        async fn initialize_consent(
            &self,
            bank_id: &str,
            _installation_id: &str,
            _redirect_url: &str,
            _locale: &str,
        ) -> Result<ConsentInitResult, DomainError> {
            *self.seen_bank_id.lock().unwrap() = Some(bank_id.to_string());
            Ok(ConsentInitResult {
                consent_id: "consent-1".to_string(),
                authorization_url: "https://auth.example.com/flow".to_string(),
                authorization_url_expires_at: None,
                features: Vec::new(),
                provider_ref: None,
                processing_version: ProcessingVersion::WithBankIdentifierScheme,
                bank_identifier_scheme: None,
            })
        }

        async fn get_consent(&self, _: &str, _: bool) -> Result<ConsentInfo, DomainError> {
            unimplemented!("not exercised")
        }

        async fn revoke_consent(&self, _: &str) -> Result<String, DomainError> {
            unimplemented!("not exercised")
        }

        async fn recover_consent(
            &self,
            _: &str,
            _: &str,
        ) -> Result<ConsentRecoverResult, DomainError> {
            unimplemented!("not exercised")
        }

        async fn get_auth_token(&self, _: &str) -> Result<Option<String>, DomainError> {
            unimplemented!("not exercised")
        }

        async fn get_bank_identifier(
            &self,
            _: &str,
            _: &str,
        ) -> Result<Option<BankIdentifier>, DomainError> {
            unimplemented!("not exercised")
        }

        async fn get_processing_version(&self, _: &str) -> Result<ProcessingVersion, DomainError> {
            unimplemented!("not exercised")
        }

        async fn extend_consent(
            &self,
            _: &str,
            _: DateTime<Utc>,
        ) -> Result<ConsentExtendResult, DomainError> {
            unimplemented!("not exercised")
        }

        async fn delete_consent(&self, _: &str) -> Result<String, DomainError> {
            unimplemented!("not exercised")
        }
    }

    fn api() -> ConsentServiceGrpcApi<RecordingConsentService> {
        // Mirrors the per-provider config mapping: bank ID -> institution id.
        let resolver = InstitutionResolver::new([("NWBKGB2L".to_string(), "ins_5".to_string())]);
        ConsentServiceGrpcApi::new(Arc::new(RecordingConsentService::new()), resolver)
    }

    fn request(bank_id: &str, institution_id: Option<&str>) -> Request<InitializeConsentRequest> {
        Request::new(InitializeConsentRequest {
            bank_id: bank_id.to_string().into(),
            installation_id: "installation-1".to_string().into(),
            locale: Locale::LOCALE_ENGLISH,
            redirect_url: "https://app.example.com/callback".to_string().into(),
            institution_id: institution_id.map(|s| s.to_string().into()),
            _unknown_fields: Default::default(),
        })
    }

    #[tokio::test]
    async fn test_initialize_consent_with_institution_id_only_resolves_bank_id() {
        let api = api();
        let response = api
            .initialize_consent(request("", Some("ins_5")))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.consent_id, "consent-1");
        assert_eq!(
            api.consent_service.seen_bank_id.lock().unwrap().as_deref(),
            Some("NWBKGB2L")
        );
    }

    #[tokio::test]
    async fn test_initialize_consent_with_matching_bank_and_institution_ids() {
        let api = api();
        let response = api
            .initialize_consent(request("NWBKGB2L", Some("ins_5")))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.consent_id, "consent-1");
        assert_eq!(
            api.consent_service.seen_bank_id.lock().unwrap().as_deref(),
            Some("NWBKGB2L")
        );
    }

    #[tokio::test]
    async fn test_initialize_consent_with_mismatched_ids_is_rejected() {
        let api = api();
        let status = api
            .initialize_consent(request("NWBKGB2L", Some("ins_999")))
            .await
            .unwrap_err();
        assert_eq!(status.code(), Code::InvalidArgument);
        // The consent flow must not be reached with an unvalidated selector.
        assert!(api.consent_service.seen_bank_id.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn test_initialize_consent_with_unknown_institution_id_is_rejected() {
        let api = api();
        let status = api
            .initialize_consent(request("", Some("ins_999")))
            .await
            .unwrap_err();
        assert_eq!(status.code(), Code::InvalidArgument);
        assert!(api.consent_service.seen_bank_id.lock().unwrap().is_none());
    }
}
