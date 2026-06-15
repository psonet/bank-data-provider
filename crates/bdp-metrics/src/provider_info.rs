//! Provider identity served from the management `/info` endpoint.

use serde::Serialize;

/// Provider identity exposed at `GET /info` for provider-discovery tooling
/// to discover this provider over HTTP.
#[derive(Clone, Debug, Serialize)]
pub struct ProviderInfo {
    pub name: String,
    pub company_name: String,
    pub version: String,
    pub service_endpoint: String,
    pub consent_price: f64,
}
