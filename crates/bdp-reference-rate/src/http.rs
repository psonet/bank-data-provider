//! `GET /tee/reference-certs/{leaf_sha256_hex}`: the certificate chain a
//! bank presented, resolved from the leaf hash the evidence discloses.
//!
//! Served on the provider's management HTTP surface, merged in by
//! `bdp_metrics::start_management_server_with_routes`. Certificates are
//! public documents; the endpoint discloses nothing an observer of the
//! bank's TLS could not see.
//!
//! | Response | When |
//! |---|---|
//! | `200`, `application/x-pem-file` | the chain, end-entity first |
//! | `404` | this instance never observed that leaf |
//! | `400` | the path segment is not 64 hex characters |

use std::sync::Arc;

use tracing::warn;
use volo_http::http::StatusCode;
use volo_http::response::Response;
use volo_http::server::param::PathParams;
use volo_http::server::route::{get, Router};
use volo_http::server::IntoResponse;
use volo_http::utils::Extension;

use crate::store::{chain_to_pem, ChainStore};

/// The path the endpoint is served at, with its one parameter.
pub const REFERENCE_CERTS_ROUTE: &str = "/tee/reference-certs/{leaf_sha256}";

/// The router serving [`REFERENCE_CERTS_ROUTE`] from `store`.
pub fn reference_certs_router(store: Arc<dyn ChainStore>) -> Router {
    Router::new()
        .route(REFERENCE_CERTS_ROUTE, get(handle_reference_cert))
        .layer(Extension(store))
}

/// What the endpoint answers for a path segment: the status and, for a
/// hit, the PEM body.
pub async fn resolve(store: &dyn ChainStore, leaf_hex: &str) -> (StatusCode, Option<String>) {
    let Some(leaf) = parse_leaf(leaf_hex) else {
        return (StatusCode::BAD_REQUEST, None);
    };
    match store.get(leaf).await {
        Ok(Some(chain)) => (StatusCode::OK, Some(chain_to_pem(&chain))),
        Ok(None) => (StatusCode::NOT_FOUND, None),
        Err(e) => {
            warn!(leaf = leaf_hex, error = %e, "reference certificate lookup failed");
            (StatusCode::INTERNAL_SERVER_ERROR, None)
        }
    }
}

/// Exactly 64 hex characters, either case.
fn parse_leaf(hex_text: &str) -> Option<[u8; 32]> {
    if hex_text.len() != 64 {
        return None;
    }
    hex::decode(hex_text).ok()?.try_into().ok()
}

async fn handle_reference_cert(
    Extension(store): Extension<Arc<dyn ChainStore>>,
    PathParams(leaf): PathParams<String>,
) -> impl IntoResponse {
    let (status, body) = resolve(store.as_ref(), &leaf).await;
    let builder = Response::builder().status(status);
    let response = match body {
        Some(pem) => builder
            .header("content-type", "application/x-pem-file")
            .body(pem),
        None => builder.body(String::new()),
    };
    response.unwrap_or_else(|_| {
        Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body("Internal error".to_string())
            .expect("fallback response")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::InMemoryChainStore;

    #[tokio::test]
    async fn the_three_answers() {
        let store = InMemoryChainStore::new();
        let leaf = [0xabu8; 32];
        store
            .put(leaf, vec![vec![0x30, 0x00], vec![0x30, 0x01]])
            .await
            .expect("stored");

        let (status, body) = resolve(&store, &hex::encode(leaf)).await;
        assert_eq!(status, StatusCode::OK);
        let pem = body.expect("a body");
        assert_eq!(pem.matches("BEGIN CERTIFICATE").count(), 2);
        assert!(
            pem.starts_with("-----BEGIN CERTIFICATE-----\nMAA=\n"),
            "leaf first: {pem}"
        );

        let (status, body) = resolve(&store, &hex::encode(leaf).to_uppercase()).await;
        assert_eq!(status, StatusCode::OK, "either case");
        assert!(body.is_some());

        let (status, body) = resolve(&store, &hex::encode([1u8; 32])).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(body.is_none());

        for malformed in [
            "",
            "abc",
            &"zz".repeat(32),
            &"ab".repeat(31),
            &"ab".repeat(33),
        ] {
            let (status, _) = resolve(&store, malformed).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{malformed:?}");
        }
    }

    #[test]
    fn the_router_builds() {
        let _router = reference_certs_router(Arc::new(InMemoryChainStore::new()));
    }
}
