//! Mandatory authentication of inbound gRPC requests.
//!
//! Every request must carry an ES256K JWT issued by the authorization
//! server (e.g. the consent service's service-to-service token) in the
//! `authorization` metadata, either bare or as an RFC 6750 `Bearer`
//! credential. The token is verified against the authorization server's
//! JWKS document; requests that fail verification are rejected with
//! `UNAUTHENTICATED`.
//!
//! # Usage
//!
//! ```ignore
//! let verifier = JwtVerifier::new(&config.auth);
//! config.grpc.apply(volo_grpc::server::Server::new())
//!     .layer(AuthLayer::new(verifier))
//!     .add_service(my_service)
//!     .run(addr)
//!     .await?;
//! ```

mod jwks;
#[cfg(test)]
mod test_support;
mod verify;

use std::sync::Arc;

use volo::{Layer, Service};
use volo_grpc::context::ServerContext;
use volo_grpc::Request;

pub use verify::JwtVerifier;

/// Server layer that authenticates every request via [`JwtVerifier`].
pub struct AuthLayer {
    verifier: Arc<JwtVerifier>,
}

impl AuthLayer {
    pub fn new(verifier: Arc<JwtVerifier>) -> Self {
        Self { verifier }
    }
}

impl<S> Layer<S> for AuthLayer {
    type Service = AuthService<S>;

    fn layer(self, inner: S) -> Self::Service {
        AuthService {
            inner,
            verifier: self.verifier,
        }
    }
}

/// Service produced by [`AuthLayer`]: rejects the request with
/// `UNAUTHENTICATED` before it reaches the inner service unless it carries
/// a valid service token.
#[derive(Clone)]
pub struct AuthService<S> {
    inner: S,
    verifier: Arc<JwtVerifier>,
}

impl<S, T> Service<ServerContext, Request<T>> for AuthService<S>
where
    S: Service<ServerContext, Request<T>, Error = volo_grpc::Status> + Send + Sync,
    T: Send + 'static,
{
    type Response = S::Response;
    type Error = volo_grpc::Status;

    async fn call(
        &self,
        cx: &mut ServerContext,
        req: Request<T>,
    ) -> Result<Self::Response, Self::Error> {
        self.verifier.verify(req.metadata()).await?;
        self.inner.call(cx, req).await
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use volo_grpc::{Code, Status};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const KID: &str = "test-kid";

    /// Inner service standing in for the gRPC router.
    #[derive(Clone)]
    struct OkService;

    impl Service<ServerContext, Request<()>> for OkService {
        type Response = &'static str;
        type Error = Status;

        async fn call(
            &self,
            _cx: &mut ServerContext,
            _req: Request<()>,
        ) -> Result<Self::Response, Self::Error> {
            Ok("handled")
        }
    }

    async fn auth_service() -> (AuthService<OkService>, MockServer) {
        let server = MockServer::start().await;
        let key = signing_key(7);
        Mock::given(method("GET"))
            .and(path(JWKS_PATH))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(jwks_body(&[(KID, key.verifying_key())])),
            )
            .mount(&server)
            .await;
        let verifier = JwtVerifier::new(&auth_config(format!("{}{JWKS_PATH}", server.uri())));
        (AuthLayer::new(verifier).layer(OkService), server)
    }

    #[tokio::test]
    async fn passes_authenticated_request_to_inner_service() {
        let (service, _server) = auth_service().await;
        let mut request = Request::new(());
        let token = valid_token(&signing_key(7), KID);
        request
            .metadata_mut()
            .insert("authorization", format!("Bearer {token}").parse().unwrap());

        let response = service.call(&mut ServerContext::default(), request).await;

        assert_eq!(response.unwrap(), "handled");
    }

    #[tokio::test]
    async fn rejects_request_without_token_before_inner_service() {
        let (service, _server) = auth_service().await;

        let response = service
            .call(&mut ServerContext::default(), Request::new(()))
            .await;

        assert_eq!(response.unwrap_err().code(), Code::Unauthenticated);
    }

    #[tokio::test]
    async fn rejects_request_with_invalid_token() {
        let (service, _server) = auth_service().await;
        let mut request = Request::new(());
        request
            .metadata_mut()
            .insert("authorization", "Bearer not.a.jwt".parse().unwrap());

        let response = service.call(&mut ServerContext::default(), request).await;

        assert_eq!(response.unwrap_err().code(), Code::Unauthenticated);
    }
}
