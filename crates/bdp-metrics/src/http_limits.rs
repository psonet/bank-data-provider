//! Request limits for the providers' HTTP servers: a body size cap and a
//! request timeout on every router.

use std::time::Duration;

use http_body_util::{BodyExt, LengthLimitError, Limited};
use volo::layer::Layer;
use volo::Service;
use volo_http::body::Body;
use volo_http::context::ServerContext;
use volo_http::http::header::CONTENT_LENGTH;
use volo_http::http::StatusCode;
use volo_http::request::Request;
use volo_http::response::Response;
use volo_http::server::layer::TimeoutLayer;
use volo_http::server::route::Router;
use volo_http::server::IntoResponse;

/// Body cap for consent callbacks, consent pages and the management server.
pub const CALLBACK_BODY_LIMIT: usize = 64 * 1024;

/// Body cap for provider webhooks.
pub const WEBHOOK_BODY_LIMIT: usize = 256 * 1024;

/// Upper bound on one request; must exceed the upstream clients' own request budget.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(180);

/// `router` answering a body longer than `body_limit` with 413 and a request
/// still running after [`REQUEST_TIMEOUT`] with 504.
pub fn with_request_limits(router: Router, body_limit: usize) -> Router {
    router
        .layer(BodyCapLayer { limit: body_limit })
        .layer(TimeoutLayer::new(REQUEST_TIMEOUT, request_timed_out))
}

fn request_timed_out(_: &ServerContext) -> StatusCode {
    StatusCode::GATEWAY_TIMEOUT
}

/// Reads the request body through [`Limited`] before the route sees it, so a
/// declared or chunked body over the cap gets 413 whatever the extractor.
#[derive(Clone)]
struct BodyCapLayer {
    limit: usize,
}

impl<S> Layer<S> for BodyCapLayer {
    type Service = BodyCap<S>;

    fn layer(self, inner: S) -> Self::Service {
        BodyCap {
            inner,
            limit: self.limit,
        }
    }
}

struct BodyCap<S> {
    inner: S,
    limit: usize,
}

impl<S> Service<ServerContext, Request> for BodyCap<S>
where
    S: Service<ServerContext, Request> + Send + Sync + 'static,
    S::Response: IntoResponse,
{
    type Response = Response;
    type Error = S::Error;

    async fn call(&self, cx: &mut ServerContext, req: Request) -> Result<Response, S::Error> {
        let (parts, body) = req.into_parts();
        let declared = parts
            .headers
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()?.parse::<usize>().ok());
        if declared.is_some_and(|len| len > self.limit) {
            return Ok(StatusCode::PAYLOAD_TOO_LARGE.into_response());
        }
        let body = match Limited::new(body, self.limit).collect().await {
            Ok(collected) => collected.to_bytes(),
            Err(e) if e.is::<LengthLimitError>() => {
                return Ok(StatusCode::PAYLOAD_TOO_LARGE.into_response());
            }
            Err(_) => return Ok(StatusCode::BAD_REQUEST.into_response()),
        };
        let req = Request::from_parts(parts, Body::from(body));
        Ok(self.inner.call(cx, req).await?.into_response())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use bytes::Bytes;
    use volo_http::server::route::post;

    const LIMIT: usize = 8;

    /// A route that reads its body as a `String`, as the provider handlers do.
    async fn echo_len(body: String) -> String {
        body.len().to_string()
    }

    async fn status_of(request: Request) -> StatusCode {
        let router = with_request_limits(Router::new().route("/", post(echo_len)), LIMIT);
        let mut cx = ServerContext::new(volo::net::Address::from(
            "127.0.0.1:1".parse::<std::net::SocketAddr>().unwrap(),
        ));
        router.call(&mut cx, request).await.unwrap().status()
    }

    fn post_request(body: Body, content_length: Option<usize>) -> Request {
        let mut builder = Request::builder().method("POST").uri("/");
        if let Some(len) = content_length {
            builder = builder.header("content-length", len);
        }
        builder.body(body).unwrap()
    }

    /// A body of unknown length, as a chunked upload arrives.
    async fn streamed(bytes: &'static [u8]) -> Body {
        let (mut tx, body) = http_body_util::channel::Channel::<Bytes>::new(1);
        tx.send_data(Bytes::from_static(bytes)).await.unwrap();
        Body::from_body(body)
    }

    #[tokio::test(start_paused = true)]
    async fn request_running_past_the_timeout_gets_504() {
        async fn stalled() -> &'static str {
            tokio::time::sleep(REQUEST_TIMEOUT + Duration::from_secs(1)).await;
            "late"
        }
        let router = with_request_limits(Router::new().route("/", post(stalled)), LIMIT);
        let mut cx = ServerContext::new(volo::net::Address::from(
            "127.0.0.1:1".parse::<std::net::SocketAddr>().unwrap(),
        ));
        let response = router
            .call(&mut cx, post_request(Body::from(""), Some(0)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
    }

    #[tokio::test]
    async fn declared_oversized_body_is_refused_with_413() {
        let request = post_request(Body::from("123456789"), Some(9));
        assert_eq!(status_of(request).await, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn streamed_oversized_body_is_refused_with_413() {
        let request = post_request(streamed(b"123456789").await, None);
        assert_eq!(status_of(request).await, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn body_within_the_limit_is_served() {
        assert_eq!(
            status_of(post_request(Body::from("12345678"), Some(8))).await,
            StatusCode::OK
        );
        assert_eq!(
            status_of(post_request(streamed(b"12345678").await, None)).await,
            StatusCode::OK
        );
    }
}
