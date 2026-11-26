//! HTTP concerns shared by the upstream provider clients: timeouts and
//! redirects, retry with exponential backoff, and upstream CA pinning (RFC-0016).

use std::future::Future;
use std::time::Duration;

use tracing::warn;

/// Time allowed to establish a connection to an upstream.
pub const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// The builder every upstream client starts from: bounded in time, body included,
/// and following no redirects, so credential headers never reach another host.
pub fn upstream_client_builder(request_timeout: Duration) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .connect_timeout(UPSTREAM_CONNECT_TIMEOUT)
        .timeout(request_timeout)
        .redirect(reqwest::redirect::Policy::none())
}

/// Trust only the CA certificates in `pem` for the upstream (RFC-0016):
/// the platform root store is not consulted. The server discloses the
/// digests of the same certificates in the runtime manifest.
pub fn pin_upstream(
    builder: reqwest::ClientBuilder,
    pem: &[u8],
) -> Result<reqwest::ClientBuilder, reqwest::Error> {
    let certs = reqwest::Certificate::from_pem_bundle(pem)?;
    Ok(builder.tls_certs_only(certs))
}

/// Exponential backoff policy for retrying a rate-limited upstream call.
#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy {
    /// Retries *after* the first attempt, so `max_retries + 1` calls at most.
    pub max_retries: u32,
    /// Backoff before the first retry; doubles on each subsequent one.
    pub initial_backoff: Duration,
    /// Ceiling for the doubling backoff.
    pub max_backoff: Duration,
}

/// The outcome of a single attempt, as judged by the caller.
pub enum Attempt<T> {
    /// Final outcome — returned to the caller as is.
    Done(T),
    /// Retryable outcome (typically HTTP 429 or 5xx).
    Retry {
        /// Upstream-supplied `Retry-After`, used in place of the backoff.
        after: Option<Duration>,
        /// Returned when no attempts remain.
        exhausted: T,
    },
}

/// Run `attempt` until it reports [`Attempt::Done`] or the policy runs out
/// of retries, sleeping with exponential backoff in between.
///
/// `op` (the operation name) and `message` are logged on every backoff;
/// neither may contain upstream data (DH-1).
pub async fn with_retry<T, F, Fut>(policy: RetryPolicy, op: &str, message: &str, attempt: F) -> T
where
    F: Fn() -> Fut,
    Fut: Future<Output = Attempt<T>>,
{
    let mut n = 0;
    loop {
        match attempt().await {
            Attempt::Done(value) => return value,
            Attempt::Retry { exhausted, .. } if n >= policy.max_retries => return exhausted,
            Attempt::Retry { after, .. } => {
                let backoff = after
                    .unwrap_or_else(|| {
                        policy
                            .initial_backoff
                            .saturating_mul(2u32.saturating_pow(n))
                    })
                    .min(policy.max_backoff);
                warn!(
                    op,
                    attempt = n + 1,
                    max_retries = policy.max_retries,
                    backoff_ms = u64::try_from(backoff.as_millis()).unwrap_or(u64::MAX),
                    "{message}",
                );
                tokio::time::sleep(backoff).await;
                n += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    const FAST: RetryPolicy = RetryPolicy {
        max_retries: 2,
        initial_backoff: Duration::from_millis(1),
        max_backoff: Duration::from_millis(2),
    };

    #[test]
    fn upstream_client_builder_bounds_time_and_follows_no_redirects() {
        let builder = format!("{:?}", upstream_client_builder(Duration::from_secs(90)));
        assert!(builder.contains("connect_timeout: 5s"), "{builder}");
        assert!(builder.contains("timeout: 90s"), "{builder}");
        assert!(
            builder.contains("redirect_policy: Policy(None)"),
            "{builder}"
        );
    }

    #[tokio::test]
    async fn retries_until_done_then_returns_the_value() {
        let calls = AtomicU32::new(0);
        let out = with_retry(FAST, "op", "retrying", || async {
            if calls.fetch_add(1, Ordering::SeqCst) < 2 {
                Attempt::Retry {
                    after: None,
                    exhausted: "gave up",
                }
            } else {
                Attempt::Done("ok")
            }
        })
        .await;
        assert_eq!(out, "ok");
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn returns_the_exhausted_value_after_the_last_attempt() {
        let calls = AtomicU32::new(0);
        let out = with_retry(FAST, "op", "retrying", || async {
            calls.fetch_add(1, Ordering::SeqCst);
            Attempt::Retry {
                after: None,
                exhausted: "gave up",
            }
        })
        .await;
        assert_eq!(out, "gave up");
        // One initial attempt plus `max_retries` retries — no more.
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }
}
