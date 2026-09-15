//! Standard gRPC health-checking service (`grpc.health.v1.Health`).
//!
//! Modelled on the `grpc-health-checking` crate in `pso-transaction-fingerprinting`: health is not
//! a single process-wide boolean but a registry of named [`HealthStatus`] sources, one per gRPC
//! service, that the [`HealthRegistry`] resolves on each `Check`/`Watch`.
//!
//! Consent-service polls this over the same public gRPC endpoint it already uses for the business
//! RPCs (PL-232 item 3) to drop unavailable providers from its institution registry. It probes the
//! empty service name, which every provider registers as the overall-server entry.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use volo_grpc::{BoxStream, Request, Response, Status};

use crate::grpc::health::v1::health_check_response::ServingStatus;
use crate::grpc::health::v1::{
    Health, HealthCheckRequest, HealthCheckResponse, HealthListRequest, HealthListResponse,
};

/// Overall-server health name, per the gRPC health-checking protocol.
pub const OVERALL_SERVICE_NAME: &str = "";

/// Fully-qualified names of the gRPC services every provider process serves.
pub const PROVIDER_SERVICE_NAMES: [&str; 3] = [
    "net.pso.sra.provider.transaction.v1.TransactionService",
    "net.pso.sra.provider.account.v1.AccountService",
    "net.pso.sra.provider.consent.v1.ConsentService",
];

/// How often [`HealthRegistry::watch`] re-reads a registered status looking for a change.
const WATCH_POLL_INTERVAL: Duration = Duration::from_secs(10);

/// Buffered updates per `Watch` stream before the producer task waits on the client.
const WATCH_CHANNEL_CAPACITY: usize = 16;

/// A named source of serving status, resolved by [`HealthRegistry`] on every probe.
///
/// Implement this on whatever already knows whether a service can serve (an upstream API client, a
/// store handle) to report readiness rather than mere liveness; [`ServingFlag`] covers the common
/// case of a flag flipped from elsewhere in the process.
pub trait HealthStatus {
    /// Fully-qualified gRPC service name this status describes, or [`OVERALL_SERVICE_NAME`] for the
    /// server as a whole.
    fn name(&self) -> &str;

    /// Whether the service is currently able to serve requests.
    fn is_serving(&self) -> bool;
}

/// [`HealthStatus`] backed by an atomic flag, so any part of the process holding the `Arc` can mark
/// its service as no longer serving.
pub struct ServingFlag {
    name: String,
    serving: AtomicBool,
}

impl ServingFlag {
    /// Creates a flag for `name` that starts out serving.
    pub fn serving(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            serving: AtomicBool::new(true),
        }
    }

    /// Updates the reported serving status.
    pub fn set_serving(&self, serving: bool) {
        self.serving.store(serving, Ordering::Relaxed);
    }
}

impl HealthStatus for ServingFlag {
    fn name(&self) -> &str {
        &self.name
    }

    fn is_serving(&self) -> bool {
        self.serving.load(Ordering::Relaxed)
    }
}

/// `grpc.health.v1.Health` implementation over a set of registered [`HealthStatus`] sources.
#[derive(Default)]
pub struct HealthRegistry {
    services: Vec<Arc<dyn HealthStatus + Send + Sync>>,
}

impl HealthRegistry {
    /// Creates an empty registry. Every probe reports `NOT_FOUND` until something is registered.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a status source. Registering the same name twice lets the later entry win.
    pub fn register(&mut self, service: Arc<dyn HealthStatus + Send + Sync>) {
        self.services.push(service);
    }

    /// Registry covering the overall server plus every service in [`PROVIDER_SERVICE_NAMES`], all
    /// reporting `SERVING` — a provider process that can answer at all is serving.
    ///
    /// Returned flags can be flipped later to report a degraded upstream; the caller keeps them by
    /// registering [`ServingFlag`]s itself instead.
    pub fn with_provider_services() -> Self {
        let mut registry = Self::new();
        registry.register(Arc::new(ServingFlag::serving(OVERALL_SERVICE_NAME)));
        for name in PROVIDER_SERVICE_NAMES {
            registry.register(Arc::new(ServingFlag::serving(name)));
        }
        registry
    }

    /// Report the transaction service as not serving while the instance is
    /// quarantined (RFC-0012): a load balancer stops routing syncs to an
    /// instance every one of whose syncs would fail with UNAVAILABLE. The
    /// other services keep serving, as the RFC intends.
    pub fn with_quarantine(
        mut self,
        quarantine: bdp_core::integration::instance::Quarantine,
    ) -> Self {
        self.register(Arc::new(QuarantineStatus {
            name: PROVIDER_SERVICE_NAMES[0].to_string(),
            quarantine,
        }));
        self
    }

    /// Resolves `name` to its most recently registered status source.
    fn lookup(&self, name: &str) -> Option<&Arc<dyn HealthStatus + Send + Sync>> {
        self.services.iter().rev().find(|s| s.name() == name)
    }
}

/// [`HealthStatus`] of the transaction service under the instance quarantine.
struct QuarantineStatus {
    name: String,
    quarantine: bdp_core::integration::instance::Quarantine,
}

impl HealthStatus for QuarantineStatus {
    fn name(&self) -> &str {
        &self.name
    }

    fn is_serving(&self) -> bool {
        !self.quarantine.is_quarantined()
    }
}

/// Maps a resolved status source to its protocol status. An absent source is a service nothing was
/// registered under, which the protocol calls `SERVICE_UNKNOWN`.
fn status_of(service: Option<&(dyn HealthStatus + Send + Sync)>) -> ServingStatus {
    match service {
        Some(s) if s.is_serving() => ServingStatus::SERVING,
        Some(_) => ServingStatus::NOT_SERVING,
        None => ServingStatus::SERVICE_UNKNOWN,
    }
}

/// Builds a response carrying `status`.
fn response_for(status: ServingStatus) -> HealthCheckResponse {
    HealthCheckResponse {
        status,
        _unknown_fields: Default::default(),
    }
}

impl Health for HealthRegistry {
    /// Reports the current status of the requested service, or `NOT_FOUND` when nothing is
    /// registered under that name.
    async fn check(
        &self,
        req: Request<HealthCheckRequest>,
    ) -> Result<Response<HealthCheckResponse>, Status> {
        let name = req.into_inner().service;
        let service = self
            .lookup(&name)
            .ok_or_else(|| Status::not_found("Service not found"))?;

        Ok(Response::new(response_for(status_of(Some(&**service)))))
    }

    /// Streams the requested service's status: the current value immediately, then a new message
    /// only when the status changes, as the protocol requires. An unregistered name yields a
    /// `SERVICE_UNKNOWN` message rather than an error — again per protocol.
    ///
    /// Status changes are detected by re-reading the source every [`WATCH_POLL_INTERVAL`], since
    /// [`HealthStatus`] exposes no change notification. The producer task stops as soon as the
    /// client goes away.
    async fn watch(
        &self,
        req: Request<HealthCheckRequest>,
    ) -> Result<Response<BoxStream<'static, Result<HealthCheckResponse, Status>>>, Status> {
        let name = req.into_inner().service;
        // Resolved once: the registry is fixed after startup, so a name that is unknown now stays
        // unknown for the life of the stream.
        let service = self.lookup(&name).map(Arc::clone);

        let (tx, rx) = mpsc::channel(WATCH_CHANNEL_CAPACITY);

        tokio::spawn(async move {
            let observe = || status_of(service.as_deref());

            // The first tick fires immediately, so watchers get the current status up front.
            let mut interval = tokio::time::interval(WATCH_POLL_INTERVAL);
            let mut last = None;
            loop {
                tokio::select! {
                    // Without a status change there is nothing to send, so client disconnects are
                    // observed here rather than through a failing send.
                    () = tx.closed() => break,
                    _ = interval.tick() => {}
                }

                let status = observe();
                if last == Some(status) {
                    continue;
                }
                if tx.send(Ok(response_for(status))).await.is_err() {
                    break;
                }
                last = Some(status);
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    /// Reports every registered service with its current status — a snapshot, as the protocol
    /// says, not atomic across sources. A name registered twice appears once, with the status of
    /// its most recent registration, matching [`HealthRegistry::lookup`].
    async fn list(
        &self,
        _req: Request<HealthListRequest>,
    ) -> Result<Response<HealthListResponse>, Status> {
        let mut statuses: ::pilota::AHashMap<::pilota::FastStr, HealthCheckResponse> =
            Default::default();
        for service in self.services.iter().rev() {
            statuses
                .entry(::pilota::FastStr::from(service.name().to_string()))
                .or_insert_with(|| response_for(status_of(Some(&**service))));
        }
        Ok(Response::new(HealthListResponse {
            statuses,
            _unknown_fields: Default::default(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed {
        name: &'static str,
        serving: bool,
    }

    impl HealthStatus for Fixed {
        fn name(&self) -> &str {
            self.name
        }

        fn is_serving(&self) -> bool {
            self.serving
        }
    }

    fn check_request(service: &str) -> Request<HealthCheckRequest> {
        Request::new(HealthCheckRequest {
            service: service.to_owned().into(),
            _unknown_fields: Default::default(),
        })
    }

    /// Opens a `Watch` stream, unwrapping the response. `Response<BoxStream<..>>` is not `Debug`, so
    /// the error side is mapped away before unwrapping.
    async fn watch_stream(
        registry: &HealthRegistry,
        service: &str,
    ) -> BoxStream<'static, Result<HealthCheckResponse, Status>> {
        registry
            .watch(check_request(service))
            .await
            .map(Response::into_inner)
            .map_err(|status| status.to_string())
            .expect("watch is accepted for any name")
    }

    #[tokio::test]
    async fn list_reports_every_registered_service_once() {
        let registry = HealthRegistry::with_provider_services();
        let statuses = registry
            .list(Request::new(HealthListRequest::default()))
            .await
            .expect("list succeeds")
            .into_inner()
            .statuses;

        assert_eq!(statuses.len(), 1 + PROVIDER_SERVICE_NAMES.len());
        for name in std::iter::once(OVERALL_SERVICE_NAME).chain(PROVIDER_SERVICE_NAMES) {
            let response = statuses
                .get(name)
                .unwrap_or_else(|| panic!("{name} listed"));
            assert_eq!(response.status, ServingStatus::SERVING);
        }
    }

    #[tokio::test]
    async fn check_reports_serving_for_the_overall_name() {
        let registry = HealthRegistry::with_provider_services();

        let resp = registry
            .check(check_request(OVERALL_SERVICE_NAME))
            .await
            .expect("overall health is registered");

        assert_eq!(resp.into_inner().status, ServingStatus::SERVING);
    }

    #[tokio::test]
    async fn check_reports_not_serving_for_a_downed_service() {
        let mut registry = HealthRegistry::new();
        registry.register(Arc::new(Fixed {
            name: "svc",
            serving: false,
        }));

        let resp = registry
            .check(check_request("svc"))
            .await
            .expect("svc is registered");

        assert_eq!(resp.into_inner().status, ServingStatus::NOT_SERVING);
    }

    #[tokio::test]
    async fn check_rejects_unregistered_services() {
        let registry = HealthRegistry::new();

        let status = registry
            .check(check_request("missing"))
            .await
            .expect_err("nothing is registered");

        assert_eq!(status.code(), volo_grpc::Code::NotFound);
    }

    /// RFC-0012: quarantining the instance reports the transaction service
    /// (and only the transaction service) as `NOT_SERVING`; the overall
    /// server and the other provider services keep `SERVING` — a load
    /// balancer stops routing syncs without being pulled out of rotation
    /// entirely.
    #[tokio::test]
    async fn with_quarantine_only_downs_the_transaction_service() {
        let quarantine = bdp_core::integration::instance::Quarantine::new();
        let registry = HealthRegistry::with_provider_services().with_quarantine(quarantine.clone());

        // Before quarantine: every registered service reports SERVING,
        // including the transaction service.
        for name in [
            OVERALL_SERVICE_NAME,
            PROVIDER_SERVICE_NAMES[0],
            PROVIDER_SERVICE_NAMES[1],
            PROVIDER_SERVICE_NAMES[2],
        ] {
            let resp = registry.check(check_request(name)).await.unwrap();
            assert_eq!(
                resp.into_inner().status,
                ServingStatus::SERVING,
                "{name} must be SERVING before quarantine"
            );
        }

        quarantine.quarantine();

        let txn = registry
            .check(check_request(PROVIDER_SERVICE_NAMES[0]))
            .await
            .expect("transaction service is registered");
        assert_eq!(
            txn.into_inner().status,
            ServingStatus::NOT_SERVING,
            "the transaction service must go NOT_SERVING under quarantine"
        );

        for name in [
            OVERALL_SERVICE_NAME,
            PROVIDER_SERVICE_NAMES[1],
            PROVIDER_SERVICE_NAMES[2],
        ] {
            let resp = registry.check(check_request(name)).await.unwrap();
            assert_eq!(
                resp.into_inner().status,
                ServingStatus::SERVING,
                "{name} must stay SERVING while only the transaction service is quarantined"
            );
        }
    }

    #[tokio::test]
    async fn serving_flag_changes_are_visible_to_check() {
        let flag = Arc::new(ServingFlag::serving("svc"));
        let mut registry = HealthRegistry::new();
        registry.register(Arc::clone(&flag) as Arc<dyn HealthStatus + Send + Sync>);

        flag.set_serving(false);

        let resp = registry
            .check(check_request("svc"))
            .await
            .expect("svc is registered");

        assert_eq!(resp.into_inner().status, ServingStatus::NOT_SERVING);
    }

    #[tokio::test]
    async fn watch_emits_the_current_status_immediately() {
        use tokio_stream::StreamExt;

        let registry = HealthRegistry::with_provider_services();

        let mut stream = watch_stream(&registry, PROVIDER_SERVICE_NAMES[0]).await;

        let first = stream
            .next()
            .await
            .expect("an update arrives without waiting for the poll interval")
            .expect("status");

        assert_eq!(first.status, ServingStatus::SERVING);
    }

    /// The protocol reserves `SERVICE_UNKNOWN` for `Watch`: an unregistered name is reported in the
    /// stream, not as a `NOT_FOUND` error the way `Check` reports it.
    #[tokio::test]
    async fn watch_reports_unregistered_services_as_service_unknown() {
        use tokio_stream::StreamExt;

        let registry = HealthRegistry::new();

        let mut stream = watch_stream(&registry, "missing").await;

        let first = stream
            .next()
            .await
            .expect("a status update")
            .expect("status");

        assert_eq!(first.status, ServingStatus::SERVICE_UNKNOWN);
    }

    /// The protocol wants a message on change only, so ticks that observe no change must not queue
    /// duplicates ahead of the next real transition.
    #[tokio::test(start_paused = true)]
    async fn watch_only_emits_on_change() {
        use tokio_stream::StreamExt;

        let flag = Arc::new(ServingFlag::serving("svc"));
        let mut registry = HealthRegistry::new();
        registry.register(Arc::clone(&flag) as Arc<dyn HealthStatus + Send + Sync>);

        let mut stream = watch_stream(&registry, "svc").await;
        let first = stream
            .next()
            .await
            .expect("a status update")
            .expect("status");
        assert_eq!(first.status, ServingStatus::SERVING);

        // Several polls with the status unchanged. The yields let the producer task actually run
        // them; a periodic implementation would buffer duplicate `SERVING` messages here, so the
        // next message received would be one of those rather than the transition below.
        for _ in 0..3 {
            tokio::time::advance(WATCH_POLL_INTERVAL).await;
            tokio::task::yield_now().await;
        }
        flag.set_serving(false);

        let next = stream
            .next()
            .await
            .expect("a status update")
            .expect("status");
        assert_eq!(next.status, ServingStatus::NOT_SERVING);
    }
}
