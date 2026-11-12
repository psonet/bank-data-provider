//! DNS discovery for the gRPC clients: every address of the host, IPv4 first,
//! resolved again while the client lives.
//!
//! volo-grpc's default `DnsResolver` keeps the first address of one lookup,
//! and its load balancer caches that answer for the life of the client, since
//! the resolver offers no watch. Its lookup asks for A and, on any A failure,
//! for AAAA. One failed A query on an IPv4-only node therefore pins the client
//! to an IPv6 address it cannot route to (`os error 101`), until a restart.
//!
//! [`DnsDiscover`] resolves A and AAAA together and gives the IPv4 addresses
//! when there are any, the IPv6 ones only when there are none. An answer is
//! used for [`DEFAULT_REFRESH`]; after that the next call still gets it at once
//! and starts one lookup in the background, so a DNS outage never fails a call
//! that has an address to dial. A failed lookup keeps the last answer, and so
//! does an answer without IPv4 once IPv4 was seen: on an IPv4-only node that is
//! the failure above, not a move of the service. Only after four such answers
//! in a row are the IPv4 addresses given up. An answer with no IPv4 is used
//! for 5 s only, so an IPv4-only node does not fail calls for a full period.
//!
//! [`RoundRobin`] asks the discover on every call instead of caching, and
//! turns through the addresses. volo-grpc sends a call to the first address
//! of the picker only, so the clients use [`Failover`]: it checks an address
//! with a TCP connect before a call goes to it and skips a dead one.
//!
//! The constructors spawn nothing, so a client still builds outside a Tokio
//! runtime; the background lookup is spawned from a call, inside one.

use std::{
    collections::HashMap,
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex, MutexGuard, PoisonError,
    },
    time::Duration,
};

use async_broadcast::Receiver;
use faststr::FastStr;
use hickory_resolver::{config::LookupIpStrategy, TokioResolver};
use tokio::time::Instant;
use tracing::{info, warn};
use volo::{
    context::Endpoint,
    discovery::{Change, Discover, Instance},
    loadbalance::{error::LoadBalanceError, LoadBalance},
    net::Address,
};

pub mod failover;
pub use failover::Failover;

/// How long an answer is used before the host is resolved again.
pub const DEFAULT_REFRESH: Duration = Duration::from_secs(30);

/// One DNS query, tried twice per name server. A first lookup on the call path
/// can take longer (search domains, more servers); the call timeout then
/// cancels it and nothing is stored.
const QUERY_TIMEOUT: Duration = Duration::from_secs(2);

/// How long an answer with no IPv4 is used: on an IPv4-only node it fails
/// every call, so the host is asked again soon.
const IPV6_ONLY_REFRESH: Duration = Duration::from_secs(5);

/// Answers in a row with no IPv4 after which the kept IPv4 addresses are given
/// up: the A record is gone, not one query lost.
const IPV6_ONLY_LIMIT: u32 = 4;

/// The longest a background lookup may take before it counts as failed.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);

/// The weight volo's own resolver gives each instance.
const WEIGHT: u32 = 10;

/// The addresses a host name resolves to.
pub trait Lookup: Send + Sync + 'static {
    /// Every A and AAAA address of `host`, or why there are none.
    fn lookup(&self, host: &str) -> impl Future<Output = Result<Vec<IpAddr>, String>> + Send;
}

/// [`Lookup`] through the system resolver configuration (`/etc/resolv.conf`).
pub struct SystemLookup {
    resolver: Result<TokioResolver, String>,
}

impl SystemLookup {
    /// A configuration that cannot be read fails each lookup, not the process.
    pub fn new() -> Self {
        let resolver = TokioResolver::builder_tokio()
            .map(|mut builder| {
                let options = builder.options_mut();
                options.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
                options.timeout = QUERY_TIMEOUT;
                options.attempts = 1;
                // A cached NODATA for A would outlive our refresh by the zone's SOA minimum.
                options.negative_max_ttl = Some(DEFAULT_REFRESH);
                options.positive_max_ttl = Some(DEFAULT_REFRESH);
                builder.build()
            })
            .map_err(|err| format!("cannot read the system resolver configuration: {err}"));
        Self { resolver }
    }
}

impl Default for SystemLookup {
    fn default() -> Self {
        Self::new()
    }
}

impl Lookup for SystemLookup {
    async fn lookup(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        let resolver = self.resolver.as_ref().map_err(Clone::clone)?;
        let ips = resolver
            .lookup_ip(host)
            .await
            .map_err(|err| format!("cannot resolve {host}: {err}"))?;
        Ok(ips.iter().collect())
    }
}

/// A volo [`Discover`] keyed, like volo's own, on the `host:port` service name.
pub struct DnsDiscover<L: Lookup = SystemLookup> {
    inner: Arc<Inner<L>>,
}

struct Inner<L> {
    lookup: L,
    refresh: Duration,
    answers: Mutex<HashMap<FastStr, Answer>>,
}

struct Answer {
    instances: Vec<Arc<Instance>>,
    at: Instant,
    // A background lookup is in flight: one per name.
    refreshing: bool,
    // Answers in a row with no IPv4 while IPv4 addresses are kept.
    ipv6_only: u32,
}

impl DnsDiscover<SystemLookup> {
    /// Resolves through the system configuration, again every [`DEFAULT_REFRESH`].
    pub fn system() -> Self {
        Self::new(SystemLookup::new(), DEFAULT_REFRESH)
    }
}

impl<L: Lookup> DnsDiscover<L> {
    /// Resolves through `lookup`; an answer is fresh for `refresh`.
    pub fn new(lookup: L, refresh: Duration) -> Self {
        Self {
            inner: Arc::new(Inner {
                lookup,
                refresh,
                answers: Mutex::new(HashMap::new()),
            }),
        }
    }
}

impl<L: Lookup> Clone for DnsDiscover<L> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<L: Lookup> Discover for DnsDiscover<L> {
    type Key = FastStr;
    type Error = LoadBalanceError;

    async fn discover<'s>(
        &'s self,
        endpoint: &'s Endpoint,
    ) -> Result<Vec<Arc<Instance>>, Self::Error> {
        if endpoint.address().is_some() {
            return Ok(Vec::new());
        }
        let name = endpoint.service_name();
        let (host, port) = split_host_port(&name)?;
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(instances(&[ip], port));
        }

        let stale = {
            let mut answers = self.inner.answers();
            answers.get_mut(&name).map(|answer| {
                let start = answer.at.elapsed() >= self.inner.period(answer) && !answer.refreshing;
                answer.refreshing |= start;
                (answer.instances.clone(), start)
            })
        };
        if let Some((instances, start)) = stale {
            if start {
                // Built before the spawn, outside the lock: it clears the flag
                // however the task ends, even if it never runs.
                let refresh = Refresh {
                    inner: Arc::clone(&self.inner),
                    name: name.clone(),
                };
                let host = host.to_owned();
                tokio::spawn(async move {
                    let result =
                        tokio::time::timeout(LOOKUP_TIMEOUT, resolve(&refresh.inner.lookup, &host))
                            .await
                            .unwrap_or_else(|_| {
                                Err(discover_error(format!("resolving {host} timed out")))
                            });
                    // An answer exists, so this keeps one; it cannot fail.
                    let _ = refresh.inner.settle(&refresh.name, port, result);
                });
            }
            return Ok(instances);
        }

        // No answer yet: the call waits for the first one.
        let result = resolve(&self.inner.lookup, host).await;
        self.inner.settle(&name, port, result)
    }

    fn key(&self, endpoint: &Endpoint) -> Self::Key {
        endpoint.service_name()
    }

    fn watch(&self, _: Option<&[Self::Key]>) -> Option<Receiver<Change<Self::Key>>> {
        None
    }
}

/// One background lookup. Dropping it clears the in-flight flag, so a task
/// that panics or is never polled does not stop the refresh for good.
struct Refresh<L> {
    inner: Arc<Inner<L>>,
    name: FastStr,
}

impl<L> Drop for Refresh<L> {
    fn drop(&mut self) {
        if let Some(answer) = self.inner.answers().get_mut(&self.name) {
            if answer.refreshing {
                warn!(endpoint = %self.name, "background lookup ended without an answer");
            }
            answer.refreshing = false;
        }
    }
}

impl<L> Inner<L> {
    fn answers(&self) -> MutexGuard<'_, HashMap<FastStr, Answer>> {
        self.answers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How long `answer` is used before the host is resolved again.
    fn period(&self, answer: &Answer) -> Duration {
        if has_ipv4(&answer.instances) {
            self.refresh
        } else {
            self.refresh.min(IPV6_ONLY_REFRESH)
        }
    }

    /// Records a lookup against the answer kept now, not the one the lookup
    /// started from: two first lookups may finish in either order.
    fn settle(
        &self,
        name: &FastStr,
        port: u16,
        result: Result<Vec<IpAddr>, LoadBalanceError>,
    ) -> Result<Vec<Arc<Instance>>, LoadBalanceError> {
        let mut answers = self.answers();
        let (last, ipv6_only) = answers
            .get(name)
            .map(|a| (a.instances.clone(), a.ipv6_only))
            .unwrap_or_default();
        let mut next_ipv6_only = 0;
        let next = match result {
            Ok(ips) if has_ipv4(&last) && !ips.iter().any(IpAddr::is_ipv4) => {
                let seen = ipv6_only + 1;
                if seen < IPV6_ONLY_LIMIT {
                    warn!(endpoint = %name, "resolving the endpoint again gave no IPv4 address; keeping its IPv4 addresses");
                    next_ipv6_only = seen;
                    last
                } else {
                    warn!(endpoint = %name, answers = seen, "the endpoint keeps resolving to no IPv4 address; moving to its IPv6 addresses");
                    instances(&ips, port)
                }
            }
            Ok(ips) => {
                let next = instances(&ips, port);
                if !last.is_empty() && addresses(&last) != addresses(&next) {
                    info!(endpoint = %name, addresses = ?addresses(&next), "endpoint resolves to other addresses");
                }
                next
            }
            Err(err) if !last.is_empty() => {
                warn!(endpoint = %name, error = %err, "resolving the endpoint again failed; keeping its last addresses");
                // A failure says nothing about the A record.
                next_ipv6_only = ipv6_only;
                last
            }
            Err(err) => return Err(err),
        };
        answers.insert(
            name.clone(),
            Answer {
                instances: next.clone(),
                at: Instant::now(),
                refreshing: false,
                ipv6_only: next_ipv6_only,
            },
        );
        Ok(next)
    }
}

/// A volo [`LoadBalance`] that asks the discover on every call, so an answer
/// that changed is used at once, and starts each call one address further on.
/// Alone, under volo-grpc, a call goes to the first address only; use it
/// through [`Failover`].
#[derive(Clone, Default)]
pub struct RoundRobin {
    // Shared by the clones volo makes of the balancer.
    next: Arc<AtomicUsize>,
}

impl<D: Discover> LoadBalance<D> for RoundRobin {
    type InstanceIter = std::vec::IntoIter<Address>;

    async fn get_picker<'future>(
        &'future self,
        endpoint: &'future Endpoint,
        discover: &'future D,
    ) -> Result<Self::InstanceIter, LoadBalanceError> {
        let instances = discover.discover(endpoint).await.map_err(Into::into)?;
        if instances.is_empty() {
            return Err(discover_error(format!(
                "no address for {}",
                endpoint.service_name_ref()
            )));
        }
        let start = self.next.fetch_add(1, Ordering::Relaxed) % instances.len();
        let mut addresses: Vec<Address> = instances.iter().map(|i| i.address.clone()).collect();
        addresses.rotate_left(start);
        Ok(addresses.into_iter())
    }

    fn rebalance(&self, _: Change<D::Key>) {}
}

async fn resolve<L: Lookup>(lookup: &L, host: &str) -> Result<Vec<IpAddr>, LoadBalanceError> {
    let ips = prefer_ipv4(lookup.lookup(host).await.map_err(discover_error)?);
    if ips.is_empty() {
        return Err(discover_error(format!("{host} resolves to no address")));
    }
    Ok(ips)
}

fn discover_error(message: String) -> LoadBalanceError {
    LoadBalanceError::Discover(message.into())
}

/// The IPv4 addresses when there are any, else the IPv6 ones; sorted, so an
/// answer in another order is the same answer.
pub fn prefer_ipv4(ips: Vec<IpAddr>) -> Vec<IpAddr> {
    let (v4, v6): (Vec<_>, Vec<_>) = ips.into_iter().partition(IpAddr::is_ipv4);
    let mut ips = if v4.is_empty() { v6 } else { v4 };
    ips.sort_unstable();
    ips.dedup();
    ips
}

fn has_ipv4(instances: &[Arc<Instance>]) -> bool {
    instances
        .iter()
        .any(|i| matches!(i.address, Address::Ip(a) if a.is_ipv4()))
}

fn instances(ips: &[IpAddr], port: u16) -> Vec<Arc<Instance>> {
    ips.iter()
        .map(|ip| {
            Arc::new(Instance {
                address: Address::Ip(SocketAddr::new(*ip, port)),
                weight: WEIGHT,
                tags: Default::default(),
            })
        })
        .collect()
}

fn addresses(instances: &[Arc<Instance>]) -> Vec<String> {
    instances.iter().map(|i| i.address.to_string()).collect()
}

/// `host:port` with the host unbracketed. The config already holds the
/// endpoint to this rule (`crate::endpoint`); this repeats it for volo, and
/// unlike volo's resolver takes no port as an error, not as 80.
fn split_host_port(name: &str) -> Result<(&str, u16), LoadBalanceError> {
    let bad = || discover_error(format!("endpoint {name:?} is not host:port"));
    let (host, port) = name.rsplit_once(':').ok_or_else(bad)?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let port = port.parse::<u16>().map_err(|_| bad())?;
    if host.is_empty() || port == 0 {
        return Err(bad());
    }
    Ok((host, port))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)] // test code: a panic is the report

    use std::{
        collections::VecDeque,
        net::{Ipv4Addr, Ipv6Addr},
    };

    use super::*;

    const V4A: IpAddr = IpAddr::V4(Ipv4Addr::new(104, 26, 0, 75));
    const V4B: IpAddr = IpAddr::V4(Ipv4Addr::new(172, 67, 73, 57));
    const V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x20, 0, 0, 0, 0x681a, 0x14b));

    const REFRESH: Duration = Duration::from_secs(30);
    const RATES: &str = "rates.example:443";

    /// One scripted lookup.
    #[derive(Clone)]
    enum Step {
        Answer(Result<Vec<IpAddr>, String>),
        /// A resolver that never answers (CoreDNS gone, UDP timeouts).
        Hang,
        /// A lookup implementation with a bug.
        Panic,
    }

    fn ok(ips: &[IpAddr]) -> Step {
        Step::Answer(Ok(ips.to_vec()))
    }

    fn fail(err: &str) -> Step {
        Step::Answer(Err(err.into()))
    }

    /// Steps from a script, one per lookup; the last one repeats.
    struct Scripted {
        steps: Mutex<VecDeque<Step>>,
        calls: AtomicUsize,
    }

    impl Scripted {
        fn new(steps: Vec<Step>) -> Arc<Self> {
            Arc::new(Self {
                steps: Mutex::new(steps.into()),
                calls: AtomicUsize::new(0),
            })
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl Lookup for Arc<Scripted> {
        async fn lookup(&self, _: &str) -> Result<Vec<IpAddr>, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            // A real lookup awaits the network: let other calls in.
            tokio::task::yield_now().await;
            let step = {
                let mut steps = self.steps.lock().unwrap();
                if steps.len() > 1 {
                    steps.pop_front().unwrap()
                } else {
                    steps.front().cloned().unwrap()
                }
            };
            match step {
                Step::Answer(answer) => answer,
                Step::Hang => std::future::pending().await,
                Step::Panic => panic!("lookup bug"),
            }
        }
    }

    type Fake = DnsDiscover<Arc<Scripted>>;

    fn endpoint(name: &str) -> Endpoint {
        Endpoint {
            service_name: FastStr::new(name),
            ..Default::default()
        }
    }

    async fn dialled(discover: &Fake) -> Vec<String> {
        addresses(&discover.discover(&endpoint(RATES)).await.unwrap())
    }

    /// Lets a background lookup that has an answer finish. Relies on the
    /// current-thread test runtime: the task needs two polls.
    async fn settle() {
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
    }

    /// The address the next call dials, through the balancer.
    async fn next_call(lb: &RoundRobin, discover: &Fake) -> String {
        let mut picker = LoadBalance::<Fake>::get_picker(lb, &endpoint(RATES), discover)
            .await
            .unwrap();
        picker.next().unwrap().to_string()
    }

    #[tokio::test]
    async fn gives_only_the_ipv4_addresses_when_the_host_has_both() {
        let discover = DnsDiscover::new(Scripted::new(vec![ok(&[V6, V4B, V4A])]), REFRESH);
        assert_eq!(
            dialled(&discover).await,
            ["104.26.0.75:443", "172.67.73.57:443"]
        );
    }

    #[tokio::test]
    async fn gives_the_ipv6_addresses_when_the_host_has_only_those() {
        let discover = DnsDiscover::new(Scripted::new(vec![ok(&[V6])]), REFRESH);
        assert_eq!(dialled(&discover).await, ["[2606:4700:20::681a:14b]:443"]);
    }

    #[tokio::test]
    async fn dials_an_ip_literal_without_a_lookup() {
        let lookup = Scripted::new(vec![fail("not asked")]);
        let discover = DnsDiscover::new(Arc::clone(&lookup), REFRESH);
        let v4 = discover.discover(&endpoint("10.0.0.1:9091")).await.unwrap();
        let v6 = discover.discover(&endpoint("[::1]:9091")).await.unwrap();
        assert_eq!(addresses(&v4), ["10.0.0.1:9091"]);
        assert_eq!(addresses(&v6), ["[::1]:9091"]);
        assert_eq!(lookup.calls(), 0);
    }

    #[tokio::test]
    async fn a_first_lookup_that_fails_is_a_discover_error() {
        let discover = DnsDiscover::new(Scripted::new(vec![fail("SERVFAIL")]), REFRESH);
        let err = discover.discover(&endpoint(RATES)).await.unwrap_err();
        assert!(matches!(err, LoadBalanceError::Discover(e) if e.to_string() == "SERVFAIL"));

        let discover = DnsDiscover::new(Scripted::new(vec![ok(&[])]), REFRESH);
        assert!(discover.discover(&endpoint(RATES)).await.is_err());
    }

    #[tokio::test]
    async fn refuses_an_endpoint_that_is_not_host_port() {
        let discover = DnsDiscover::new(Scripted::new(vec![ok(&[V4A])]), REFRESH);
        for name in [
            "rates.example",
            "rates.example:",
            "rates.example:0",
            ":443",
            "rates.example:70000",
        ] {
            assert!(discover.discover(&endpoint(name)).await.is_err(), "{name}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_old_answer_is_used_while_one_lookup_runs_in_the_background() {
        let lookup = Scripted::new(vec![ok(&[V4A]), ok(&[V4B])]);
        let discover = DnsDiscover::new(Arc::clone(&lookup), REFRESH);
        assert_eq!(dialled(&discover).await, ["104.26.0.75:443"]);
        tokio::time::advance(Duration::from_secs(29)).await;
        assert_eq!(dialled(&discover).await, ["104.26.0.75:443"]);
        assert_eq!(lookup.calls(), 1);

        tokio::time::advance(Duration::from_secs(2)).await;
        // Expired: these calls get the old answer and start one lookup between them.
        for _ in 0..5 {
            assert_eq!(dialled(&discover).await, ["104.26.0.75:443"]);
        }
        settle().await;
        assert_eq!(dialled(&discover).await, ["172.67.73.57:443"]);
        assert_eq!(lookup.calls(), 2);
    }

    /// The incident: the first answer is IPv6 only (the A query failed), and
    /// volo's balancer would keep it for the life of the client.
    #[tokio::test(start_paused = true)]
    async fn the_client_moves_to_ipv4_after_the_refresh_period() {
        let discover = DnsDiscover::new(Scripted::new(vec![ok(&[V6]), ok(&[V6, V4A])]), REFRESH);
        let lb = RoundRobin::default();
        assert_eq!(
            next_call(&lb, &discover).await,
            "[2606:4700:20::681a:14b]:443"
        );

        tokio::time::advance(REFRESH).await;
        next_call(&lb, &discover).await;
        settle().await;
        for _ in 0..3 {
            assert_eq!(next_call(&lb, &discover).await, "104.26.0.75:443");
        }
    }

    /// The same failure on a later lookup: the client stays on IPv4.
    #[tokio::test(start_paused = true)]
    async fn a_lookup_with_only_ipv6_keeps_the_ipv4_addresses() {
        let lookup = Scripted::new(vec![ok(&[V4A, V6]), ok(&[V6]), ok(&[V4B, V6])]);
        let discover = DnsDiscover::new(Arc::clone(&lookup), REFRESH);
        assert_eq!(dialled(&discover).await, ["104.26.0.75:443"]);

        tokio::time::advance(REFRESH).await;
        dialled(&discover).await;
        settle().await;
        // Kept, and fresh again: no lookup on each call while A fails.
        assert_eq!(dialled(&discover).await, ["104.26.0.75:443"]);
        assert_eq!(lookup.calls(), 2);

        tokio::time::advance(REFRESH).await;
        dialled(&discover).await;
        settle().await;
        assert_eq!(dialled(&discover).await, ["172.67.73.57:443"]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_lookup_keeps_the_last_addresses() {
        let lookup = Scripted::new(vec![ok(&[V4A]), fail("timeout"), ok(&[V4B])]);
        let discover = DnsDiscover::new(Arc::clone(&lookup), REFRESH);
        assert_eq!(dialled(&discover).await, ["104.26.0.75:443"]);

        tokio::time::advance(REFRESH).await;
        dialled(&discover).await;
        settle().await;
        assert_eq!(dialled(&discover).await, ["104.26.0.75:443"]);
        assert_eq!(lookup.calls(), 2);

        tokio::time::advance(REFRESH).await;
        dialled(&discover).await;
        settle().await;
        assert_eq!(dialled(&discover).await, ["172.67.73.57:443"]);
    }

    /// A resolver that hangs must not fail calls that have an address: the
    /// client's own timeout would cancel a lookup made on the call path.
    #[tokio::test(start_paused = true)]
    async fn a_hanging_resolver_does_not_hold_up_a_call() {
        let lookup = Scripted::new(vec![ok(&[V4A]), Step::Hang, ok(&[V4B])]);
        let discover = DnsDiscover::new(Arc::clone(&lookup), REFRESH);
        assert_eq!(dialled(&discover).await, ["104.26.0.75:443"]);

        tokio::time::advance(REFRESH).await;
        for _ in 0..3 {
            let call = tokio::time::timeout(Duration::from_secs(1), dialled(&discover));
            assert_eq!(
                call.await.expect("answered without waiting"),
                ["104.26.0.75:443"]
            );
        }
        settle().await;
        assert_eq!(lookup.calls(), 2, "one lookup in flight, not one per call");

        // The hung lookup times out, counts as failed, and the next period asks again.
        tokio::time::advance(LOOKUP_TIMEOUT).await;
        settle().await;
        tokio::time::advance(REFRESH).await;
        dialled(&discover).await;
        settle().await;
        assert_eq!(dialled(&discover).await, ["172.67.73.57:443"]);
    }

    /// A background lookup that panics must not stop later ones.
    #[tokio::test(start_paused = true)]
    async fn a_panicking_lookup_does_not_stop_the_refresh() {
        let lookup = Scripted::new(vec![ok(&[V4A]), Step::Panic, ok(&[V4B])]);
        let discover = DnsDiscover::new(Arc::clone(&lookup), REFRESH);
        assert_eq!(dialled(&discover).await, ["104.26.0.75:443"]);

        tokio::time::advance(REFRESH).await;
        assert_eq!(dialled(&discover).await, ["104.26.0.75:443"]);
        settle().await;
        assert_eq!(lookup.calls(), 2);

        // The flag is clear: the next call starts a lookup again.
        assert_eq!(dialled(&discover).await, ["104.26.0.75:443"]);
        settle().await;
        assert_eq!(lookup.calls(), 3);
        assert_eq!(dialled(&discover).await, ["172.67.73.57:443"]);
    }

    /// Two first lookups finish in either order; IPv6 only never replaces IPv4.
    #[tokio::test]
    async fn concurrent_first_lookups_keep_ipv4() {
        let lookup = Scripted::new(vec![ok(&[V4A]), ok(&[V6])]);
        let discover = DnsDiscover::new(Arc::clone(&lookup), REFRESH);
        let ep = endpoint(RATES);
        let (a, b) = tokio::join!(discover.discover(&ep), discover.discover(&ep));
        assert!(a.is_ok() && b.is_ok());
        assert_eq!(lookup.calls(), 2);
        assert_eq!(dialled(&discover).await, ["104.26.0.75:443"]);
    }

    /// The incident's first answer (IPv6 only) is asked again after 5 s, not 30 s.
    #[tokio::test(start_paused = true)]
    async fn an_ipv6_only_answer_is_refreshed_soon() {
        let lookup = Scripted::new(vec![ok(&[V6]), ok(&[V4A])]);
        let discover = DnsDiscover::new(Arc::clone(&lookup), REFRESH);
        assert_eq!(dialled(&discover).await, ["[2606:4700:20::681a:14b]:443"]);

        tokio::time::advance(IPV6_ONLY_REFRESH).await;
        dialled(&discover).await;
        settle().await;
        assert_eq!(dialled(&discover).await, ["104.26.0.75:443"]);
        assert_eq!(lookup.calls(), 2);
    }

    /// An A record that stays gone: the kept IPv4 addresses are given up.
    #[tokio::test(start_paused = true)]
    async fn ipv6_only_answers_in_a_row_replace_the_ipv4_addresses() {
        let lookup = Scripted::new(vec![ok(&[V4A]), ok(&[V6])]);
        let discover = DnsDiscover::new(Arc::clone(&lookup), REFRESH);
        assert_eq!(dialled(&discover).await, ["104.26.0.75:443"]);

        for _ in 1..IPV6_ONLY_LIMIT {
            tokio::time::advance(REFRESH).await;
            dialled(&discover).await;
            settle().await;
            assert_eq!(dialled(&discover).await, ["104.26.0.75:443"]);
        }
        tokio::time::advance(REFRESH).await;
        dialled(&discover).await;
        settle().await;
        assert_eq!(dialled(&discover).await, ["[2606:4700:20::681a:14b]:443"]);
        assert_eq!(lookup.calls(), 1 + IPV6_ONLY_LIMIT as usize);
    }

    /// A failed lookup between IPv6-only answers neither resets nor adds to the count.
    #[tokio::test(start_paused = true)]
    async fn a_failed_lookup_does_not_reset_the_ipv6_only_count() {
        let mut steps = vec![ok(&[V4A]), ok(&[V6]), fail("timeout")];
        steps.extend(std::iter::repeat_n(ok(&[V6]), IPV6_ONLY_LIMIT as usize));
        let discover = DnsDiscover::new(Scripted::new(steps), REFRESH);
        assert_eq!(dialled(&discover).await, ["104.26.0.75:443"]);

        // One IPv6-only, one failure, then the rest of the limit.
        for _ in 0..IPV6_ONLY_LIMIT {
            tokio::time::advance(REFRESH).await;
            dialled(&discover).await;
            settle().await;
            assert_eq!(dialled(&discover).await, ["104.26.0.75:443"]);
        }
        tokio::time::advance(REFRESH).await;
        dialled(&discover).await;
        settle().await;
        assert_eq!(dialled(&discover).await, ["[2606:4700:20::681a:14b]:443"]);
    }

    #[tokio::test]
    async fn the_balancer_turns_through_the_addresses() {
        let discover = DnsDiscover::new(Scripted::new(vec![ok(&[V4A, V4B])]), REFRESH);
        let lb = RoundRobin::default();
        let mut seen = Vec::new();
        for _ in 0..4 {
            seen.push(next_call(&lb, &discover).await);
        }
        assert_eq!(
            seen,
            [
                "104.26.0.75:443",
                "172.67.73.57:443",
                "104.26.0.75:443",
                "172.67.73.57:443"
            ]
        );
    }

    /// volo spawns a task at build time for a discover that offers a watch,
    /// and a client built outside a runtime then panics.
    #[test]
    fn builds_outside_a_runtime() {
        let discover = DnsDiscover::system();
        assert!(discover.watch(None).is_none());
        let _ = RoundRobin::default();
    }

    #[test]
    fn prefers_ipv4_and_sorts() {
        assert_eq!(prefer_ipv4(vec![V4B, V6, V4A, V4A]), [V4A, V4B]);
        assert_eq!(prefer_ipv4(vec![V6]), [V6]);
        assert!(prefer_ipv4(vec![]).is_empty());
    }
}
