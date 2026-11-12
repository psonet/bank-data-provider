//! Failover across the addresses of one call.
//!
//! volo-grpc's load-balance service sends a call to the first address of the
//! picker only, and a gRPC request is a stream that cannot be sent twice. So
//! [`Failover`] checks an address before the call goes to it. An address with
//! no recent good call gets one TCP connect first; an address that refuses it
//! or does not answer is skipped for [`BAD_FOR`], and the next one is tried.
//!
//! A call that ends with a transport error, or does not end (the client's
//! timeout drops it), clears the trust in its address. A call that the server
//! answers, with any status, renews it.

use std::{
    collections::HashMap,
    fmt::Debug,
    net::SocketAddr,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use tokio::{net::TcpStream, sync::OnceCell, time::Instant};
use tracing::warn;
use volo::{
    context::Context,
    discovery::Discover,
    loadbalance::{error::LoadBalanceError, LoadBalance, MkLbLayer},
    net::Address,
    Layer, Service,
};
use volo_grpc::{Code, Status};

use super::{DnsDiscover, RoundRobin};

/// How long an address that the server answered from, or that took a connect,
/// is trusted without a new connect.
pub const GOOD_FOR: Duration = Duration::from_secs(30);

/// How long an address that failed a connect is skipped.
pub const BAD_FOR: Duration = Duration::from_secs(30);

/// One connect check. Longer than the first SYN retransmit (1 s on Linux), so
/// one lost SYN does not mark a live address bad.
const DIAL_TIMEOUT: Duration = Duration::from_secs(2);

/// The most connect checks in one call: two of them fit in the shortest call
/// timeout (5 s) with time left for the call.
const MAX_DIALS: usize = 2;

/// Entries kept before expired ones are swept out.
const SWEEP_AT: usize = 64;

/// What a failed call says about its address.
pub trait CallError {
    /// The server answered: the address is alive, whatever the status.
    fn server_answered(&self) -> bool;
}

impl CallError for Status {
    /// volo-grpc gives a transport failure as `Unavailable`, `Unknown` or
    /// `Internal`; a timeout or a reset stream as `DeadlineExceeded` or
    /// `Cancelled`. A server can send those too, and then one extra connect
    /// check is the only cost.
    fn server_answered(&self) -> bool {
        !matches!(
            self.code(),
            Code::Unavailable
                | Code::Unknown
                | Code::Internal
                | Code::DeadlineExceeded
                | Code::Cancelled
        )
    }
}

impl CallError for LoadBalanceError {
    fn server_answered(&self) -> bool {
        false
    }
}

/// A volo [`MkLbLayer`]: [`DnsDiscover`] and [`RoundRobin`] by default, with
/// a connect check before a call goes to an address. Give it to the client
/// builder's `mk_load_balance`.
pub struct Failover<D = DnsDiscover, LB = RoundRobin> {
    discover: D,
    balance: Arc<LB>,
    health: Arc<Health>,
}

impl Failover {
    /// Resolves through the system configuration and turns through the addresses.
    pub fn system() -> Self {
        Self::new(DnsDiscover::system(), RoundRobin::default())
    }
}

impl<D, LB> Failover<D, LB> {
    /// Unlike volo's load-balance layer, this does not subscribe to
    /// `discover.watch()` or call `balance.rebalance()`: give it a discover
    /// without a watch and a balancer that asks the discover on each call,
    /// as [`DnsDiscover`] and [`RoundRobin`] do.
    pub fn new(discover: D, balance: LB) -> Self {
        Self {
            discover,
            balance: Arc::new(balance),
            health: Arc::default(),
        }
    }
}

impl<D: Clone, LB> Clone for Failover<D, LB> {
    fn clone(&self) -> Self {
        Self {
            discover: self.discover.clone(),
            balance: Arc::clone(&self.balance),
            health: Arc::clone(&self.health),
        }
    }
}

impl<D, LB> MkLbLayer for Failover<D, LB> {
    type Layer = Self;

    fn make(self) -> Self {
        self
    }
}

impl<D, LB, S> Layer<S> for Failover<D, LB> {
    type Service = FailoverService<D, LB, S>;

    fn layer(self, inner: S) -> Self::Service {
        FailoverService {
            failover: self,
            inner,
        }
    }
}

/// The service [`Failover`] puts in front of the transport.
pub struct FailoverService<D, LB, S> {
    failover: Failover<D, LB>,
    inner: S,
}

impl<D: Clone, LB, S: Clone> Clone for FailoverService<D, LB, S> {
    fn clone(&self) -> Self {
        Self {
            failover: self.failover.clone(),
            inner: self.inner.clone(),
        }
    }
}

impl<Cx, Req, D, LB, S> Service<Cx, Req> for FailoverService<D, LB, S>
where
    Cx: Context + Send + Sync + 'static,
    Cx::Config: Sync,
    Req: Send + 'static,
    D: Discover,
    LB: LoadBalance<D>,
    S: Service<Cx, Req> + Send + Sync + 'static,
    S::Error: CallError + Debug,
    LoadBalanceError: Into<S::Error>,
{
    type Response = S::Response;
    type Error = S::Error;

    async fn call(&self, cx: &mut Cx, req: Req) -> Result<Self::Response, Self::Error> {
        if cx.rpc_info().callee().address.is_some() {
            return self.inner.call(cx, req).await;
        }
        let picker = self
            .failover
            .balance
            .get_picker(cx.rpc_info().callee(), &self.failover.discover)
            .await
            .map_err(Into::into)?;
        let addresses: Vec<Address> = picker.collect();
        let address = self
            .failover
            .choose(&addresses)
            .await
            .ok_or_else(|| LoadBalanceError::Retry.into())?;

        cx.rpc_info_mut().callee_mut().address = Some(address.clone());
        let Address::Ip(ip) = address else {
            return self.inner.call(cx, req).await;
        };
        // Until the call ends, it counts as failed: a timeout drops it here.
        let pending = Pending {
            health: &self.failover.health,
            ip,
            ended: false,
        };
        let result = self.inner.call(cx, req).await;
        pending.end(&result);
        result
    }
}

/// One call to an address. Dropped before [`Pending::end`], the call did not
/// end, and the address is checked again on the next call.
struct Pending<'a> {
    health: &'a Health,
    ip: SocketAddr,
    ended: bool,
}

impl Pending<'_> {
    fn end<T, E: CallError + Debug>(mut self, result: &Result<T, E>) {
        self.ended = true;
        match result {
            Ok(_) => self.health.set(self.ip, State::Good),
            Err(err) if err.server_answered() => self.health.set(self.ip, State::Good),
            Err(err) => {
                warn!(address = %self.ip, error = ?err, "call failed; the address is checked again on the next call");
                self.health.forget(self.ip);
            }
        }
    }
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if !self.ended {
            warn!(address = %self.ip, "call did not end; the address is checked again on the next call");
            self.health.forget(self.ip);
        }
    }
}

impl<D, LB> Failover<D, LB> {
    /// The first address in picker order that is trusted or takes a connect,
    /// skipping the ones that failed one recently. With the connect checks
    /// used up, a trusted address later in the order is still taken. If none
    /// is found, the first address not known bad, else the first address: the
    /// call then fails with the transport's own error.
    async fn choose(&self, addresses: &[Address]) -> Option<Address> {
        let mut dials = 0;
        let mut unchecked = None;
        for address in addresses {
            let Address::Ip(ip) = address else {
                return Some(address.clone());
            };
            match self.health.get(*ip) {
                Some(State::Good) => return Some(address.clone()),
                Some(State::Bad) => continue,
                None if dials == MAX_DIALS => {
                    unchecked.get_or_insert(address);
                    continue;
                }
                None => {}
            }
            dials += 1;
            if self.health.check(*ip).await == State::Good {
                return Some(address.clone());
            }
        }
        unchecked.or(addresses.first()).cloned()
    }
}

/// One TCP connect to `ip`, opened and closed at once.
async fn dial(ip: SocketAddr) -> State {
    match tokio::time::timeout(DIAL_TIMEOUT, TcpStream::connect(ip)).await {
        Ok(Ok(_)) => State::Good,
        Ok(Err(err)) => {
            warn!(address = %ip, error = %err, "cannot connect; trying the next address");
            State::Bad
        }
        Err(_) => {
            warn!(address = %ip, "connect timed out; trying the next address");
            State::Bad
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum State {
    Good,
    Bad,
}

impl State {
    fn lasts(self) -> Duration {
        match self {
            State::Good => GOOD_FOR,
            State::Bad => BAD_FOR,
        }
    }
}

/// What the last call or connect said about each address. Unknown and expired
/// entries mean "check with a connect".
#[derive(Default)]
struct Health {
    states: Mutex<HashMap<SocketAddr, (State, Instant)>>,
    /// The connect check in flight per address: concurrent calls wait for it.
    checks: Mutex<HashMap<SocketAddr, Arc<OnceCell<State>>>>,
}

impl Health {
    fn states(&self) -> MutexGuard<'_, HashMap<SocketAddr, (State, Instant)>> {
        self.states.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn checks(&self) -> MutexGuard<'_, HashMap<SocketAddr, Arc<OnceCell<State>>>> {
        self.checks.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn get(&self, ip: SocketAddr) -> Option<State> {
        self.states()
            .get(&ip)
            .filter(|(state, at)| at.elapsed() < state.lasts())
            .map(|(state, _)| *state)
    }

    fn set(&self, ip: SocketAddr, state: State) {
        let mut states = self.states();
        // Addresses that left the DNS answer do not pile up.
        if states.len() >= SWEEP_AT {
            states.retain(|_, (state, at)| at.elapsed() < state.lasts());
        }
        states.insert(ip, (state, Instant::now()));
    }

    fn forget(&self, ip: SocketAddr) {
        self.states().remove(&ip);
    }

    /// A connect check of `ip`, shared with the calls that ask at the same
    /// time. If the call that runs it is dropped, a waiting one takes over.
    async fn check(&self, ip: SocketAddr) -> State {
        let cell = Arc::clone(self.checks().entry(ip).or_default());
        let state = *cell
            .get_or_init(|| async {
                // A check that just ended may have answered already.
                if let Some(state) = self.get(ip) {
                    return state;
                }
                let state = dial(ip).await;
                self.set(ip, state);
                state
            })
            .await;
        let mut checks = self.checks();
        if checks.get(&ip).is_some_and(|c| Arc::ptr_eq(c, &cell)) {
            checks.remove(&ip);
        }
        state
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)] // test code: a panic is the report

    use std::{
        collections::HashSet,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use tokio::net::{TcpListener, TcpSocket};
    use volo::{
        context::{Endpoint, Reusable, Role, RpcCx, RpcInfo},
        discovery::{Change, Instance},
        FastStr,
    };

    use super::*;

    #[derive(Debug, Default)]
    struct Config;

    impl Reusable for Config {
        fn clear(&mut self) {}
    }

    type Cx = RpcCx<(), Config>;

    fn cx() -> Cx {
        let callee = Endpoint::new(FastStr::from_static_str("rates.example:443"));
        let caller = Endpoint::new(FastStr::from_static_str("test"));
        RpcCx::new(
            RpcInfo::new(
                Role::Client,
                FastStr::from_static_str("/m"),
                caller,
                callee,
                Config,
            ),
            (),
        )
    }

    /// The same addresses on every call.
    #[derive(Clone)]
    struct Fixed(Vec<SocketAddr>);

    impl Discover for Fixed {
        type Key = ();
        type Error = LoadBalanceError;

        async fn discover<'s>(
            &'s self,
            _: &'s Endpoint,
        ) -> Result<Vec<Arc<Instance>>, Self::Error> {
            Ok(self
                .0
                .iter()
                .map(|ip| {
                    Arc::new(Instance {
                        address: Address::Ip(*ip),
                        weight: 1,
                        tags: Default::default(),
                    })
                })
                .collect())
        }

        fn key(&self, _: &Endpoint) {}

        fn watch(&self, _: Option<&[()]>) -> Option<async_broadcast::Receiver<Change<()>>> {
            None
        }
    }

    /// The discover's order, unrotated, so a test knows which address is first.
    struct InOrder;

    impl<D: Discover> LoadBalance<D> for InOrder {
        type InstanceIter = std::vec::IntoIter<Address>;

        async fn get_picker<'f>(
            &'f self,
            endpoint: &'f Endpoint,
            discover: &'f D,
        ) -> Result<Self::InstanceIter, LoadBalanceError> {
            let instances = discover.discover(endpoint).await.map_err(Into::into)?;
            Ok(instances
                .iter()
                .map(|i| i.address.clone())
                .collect::<Vec<_>>()
                .into_iter())
        }

        fn rebalance(&self, _: Change<D::Key>) {}
    }

    /// The transport: records where each call went; per address, answers with
    /// a status, fails as a transport would, or never answers.
    #[derive(Clone, Default)]
    struct Transport {
        sent: Arc<Mutex<Vec<SocketAddr>>>,
        failing: Arc<Mutex<HashSet<SocketAddr>>>,
        not_found: Arc<Mutex<HashSet<SocketAddr>>>,
        hanging: Arc<Mutex<HashSet<SocketAddr>>>,
    }

    impl Service<Cx, ()> for Transport {
        type Response = ();
        type Error = Status;

        async fn call(&self, cx: &mut Cx, _: ()) -> Result<(), Status> {
            let Some(Address::Ip(ip)) = cx.rpc_info().callee().address.clone() else {
                panic!("the call has no address");
            };
            self.sent.lock().unwrap().push(ip);
            if self.hanging.lock().unwrap().contains(&ip) {
                std::future::pending::<()>().await;
            }
            if self.failing.lock().unwrap().contains(&ip) {
                return Err(Status::unavailable("connection refused"));
            }
            if self.not_found.lock().unwrap().contains(&ip) {
                return Err(Status::not_found("no such rate"));
            }
            Ok(())
        }
    }

    impl Transport {
        fn last(&self) -> SocketAddr {
            *self.sent.lock().unwrap().last().unwrap()
        }

        fn mark(set: &Arc<Mutex<HashSet<SocketAddr>>>, ips: &[SocketAddr]) {
            set.lock().unwrap().extend(ips);
        }
    }

    async fn live() -> (TcpListener, SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ip = listener.local_addr().unwrap();
        (listener, ip)
    }

    /// Accepts on `listener` and counts the connections.
    fn counted(listener: TcpListener) -> Arc<AtomicUsize> {
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&accepted);
        tokio::spawn(async move {
            while listener.accept().await.is_ok() {
                count.fetch_add(1, Ordering::SeqCst);
            }
        });
        accepted
    }

    /// Ports that refuse connections: listeners bound together, then closed.
    /// The OS hands out ephemeral ports in turn, so another test is unlikely
    /// to take one back within a test.
    async fn dead(n: usize) -> Vec<SocketAddr> {
        let mut open = Vec::new();
        for _ in 0..n {
            open.push(live().await);
        }
        open.into_iter().map(|(_, ip)| ip).collect()
    }

    /// A port bound but not listening. Linux refuses a connect to it; macOS
    /// does not answer, which is the blackhole case (the connect times out).
    fn silent() -> (TcpSocket, SocketAddr) {
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let ip = socket.local_addr().unwrap();
        (socket, ip)
    }

    fn service(
        ips: Vec<SocketAddr>,
        transport: &Transport,
    ) -> FailoverService<Fixed, InOrder, Transport> {
        Failover::new(Fixed(ips), InOrder).layer(transport.clone())
    }

    #[tokio::test]
    async fn a_call_skips_an_address_that_refuses_connections() {
        let (_up, up) = live().await;
        let down = dead(1).await;
        let transport = Transport::default();
        let svc = service(vec![down[0], up], &transport);

        svc.call(&mut cx(), ()).await.unwrap();
        assert_eq!(transport.last(), up);
        // Skipped without a new connect while it is known bad.
        svc.call(&mut cx(), ()).await.unwrap();
        assert_eq!(*transport.sent.lock().unwrap(), [up, up]);
    }

    #[tokio::test]
    async fn a_call_skips_an_address_that_does_not_answer() {
        let (_up, up) = live().await;
        let (_socket, quiet) = silent();
        let transport = Transport::default();
        let svc = service(vec![quiet, up], &transport);

        svc.call(&mut cx(), ()).await.unwrap();
        assert_eq!(transport.last(), up);
        // Known bad now: the next call does not wait for it again.
        let mut second = cx();
        let call = tokio::time::timeout(Duration::from_millis(500), svc.call(&mut second, ()));
        call.await.expect("no second connect wait").unwrap();
    }

    #[tokio::test]
    async fn an_address_that_failed_a_call_is_checked_again() {
        let (first_listener, first) = live().await;
        let (_second, second) = live().await;
        let transport = Transport::default();
        let svc = service(vec![first, second], &transport);

        svc.call(&mut cx(), ()).await.unwrap();
        assert_eq!(transport.last(), first);

        // Trusted after a good call: no connect, so the call still goes there.
        drop(first_listener);
        Transport::mark(&transport.failing, &[first]);
        assert!(svc.call(&mut cx(), ()).await.is_err());
        assert_eq!(transport.last(), first);

        // The failure cleared the trust; the connect now fails and the call moves on.
        svc.call(&mut cx(), ()).await.unwrap();
        assert_eq!(transport.last(), second);
    }

    /// The client's timeout drops a call to a blackholed address.
    #[tokio::test]
    async fn a_call_that_never_ends_clears_the_trust() {
        let (first_listener, first) = live().await;
        let (_second, second) = live().await;
        let transport = Transport::default();
        let svc = service(vec![first, second], &transport);
        svc.call(&mut cx(), ()).await.unwrap();

        Transport::mark(&transport.hanging, &[first]);
        let mut hung = cx();
        let call = tokio::time::timeout(Duration::from_millis(50), svc.call(&mut hung, ()));
        assert!(call.await.is_err(), "the call hangs");
        assert_eq!(transport.last(), first);

        drop(first_listener);
        svc.call(&mut cx(), ()).await.unwrap();
        assert_eq!(transport.last(), second);
    }

    /// NOT_FOUND came from the server: the address is alive, no new connect.
    #[tokio::test]
    async fn a_status_from_the_server_keeps_the_trust() {
        let (listener, up) = live().await;
        let accepted = counted(listener);
        let transport = Transport::default();
        Transport::mark(&transport.not_found, &[up]);
        let svc = service(vec![up], &transport);

        for _ in 0..3 {
            let err = svc.call(&mut cx(), ()).await.unwrap_err();
            assert_eq!(err.code(), Code::NotFound);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(accepted.load(Ordering::SeqCst), 1, "one connect check only");
    }

    #[tokio::test]
    async fn concurrent_calls_share_one_connect_check() {
        let (listener, up) = live().await;
        let accepted = counted(listener);
        let transport = Transport::default();
        let svc = service(vec![up], &transport);

        let (mut c1, mut c2, mut c3, mut c4) = (cx(), cx(), cx(), cx());
        let (a, b, c, d) = tokio::join!(
            svc.call(&mut c1, ()),
            svc.call(&mut c2, ()),
            svc.call(&mut c3, ()),
            svc.call(&mut c4, ()),
        );
        assert!(a.is_ok() && b.is_ok() && c.is_ok() && d.is_ok());
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn with_every_address_dead_the_call_goes_to_the_first() {
        let ips = dead(2).await;
        let transport = Transport::default();
        let svc = service(ips.clone(), &transport);
        svc.call(&mut cx(), ()).await.unwrap();
        assert_eq!(transport.last(), ips[0]);
    }

    #[tokio::test]
    async fn past_the_connect_limit_a_trusted_address_is_still_taken() {
        let mut ips = dead(MAX_DIALS + 1).await;
        let (_up, up) = live().await;
        let transport = Transport::default();
        Transport::mark(&transport.failing, &ips);
        let svc = service(vec![up], &transport);
        svc.call(&mut cx(), ()).await.unwrap(); // `up` is trusted now

        ips.push(up);
        let svc = FailoverService {
            failover: Failover {
                discover: Fixed(ips.clone()),
                ..svc.failover
            },
            inner: transport.clone(),
        };
        svc.call(&mut cx(), ()).await.unwrap();
        assert_eq!(transport.last(), up);
    }

    #[tokio::test]
    async fn past_the_connect_limit_the_call_goes_to_an_unchecked_address() {
        let mut ips = dead(MAX_DIALS + 1).await;
        let (_up, up) = live().await;
        let transport = Transport::default();
        Transport::mark(&transport.failing, &ips);
        ips.push(up);
        let svc = service(ips.clone(), &transport);

        // Not to the first, which was just found dead.
        assert!(svc.call(&mut cx(), ()).await.is_err());
        assert_eq!(transport.last(), ips[MAX_DIALS]);
        // The checked ones are skipped, so the live one is in reach now.
        svc.call(&mut cx(), ()).await.unwrap();
        assert_eq!(transport.last(), up);
    }

    #[tokio::test]
    async fn a_call_with_an_address_skips_discovery() {
        let transport = Transport::default();
        let svc = service(vec![], &transport);
        let fixed: SocketAddr = "10.0.0.1:9091".parse().unwrap();
        let mut cx = cx();
        cx.rpc_info_mut().callee_mut().address = Some(Address::Ip(fixed));
        svc.call(&mut cx, ()).await.unwrap();
        assert_eq!(transport.last(), fixed);
    }

    #[tokio::test(start_paused = true)]
    async fn trust_and_distrust_expire() {
        let health = Health::default();
        let (good, bad): (SocketAddr, SocketAddr) =
            ("10.0.0.1:1".parse().unwrap(), "10.0.0.2:1".parse().unwrap());
        health.set(good, State::Good);
        health.set(bad, State::Bad);
        tokio::time::advance(GOOD_FOR.min(BAD_FOR) - Duration::from_millis(1)).await;
        assert_eq!(health.get(good), Some(State::Good));
        assert_eq!(health.get(bad), Some(State::Bad));
        tokio::time::advance(GOOD_FOR.max(BAD_FOR)).await;
        assert_eq!(health.get(good), None);
        assert_eq!(health.get(bad), None);
    }

    #[test]
    fn transport_failures_are_told_from_server_statuses() {
        for code in [
            Code::NotFound,
            Code::InvalidArgument,
            Code::Unimplemented,
            Code::PermissionDenied,
        ] {
            assert!(Status::new(code, "").server_answered(), "{code:?}");
        }
        for code in [
            Code::Unavailable,
            Code::Unknown,
            Code::Internal,
            Code::DeadlineExceeded,
            Code::Cancelled,
        ] {
            assert!(!Status::new(code, "").server_answered(), "{code:?}");
        }
    }

    #[test]
    fn builds_outside_a_runtime() {
        let _ = Failover::system();
    }
}
