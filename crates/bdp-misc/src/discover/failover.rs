//! Failover across the addresses of one call.
//!
//! volo-grpc's load-balance service sends a call to the first address of the
//! picker only, and a gRPC request is a stream that cannot be sent twice. So
//! [`Failover`] checks an address before the call goes to it. An address with
//! no recent good call gets one TCP connect first; an address that refuses it
//! or does not answer is skipped for [`BAD_FOR`], and the next one is tried.

use std::{
    collections::HashMap,
    fmt::Debug,
    net::SocketAddr,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use tokio::{net::TcpStream, time::Instant};
use tracing::warn;
use volo::{
    context::Context,
    discovery::Discover,
    loadbalance::{error::LoadBalanceError, LoadBalance, MkLbLayer},
    net::Address,
    Layer, Service,
};

use super::{DnsDiscover, RoundRobin};

/// How long an address that served a call or took a connect is trusted
/// without a new connect.
pub const GOOD_FOR: Duration = Duration::from_secs(30);

/// How long an address that failed a connect is skipped.
pub const BAD_FOR: Duration = Duration::from_secs(30);

/// One connect check: well inside the shortest call timeout (5 s).
const DIAL_TIMEOUT: Duration = Duration::from_secs(1);

/// The most connect checks in one call, so dead addresses cannot use up the
/// call timeout.
const MAX_DIALS: usize = 3;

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
    S::Error: Debug,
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
        let result = self.inner.call(cx, req).await;
        if let Address::Ip(ip) = address {
            match &result {
                Ok(_) => self.failover.health.set(ip, State::Good),
                Err(err) => {
                    warn!(address = %ip, error = ?err, "call failed; the address is checked again on the next call");
                    self.failover.health.forget(ip);
                }
            }
        }
        result
    }
}

impl<D, LB> Failover<D, LB> {
    /// The first address in picker order that is trusted or takes a connect,
    /// skipping the ones that failed one recently. If none does, the first
    /// address: the call then fails with the transport's own error.
    async fn choose(&self, addresses: &[Address]) -> Option<Address> {
        let mut dials = 0;
        for address in addresses {
            let Address::Ip(ip) = address else {
                return Some(address.clone());
            };
            match self.health.get(*ip) {
                Some(State::Good) => return Some(address.clone()),
                Some(State::Bad) => continue,
                None if dials == MAX_DIALS => break,
                None => {}
            }
            dials += 1;
            match tokio::time::timeout(DIAL_TIMEOUT, TcpStream::connect(ip)).await {
                Ok(Ok(_)) => {
                    self.health.set(*ip, State::Good);
                    return Some(address.clone());
                }
                Ok(Err(err)) => {
                    warn!(address = %ip, error = %err, "cannot connect; trying the next address");
                    self.health.set(*ip, State::Bad);
                }
                Err(_) => {
                    warn!(address = %ip, "connect timed out; trying the next address");
                    self.health.set(*ip, State::Bad);
                }
            }
        }
        addresses.first().cloned()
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
}

impl Health {
    fn states(&self) -> MutexGuard<'_, HashMap<SocketAddr, (State, Instant)>> {
        self.states.lock().unwrap_or_else(PoisonError::into_inner)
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
        states.retain(|_, (state, at)| at.elapsed() < state.lasts());
        states.insert(ip, (state, Instant::now()));
    }

    fn forget(&self, ip: SocketAddr) {
        self.states().remove(&ip);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)] // test code: a panic is the report

    use std::collections::HashSet;

    use tokio::net::TcpListener;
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

    /// The transport: records where each call went; fails for some addresses.
    #[derive(Clone, Default)]
    struct Transport {
        sent: Arc<Mutex<Vec<SocketAddr>>>,
        failing: Arc<Mutex<HashSet<SocketAddr>>>,
    }

    impl Service<Cx, ()> for Transport {
        type Response = ();
        type Error = LoadBalanceError;

        async fn call(&self, cx: &mut Cx, _: ()) -> Result<(), LoadBalanceError> {
            let Some(Address::Ip(ip)) = cx.rpc_info().callee().address.clone() else {
                panic!("the call has no address");
            };
            self.sent.lock().unwrap().push(ip);
            if self.failing.lock().unwrap().contains(&ip) {
                return Err(LoadBalanceError::Retry);
            }
            Ok(())
        }
    }

    impl Transport {
        fn last(&self) -> SocketAddr {
            *self.sent.lock().unwrap().last().unwrap()
        }
    }

    async fn live() -> (TcpListener, SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ip = listener.local_addr().unwrap();
        (listener, ip)
    }

    /// Ports that refuse connections: bound once, then closed.
    async fn dead(n: usize) -> Vec<SocketAddr> {
        // All bound before any is closed, so the ports differ.
        let mut open = Vec::new();
        for _ in 0..n {
            open.push(live().await);
        }
        open.into_iter().map(|(_, ip)| ip).collect()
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
        let down = dead(1).await[0];
        let transport = Transport::default();
        let svc = service(vec![down, up], &transport);

        svc.call(&mut cx(), ()).await.unwrap();
        assert_eq!(transport.last(), up);
        // Skipped without a new connect while it is known bad.
        svc.call(&mut cx(), ()).await.unwrap();
        assert_eq!(*transport.sent.lock().unwrap(), [up, up]);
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
        transport.failing.lock().unwrap().insert(first);
        assert!(svc.call(&mut cx(), ()).await.is_err());
        assert_eq!(transport.last(), first);

        // The failure cleared the trust; the connect now fails and the call moves on.
        svc.call(&mut cx(), ()).await.unwrap();
        assert_eq!(transport.last(), second);
    }

    #[tokio::test]
    async fn with_every_address_dead_the_call_goes_to_the_first() {
        let [a, b] = dead(2).await[..] else {
            unreachable!()
        };
        let transport = Transport::default();
        let svc = service(vec![a, b], &transport);
        svc.call(&mut cx(), ()).await.unwrap();
        assert_eq!(transport.last(), a);
    }

    #[tokio::test]
    async fn no_more_than_max_dials_connects_in_one_call() {
        let mut ips = dead(MAX_DIALS).await;
        let (_up, up) = live().await;
        let transport = Transport::default();
        // As a real transport: a call to a dead address fails.
        transport.failing.lock().unwrap().extend(&ips);
        ips.push(up);
        let svc = service(ips.clone(), &transport);

        // The live address is past the limit: the call goes to the first.
        assert!(svc.call(&mut cx(), ()).await.is_err());
        assert_eq!(transport.last(), ips[0]);
        // The others are skipped as bad, so the live one is in reach now.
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

    #[test]
    fn builds_outside_a_runtime() {
        let _ = Failover::system();
    }
}
