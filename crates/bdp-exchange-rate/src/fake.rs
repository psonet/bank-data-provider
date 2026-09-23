//! An in-process implementation of the contract, for tests and stand-in runs.
//!
//! [`FakeRateService`] quotes a table of pairs the way a conforming service
//! would — over `GetExchangeRate` and `BatchGetExchangeRates` alike, with the
//! typed trailer details and per-item statuses the contract prescribes — and
//! can be told to misbehave in the ways the client must survive: lack the
//! batch method, refuse a batch below the contract's 256, fail every call
//! with a status, answer with mismatched `ref`s or a status the client does
//! not know.
//!
//! Rates are quoted at **day** granularity: an instant's answer carries the
//! `time_window` of its UTC day, so two instants on one day are one rate,
//! which is what the client's session cache is built on.
//!
//! Behind the `test-util` feature: nothing here belongs in a provider binary.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use pilota::pb::well_known_types::any::Any;
use pilota::pb::{Message, PbMessage};
use pilota::Bytes;
use volo_grpc::{Code, Request, Response, Status};

use crate::google::protobuf::Timestamp;
use crate::google::r#type::Interval;
use crate::net::pso::common::v1::{Currency as WireCurrency, Money as WireMoney};
use crate::net::pso::sra::exchange_rate::v1::batch_get_exchange_rates_response::{
    ItemStatus, Result as WireResult,
};
use crate::net::pso::sra::exchange_rate::v1::{
    BatchGetExchangeRatesRequest, BatchGetExchangeRatesResponse, BatchTooLargeError,
    CurrencyExchangeRateService, CurrencyExchangeRateServiceServer, ExchangeRateNotFoundError,
    GetExchangeRateRequest, GetExchangeRateResponse, UnknownCurrencyError,
    UnsupportedSettlementCurrencyError,
};

const DAY_SECS: i64 = 86_400;

/// A way for the fake to answer a batch wrongly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Corruption {
    /// The first result's `ref` is repeated on the second.
    DuplicateRef,
    /// One result answers a `ref` the request never asked.
    UnaskedRef,
    /// The first query goes unanswered.
    MissingRef,
    /// Every result carries this status value, which is not in the contract.
    UnknownStatus(i32),
}

/// One call the fake answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    /// `GetExchangeRate` for `source → quote` at the instant.
    Single {
        source: u16,
        quote: u16,
        at: DateTime<Utc>,
    },
    /// `BatchGetExchangeRates` into `quote` with that many queries.
    Batch { quote: u16, queries: usize },
}

#[derive(Debug, Default)]
struct State {
    /// `(source, quote)` → `(units, atto)`.
    rates: HashMap<(u16, u16), (u64, u64)>,
    /// A rate for any pair not in `rates`, when set.
    fallback: Option<(u64, u64)>,
    /// Pairs the service knows but holds no rate for.
    missing: HashSet<(u16, u16)>,
    /// Settlement currencies quoted into; `None` for all.
    quotes: Option<HashSet<u16>>,
    /// Whether `BatchGetExchangeRates` is served.
    batch: bool,
    /// The most queries one batch accepts; 256 is the contract's, less
    /// models a service that violates it.
    refuse_above: usize,
    /// A status every call fails with, when set.
    fail_with: Option<Code>,
    corruption: Option<Corruption>,
    calls: Vec<Call>,
}

/// The fake service. Cheap to clone; every clone shares one state.
#[derive(Debug, Clone)]
pub struct FakeRateService {
    state: Arc<Mutex<State>>,
}

impl Default for FakeRateService {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeRateService {
    /// A service with both methods, the contract's batch bound, and no rates.
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                batch: true,
                refuse_above: 256,
                ..State::default()
            })),
        }
    }

    fn with(&self, f: impl FnOnce(&mut State)) -> Self {
        f(&mut self.state.lock().expect("fake state lock"));
        self.clone()
    }

    /// Quote `1 source = units.atto quote`.
    pub fn with_rate(&self, source: u16, quote: u16, units: u64, atto: u64) -> Self {
        self.with(|s| {
            s.rates.insert((source, quote), (units, atto));
        })
    }

    /// Quote every pair not otherwise configured at `units.atto`.
    pub fn quoting_everything_at(&self, units: u64, atto: u64) -> Self {
        self.with(|s| s.fallback = Some((units, atto)))
    }

    /// Know the pair but hold no rate for it: `NOT_FOUND` /
    /// `ITEM_STATUS_RATE_NOT_FOUND`.
    pub fn with_missing(&self, source: u16, quote: u16) -> Self {
        self.with(|s| {
            s.missing.insert((source, quote));
        })
    }

    /// Quote into these settlement currencies only; any other is
    /// `UnsupportedSettlementCurrencyError`.
    pub fn quoting_into(&self, quotes: &[u16]) -> Self {
        self.with(|s| s.quotes = Some(quotes.iter().copied().collect()))
    }

    /// Serve, or refuse as `UNIMPLEMENTED`, the batch method.
    pub fn with_batch(&self, batch: bool) -> Self {
        self.with(|s| s.batch = batch)
    }

    /// Refuse a batch of more than `n` queries with `BatchTooLargeError`. At
    /// the contract's 256 (the default) the fake conforms; below it the fake
    /// models a service that violates the contract, which the client does
    /// not accommodate: the call fails as permanent.
    pub fn refusing_batches_above(&self, n: usize) -> Self {
        self.with(|s| s.refuse_above = n)
    }

    /// Fail every call with this status, no detail.
    pub fn failing_with(&self, code: Option<Code>) -> Self {
        self.with(|s| s.fail_with = code)
    }

    /// Answer batches wrongly in this way.
    pub fn corrupting(&self, corruption: Option<Corruption>) -> Self {
        self.with(|s| s.corruption = corruption)
    }

    /// Every call answered so far, in order.
    pub fn calls(&self) -> Vec<Call> {
        self.state.lock().expect("fake state lock").calls.clone()
    }

    /// How many single calls were answered.
    pub fn single_calls(&self) -> usize {
        self.calls()
            .iter()
            .filter(|c| matches!(c, Call::Single { .. }))
            .count()
    }

    /// How many batch calls were answered.
    pub fn batch_calls(&self) -> usize {
        self.calls()
            .iter()
            .filter(|c| matches!(c, Call::Batch { .. }))
            .count()
    }

    /// Forget the calls answered so far.
    pub fn clear_calls(&self) {
        self.state.lock().expect("fake state lock").calls.clear();
    }

    /// Serve on an ephemeral loopback port and return the `host:port` to
    /// dial, plaintext. The server runs until the runtime stops.
    pub async fn serve(&self) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a free port");
        let port = listener.local_addr().expect("bound").port();
        let service = self.clone();
        tokio::spawn(async move {
            let _ = volo_grpc::server::Server::new()
                .add_service(
                    volo_grpc::server::ServiceBuilder::new(CurrencyExchangeRateServiceServer::new(
                        service,
                    ))
                    .build(),
                )
                .run(volo::net::incoming::DefaultIncoming::from(listener))
                .await;
        });
        format!("127.0.0.1:{port}")
    }

    /// The generated server over this fake, for a caller that binds its own
    /// listener.
    pub fn server(&self) -> CurrencyExchangeRateServiceServer<Self> {
        CurrencyExchangeRateServiceServer::new(self.clone())
    }
}

/// What the table says about one pair.
enum Lookup {
    Rate(u64, u64),
    UnknownSource,
    NotFound,
}

impl State {
    fn lookup(&self, source: u16, quote: u16) -> Lookup {
        if self.missing.contains(&(source, quote)) {
            return Lookup::NotFound;
        }
        if let Some((units, atto)) = self.rates.get(&(source, quote)) {
            return Lookup::Rate(*units, *atto);
        }
        // A source the table names into some other quote is known but
        // unquoted into this one; one it never names is unknown.
        let known = self.rates.keys().any(|(s, _)| *s == source)
            || self.missing.iter().any(|(s, _)| *s == source);
        match self.fallback {
            Some((units, atto)) => Lookup::Rate(units, atto),
            None if known => Lookup::NotFound,
            None => Lookup::UnknownSource,
        }
    }

    // The generated service trait returns `Status` by value; the fake follows.
    #[allow(clippy::result_large_err)]
    fn check_quote(&self, quote: u16) -> Result<(), Status> {
        match &self.quotes {
            Some(quotes) if !quotes.contains(&quote) => Err(refusal(
                Code::InvalidArgument,
                "UnsupportedSettlementCurrencyError",
                &UnsupportedSettlementCurrencyError {
                    provided_settlement_currency: WireCurrency::from(i32::from(quote)),
                    supported_settlement_currencies: quotes
                        .iter()
                        .map(|q| WireCurrency::from(i32::from(*q)))
                        .collect(),
                    _unknown_fields: Default::default(),
                },
            )),
            _ => Ok(()),
        }
    }
}

/// A typed detail in the trailer, the way the service packs one.
fn refusal(code: Code, name: &str, detail: &impl Message) -> Status {
    let any = Any {
        type_url: format!("type.googleapis.com/net.pso.sra.exchange_rate.v1.{name}"),
        value: detail.encode_to_vec(&mut Default::default()),
        ..Default::default()
    };
    Status::with_details(
        code,
        "refused",
        Bytes::from(any.write_to_bytes().expect("Any serializes")),
    )
}

fn timestamp(seconds: i64) -> Timestamp {
    Timestamp {
        seconds,
        nanos: 0,
        _unknown_fields: Default::default(),
    }
}

/// The answer for `source → quote` on the day of `at_secs`.
fn quote_response(
    source: u16,
    quote: u16,
    units: u64,
    atto: u64,
    at_secs: i64,
) -> GetExchangeRateResponse {
    let day_start = at_secs - at_secs.rem_euclid(DAY_SECS);
    GetExchangeRateResponse {
        source_currency: WireCurrency::from(i32::from(source)),
        rate: Some(WireMoney {
            currency: WireCurrency::from(i32::from(quote)),
            units,
            atto,
            _unknown_fields: Default::default(),
        }),
        last_updated_at: Some(timestamp(day_start)),
        time_window: Some(Interval {
            start_time: Some(timestamp(day_start)),
            end_time: Some(timestamp(day_start + DAY_SECS)),
            _unknown_fields: Default::default(),
        }),
        data_sources: vec!["fake".into()],
        _unknown_fields: Default::default(),
    }
}

fn code_of(currency: &WireCurrency) -> u16 {
    u16::try_from(currency.inner()).unwrap_or(0)
}

impl CurrencyExchangeRateService for FakeRateService {
    async fn get_exchange_rate(
        &self,
        req: Request<GetExchangeRateRequest>,
    ) -> Result<Response<GetExchangeRateResponse>, Status> {
        let req = req.into_inner();
        let source = code_of(&req.source_currency);
        let quote = code_of(&req.settlement_currency);
        let at_secs = req
            .timestamp
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("timestamp is required"))?
            .seconds;
        let mut state = self.state.lock().expect("fake state lock");
        state.calls.push(Call::Single {
            source,
            quote,
            at: DateTime::from_timestamp(at_secs, 0).unwrap_or_default(),
        });
        if let Some(code) = state.fail_with {
            return Err(Status::new(code, "failing on purpose"));
        }
        state.check_quote(quote)?;
        match state.lookup(source, quote) {
            Lookup::Rate(units, atto) => Ok(Response::new(quote_response(
                source, quote, units, atto, at_secs,
            ))),
            Lookup::UnknownSource => Err(refusal(
                Code::InvalidArgument,
                "UnknownCurrencyError",
                &UnknownCurrencyError {
                    currency_code: req.source_currency,
                    _unknown_fields: Default::default(),
                },
            )),
            Lookup::NotFound => Err(refusal(
                Code::NotFound,
                "ExchangeRateNotFoundError",
                &ExchangeRateNotFoundError {
                    source_currency: req.source_currency,
                    settlement_currency: req.settlement_currency,
                    _unknown_fields: Default::default(),
                },
            )),
        }
    }

    async fn batch_get_exchange_rates(
        &self,
        req: Request<BatchGetExchangeRatesRequest>,
    ) -> Result<Response<BatchGetExchangeRatesResponse>, Status> {
        let req = req.into_inner();
        let quote = code_of(&req.settlement_currency);
        let mut state = self.state.lock().expect("fake state lock");
        if !state.batch {
            return Err(Status::unimplemented(
                "BatchGetExchangeRates is not implemented",
            ));
        }
        state.calls.push(Call::Batch {
            quote,
            queries: req.queries.len(),
        });
        if let Some(code) = state.fail_with {
            return Err(Status::new(code, "failing on purpose"));
        }
        if req.queries.len() > state.refuse_above {
            return Err(refusal(
                Code::InvalidArgument,
                "BatchTooLargeError",
                &BatchTooLargeError {
                    _unknown_fields: Default::default(),
                },
            ));
        }
        state.check_quote(quote)?;
        let mut seen = HashSet::new();
        let mut results = Vec::with_capacity(req.queries.len());
        for query in &req.queries {
            if !seen.insert(query.r#ref) {
                return Err(Status::invalid_argument(format!(
                    "ref {} used twice",
                    query.r#ref
                )));
            }
            let at_secs = query
                .timestamp
                .as_ref()
                .ok_or_else(|| Status::invalid_argument("timestamp is required"))?
                .seconds;
            let source = code_of(&query.source_currency);
            let (status, rate) = match state.lookup(source, quote) {
                Lookup::Rate(units, atto) => (
                    ItemStatus::ITEM_STATUS_OK,
                    Some(quote_response(source, quote, units, atto, at_secs)),
                ),
                Lookup::UnknownSource => (ItemStatus::ITEM_STATUS_UNKNOWN_SOURCE_CURRENCY, None),
                Lookup::NotFound => (ItemStatus::ITEM_STATUS_RATE_NOT_FOUND, None),
            };
            results.push(WireResult {
                r#ref: query.r#ref,
                status,
                rate,
            });
        }
        // The contract says any order: answer in reverse so a client
        // matching by position would notice.
        results.reverse();
        match state.corruption {
            Some(Corruption::DuplicateRef) if results.len() >= 2 => {
                results[1].r#ref = results[0].r#ref;
            }
            Some(Corruption::UnaskedRef) if !results.is_empty() => {
                results[0].r#ref = u32::MAX;
            }
            Some(Corruption::MissingRef) if !results.is_empty() => {
                results.pop();
            }
            Some(Corruption::UnknownStatus(value)) => {
                for result in &mut results {
                    result.status = ItemStatus::from(value);
                    result.rate = None;
                }
            }
            _ => {}
        }
        Ok(Response::new(BatchGetExchangeRatesResponse {
            results,
            _unknown_fields: Default::default(),
        }))
    }
}
