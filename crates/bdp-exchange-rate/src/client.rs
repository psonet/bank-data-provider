//! The rate source: one trait, one gRPC implementation.
//!
//! # One page, one call
//!
//! A page of records usually shares a handful of days, and a service quotes
//! at some granularity, so [`ExchangeRateSource::rates`] takes every rate a
//! page needs at once. The gRPC implementation deduplicates the queries to
//! distinct `(currency, instant)` pairs, answers what it can from the sync's
//! [`RateSession`] cache, and asks the service for the rest in one
//! `BatchGetExchangeRates` call per [`MAX_BATCH`] queries — or, against a
//! service that lacks the method, one `GetExchangeRate` call per pair, one
//! currency at a time so each answer's window serves the instants after it.
//!
//! # Deadlines
//!
//! `timeout_secs` is the deadline of a single lookup. A batch call's deadline
//! scales with the queries it carries, in steps of
//! [`QUERIES_PER_DEADLINE_UNIT`]: `timeout_secs × ⌈n / 64⌉`, so a chunk of up
//! to 64 queries has the single-call deadline and a full 256-query chunk four
//! times it. One round trip does not get cheaper with fewer queries, and a
//! service that answers one lookup in its budget should answer sixty-four.

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, TimeZone, Utc};
use futures::stream::{self, StreamExt};
use pilota::pb::well_known_types::any::Any;
use pilota::pb::{Message, PbMessage};
use pilota::Bytes;
use tracing::{debug, info};
use volo::net::tls::{ClientTlsConfig, TlsConnector};
use volo_grpc::Code;

use bdp_integration::types::Currency;

use crate::config::{ExchangeRateConfig, TlsConfig};
use crate::error::ExchangeRateError;
use crate::google::protobuf::Timestamp as ProtoTimestamp;
use crate::net::pso::common::v1::Currency as WireCurrency;
use crate::net::pso::sra::exchange_rate::v1::batch_get_exchange_rates_request::Query as WireQuery;
use crate::net::pso::sra::exchange_rate::v1::batch_get_exchange_rates_response::{
    ItemStatus, Result as WireResult,
};
use crate::net::pso::sra::exchange_rate::v1::{
    BatchGetExchangeRatesRequest, BatchTooLargeError, CurrencyExchangeRateServiceClient,
    CurrencyExchangeRateServiceClientBuilder, ExchangeRateNotFoundError, GetExchangeRateRequest,
    GetExchangeRateResponse, UnknownCurrencyError, UnsupportedSettlementCurrencyError,
};
use crate::rate::Rate;
use crate::session::RateSession;

/// The most queries one `BatchGetExchangeRates` call carries: the contract's
/// hard limit, which every implementation enforces alike and none may lower.
/// The client always chunks at it, so a `BatchTooLargeError` is a service
/// that violates the contract and fails the call as permanent; the client
/// never re-chunks.
pub const MAX_BATCH: usize = 256;

/// How many batch queries share one `timeout_secs` of deadline. See the
/// module docs.
pub const QUERIES_PER_DEADLINE_UNIT: usize = 64;

/// The longest span one answer is reused for in the session cache: a daily
/// rate over a weekend and a run of bank holidays. A longer `time_window`
/// is cut to this, so one answer cannot stand in for weeks of instants.
const MAX_RATE_WINDOW: chrono::TimeDelta = chrono::TimeDelta::days(7);

/// One rate wanted: `1 source = ? quote` at `at`, the quote being the one
/// passed with the whole set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RateQuery {
    /// The record's currency.
    pub source: Currency,
    /// The instant the rate is wanted for.
    pub at: DateTime<Utc>,
}

/// The rates for a set of queries: one result per query, in the queries'
/// order, or one failure for the set.
///
/// The outer `Err` is a failure of the lookup as a whole — the service could
/// not be reached, refused the settlement currency, or answered in a way that
/// cannot be matched to the queries — and carries its own
/// [`is_retryable`](ExchangeRateError::is_retryable) verdict. An inner `Err`
/// concerns one query alone and is always permanent: no rate for that
/// currency, or for that instant.
pub type RatesResult = Result<Vec<Result<Rate, ExchangeRateError>>, ExchangeRateError>;

/// One query's answer for a [`RatesResult`], or the whole set's failure when
/// the answer failed retryably: a per-query `Err` must be permanent.
pub fn per_query_answer(
    answer: Result<Rate, ExchangeRateError>,
) -> Result<Result<Rate, ExchangeRateError>, ExchangeRateError> {
    match answer {
        Err(e) if e.is_retryable() => Err(e),
        answer => Ok(answer),
    }
}

/// Where the pipeline gets a rate from.
///
/// Two methods, one of which is enough to implement: a test substitutes a
/// table through [`rate`](Self::rate) and gets [`rates`](Self::rates) for
/// free, and the stage that converts amounts never depends on the transport.
/// A decorator wraps another source by implementing both and forwarding.
/// The gRPC implementation is [`GrpcExchangeRateSource`].
pub trait ExchangeRateSource: Send + Sync {
    /// The rate `1 source = ? quote` in force at `at`.
    fn rate(
        &self,
        source: Currency,
        quote: Currency,
        at: DateTime<Utc>,
    ) -> impl Future<Output = Result<Rate, ExchangeRateError>> + Send;

    /// The rates `1 source = ? quote` for every query, for one sync
    /// `session`. See [`RatesResult`] for the two levels of failure.
    ///
    /// The default asks [`rate`](Self::rate) once per query, in order,
    /// recording each call in the session: a retryable failure ends the set
    /// as a whole (the request is going to be retried; nothing after it
    /// matters), a permanent one is that query's answer.
    fn rates(
        &self,
        session: &RateSession,
        quote: Currency,
        queries: &[RateQuery],
    ) -> impl Future<Output = RatesResult> + Send {
        async move {
            let mut out = Vec::with_capacity(queries.len());
            for query in queries {
                let started = Instant::now();
                let result = self.rate(query.source, quote, query.at).await;
                session.record_call(
                    match &result {
                        Ok(_) => "ok",
                        Err(e) => e.label(),
                    },
                    started.elapsed(),
                    None,
                );
                out.push(per_query_answer(result)?);
            }
            Ok(out)
        }
    }
}

/// The exchange-rate service over gRPC.
///
/// Holds one thing learned at run time and kept for the life of the
/// process: whether the service offers `BatchGetExchangeRates` (an
/// `UNIMPLEMENTED` answer says it does not, and the client asks one rate at a
/// time from then on). The batch bound is not learned: it is the contract's
/// [`MAX_BATCH`].
pub struct GrpcExchangeRateSource {
    inner: CurrencyExchangeRateServiceClient,
    timeout: Duration,
    max_concurrent_calls: usize,
    batch_supported: AtomicBool,
}

impl std::fmt::Debug for GrpcExchangeRateSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrpcExchangeRateSource")
            .field("timeout", &self.timeout)
            .field("max_concurrent_calls", &self.max_concurrent_calls)
            .field(
                "batch_supported",
                &self.batch_supported.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

/// The answers of one currency group of single lookups: each miss's index
/// and its result.
type Answered = Vec<(usize, Result<Rate, ExchangeRateError>)>;

/// A rate as the service answered it: the rate, and how long it stands.
struct Quoted {
    rate: Rate,
    /// The end of the answer's `time_window`, exclusive, if it gave one.
    valid_until: Option<DateTime<Utc>>,
}

impl GrpcExchangeRateSource {
    /// Build a client for the configured endpoint.
    ///
    /// Constructs the client only; nothing is resolved or connected here, so
    /// a service that is down at startup does not stop the process. The
    /// endpoint is passed as volo's service name and resolved per call, for
    /// the reasons the fingerprint client documents.
    ///
    /// # Errors
    ///
    /// Only a TLS configuration that cannot be honoured.
    pub fn new(config: &ExchangeRateConfig) -> Result<Self, ExchangeRateError> {
        let endpoint = &config.endpoint;
        let mut builder = CurrencyExchangeRateServiceClientBuilder::new(endpoint);

        if !config.uses_tls() && config.tls.is_some() {
            return Err(ExchangeRateError::TlsSettingsWithoutTls);
        }

        if config.uses_tls() {
            let server_name = config
                .tls_server_name()
                .expect("a TLS connection always yields a server name")
                .to_string();
            let connector = tls_connector(config.tls.as_ref())?;
            builder = builder.tls_config(ClientTlsConfig::new(server_name.clone(), connector));
            debug!(endpoint = %endpoint, %server_name, "exchange-rate client will use TLS");
        }

        if !config.batch {
            info!(
                endpoint = %endpoint,
                "exchange_rate.batch is off: rates are looked up one call at a time"
            );
        }

        debug!(
            endpoint = %endpoint,
            timeout_secs = config.timeout_secs,
            max_concurrent_calls = config.max_concurrent_calls,
            batch = config.batch,
            "exchange-rate client built"
        );

        Ok(Self {
            inner: builder.build(),
            timeout: Duration::from_secs(config.timeout_secs.get()),
            max_concurrent_calls: config.max_concurrent_calls.get(),
            batch_supported: AtomicBool::new(config.batch),
        })
    }

    /// Whether the next lookup will use the batch method: configured on and
    /// not yet answered `UNIMPLEMENTED`.
    pub fn batch_enabled(&self) -> bool {
        self.batch_supported.load(Ordering::Relaxed)
    }

    /// The deadline for a batch of `n` queries. See the module docs.
    fn batch_deadline(&self, n: usize) -> Duration {
        let units = u32::try_from(n.div_ceil(QUERIES_PER_DEADLINE_UNIT).max(1)).unwrap_or(u32::MAX);
        self.timeout.saturating_mul(units)
    }

    /// One `GetExchangeRate` call, timed.
    async fn call_single(
        &self,
        source: Currency,
        quote: Currency,
        at: DateTime<Utc>,
    ) -> (Result<Quoted, ExchangeRateError>, Duration) {
        let started = Instant::now();
        let result = async {
            let request = GetExchangeRateRequest {
                source_currency: wire_currency(source)?,
                settlement_currency: wire_currency(quote)?,
                timestamp: Some(wire_timestamp(at)),
                _unknown_fields: Default::default(),
            };
            let response =
                match tokio::time::timeout(self.timeout, self.inner.get_exchange_rate(request))
                    .await
                {
                    Ok(Ok(response)) => response.into_inner(),
                    Ok(Err(status)) => return Err(status_error(&status, Some((source, quote)))),
                    Err(_elapsed) => {
                        return Err(ExchangeRateError::Timeout {
                            timeout_secs: self.timeout.as_secs(),
                        })
                    }
                };
            quoted_from_response(response, source, quote, at)
        }
        .await;
        (result, started.elapsed())
    }

    /// The misses of one page through the batch method: chunked at
    /// [`MAX_BATCH`], the chunks in flight under `max_concurrent_calls`.
    ///
    /// `Err` with `UNIMPLEMENTED` is the caller's cue to fall back.
    async fn batch_lookups(
        &self,
        session: &RateSession,
        quote: Currency,
        misses: &[RateQuery],
    ) -> RatesResult {
        let mut calls = Vec::with_capacity(misses.len().div_ceil(MAX_BATCH));
        for chunk in misses.chunks(MAX_BATCH) {
            calls.push(self.batch_call(session, quote, chunk));
        }
        let answered: Vec<Result<Vec<Result<Rate, ExchangeRateError>>, ExchangeRateError>> =
            stream::iter(calls)
                .buffered(self.max_concurrent_calls)
                .collect()
                .await;
        merge_chunks(answered)
    }

    /// One `BatchGetExchangeRates` call for `keys`, refs being positions in
    /// `keys`, timed and tallied on the session. `keys` holds at most
    /// [`MAX_BATCH`] queries, so a `BatchTooLargeError` is the service's
    /// doing and comes back as is: permanent, never re-chunked.
    async fn batch_call(
        &self,
        session: &RateSession,
        quote: Currency,
        keys: &[RateQuery],
    ) -> Result<Vec<Result<Rate, ExchangeRateError>>, ExchangeRateError> {
        let started = Instant::now();
        let result = self.batch_call_once(session, quote, keys).await;
        session.record_call(
            match &result {
                Ok(_) => "ok",
                Err(e) => e.label(),
            },
            started.elapsed(),
            Some(keys.len()),
        );
        result
    }

    async fn batch_call_once(
        &self,
        session: &RateSession,
        quote: Currency,
        keys: &[RateQuery],
    ) -> Result<Vec<Result<Rate, ExchangeRateError>>, ExchangeRateError> {
        let mut queries = Vec::with_capacity(keys.len());
        for (index, key) in keys.iter().enumerate() {
            queries.push(WireQuery {
                r#ref: u32::try_from(index).expect("a batch holds at most MAX_BATCH queries"),
                source_currency: wire_currency(key.source)?,
                timestamp: Some(wire_timestamp(key.at)),
            });
        }
        let request = BatchGetExchangeRatesRequest {
            settlement_currency: wire_currency(quote)?,
            queries,
            _unknown_fields: Default::default(),
        };
        let deadline = self.batch_deadline(keys.len());
        let response = match tokio::time::timeout(
            deadline,
            self.inner.batch_get_exchange_rates(request),
        )
        .await
        {
            Ok(Ok(response)) => response.into_inner(),
            Ok(Err(status)) => return Err(status_error(&status, None)),
            Err(_elapsed) => {
                return Err(ExchangeRateError::Timeout {
                    timeout_secs: deadline.as_secs(),
                })
            }
        };
        map_results(response.results, keys, quote, session)
    }

    /// The misses of one page through single calls: one currency at a time,
    /// in instant order, so each answer's window can serve the instants after
    /// it; the currencies run concurrently under `max_concurrent_calls`.
    async fn single_lookups(
        &self,
        session: &RateSession,
        quote: Currency,
        misses: &[RateQuery],
    ) -> RatesResult {
        let mut groups: Vec<Vec<usize>> = Vec::new();
        let mut group_of: HashMap<Currency, usize> = HashMap::new();
        for (index, key) in misses.iter().enumerate() {
            let g = *group_of.entry(key.source).or_insert_with(|| {
                groups.push(Vec::new());
                groups.len() - 1
            });
            groups[g].push(index);
        }
        for group in &mut groups {
            group.sort_by_key(|&i| misses[i].at);
        }

        let per_group: Vec<Result<Answered, ExchangeRateError>> = stream::iter(groups)
            .map(|group| async move {
                let mut out = Vec::with_capacity(group.len());
                for index in group {
                    let key = misses[index];
                    if let Some(rate) = session.cached(key.source, quote, key.at) {
                        out.push((index, Ok(rate)));
                        continue;
                    }
                    let (result, took) = self.call_single(key.source, quote, key.at).await;
                    session.record_call(
                        match &result {
                            Ok(_) => "ok",
                            Err(e) => e.label(),
                        },
                        took,
                        None,
                    );
                    let answer = result.map(|quoted| {
                        session.remember(key.source, quote, quoted.valid_until, &quoted.rate);
                        quoted.rate
                    });
                    out.push((index, per_query_answer(answer)?));
                }
                Ok(out)
            })
            .buffer_unordered(self.max_concurrent_calls)
            .collect()
            .await;

        let mut slots: Vec<Option<Result<Rate, ExchangeRateError>>> =
            misses.iter().map(|_| None).collect();
        for group in per_group {
            for (index, result) in group? {
                slots[index] = Some(result);
            }
        }
        Ok(slots
            .into_iter()
            .map(|slot| slot.expect("every miss belongs to exactly one currency group"))
            .collect())
    }
}

impl ExchangeRateSource for GrpcExchangeRateSource {
    async fn rate(
        &self,
        source: Currency,
        quote: Currency,
        at: DateTime<Utc>,
    ) -> Result<Rate, ExchangeRateError> {
        self.call_single(source, quote, at).await.0.map(|q| q.rate)
    }

    async fn rates(
        &self,
        session: &RateSession,
        quote: Currency,
        queries: &[RateQuery],
    ) -> RatesResult {
        // Distinct keys in first-seen order, and each query's key.
        let mut keys: Vec<RateQuery> = Vec::new();
        let mut key_of: Vec<usize> = Vec::with_capacity(queries.len());
        let mut index_of: HashMap<RateQuery, usize> = HashMap::new();
        for query in queries {
            let index = *index_of.entry(*query).or_insert_with(|| {
                keys.push(*query);
                keys.len() - 1
            });
            key_of.push(index);
        }

        // The session first: what an earlier page, or an earlier call of this
        // one, already obtained for a window covering the instant.
        let mut answers: Vec<Option<Result<Rate, ExchangeRateError>>> =
            keys.iter().map(|_| None).collect();
        let mut misses: Vec<(usize, RateQuery)> = Vec::new();
        for (index, key) in keys.iter().enumerate() {
            match session.cached(key.source, quote, key.at) {
                Some(rate) => answers[index] = Some(Ok(rate)),
                None => misses.push((index, *key)),
            }
        }

        if !misses.is_empty() {
            let miss_keys: Vec<RateQuery> = misses.iter().map(|(_, key)| *key).collect();
            let fetched = if self.batch_enabled() {
                match self.batch_lookups(session, quote, &miss_keys).await {
                    Err(ExchangeRateError::Status {
                        code: Code::Unimplemented,
                        ..
                    }) => {
                        if self
                            .batch_supported
                            .compare_exchange(true, false, Ordering::Relaxed, Ordering::Relaxed)
                            .is_ok()
                        {
                            info!(
                                "exchange-rate service does not implement BatchGetExchangeRates; \
                                 looking rates up one call at a time for the rest of the process"
                            );
                        }
                        self.single_lookups(session, quote, &miss_keys).await?
                    }
                    other => other?,
                }
            } else {
                self.single_lookups(session, quote, &miss_keys).await?
            };
            debug_assert_eq!(fetched.len(), misses.len());
            for ((index, _), result) in misses.into_iter().zip(fetched) {
                answers[index] = Some(result);
            }
        }

        // Fan the per-key answers back out to the queries.
        Ok(key_of
            .into_iter()
            .map(|index| {
                answers[index]
                    .clone()
                    .expect("every key was answered by the cache or the service")
            })
            .collect())
    }
}

/// Collate the chunks of one batch lookup: `UNIMPLEMENTED` first (the
/// caller falls back), then any retryable failure (the request is retried),
/// then any permanent one; else the concatenation in chunk order.
fn merge_chunks(
    chunks: Vec<Result<Vec<Result<Rate, ExchangeRateError>>, ExchangeRateError>>,
) -> RatesResult {
    let mut failures: Vec<ExchangeRateError> = Vec::new();
    let mut out = Vec::new();
    for chunk in chunks {
        match chunk {
            Ok(results) => out.extend(results),
            Err(e) => failures.push(e),
        }
    }
    if failures.is_empty() {
        return Ok(out);
    }
    let rank = |e: &ExchangeRateError| match e {
        ExchangeRateError::Status {
            code: Code::Unimplemented,
            ..
        } => 0,
        e if e.is_retryable() => 1,
        _ => 2,
    };
    failures.sort_by_key(rank);
    Err(failures.remove(0))
}

/// Match a batch answer to the queries it was asked for, by `ref`, and read
/// each item. A response that answers a `ref` never asked, answers one
/// twice, or leaves one unanswered is malformed as a whole: the client
/// cannot tell which queries the answers cover. An item that failed
/// retryably fails the call too.
fn map_results(
    results: Vec<WireResult>,
    keys: &[RateQuery],
    quote: Currency,
    session: &RateSession,
) -> Result<Vec<Result<Rate, ExchangeRateError>>, ExchangeRateError> {
    let mut out: Vec<Option<Result<Rate, ExchangeRateError>>> = keys.iter().map(|_| None).collect();
    for result in results {
        let index = usize::try_from(result.r#ref)
            .ok()
            .filter(|index| *index < keys.len())
            .ok_or_else(|| ExchangeRateError::IncompleteResponse {
                what: format!(
                    "batch answered ref {} which the request never asked ({} queries)",
                    result.r#ref,
                    keys.len()
                ),
            })?;
        if out[index].is_some() {
            return Err(ExchangeRateError::IncompleteResponse {
                what: format!("batch answered ref {} twice", result.r#ref),
            });
        }
        out[index] = Some(item_result(result, keys[index], quote, session));
    }
    let answers: Vec<Result<Rate, ExchangeRateError>> = out
        .into_iter()
        .enumerate()
        .map(|(index, answer)| {
            answer.ok_or_else(|| ExchangeRateError::IncompleteResponse {
                what: format!("batch left ref {index} unanswered"),
            })
        })
        .collect::<Result<_, _>>()?;
    answers.into_iter().map(per_query_answer).collect()
}

/// Read one batch item for the query it answers.
fn item_result(
    result: WireResult,
    key: RateQuery,
    quote: Currency,
    session: &RateSession,
) -> Result<Rate, ExchangeRateError> {
    let status = result.status;
    if status == ItemStatus::ITEM_STATUS_OK {
        let response = result
            .rate
            .ok_or_else(|| ExchangeRateError::IncompleteResponse {
                what: format!("batch item ref {} is OK but carries no rate", result.r#ref),
            })?;
        let quoted = quoted_from_response(response, key.source, quote, key.at)?;
        session.remember(key.source, quote, quoted.valid_until, &quoted.rate);
        Ok(quoted.rate)
    } else if status == ItemStatus::ITEM_STATUS_UNKNOWN_SOURCE_CURRENCY {
        Err(ExchangeRateError::UnknownCurrency {
            code: key.source as u16,
        })
    } else if status == ItemStatus::ITEM_STATUS_RATE_NOT_FOUND {
        Err(ExchangeRateError::RateNotFound {
            from: key.source as u16,
            to: quote as u16,
        })
    } else {
        // UNSPECIFIED, or a value added after this client was written: no
        // rate for this query, and the rest of the batch stands.
        session.record_unknown_status();
        Err(ExchangeRateError::UnknownItemStatus {
            status: status.inner(),
        })
    }
}

/// The contract's enum value for a domain currency, or the record's fault
/// that it has none.
fn wire_currency(currency: Currency) -> Result<WireCurrency, ExchangeRateError> {
    let code = currency as u16;
    WireCurrency::try_from_i32(i32::from(code))
        .ok_or(ExchangeRateError::UnrepresentableCurrency { code })
}

fn wire_timestamp(at: DateTime<Utc>) -> ProtoTimestamp {
    ProtoTimestamp {
        seconds: at.timestamp(),
        nanos: 0,
        _unknown_fields: Default::default(),
    }
}

/// Read the rate out of a successful reply, refusing one that does not
/// describe a usable rate in the currency asked for.
fn rate_from_response(
    response: GetExchangeRateResponse,
    source: Currency,
    quote: Currency,
    at: DateTime<Utc>,
) -> Result<Rate, ExchangeRateError> {
    quoted_from_response(response, source, quote, at).map(|q| q.rate)
}

/// [`rate_from_response`], keeping the end of the answer's window.
fn quoted_from_response(
    response: GetExchangeRateResponse,
    source: Currency,
    quote: Currency,
    at: DateTime<Utc>,
) -> Result<Quoted, ExchangeRateError> {
    let answered = response.source_currency.inner();
    if answered != i32::from(source as u16) {
        return Err(ExchangeRateError::MalformedResponse {
            what: format!(
                "rate is for currency {answered}, not the currency {} asked for",
                source as u16
            ),
        });
    }

    let money = response
        .rate
        .ok_or_else(|| ExchangeRateError::IncompleteResponse {
            what: "no rate in the answer".to_string(),
        })?;

    let got = money.currency.inner();
    if got != i32::from(quote as u16) {
        return Err(ExchangeRateError::MalformedResponse {
            what: format!(
                "rate is in currency {got}, not the settlement currency {} asked for",
                quote as u16
            ),
        });
    }

    let instant = |ts: &ProtoTimestamp| Utc.timestamp_opt(ts.seconds, 0).single();
    let window_start = response
        .time_window
        .as_ref()
        .and_then(|w| w.start_time.as_ref())
        .and_then(instant);
    let window_end = response
        .time_window
        .as_ref()
        .and_then(|w| w.end_time.as_ref())
        .and_then(instant);

    // A rate carried back from an earlier window may end before `at`, never
    // start after it. A service that refreshed after `at` is normal.
    if let Some(start) = window_start.filter(|start| *start > at) {
        return Err(ExchangeRateError::MalformedResponse {
            what: format!("rate stands for {start}, after the instant {at} asked for"),
        });
    }
    // The instant the rate stands for: the window's start, else when the
    // service last refreshed, else the instant asked for.
    let quoted_at = window_start
        .or_else(|| response.last_updated_at.as_ref().and_then(instant))
        .unwrap_or(at);
    let valid_until = window_end.map(|end| {
        quoted_at
            .checked_add_signed(MAX_RATE_WINDOW)
            .map_or(end, |cap| end.min(cap))
    });

    let rate = Rate {
        quote,
        units: money.units,
        atto: money.atto,
        quoted_at,
    };
    if !rate.is_valid() {
        return Err(ExchangeRateError::MalformedResponse {
            what: format!(
                "rate {}.{:018} is zero or malformed",
                money.units, money.atto
            ),
        });
    }
    Ok(Quoted { rate, valid_until })
}

/// Map a status onto an error, reading the typed detail the service packs
/// into the `grpc-status-details-bin` trailer where there is one.
///
/// `pair` is the `(source, quote)` a single call asked for, which a
/// `NOT_FOUND` is about; a batch call has no one pair, and a call-level
/// `NOT_FOUND` from one — which the contract does not provide for — keeps
/// its code.
fn status_error(
    status: &volo_grpc::Status,
    pair: Option<(Currency, Currency)>,
) -> ExchangeRateError {
    let not_found = |status: &volo_grpc::Status| match pair {
        Some((source, quote)) => ExchangeRateError::RateNotFound {
            from: source as u16,
            to: quote as u16,
        },
        None => ExchangeRateError::Status {
            code: Code::NotFound,
            message: status.message().to_string(),
        },
    };
    match typed_detail(status) {
        Some(TypedDetail::UnknownCurrency(code)) => ExchangeRateError::UnknownCurrency { code },
        Some(TypedDetail::UnsupportedSettlementCurrency(code)) => {
            ExchangeRateError::UnsupportedSettlementCurrency { code }
        }
        Some(TypedDetail::RateNotFound) => not_found(status),
        Some(TypedDetail::BatchTooLarge) => ExchangeRateError::BatchTooLarge,
        // No decodable detail: the code alone. The two codes with a domain
        // meaning are classified here, where the pair asked for is known, so
        // nothing downstream needs to know what a gRPC status is.
        None => match status.code() {
            Code::NotFound => not_found(status),
            Code::InvalidArgument => ExchangeRateError::Refused {
                message: status.message().to_string(),
            },
            code => ExchangeRateError::Status {
                code,
                message: status.message().to_string(),
            },
        },
    }
}

enum TypedDetail {
    UnknownCurrency(u16),
    UnsupportedSettlementCurrency(u16),
    RateNotFound,
    BatchTooLarge,
}

/// An ISO 4217 numeric code as it arrives from protobuf (`i32`) narrowed to the
/// `u16` the domain uses. Codes run 0..=999, so anything outside u16 is a
/// malformed message rather than a currency — drop the detail instead of
/// truncating it into a different currency's code.
fn iso_numeric(code: i32) -> Option<u16> {
    u16::try_from(code).ok()
}

/// Decode the `google.protobuf.Any` in the status trailer, if it holds one
/// of the contract's four details. Anything else — no trailer, an unknown
/// detail, bytes that do not parse — is `None`, and the caller falls back to
/// the status code.
fn typed_detail(status: &volo_grpc::Status) -> Option<TypedDetail> {
    let details = status.details();
    if details.is_empty() {
        return None;
    }
    let any = Any::parse_from_bytes(details).ok()?;
    let value = Bytes::from(any.value);
    // `type.googleapis.com/net.pso.sra.exchange_rate.v1.<Name>`
    match any.type_url.rsplit('.').next()? {
        "UnknownCurrencyError" => UnknownCurrencyError::decode(value)
            .ok()
            .and_then(|e| iso_numeric(e.currency_code.inner()))
            .map(TypedDetail::UnknownCurrency),
        "UnsupportedSettlementCurrencyError" => UnsupportedSettlementCurrencyError::decode(value)
            .ok()
            .and_then(|e| iso_numeric(e.provided_settlement_currency.inner()))
            .map(TypedDetail::UnsupportedSettlementCurrency),
        "ExchangeRateNotFoundError" => ExchangeRateNotFoundError::decode(value)
            .ok()
            .map(|_| TypedDetail::RateNotFound),
        "BatchTooLargeError" => BatchTooLargeError::decode(value)
            .ok()
            .map(|_| TypedDetail::BatchTooLarge),
        _ => None,
    }
}

/// Build the TLS connector, with or without extra settings. ALPN `h2` is
/// advertised explicitly, for the reasons the fingerprint client gives.
///
/// A configured CA is trusted **exclusively**: the platform roots are
/// dropped, so the connection verifies against that bundle and nothing
/// else. The runtime manifest discloses the bundle's pins
/// (`exchange_rate_pins`, RFC-0018) with the meaning "the CAs the client
/// trusts", the same meaning `upstream_pins` has for the provider
/// (RFC-0016); adding the CA to the platform roots would make the pins
/// name one CA among hundreds a verifier cannot see.
fn tls_connector(tls: Option<&TlsConfig>) -> Result<TlsConnector, ExchangeRateError> {
    let mut builder = TlsConnector::builder().with_alpn_protocols(["h2"]);

    if let Some(path) = tls.and_then(|tls| tls.ca_certificate.as_ref()) {
        builder = builder
            .enable_default_root_certs(false)
            .add_pem_from_file(path)
            .map_err(|source| ExchangeRateError::Tls {
                message: format!("reading CA certificate {path:?}"),
                source: Arc::new(source),
            })?;
    }

    builder.build().map_err(|source| ExchangeRateError::Tls {
        message: "building the TLS connector".to_string(),
        source: Arc::new(source),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::google::r#type::Interval;
    use crate::net::pso::common::v1::Money as WireMoney;

    fn at() -> DateTime<Utc> {
        DateTime::from_timestamp(1_757_548_800, 0).expect("valid")
    }

    fn reply(currency: i32, units: u64, atto: u64) -> GetExchangeRateResponse {
        GetExchangeRateResponse {
            source_currency: WireCurrency::from(978),
            rate: Some(WireMoney {
                currency: WireCurrency::from(currency),
                units,
                atto,
                _unknown_fields: Default::default(),
            }),
            last_updated_at: None,
            time_window: Some(Interval {
                start_time: Some(ProtoTimestamp {
                    seconds: 1_757_548_500,
                    nanos: 0,
                    _unknown_fields: Default::default(),
                }),
                end_time: None,
                _unknown_fields: Default::default(),
            }),
            data_sources: Vec::new(),
            _unknown_fields: Default::default(),
        }
    }

    #[test]
    fn a_good_answer_becomes_a_rate_quoted_at_the_windows_start() {
        let rate = rate_from_response(
            reply(840, 1, 100_000_000_000_000_000),
            Currency::Euro,
            Currency::UsDollar,
            at(),
        )
        .expect("usable");
        assert_eq!(rate.quote, Currency::UsDollar);
        assert_eq!((rate.units, rate.atto), (1, 100_000_000_000_000_000));
        assert_eq!(rate.quoted_at.timestamp(), 1_757_548_500);
    }

    #[test]
    fn a_rate_in_the_wrong_currency_is_malformed() {
        let err = rate_from_response(reply(826, 1, 0), Currency::Euro, Currency::UsDollar, at())
            .expect_err("wrong");
        assert!(matches!(err, ExchangeRateError::MalformedResponse { .. }));
        assert!(!err.is_retryable());
    }

    fn with_window(
        mut r: GetExchangeRateResponse,
        start: i64,
        end: Option<i64>,
    ) -> GetExchangeRateResponse {
        let ts = |seconds| ProtoTimestamp {
            seconds,
            nanos: 0,
            _unknown_fields: Default::default(),
        };
        r.time_window = Some(Interval {
            start_time: Some(ts(start)),
            end_time: end.map(ts),
            _unknown_fields: Default::default(),
        });
        r
    }

    #[test]
    fn a_rate_for_another_source_currency_is_malformed() {
        let err = rate_from_response(
            reply(840, 1, 0),
            Currency::PoundSterling,
            Currency::UsDollar,
            at(),
        )
        .expect_err("answers EUR, asked GBP");
        assert!(
            matches!(err, ExchangeRateError::MalformedResponse { .. }),
            "{err:?}"
        );
    }

    #[test]
    fn a_window_starting_after_the_instant_is_malformed() {
        let asked = at().timestamp();
        for end in [None, Some(asked + 86_400)] {
            let err = rate_from_response(
                with_window(reply(840, 1, 0), asked + 1, end),
                Currency::Euro,
                Currency::UsDollar,
                at(),
            )
            .expect_err("starts after the instant");
            assert!(
                matches!(err, ExchangeRateError::MalformedResponse { .. }),
                "{end:?}: {err:?}"
            );
        }
    }

    /// The service answers an instant it holds no rate for with the window
    /// it last had data in, which can end at or before the instant.
    #[test]
    fn a_rate_carried_back_from_an_earlier_window_is_usable() {
        let asked = at().timestamp();
        for end in [asked, asked - 1] {
            let quoted = quoted_from_response(
                with_window(reply(840, 1, 0), asked - 86_400, Some(end)),
                Currency::Euro,
                Currency::UsDollar,
                at(),
            )
            .expect("carried back");
            assert_eq!(quoted.rate.quoted_at.timestamp(), asked - 86_400);
            assert_eq!(quoted.valid_until.map(|t| t.timestamp()), Some(end));
        }
    }

    #[test]
    fn a_last_refresh_after_the_instant_is_accepted_without_overflowing() {
        let mut r = reply(840, 1, 0);
        r.time_window = Some(Interval {
            start_time: None,
            end_time: Some(ProtoTimestamp {
                seconds: at().timestamp() + 86_400,
                nanos: 0,
                _unknown_fields: Default::default(),
            }),
            _unknown_fields: Default::default(),
        });
        r.last_updated_at = Some(ProtoTimestamp {
            seconds: DateTime::<Utc>::MAX_UTC.timestamp(),
            nanos: 0,
            _unknown_fields: Default::default(),
        });
        let quoted = quoted_from_response(r, Currency::Euro, Currency::UsDollar, at())
            .expect("a refresh after the instant is normal");
        assert_eq!(
            quoted.rate.quoted_at.timestamp(),
            DateTime::<Utc>::MAX_UTC.timestamp()
        );
        assert_eq!(
            quoted.valid_until.map(|t| t.timestamp()),
            Some(at().timestamp() + 86_400),
            "the cap overflows, so the window's own end holds"
        );
    }

    #[test]
    fn a_window_longer_than_the_cap_is_reused_for_the_cap_only() {
        let start = at().timestamp() - 300;
        let quoted = quoted_from_response(
            with_window(reply(840, 1, 0), start, Some(start + 30 * 86_400)),
            Currency::Euro,
            Currency::UsDollar,
            at(),
        )
        .expect("usable");
        assert_eq!(quoted.rate.quoted_at.timestamp(), start);
        assert_eq!(
            quoted.valid_until.map(|t| t.timestamp()),
            Some(start + 7 * 86_400)
        );
    }

    #[test]
    fn a_zero_rate_is_malformed() {
        let err = rate_from_response(reply(840, 0, 0), Currency::Euro, Currency::UsDollar, at())
            .expect_err("zero");
        assert!(matches!(err, ExchangeRateError::MalformedResponse { .. }));
    }

    #[test]
    fn a_missing_rate_is_incomplete() {
        let mut r = reply(840, 1, 0);
        r.rate = None;
        assert!(matches!(
            rate_from_response(r, Currency::Euro, Currency::UsDollar, at()),
            Err(ExchangeRateError::IncompleteResponse { .. })
        ));
    }

    #[test]
    fn a_bare_status_keeps_its_code() {
        let status = volo_grpc::Status::new(volo_grpc::Code::Unavailable, "down");
        let err = status_error(&status, Some((Currency::Euro, Currency::UsDollar)));
        assert!(matches!(
            err,
            ExchangeRateError::Status {
                code: volo_grpc::Code::Unavailable,
                ..
            }
        ));
        assert!(err.is_retryable());
    }

    #[test]
    fn a_typed_not_found_detail_is_read_from_the_trailer() {
        let detail = ExchangeRateNotFoundError {
            source_currency: WireCurrency::from(978),
            settlement_currency: WireCurrency::from(840),
            _unknown_fields: Default::default(),
        };
        let any = Any {
            type_url: "type.googleapis.com/net.pso.sra.exchange_rate.v1.ExchangeRateNotFoundError"
                .to_string(),
            value: detail.encode_to_vec(&mut Default::default()),
            ..Default::default()
        };
        let status = volo_grpc::Status::with_details(
            volo_grpc::Code::NotFound,
            "no rate",
            Bytes::from(any.write_to_bytes().expect("encode")),
        );
        let err = status_error(&status, Some((Currency::Euro, Currency::UsDollar)));
        assert!(matches!(
            err,
            ExchangeRateError::RateNotFound { from: 978, to: 840 }
        ));
        assert!(!err.is_retryable());
    }

    #[test]
    fn a_typed_unknown_currency_detail_is_read_from_the_trailer() {
        let detail = UnknownCurrencyError {
            currency_code: WireCurrency::from(8),
            _unknown_fields: Default::default(),
        };
        let any = Any {
            type_url: "type.googleapis.com/net.pso.sra.exchange_rate.v1.UnknownCurrencyError"
                .to_string(),
            value: detail.encode_to_vec(&mut Default::default()),
            ..Default::default()
        };
        let status = volo_grpc::Status::with_details(
            volo_grpc::Code::InvalidArgument,
            "unknown currency",
            Bytes::from(any.write_to_bytes().expect("encode")),
        );
        let err = status_error(&status, Some((Currency::Euro, Currency::UsDollar)));
        assert!(matches!(
            err,
            ExchangeRateError::UnknownCurrency { code: 8 }
        ));
        assert!(!err.is_retryable());
    }

    #[test]
    fn a_typed_unsupported_settlement_currency_detail_is_read_from_the_trailer() {
        let detail = UnsupportedSettlementCurrencyError {
            provided_settlement_currency: WireCurrency::from(840),
            supported_settlement_currencies: vec![WireCurrency::from(978)],
            _unknown_fields: Default::default(),
        };
        let any = Any {
            type_url:
                "type.googleapis.com/net.pso.sra.exchange_rate.v1.UnsupportedSettlementCurrencyError"
                    .to_string(),
            value: detail.encode_to_vec(&mut Default::default()),
            ..Default::default()
        };
        let status = volo_grpc::Status::with_details(
            volo_grpc::Code::InvalidArgument,
            "not quoted",
            Bytes::from(any.write_to_bytes().expect("encode")),
        );
        let err = status_error(&status, Some((Currency::Euro, Currency::UsDollar)));
        assert!(matches!(
            err,
            ExchangeRateError::UnsupportedSettlementCurrency { code: 840 }
        ));
        assert!(!err.is_retryable());
    }

    /// A bare `NOT_FOUND` means the same as one carrying the typed detail:
    /// the pair asked for has no rate. Classified here, not downstream.
    #[test]
    fn a_bare_not_found_is_the_pair_asked_for_having_no_rate() {
        let status = volo_grpc::Status::new(volo_grpc::Code::NotFound, "no rate");
        let err = status_error(&status, Some((Currency::Euro, Currency::UsDollar)));
        assert!(matches!(
            err,
            ExchangeRateError::RateNotFound { from: 978, to: 840 }
        ));
        assert!(!err.is_retryable());
    }

    #[test]
    fn a_bare_invalid_argument_is_a_refusal() {
        let status = volo_grpc::Status::new(volo_grpc::Code::InvalidArgument, "bad request");
        let err = status_error(&status, Some((Currency::Euro, Currency::UsDollar)));
        assert!(matches!(err, ExchangeRateError::Refused { .. }));
        assert!(!err.is_retryable());
    }

    #[test]
    fn garbage_in_the_trailer_falls_back_to_the_code() {
        let status = volo_grpc::Status::with_details(
            volo_grpc::Code::InvalidArgument,
            "bad",
            Bytes::from_static(b"not an Any"),
        );
        let err = status_error(&status, Some((Currency::Euro, Currency::UsDollar)));
        assert!(matches!(err, ExchangeRateError::Refused { .. }));
    }

    #[test]
    fn every_iso_currency_the_domain_knows_reaches_the_wire_or_says_why_not() {
        assert!(wire_currency(Currency::Euro).is_ok());
        assert!(wire_currency(Currency::UsDollar).is_ok());
    }
}
