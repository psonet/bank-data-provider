//! The reference itself: the per-source cache with its warm start, refresh
//! and eviction, and the check of one quoted rate against a route through
//! the day's rows.

use std::collections::{HashMap, HashSet};
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

use chrono::{DateTime, Days, NaiveDate, Utc};
use futures::FutureExt;
use pso_cbr_providers::backfill::BackfillOptions;
use pso_cbr_providers::core::route::Graph;
use pso_cbr_providers::core::{Currency as CbrCurrency, DateRange};
use rust_decimal::Decimal;
use tracing::{debug, error, info, warn};

use bdp_exchange_rate::{Rate, ReferenceConfig, ReferenceMode};
use bdp_integration::types::Currency;
use bdp_metrics::{
    Metrics, PairModeLabel, PairRouteLabel, ReasonLabel, SourceLabel, SourceOutcomeLabel,
};
use bdp_seal_codec::reference::{ReferenceRow, ReferenceSource};

use crate::cache::{CacheState, DaySnapshot};
use crate::error::ReferenceError;
use crate::source::{resolve_sources, EvidencedSource, Fetched, RecordedSource, SourceObservation};
use crate::store::{ChainStore, InMemoryChainStore};

/// How long one source gets to answer a warm-start or refresh fetch before
/// it is counted as failed for that round and left to the next refresh. A
/// bank that does not answer must not hold the boot: serving starts once
/// every source has answered or failed.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(90);

/// 10^18: the scale of a `Rate`'s `atto`.
const ATTO_SCALE: Decimal = Decimal::from_parts(2_808_348_672, 232_830_643, 0, false, 0);

/// The policy the check runs under: the `exchange_rate.reference` section
/// with its defaults applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Whether rates are checked at all.
    pub enabled: bool,
    /// Tolerance, in basis points.
    pub max_deviation_bps: u32,
    /// What a breach does.
    pub mode: ReferenceMode,
    /// Quote days older than this many days before today are not checked.
    pub window_days: u32,
    /// Carry-forward bound, in days.
    pub lookback_days: u32,
    /// Longest route, in published rows.
    pub max_route_len: u32,
    /// Pause between refresh ticks.
    pub refresh_interval: Duration,
}

impl From<&ReferenceConfig> for Policy {
    fn from(config: &ReferenceConfig) -> Self {
        Self {
            enabled: config.enabled,
            max_deviation_bps: config.max_deviation_bps,
            mode: config.mode,
            window_days: config.window_days,
            lookback_days: config.lookback_days,
            max_route_len: config.max_route_len,
            refresh_interval: Duration::from_secs(config.refresh_interval_secs.max(1)),
        }
    }
}

/// Why a record has no reference. The variants mirror the wire enum
/// `ReferenceSkipReason`, except [`Pending`](Self::Pending) and
/// [`Inconsistent`](Self::Inconsistent), which travel as `UNAVAILABLE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReferenceSkip {
    /// The check is off in this deployment.
    Disabled,
    /// No route within `max_route_len` on that day.
    NoRoute,
    /// No route on the rows held, and a source whose fetch failed could
    /// have supplied one.
    Unavailable,
    /// No route on the rows held, and a source whose first fetch is still
    /// due could supply one: the only skip a later attempt can turn into a
    /// reference.
    Pending,
    /// The rows held contradict the route found over them (a hop through a
    /// source not configured, or a row held without its chain): a bug.
    Inconsistent,
    /// The record is already in the settlement currency; rate one, nothing
    /// to check.
    SameCurrency,
    /// The record was quoted before `today − window_days`.
    OutsideWindow,
}

impl ReferenceSkip {
    /// The wire's name in lower case, for metric labels.
    pub fn label(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::NoRoute => "no_route",
            Self::Unavailable => "unavailable",
            Self::Pending => "pending",
            Self::Inconsistent => "inconsistent",
            Self::SameCurrency => "same_currency",
            Self::OutsideWindow => "outside_window",
        }
    }
}

/// A reference that was computed, and how the quoted rate compares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenceCheck {
    /// The published rows the route chained, from the record's currency to
    /// the settlement currency, each with its own value date.
    pub hops: Vec<ReferenceRow>,
    /// The banks the hops came from, under the certificate they presented,
    /// one entry per distinct source.
    pub sources: Vec<ReferenceSource>,
    /// `1 record currency = reference settlement currency`, the cross rate
    /// along the route.
    pub reference: Decimal,
    /// `|service ÷ reference − 1|` in basis points, rounded to nearest, ties
    /// to even (`bdp_seal_codec::reference::deviation_bps`).
    pub deviation_bps: u32,
    /// Whether `deviation_bps` exceeds the tolerance.
    pub breach: bool,
    /// How many days the oldest hop was carried forward to the quote day:
    /// zero when every bank published on that day.
    pub age_days: u64,
}

/// What the check said about one quoted rate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReferenceOutcome {
    /// A reference was computed.
    Checked(ReferenceCheck),
    /// No reference, and why.
    Skipped(ReferenceSkip),
}

impl ReferenceOutcome {
    /// Whether a reference was computed and breached the tolerance.
    pub fn is_breach(&self) -> bool {
        matches!(self, Self::Checked(check) if check.breach)
    }
}

/// How a fetch from one source ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchOutcome {
    /// Rows came back; this many were new.
    Ok {
        /// Rows added to the table (days already held do not count).
        added: usize,
    },
    /// The source failed; retried by the next refresh.
    Error,
    /// The source did not answer within [`FETCH_TIMEOUT`].
    Timeout,
}

impl FetchOutcome {
    fn label(self) -> &'static str {
        match self {
            Self::Ok { .. } => "ok",
            Self::Error => "error",
            Self::Timeout => "timeout",
        }
    }
}

/// The UTC calendar date now.
pub fn utc_today() -> NaiveDate {
    Utc::now().date_naive()
}

/// Where the cache reads "today": the UTC date by default, a fixed or
/// stepped date in tests.
pub type Clock = Arc<dyn Fn() -> NaiveDate + Send + Sync>;

/// Central-bank reference rates: the cache and the check (RFC-0018).
///
/// Built once at boot ([`ReferenceRates::boot`]), warm-started before the
/// provider serves, refreshed by a task every `refresh_interval_secs`, and
/// consulted by [`crate::CheckedExchangeRateSource`] for every rate the
/// exchange-rate service quotes. Cheap to share behind an `Arc`.
///
/// Generic over the banks it fetches from: production holds
/// [`RecordedSource`]s, tests hold fakes. Every row it holds came with the
/// certificate chain of the fetch that delivered it, and a check reads both
/// from one snapshot.
pub struct ReferenceRates<S: EvidencedSource = RecordedSource> {
    policy: Policy,
    sources: Vec<S>,
    keys: Vec<String>,
    index: HashMap<String, usize>,
    state: RwLock<CacheState>,
    chain_store: Arc<dyn ChainStore>,
    metrics: Arc<Metrics>,
    clock: Clock,
}

impl<S: EvidencedSource> std::fmt::Debug for ReferenceRates<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReferenceRates")
            .field("policy", &self.policy)
            .field("sources", &self.keys)
            .finish_non_exhaustive()
    }
}

/// Assembles a [`ReferenceRates`] piece by piece; production uses
/// [`ReferenceRates::boot`], tests substitute banks and clock.
pub struct ReferenceRatesBuilder<S: EvidencedSource = RecordedSource> {
    policy: Policy,
    sources: Vec<S>,
    chain_store: Option<Arc<dyn ChainStore>>,
    metrics: Option<Arc<Metrics>>,
    clock: Option<Clock>,
}

impl<S: EvidencedSource> ReferenceRatesBuilder<S> {
    /// The banks to fetch from.
    pub fn sources<T: EvidencedSource>(self, sources: Vec<T>) -> ReferenceRatesBuilder<T> {
        ReferenceRatesBuilder {
            policy: self.policy,
            sources,
            chain_store: self.chain_store,
            metrics: self.metrics,
            clock: self.clock,
        }
    }

    /// Where observed chains are kept for the retrieval endpoint.
    pub fn chain_store(mut self, store: Arc<dyn ChainStore>) -> Self {
        self.chain_store = Some(store);
        self
    }

    /// The metrics registry to report into.
    pub fn metrics(mut self, metrics: Arc<Metrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// What "today" is; the UTC date when not set.
    pub fn clock(mut self, clock: impl Fn() -> NaiveDate + Send + Sync + 'static) -> Self {
        self.clock = Some(Arc::new(clock));
        self
    }

    /// The assembled cache, holding nothing yet.
    pub fn build(self) -> Arc<ReferenceRates<S>> {
        let keys: Vec<String> = self
            .sources
            .iter()
            .map(|s| s.info().key.to_string())
            .collect();
        let index = keys
            .iter()
            .enumerate()
            .map(|(i, k)| (k.clone(), i))
            .collect();
        Arc::new(ReferenceRates {
            policy: self.policy,
            state: RwLock::new(CacheState::new(self.sources.len())),
            sources: self.sources,
            keys,
            index,
            chain_store: self
                .chain_store
                .unwrap_or_else(|| Arc::new(InMemoryChainStore::new())),
            metrics: self.metrics.unwrap_or_else(|| Arc::new(Metrics::new())),
            clock: self.clock.unwrap_or_else(|| Arc::new(utc_today)),
        })
    }
}

impl ReferenceRates {
    /// A builder under `config`'s policy, over no source until
    /// [`sources`](ReferenceRatesBuilder::sources) names some.
    pub fn builder(config: &ReferenceConfig) -> ReferenceRatesBuilder {
        ReferenceRatesBuilder {
            policy: Policy::from(config),
            sources: Vec::new(),
            chain_store: None,
            metrics: None,
            clock: None,
        }
    }

    /// A check that is off: every record says `DISABLED`, no bank is
    /// contacted.
    pub fn disabled(metrics: Arc<Metrics>) -> Arc<Self> {
        Self::builder(&ReferenceConfig::disabled())
            .metrics(metrics)
            .build()
    }

    /// The boot sequence: resolve the configured sources, log the effective configuration, warm-start the cache and
    /// spawn the refresh task. Returns once every source has answered or
    /// failed, so the caller may start serving. A disabled section returns
    /// [`ReferenceRates::disabled`] without touching the network — unless
    /// it asks for `refuse` mode, which a disabled check can never
    /// satisfy: that is a configuration error, refused here.
    pub async fn boot(
        config: &ReferenceConfig,
        chain_store: Arc<dyn ChainStore>,
        metrics: Arc<Metrics>,
    ) -> Result<Arc<Self>, ReferenceError> {
        config.validate().map_err(ReferenceError::Config)?;
        if !config.enabled {
            info!("Reference rate check disabled (exchange_rate.reference.enabled = false); every record says REFERENCE_SKIP_REASON_DISABLED");
            return Ok(Self::disabled(metrics));
        }
        let rates = Self::builder(config)
            .sources(resolve_sources(config)?)
            .chain_store(chain_store)
            .metrics(metrics)
            .build();
        info!(
            sources = ?rates.keys,
            hosts = ?rates.hosts(),
            max_deviation_bps = rates.policy.max_deviation_bps,
            mode = rates.policy.mode.as_str(),
            window_days = rates.policy.window_days,
            lookback_days = rates.policy.lookback_days,
            max_route_len = rates.policy.max_route_len,
            refresh_interval_secs = rates.policy.refresh_interval.as_secs(),
            "Reference rate check configured (RFC-0018)",
        );
        rates.warm_start().await;
        rates.spawn_refresh();
        Ok(rates)
    }
}

impl<S: EvidencedSource + 'static> ReferenceRates<S> {
    /// The policy in force.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// The configured source keys, in the cache's order.
    pub fn source_keys(&self) -> &[String] {
        &self.keys
    }

    /// Every host the configured sources fetch from, with the source key.
    pub fn hosts(&self) -> Vec<(String, String)> {
        self.sources
            .iter()
            .flat_map(|s| {
                let key = s.info().key.to_string();
                s.info()
                    .hosts
                    .iter()
                    .map(move |h| (key.clone(), (*h).to_owned()))
            })
            .collect()
    }

    /// Rows held for the source with `key`, for tests and diagnostics.
    pub fn rows_held(&self, key: &str) -> usize {
        self.index
            .get(key)
            .map_or(0, |&i| self.read_state().row_count(i))
    }

    /// Rows held across every source.
    pub fn total_rows(&self) -> usize {
        let state = self.read_state();
        (0..self.sources.len()).map(|i| state.row_count(i)).sum()
    }

    /// The first day the cache keeps rows for: `today − window − lookback`.
    fn horizon(&self, today: NaiveDate) -> NaiveDate {
        today
            .checked_sub_days(Days::new(u64::from(
                self.policy.window_days + self.policy.lookback_days,
            )))
            .unwrap_or(today)
    }

    /// The warm start: every source fetches `[today − window_days −
    /// lookback_days, today]`, concurrently, so the first day of the window
    /// has a value if the bank published within the lookback before it.
    /// Returns when every source has answered or failed.
    pub async fn warm_start(&self) -> Vec<FetchOutcome> {
        let today = (self.clock)();
        let range = DateRange {
            after: self.horizon(today),
            upto: today,
        };
        let outcomes =
            futures::future::join_all((0..self.sources.len()).map(|i| self.fetch(i, range, today)))
                .await;
        self.update_gauges(today);
        info!(
            from = %range.after,
            to = %range.upto,
            rows = self.total_rows(),
            failed = outcomes.iter().filter(|o| !matches!(o, FetchOutcome::Ok { .. })).count(),
            "Reference rate cache warm start complete",
        );
        outcomes
    }

    /// One refresh: every source fetches `[last held value date, today]`
    /// (the whole horizon when it holds nothing yet), then rows dated before
    /// `today − window_days − lookback_days` are evicted with the snapshots
    /// that could have used them.
    pub async fn tick(&self) -> Vec<FetchOutcome> {
        let today = (self.clock)();
        let horizon = self.horizon(today);
        let ranges: Vec<DateRange> = {
            let state = self.read_state();
            (0..self.sources.len())
                .map(|i| {
                    let from = state
                        .last_held(i)
                        .unwrap_or(horizon)
                        .max(horizon)
                        .min(today);
                    DateRange {
                        after: from,
                        upto: today,
                    }
                })
                .collect()
        };
        let outcomes = futures::future::join_all(
            ranges
                .into_iter()
                .enumerate()
                .map(|(i, range)| self.fetch(i, range, today)),
        )
        .await;
        let evicted = self
            .write_state()
            .evict_before(horizon, self.policy.lookback_days);
        self.update_gauges(today);
        debug!(
            %today,
            %horizon,
            evicted,
            rows = self.total_rows(),
            "Reference rate cache refreshed",
        );
        outcomes
    }

    /// The refresh task: [`tick`](Self::tick) every `refresh_interval`, for
    /// the life of the process. A tick that panics is logged and the next
    /// one runs on schedule, so the task has no end for a caller to watch.
    pub fn spawn_refresh(self: &Arc<Self>) {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(this.policy.refresh_interval).await;
                if AssertUnwindSafe(this.tick()).catch_unwind().await.is_err() {
                    error!(
                        next_tick_in_secs = this.policy.refresh_interval.as_secs(),
                        "Reference rate refresh tick panicked; the cache keeps its rows",
                    );
                }
            }
        });
    }

    /// The cache under its read lock. A panic while the lock was held does
    /// not poison it for good: [`CacheState`] invalidates snapshots before it
    /// changes rows, so a half-done change leaves no stale snapshot behind,
    /// and the check goes on with what is held.
    fn read_state(&self) -> RwLockReadGuard<'_, CacheState> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// The cache under its write lock; see [`read_state`](Self::read_state).
    fn write_state(&self) -> RwLockWriteGuard<'_, CacheState> {
        self.state.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// One fetch from source `index` over `range`, through the back-fill
    /// driver, bounded by [`FETCH_TIMEOUT`]; its rows are absorbed with the
    /// chain they came under, and the chain is kept for retrieval. A source
    /// that panics counts as failed, so one bank cannot take the others down.
    async fn fetch(&self, index: usize, range: DateRange, today: NaiveDate) -> FetchOutcome {
        let source = &self.sources[index];
        let key = &self.keys[index];
        let started = Instant::now();
        let options = BackfillOptions {
            today: Some(today),
            ..BackfillOptions::default()
        };
        let fetched = tokio::time::timeout(
            FETCH_TIMEOUT,
            AssertUnwindSafe(source.fetch(range, options)).catch_unwind(),
        )
        .await;
        let outcome = match fetched {
            Ok(Ok(Ok(Fetched { rows, evidence }))) => {
                let received = rows.len();
                let added = self.write_state().absorb(index, rows, range, &evidence);
                self.keep_chain(index, &evidence).await;
                debug!(
                    source = %key,
                    from = %range.after,
                    to = %range.upto,
                    received,
                    added,
                    elapsed_ms = started.elapsed().as_millis(),
                    "reference source fetched",
                );
                FetchOutcome::Ok { added }
            }
            Ok(Ok(Err(e))) => {
                self.write_state().mark_failed(index);
                warn!(
                    source = %key,
                    from = %range.after,
                    to = %range.upto,
                    error = %e,
                    "reference source fetch failed; it yields no reference until a refresh succeeds",
                );
                FetchOutcome::Error
            }
            Ok(Err(_panic)) => {
                self.write_state().mark_failed(index);
                error!(
                    source = %key,
                    from = %range.after,
                    to = %range.upto,
                    "reference source fetch panicked; it yields no reference until a refresh succeeds",
                );
                FetchOutcome::Error
            }
            Err(_) => {
                self.write_state().mark_failed(index);
                warn!(
                    source = %key,
                    from = %range.after,
                    to = %range.upto,
                    timeout_secs = FETCH_TIMEOUT.as_secs(),
                    "reference source did not answer in time; it yields no reference until a refresh succeeds",
                );
                FetchOutcome::Timeout
            }
        };
        self.metrics
            .exchange_rate_reference_fetches_total
            .get_or_create(&SourceOutcomeLabel {
                source: key.clone(),
                outcome: outcome.label().to_string(),
            })
            .inc();
        outcome
    }

    /// Keep the chain source `index` presented, for retrieval by leaf hash.
    async fn keep_chain(&self, index: usize, observation: &SourceObservation) {
        if let Err(e) = self
            .chain_store
            .put(observation.leaf_sha256, observation.chain.clone())
            .await
        {
            warn!(
                source = %self.keys[index],
                leaf = %hex::encode(observation.leaf_sha256),
                error = %e,
                "could not keep the reference source's certificate chain",
            );
        }
    }

    fn update_gauges(&self, today: NaiveDate) {
        let state = self.read_state();
        for (i, key) in self.keys.iter().enumerate() {
            let label = SourceLabel {
                source: key.clone(),
            };
            self.metrics
                .exchange_rate_reference_cache_rows
                .get_or_create(&label)
                .set(i64::try_from(state.row_count(i)).unwrap_or(i64::MAX));
            let age = state
                .last_held(i)
                .map_or(-1, |newest| (today - newest).num_days());
            self.metrics
                .exchange_rate_reference_cache_age_days
                .get_or_create(&label)
                .set(age);
        }
    }

    fn snapshot(&self, day: NaiveDate) -> Arc<DaySnapshot> {
        if let Some(cached) = self.read_state().cached_snapshot(day) {
            return cached;
        }
        self.write_state().snapshot(day, self.policy.lookback_days)
    }

    fn skip(&self, reason: ReferenceSkip) -> ReferenceOutcome {
        self.metrics
            .exchange_rate_reference_skipped_total
            .get_or_create(&ReasonLabel {
                reason: reason.label().to_string(),
            })
            .inc();
        ReferenceOutcome::Skipped(reason)
    }

    /// Checks the rate the service quoted for `1 source = ? quote` at `at`
    /// against the reference routed through the day's rows (RFC-0018
    /// "Reference calculation"). Never fails: a reference that cannot be
    /// computed is a [`ReferenceSkip`].
    pub fn check(
        &self,
        source: Currency,
        quote: Currency,
        at: DateTime<Utc>,
        rate: &Rate,
    ) -> ReferenceOutcome {
        if !self.policy.enabled {
            return self.skip(ReferenceSkip::Disabled);
        }
        if source == quote {
            return self.skip(ReferenceSkip::SameCurrency);
        }
        let today = (self.clock)();
        let day = at.date_naive();
        let oldest_checked = today
            .checked_sub_days(Days::new(u64::from(self.policy.window_days)))
            .unwrap_or(today);
        if day < oldest_checked {
            return self.skip(ReferenceSkip::OutsideWindow);
        }

        let snapshot = self.snapshot(day);
        let graph = Graph::new(
            snapshot
                .rows
                .iter()
                .map(|(i, row)| (self.keys[*i].as_str(), row)),
        );
        let route = graph.shortest_route(
            CbrCurrency::Iso(source),
            CbrCurrency::Iso(quote),
            usize::try_from(self.policy.max_route_len).unwrap_or(usize::MAX),
        );
        let Some(route) = route else {
            // A bank that has not answered can only make a route exist if
            // one could run through it. Its rows are unknown, but every row a
            // source publishes touches its home currency, so the most it can
            // add is an edge from that currency to any other: if even those
            // edges leave the pair unreachable within the bound, the bank
            // would not have helped.
            let homes = |indices: Vec<usize>| -> Vec<CbrCurrency> {
                indices
                    .into_iter()
                    .map(|i| self.sources[i].info().home_currency)
                    .collect()
            };
            let (pending, unanswered) = {
                let state = self.read_state();
                (homes(state.pending()), homes(state.unanswered()))
            };
            let reachable_through = |banks: &[CbrCurrency]| {
                reachable_through_pending(
                    &snapshot,
                    banks,
                    CbrCurrency::Iso(source),
                    CbrCurrency::Iso(quote),
                    usize::try_from(self.policy.max_route_len).unwrap_or(usize::MAX),
                )
            };
            return self.skip(if reachable_through(&pending) {
                ReferenceSkip::Pending
            } else if reachable_through(&unanswered) {
                ReferenceSkip::Unavailable
            } else {
                ReferenceSkip::NoRoute
            });
        };

        let mut hops = Vec::with_capacity(route.len());
        let mut sources: Vec<ReferenceSource> = Vec::new();
        let mut age_days = 0u64;
        for hop in route.hops() {
            let Some(&index) = self.index.get(&hop.source) else {
                return self.skip(ReferenceSkip::Inconsistent);
            };
            // The chain comes from the snapshot the route was found in:
            // the one the hop's row was fetched under, never a later one.
            let Some(observation) = snapshot.evidence.get(&(index, hop.rate.date)) else {
                warn!(source = %hop.source, value_date = %hop.rate.date, "reference row held without its certificate chain");
                return self.skip(ReferenceSkip::Inconsistent);
            };
            let (Some(base), Some(quote_code)) = (hop.rate.base.iso(), hop.rate.quote.iso()) else {
                return self.skip(ReferenceSkip::NoRoute);
            };
            let entry = ReferenceSource {
                source_key: hop.source.clone(),
                observed_at_secs: observation.observed_at_secs(),
                leaf_sha256: observation.leaf_sha256,
                host: observation.host.clone(),
            };
            if !sources.contains(&entry) {
                sources.push(entry);
            }
            age_days = age_days.max(u64::try_from((day - hop.rate.date).num_days()).unwrap_or(0));
            hops.push(ReferenceRow {
                source_key: hop.source.clone(),
                base: base as u16,
                quote: quote_code as u16,
                value_date: hop.rate.date,
                rate: hop.rate.rate,
            });
        }

        let Some(reference) = route.cross_rate().filter(|r| !r.is_zero()) else {
            return self.skip(ReferenceSkip::NoRoute);
        };
        let service = service_rate(rate);
        // The one arithmetic the verifier reruns (`bdp_seal_codec::reference`).
        let Some(deviation_bps) = bdp_seal_codec::reference::deviation_bps(service, reference)
        else {
            return self.skip(ReferenceSkip::NoRoute);
        };
        let breach = deviation_bps > self.policy.max_deviation_bps;

        let pair = format!("{}/{}", source.as_str(), quote.as_str());
        self.metrics
            .exchange_rate_reference_deviation_bps
            .get_or_create(&PairRouteLabel {
                pair: pair.clone(),
                route_len: u32::try_from(route.len()).unwrap_or(u32::MAX),
            })
            .observe(f64::from(deviation_bps));
        if breach {
            self.metrics
                .exchange_rate_reference_breaches_total
                .get_or_create(&PairModeLabel {
                    pair: pair.clone(),
                    mode: self.policy.mode.as_str().to_string(),
                })
                .inc();
            warn!(
                pair,
                %day,
                service = %service,
                reference = %reference,
                deviation_bps,
                max_deviation_bps = self.policy.max_deviation_bps,
                mode = self.policy.mode.as_str(),
                route_len = route.len(),
                age_days,
                "quoted rate breaches the central-bank reference tolerance",
            );
        } else {
            debug!(pair, %day, deviation_bps, route_len = route.len(), age_days, "quoted rate checked against the reference");
        }

        ReferenceOutcome::Checked(ReferenceCheck {
            hops,
            sources,
            reference,
            deviation_bps,
            breach,
            age_days,
        })
    }
}

/// Whether `to` is within `max_len` hops of `from` over the snapshot's rows
/// plus, for every currency in `pending`, an edge from it to every other
/// currency: the most a source that has not answered could add, since all
/// of its rows touch its home currency.
fn reachable_through_pending(
    snapshot: &DaySnapshot,
    pending: &[CbrCurrency],
    from: CbrCurrency,
    to: CbrCurrency,
    max_len: usize,
) -> bool {
    if pending.is_empty() {
        return false;
    }
    let mut edges: HashMap<CbrCurrency, HashSet<CbrCurrency>> = HashMap::new();
    for (_, row) in &snapshot.rows {
        edges.entry(row.base).or_default().insert(row.quote);
        edges.entry(row.quote).or_default().insert(row.base);
    }
    let mut seen: HashSet<CbrCurrency> = HashSet::from([from]);
    let mut frontier = vec![from];
    for _ in 0..max_len {
        let mut next = Vec::new();
        for currency in frontier {
            // A pending home currency reaches everything, `to` included.
            if pending.contains(&currency) {
                return true;
            }
            let neighbours = edges
                .get(&currency)
                .into_iter()
                .flatten()
                .chain(pending.iter());
            for &neighbour in neighbours {
                if neighbour == to {
                    return true;
                }
                if seen.insert(neighbour) {
                    next.push(neighbour);
                }
            }
        }
        frontier = next;
    }
    false
}

/// The service's `(units, atto)` fixed point as a decimal.
fn service_rate(rate: &Rate) -> Decimal {
    Decimal::from(rate.units) + Decimal::from(rate.atto) / ATTO_SCALE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_constants_are_what_they_say() {
        assert_eq!(ATTO_SCALE, Decimal::from(1_000_000_000_000_000_000u64));
        let rate = Rate {
            quote: Currency::UsDollar,
            units: 1,
            atto: 100_000_000_000_000_000,
            quoted_at: Utc::now(),
        };
        assert_eq!(service_rate(&rate), Decimal::new(11, 1));
    }

    #[test]
    #[allow(clippy::panic)] // the panic is what poisons the lock
    fn a_poisoned_cache_lock_does_not_fail_every_later_check() {
        let rates = ReferenceRates::builder(&ReferenceConfig::default()).build();
        let poisoned = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let _guard = rates.state.write();
                    panic!("a panic while the cache is written");
                })
                .join()
        });
        assert!(poisoned.is_err());
        assert!(rates.state.is_poisoned());
        let rate = Rate {
            quote: Currency::UsDollar,
            units: 1,
            atto: 0,
            quoted_at: Utc::now(),
        };
        assert_eq!(
            rates.check(Currency::Euro, Currency::UsDollar, Utc::now(), &rate),
            ReferenceOutcome::Skipped(ReferenceSkip::NoRoute),
            "no source configured: the check answers instead of panicking"
        );
    }
}
