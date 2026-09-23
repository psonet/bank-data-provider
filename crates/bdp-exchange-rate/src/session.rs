//! Per-sync state a rate source may use: a cache of rates by validity
//! window, and a tally of what the lookups cost.
//!
//! The pipeline stage creates one [`RateSession`] when a sync starts and hands
//! it to every `rates` call of that sync, so the stage — not the source —
//! decides how long a cached rate lives: exactly as long as the sync whose
//! records it was obtained for. A source is free to ignore it; the gRPC source
//! answers from it before it asks the service, and records into it what it
//! did, which the stage turns into metrics once per page.
//!
//! # Why a window, not an instant
//!
//! A service quotes at some granularity: the `time_window` on every answer is
//! the span of observations the rate was aggregated over, and its start is the
//! instant the rate stands for. Two records booked within one window get the
//! same answer from the service — the contract promises a historical instant
//! answers identically, and the window is how the service says which instants
//! are one — so the second need not be asked. What the cache reuses is exactly
//! what the service would have returned: the same rate, quoted at the same
//! window start.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, Utc};

use bdp_integration::types::Currency;

use crate::rate::Rate;

/// A rate together with the span of instants it answers for.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CachedRate {
    /// The window's start: the rate's `quoted_at`.
    start: DateTime<Utc>,
    /// The window's end, exclusive. `None` when the service gave no end, in
    /// which case the rate answers for its start instant alone.
    end: Option<DateTime<Utc>>,
    rate: Rate,
}

impl CachedRate {
    fn covers(&self, at: DateTime<Utc>) -> bool {
        match self.end {
            Some(end) => self.start <= at && at < end,
            None => self.start == at,
        }
    }
}

/// One call a source made on behalf of a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallRecord {
    /// `ok`, or the failure's label ([`crate::ExchangeRateError::label`]).
    pub outcome: &'static str,
    /// How long the call took.
    pub duration: Duration,
    /// How many queries the call carried, for a batch call; `None` for a
    /// single lookup.
    pub batch_size: Option<usize>,
}

/// What a session's lookups cost since the tally was last taken.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tally {
    /// Every call made, in completion order.
    pub calls: Vec<CallRecord>,
    /// Queries answered from the cache without a call.
    pub cache_hits: u64,
    /// Batch items whose status the client did not know.
    pub unknown_statuses: u64,
}

/// The cache and tally of one sync session. See the module docs.
#[derive(Debug, Default)]
pub struct RateSession {
    cache: Mutex<HashMap<(Currency, Currency), Vec<CachedRate>>>,
    tally: Mutex<Tally>,
}

impl RateSession {
    /// An empty session.
    pub fn new() -> Self {
        Self::default()
    }

    /// The cached rate `1 source = ? quote` whose window covers `at`, if one
    /// was remembered. A hit is counted in the tally.
    pub fn cached(&self, source: Currency, quote: Currency, at: DateTime<Utc>) -> Option<Rate> {
        let cache = self.cache.lock().expect("rate cache lock poisoned");
        let hit = cache
            .get(&(source, quote))
            .and_then(|rates| rates.iter().find(|cached| cached.covers(at)))
            .map(|cached| cached.rate.clone());
        drop(cache);
        if hit.is_some() {
            self.tally
                .lock()
                .expect("rate tally lock poisoned")
                .cache_hits += 1;
        }
        hit
    }

    /// Remember `rate` as the answer for `source → quote` over the window from
    /// the rate's `quoted_at` up to `valid_until` (exclusive), or for the
    /// `quoted_at` instant alone when there is no end.
    pub fn remember(
        &self,
        source: Currency,
        quote: Currency,
        valid_until: Option<DateTime<Utc>>,
        rate: &Rate,
    ) {
        // An end that does not follow the start would cover nothing; keep
        // the instant rather than an empty window.
        let end = valid_until.filter(|end| *end > rate.quoted_at);
        let entry = CachedRate {
            start: rate.quoted_at,
            end,
            rate: rate.clone(),
        };
        let mut cache = self.cache.lock().expect("rate cache lock poisoned");
        let rates = cache.entry((source, quote)).or_default();
        if !rates.contains(&entry) {
            rates.push(entry);
        }
    }

    /// Record one call made for this session.
    pub fn record_call(
        &self,
        outcome: &'static str,
        duration: Duration,
        batch_size: Option<usize>,
    ) {
        self.tally
            .lock()
            .expect("rate tally lock poisoned")
            .calls
            .push(CallRecord {
                outcome,
                duration,
                batch_size,
            });
    }

    /// Record a batch item whose status the client did not know.
    pub fn record_unknown_status(&self) {
        self.tally
            .lock()
            .expect("rate tally lock poisoned")
            .unknown_statuses += 1;
    }

    /// Take everything recorded since the last take, leaving the tally
    /// empty. The cache is untouched.
    pub fn take_tally(&self) -> Tally {
        std::mem::take(&mut *self.tally.lock().expect("rate tally lock poisoned"))
    }

    /// How many rates the session holds.
    pub fn cached_rates(&self) -> usize {
        self.cache
            .lock()
            .expect("rate cache lock poisoned")
            .values()
            .map(Vec::len)
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(secs, 0).expect("valid")
    }

    fn rate(quoted_at: DateTime<Utc>) -> Rate {
        Rate {
            quote: Currency::UsDollar,
            units: 1,
            atto: 100_000_000_000_000_000,
            quoted_at,
        }
    }

    #[test]
    fn a_window_answers_for_every_instant_in_it_and_no_other() {
        let session = RateSession::new();
        session.remember(
            Currency::Euro,
            Currency::UsDollar,
            Some(at(200)),
            &rate(at(100)),
        );
        assert!(session
            .cached(Currency::Euro, Currency::UsDollar, at(100))
            .is_some());
        assert!(session
            .cached(Currency::Euro, Currency::UsDollar, at(199))
            .is_some());
        assert!(session
            .cached(Currency::Euro, Currency::UsDollar, at(200))
            .is_none());
        assert!(session
            .cached(Currency::Euro, Currency::UsDollar, at(99))
            .is_none());
        assert_eq!(session.take_tally().cache_hits, 2);
    }

    #[test]
    fn a_hit_is_quoted_at_the_windows_start() {
        let session = RateSession::new();
        session.remember(
            Currency::Euro,
            Currency::UsDollar,
            Some(at(200)),
            &rate(at(100)),
        );
        let hit = session
            .cached(Currency::Euro, Currency::UsDollar, at(150))
            .expect("covered");
        assert_eq!(hit.quoted_at, at(100));
    }

    #[test]
    fn without_an_end_the_rate_answers_for_its_instant_alone() {
        let session = RateSession::new();
        session.remember(Currency::Euro, Currency::UsDollar, None, &rate(at(100)));
        assert!(session
            .cached(Currency::Euro, Currency::UsDollar, at(100))
            .is_some());
        assert!(session
            .cached(Currency::Euro, Currency::UsDollar, at(101))
            .is_none());
        // An end before the start is no window either.
        session.remember(
            Currency::Euro,
            Currency::UsDollar,
            Some(at(50)),
            &rate(at(300)),
        );
        assert!(session
            .cached(Currency::Euro, Currency::UsDollar, at(301))
            .is_none());
    }

    #[test]
    fn the_pair_is_part_of_the_key() {
        let session = RateSession::new();
        session.remember(
            Currency::Euro,
            Currency::UsDollar,
            Some(at(200)),
            &rate(at(100)),
        );
        assert!(session
            .cached(Currency::PoundSterling, Currency::UsDollar, at(150))
            .is_none());
        assert!(session
            .cached(Currency::Euro, Currency::PoundSterling, at(150))
            .is_none());
        assert_eq!(session.cached_rates(), 1);
    }

    #[test]
    fn the_tally_is_drained_when_taken_and_the_cache_is_not() {
        let session = RateSession::new();
        session.remember(
            Currency::Euro,
            Currency::UsDollar,
            Some(at(200)),
            &rate(at(100)),
        );
        session.record_call("ok", Duration::from_millis(3), Some(2));
        session.record_unknown_status();
        let tally = session.take_tally();
        assert_eq!(tally.calls.len(), 1);
        assert_eq!(tally.calls[0].batch_size, Some(2));
        assert_eq!(tally.unknown_statuses, 1);
        assert_eq!(session.take_tally(), Tally::default());
        assert_eq!(session.cached_rates(), 1);
    }
}
