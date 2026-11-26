//! The resident rows: one table per source keyed by value date, each day
//! held with the certificate chain of the fetch that delivered it, and the
//! per-day snapshots the day graphs are built from.
//!
//! Everything here is synchronous and lives behind one `RwLock` in
//! [`crate::ReferenceRates`]; fetching happens outside the lock and only the
//! absorption of a fetch's rows, eviction and snapshot building happen under
//! it.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use chrono::{Days, NaiveDate};
use pso_cbr_providers::core::{carry_forward, DateRange, Rate};

use crate::source::SourceObservation;

/// One value date of one source: its rows and the chain they came under.
#[derive(Debug)]
struct Held {
    rows: Vec<Rate>,
    evidence: Arc<SourceObservation>,
}

/// What is held for one source.
#[derive(Debug, Default)]
struct SourceState {
    /// Rows as published, by value date. A day, once held, is never
    /// replaced: first value wins, and so does the chain it came under.
    rows: BTreeMap<NaiveDate, Held>,
    /// Whether any fetch from this source has succeeded. Until one has, the
    /// source yields no reference (`unavailable`) rather than an absent one.
    fetched: bool,
    /// Whether a fetch from this source has failed. A source that neither
    /// succeeded nor failed yet is pending: its first answer is still due.
    failed: bool,
}

/// One day's rows across sources, after carry-forward: the input of that
/// day's graph. Rows are tagged with the index of the source in the
/// cache's source list.
#[derive(Debug)]
pub(crate) struct DaySnapshot {
    pub(crate) rows: Vec<(usize, Rate)>,
    /// The chain each `(source index, value date)` in `rows` was fetched
    /// under, so a route and its certificates come from one read.
    pub(crate) evidence: HashMap<(usize, NaiveDate), Arc<SourceObservation>>,
}

/// The tables and snapshots of every source.
#[derive(Debug)]
pub(crate) struct CacheState {
    sources: Vec<SourceState>,
    snapshots: BTreeMap<NaiveDate, Arc<DaySnapshot>>,
}

impl CacheState {
    /// Empty tables for `sources` sources.
    pub(crate) fn new(sources: usize) -> Self {
        Self {
            sources: (0..sources).map(|_| SourceState::default()).collect(),
            snapshots: BTreeMap::new(),
        }
    }

    /// Absorbs the rows of a successful fetch from source `index` over
    /// `range`: every row of a value date not yet held is kept (days already
    /// held are left as they were), rows dated outside `range` are dropped
    /// (a future row would never be evicted), rows in a currency without a
    /// current ISO code are dropped (the wire cannot name them), and the
    /// source is marked fetched. Any
    /// addition invalidates the cached snapshots — before the rows change,
    /// so a panic part-way leaves no snapshot built from rows that are no
    /// longer what is held. Returns how many rows were added.
    pub(crate) fn absorb(
        &mut self,
        index: usize,
        rows: Vec<Rate>,
        range: DateRange,
        evidence: &Arc<SourceObservation>,
    ) -> usize {
        let state = &self.sources[index];
        let mut by_day: BTreeMap<NaiveDate, Vec<Rate>> = BTreeMap::new();
        for row in rows {
            if !(range.after..=range.upto).contains(&row.date) {
                continue;
            }
            if !(row.base.is_current() && row.quote.is_current()) {
                continue;
            }
            if state.rows.contains_key(&row.date) {
                continue;
            }
            by_day.entry(row.date).or_default().push(row);
        }
        if !by_day.is_empty() {
            self.snapshots.clear();
        }
        let state = &mut self.sources[index];
        state.fetched = true;
        let mut added = 0;
        for (day, day_rows) in by_day {
            added += day_rows.len();
            state.rows.insert(
                day,
                Held {
                    rows: day_rows,
                    evidence: Arc::clone(evidence),
                },
            );
        }
        added
    }

    /// Drops every row dated before `cutoff`, and the snapshots of every day
    /// that could have carried one of them (`lookback` days past the
    /// cutoff). Returns how many rows went.
    pub(crate) fn evict_before(&mut self, cutoff: NaiveDate, lookback: u32) -> usize {
        // Snapshots first, for the reason `absorb` gives.
        let horizon = cutoff
            .checked_add_days(Days::new(u64::from(lookback)))
            .unwrap_or(cutoff);
        self.snapshots = self.snapshots.split_off(&horizon);
        let mut removed = 0;
        for state in &mut self.sources {
            let kept = state.rows.split_off(&cutoff);
            removed += state
                .rows
                .values()
                .map(|held| held.rows.len())
                .sum::<usize>();
            state.rows = kept;
        }
        removed
    }

    /// Whether source `index` has ever answered a fetch.
    pub(crate) fn fetched(&self, index: usize) -> bool {
        self.sources[index].fetched
    }

    /// Record that a fetch from source `index` failed.
    pub(crate) fn mark_failed(&mut self, index: usize) {
        self.sources[index].failed = true;
    }

    /// The sources that have not answered a fetch yet, by index.
    pub(crate) fn unanswered(&self) -> Vec<usize> {
        (0..self.sources.len())
            .filter(|&i| !self.sources[i].fetched)
            .collect()
    }

    /// The sources whose first fetch has neither succeeded nor failed yet.
    pub(crate) fn pending(&self) -> Vec<usize> {
        (0..self.sources.len())
            .filter(|&i| !self.sources[i].fetched && !self.sources[i].failed)
            .collect()
    }

    /// The newest value date held for source `index`.
    pub(crate) fn last_held(&self, index: usize) -> Option<NaiveDate> {
        self.sources[index].rows.keys().next_back().copied()
    }

    /// Rows held for source `index`.
    pub(crate) fn row_count(&self, index: usize) -> usize {
        self.sources[index]
            .rows
            .values()
            .map(|held| held.rows.len())
            .sum()
    }

    /// The cached snapshot of `day`, if built since the last change.
    pub(crate) fn cached_snapshot(&self, day: NaiveDate) -> Option<Arc<DaySnapshot>> {
        self.snapshots.get(&day).cloned()
    }

    /// The snapshot of `day`: for every fetched source, the day's own rows
    /// when there are any, otherwise the latest earlier ones within
    /// `lookback` days (`pso_cbr_core::carry_forward::snapshot`). Built once
    /// and cached until rows change.
    pub(crate) fn snapshot(&mut self, day: NaiveDate, lookback: u32) -> Arc<DaySnapshot> {
        if let Some(cached) = self.snapshots.get(&day) {
            return Arc::clone(cached);
        }
        let cutoff = day
            .checked_sub_days(Days::new(u64::from(lookback)))
            .unwrap_or(day);
        let mut rows = Vec::new();
        let mut evidence = HashMap::new();
        for (index, state) in self.sources.iter().enumerate() {
            if !state.fetched {
                continue;
            }
            let candidates: Vec<Rate> = state
                .rows
                .range(cutoff..=day)
                .flat_map(|(_, held)| held.rows.iter().cloned())
                .collect();
            for rate in carry_forward::snapshot(&candidates, day, lookback) {
                if let Some(held) = state.rows.get(&rate.date) {
                    evidence
                        .entry((index, rate.date))
                        .or_insert_with(|| Arc::clone(&held.evidence));
                }
                rows.push((index, rate));
            }
        }
        let snapshot = Arc::new(DaySnapshot { rows, evidence });
        self.snapshots.insert(day, Arc::clone(&snapshot));
        snapshot
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pso_cbr_providers::core::Currency;
    use rust_decimal::Decimal;

    fn d(s: &str) -> NaiveDate {
        NaiveDate::parse_from_str(s, "%Y-%m-%d").expect("date")
    }

    fn row(date: &str, quote: Currency, rate: i64) -> Rate {
        Rate::new(d(date), Currency::EUR, quote, Decimal::from(rate))
    }

    fn everything() -> DateRange {
        DateRange {
            after: d("2026-01-01"),
            upto: d("2026-12-31"),
        }
    }

    fn chain(leaf: u8) -> Arc<SourceObservation> {
        Arc::new(SourceObservation {
            host: "bank.example".into(),
            observed_at: std::time::UNIX_EPOCH,
            chain: vec![vec![leaf]],
            leaf_sha256: [leaf; 32],
        })
    }

    #[test]
    fn first_value_wins_and_unnamed_currencies_are_dropped() {
        let mut cache = CacheState::new(1);
        assert!(!cache.fetched(0));
        let added = cache.absorb(
            0,
            vec![
                row("2026-09-18", Currency::USD, 1),
                row("2026-09-18", Currency::new("XYZ").expect("code"), 1),
            ],
            everything(),
            &chain(0xa0),
        );
        assert_eq!(added, 1, "the withdrawn code has no wire name");
        assert!(cache.fetched(0));
        let added = cache.absorb(
            0,
            vec![
                row("2026-09-18", Currency::USD, 2),
                row("2026-09-21", Currency::USD, 3),
            ],
            everything(),
            &chain(0xa0),
        );
        assert_eq!(added, 1, "the held day is not replaced");
        assert_eq!(cache.row_count(0), 2);
        assert_eq!(cache.last_held(0), Some(d("2026-09-21")));
        let snapshot = cache.snapshot(d("2026-09-18"), 10);
        assert_eq!(snapshot.rows[0].1.rate, Decimal::from(1));
    }

    #[test]
    fn rows_outside_the_fetched_range_are_dropped() {
        let mut cache = CacheState::new(1);
        let added = cache.absorb(
            0,
            vec![
                row("2026-09-17", Currency::USD, 1),
                row("2026-09-18", Currency::USD, 1),
                row("2026-09-21", Currency::USD, 1),
                row("2026-09-22", Currency::USD, 1),
                row("2030-01-01", Currency::USD, 1),
            ],
            DateRange {
                after: d("2026-09-18"),
                upto: d("2026-09-21"),
            },
            &chain(0xa0),
        );
        assert_eq!(added, 2, "only the ends of the range, inclusive");
        assert_eq!(cache.last_held(0), Some(d("2026-09-21")));
    }

    #[test]
    fn snapshots_carry_forward_are_cached_and_invalidated_by_new_rows() {
        let mut cache = CacheState::new(2);
        cache.absorb(
            0,
            vec![row("2026-09-18", Currency::USD, 1)],
            everything(),
            &chain(0xa0),
        );
        let monday = cache.snapshot(d("2026-09-21"), 10);
        assert_eq!(
            monday.rows.len(),
            1,
            "the unfetched source contributes nothing"
        );
        assert_eq!(
            monday.rows[0].1.date,
            d("2026-09-18"),
            "Friday's row serves Monday"
        );
        assert!(Arc::ptr_eq(&monday, &cache.snapshot(d("2026-09-21"), 10)));
        assert!(cache.cached_snapshot(d("2026-09-21")).is_some());

        cache.absorb(
            1,
            vec![row("2026-09-21", Currency::JPY, 160)],
            everything(),
            &chain(0xa1),
        );
        assert!(
            cache.cached_snapshot(d("2026-09-21")).is_none(),
            "rebuilt on new rows"
        );
        let rebuilt = cache.snapshot(d("2026-09-21"), 10);
        assert_eq!(rebuilt.rows.len(), 2);
        assert!(
            cache.snapshot(d("2026-09-01"), 10).rows.is_empty(),
            "beyond the lookback"
        );
        assert!(cache.unanswered().is_empty());
    }

    #[test]
    fn eviction_drops_old_rows_and_the_snapshots_that_could_use_them() {
        let mut cache = CacheState::new(1);
        cache.absorb(
            0,
            vec![
                row("2026-07-01", Currency::USD, 1),
                row("2026-08-01", Currency::USD, 1),
                row("2026-09-01", Currency::USD, 1),
            ],
            everything(),
            &chain(0xa0),
        );
        cache.snapshot(d("2026-08-02"), 10);
        cache.snapshot(d("2026-08-20"), 10);
        let removed = cache.evict_before(d("2026-08-01"), 10);
        assert_eq!(removed, 1);
        assert_eq!(cache.row_count(0), 2);
        assert!(
            cache.cached_snapshot(d("2026-08-02")).is_none(),
            "within lookback of the cutoff"
        );
        assert!(
            cache.cached_snapshot(d("2026-08-20")).is_some(),
            "untouched by the eviction"
        );
    }
}
