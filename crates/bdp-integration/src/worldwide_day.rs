//! The worldwide day (RFC-0019): the `YYYYMMDD` calendar date a sync
//! settles under, and the day arithmetic every party agrees on.
//!
//! A worldwide day `D` is the span during which the local calendar date `D`
//! exists somewhere on Earth: it begins at `D 00:00` in UTC+14 and ends at
//! `D 24:00` in UTC−12, so it spans `[(D−1) 10:00Z, (D+1) 12:00Z)`, about 50
//! hours, and consecutive days overlap. Local day `D` at a UTC offset `o`
//! (−12:00 ≤ `o` ≤ +14:00) is `[D 00:00 − o, (D+1) 00:00 − o)`. "Today" at an
//! instant is its calendar date at UTC+14.
//!
//! The submitter names the day of a sync (`ListTransactionsRequest.worldwide_day`);
//! the provider checks the request's window against it and signs it into the
//! settlement. Nothing here reads a clock.

use chrono::{DateTime, Datelike, Duration, NaiveDate, Utc};

/// The easternmost UTC offset, in hours: where a calendar date begins first.
pub const EARLIEST_OFFSET_HOURS: i64 = 14;

/// The westernmost UTC offset, in hours (negated): where a calendar date
/// ends last.
pub const LATEST_OFFSET_HOURS: i64 = 12;

/// The calendar date a `YYYYMMDD` day names, or `None` when it names none: a
/// four-digit year from 1970 on, and a month and a day of the month that
/// exist (leap years included).
pub fn date_of(day: u64) -> Option<NaiveDate> {
    let year = i32::try_from(day / 10_000).ok()?;
    if !(1970..=9999).contains(&year) {
        return None;
    }
    let month = u32::try_from((day / 100) % 100).ok()?;
    let dom = u32::try_from(day % 100).ok()?;
    NaiveDate::from_ymd_opt(year, month, dom)
}

/// The `YYYYMMDD` form of a calendar date.
pub fn day_of(date: NaiveDate) -> u64 {
    u64::try_from(date.year()).unwrap_or(0) * 10_000
        + u64::from(date.month()) * 100
        + u64::from(date.day())
}

/// "Today" at `instant`: its calendar date at UTC+14, the latest date any
/// time zone has reached.
pub fn today_at(instant: DateTime<Utc>) -> u64 {
    day_of((instant + Duration::hours(EARLIEST_OFFSET_HOURS)).date_naive())
}

/// The UTC span during which the local calendar date `day` exists somewhere
/// on Earth: `[(D−1) 10:00Z, (D+1) 12:00Z)`. `None` when `day` is not a date.
pub fn span(day: u64) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    let date = date_of(day)?;
    let start = date.pred_opt()?.and_hms_opt(10, 0, 0)?.and_utc();
    let end = date.succ_opt()?.and_hms_opt(12, 0, 0)?.and_utc();
    Some((start, end))
}

/// The instants at which local day `day` ends in some UTC offset between
/// −12:00 and +14:00: `(D+1) 00:00` at that offset, so the closed interval
/// `[D 10:00Z, (D+1) 12:00Z]`. `None` when `day` is not a date.
///
/// A sync's `end_timestamp` must lie in it (RFC-0019 B2): the window the
/// sync reads is local day `D` in the offset the submitter chose.
pub fn local_day_ends(day: u64) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    let next = date_of(day)?.succ_opt()?.and_hms_opt(0, 0, 0)?.and_utc();
    Some((
        next - Duration::hours(EARLIEST_OFFSET_HOURS),
        next + Duration::hours(LATEST_OFFSET_HOURS),
    ))
}

/// The day local day ends at `end` in UTC: the UTC calendar date of the
/// last second before `end`. For a window ending at `(D+1) 00:00Z` this is
/// `D`; a caller that syncs in UTC names it as the request's day.
pub fn utc_day_ending_at(end: DateTime<Utc>) -> u64 {
    day_of((end - Duration::seconds(1)).date_naive())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(rfc3339: &str) -> DateTime<Utc> {
        rfc3339.parse().expect("a valid instant")
    }

    #[test]
    fn a_worldwide_day_spans_from_utc_plus_14_to_utc_minus_12() {
        // 2026-09-10 exists somewhere on Earth from 2026-09-09 10:00Z (the
        // date opening in UTC+14) until 2026-09-11 12:00Z (it closing in
        // UTC−12): 50 hours.
        let (start, end) = span(20_260_910).expect("a date");
        assert_eq!(start, at("2026-09-09T10:00:00Z"));
        assert_eq!(end, at("2026-09-11T12:00:00Z"));
        assert_eq!((end - start).num_hours(), 50);
        // Consecutive days overlap by 26 hours.
        let (next_start, _) = span(20_260_911).expect("a date");
        assert!(next_start < end);
    }

    #[test]
    fn only_calendar_dates_are_days() {
        assert!(date_of(20_240_229).is_some(), "a leap day");
        for not_a_date in [
            20_331, // a genesis-relative index, not a date
            0,
            19_691_231,  // before 1970
            20_260_931,  // September has 30 days
            20_261_301,  // no thirteenth month
            20_260_900,  // no zeroth day
            20_250_229,  // 2025 is not a leap year
            202_609_100, // not a four-digit year
            u64::MAX,
        ] {
            assert!(date_of(not_a_date).is_none(), "{not_a_date}");
            assert!(span(not_a_date).is_none(), "{not_a_date}");
            assert!(local_day_ends(not_a_date).is_none(), "{not_a_date}");
        }
        assert_eq!(day_of(date_of(20_260_910).expect("a date")), 20_260_910);
    }

    #[test]
    fn local_day_d_ends_between_d_10z_and_the_next_day_12z() {
        let (first, last) = local_day_ends(20_260_910).expect("a date");
        // UTC+14 finishes the day first, UTC−12 last.
        assert_eq!(first, at("2026-09-10T10:00:00Z"));
        assert_eq!(last, at("2026-09-11T12:00:00Z"));
        // Midnight UTC is one of the offsets.
        let utc = at("2026-09-11T00:00:00Z");
        assert!(first <= utc && utc <= last);
    }

    #[test]
    fn today_is_the_date_at_utc_plus_14() {
        assert_eq!(today_at(at("2026-09-10T09:59:59Z")), 20_260_910);
        assert_eq!(today_at(at("2026-09-10T10:00:00Z")), 20_260_911);
        assert_eq!(today_at(at("2026-12-31T23:00:00Z")), 20_270_101);
    }

    /// The cross-repo day vector: the fingerprint service and L2 pin the same
    /// UTC+14 "today" of these instants, and L2 and the attester library the
    /// same non-dates.
    #[test]
    fn day_arithmetic_matches_the_shared_vector() {
        for (secs, day) in [
            (0, 19_700_101),
            (35_999, 19_700_101),
            (36_000, 19_700_102),
            (1_709_114_399, 20_240_228),
            (1_709_114_400, 20_240_229),
            (1_790_243_999, 20_260_924),
            (1_790_244_000, 20_260_925),
            (1_798_711_199, 20_261_231),
            (1_798_711_200, 20_270_101),
        ] {
            let instant = DateTime::from_timestamp(secs, 0).expect("an instant");
            assert_eq!(today_at(instant), day, "{secs}");
        }
        for not_a_date in [
            0,
            19_691_231,
            20_230_229,
            21_000_229,
            20_240_230,
            20_260_000,
            20_261_301,
            20_260_100,
            20_260_431,
            20_260_931,
            100_000_101,
        ] {
            assert!(date_of(not_a_date).is_none(), "{not_a_date}");
        }
    }
}
