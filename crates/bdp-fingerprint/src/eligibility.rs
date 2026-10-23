//! Which records may be sent to the fingerprint service.
//!
//! This is not an optimisation. The service rejects a claim batch **whole** when
//! any record in it names an epoch outside the served window — expired
//! (`ClaimEpochExpired`) or future-dated (`ClaimEpochFuture`). One bad record
//! therefore costs the entire page its fingerprints, so ineligible records must be
//! filtered before the call rather than discovered from its failure.
//!
//! # Why an age test rather than epoch arithmetic
//!
//! The service scopes keys to settlement epochs and expires each epoch's bucket at
//! `epoch_end + W`. Deriving a record's epoch requires the deployment calendar (the
//! genesis instant and day length), which the service exposes through no read
//! surface — an independently configured copy of it would fail silently, keying
//! records to the wrong epoch and diverging every fingerprint without erroring.
//!
//! A wall-clock age test needs no such parameter, at the cost of being slightly
//! conservative. See [`MAX_SETTLEMENT_AGE_DAYS`].

use chrono::{DateTime, Duration, Utc};

/// The largest settlement age the service accepts under **every** epoch phase.
///
/// Expiry is per-epoch, not per-record: an epoch's bucket lives until
/// `epoch_end + W` (`W` = 21 days), inclusive. So a record's own maximum
/// claimable age depends on where in its epoch it settled — 27 days for one
/// settled on the epoch's first day, but only 21 for one settled on its last.
///
/// 21 is the floor of that range and therefore the only value that is safe
/// regardless of phase. **Raising it is a correctness bug, not a tuning
/// decision:** at 22, a record settled on an epoch's final day is already expired,
/// and sending it fails the whole page. Ages between 22 and 27 are accepted by the
/// service for some records, and declining to send them is the deliberate cost of
/// not needing the deployment calendar.
pub const MAX_SETTLEMENT_AGE_DAYS: i64 = 21;

/// Tolerance for a settlement instant dated slightly ahead of local time.
///
/// A settlement is fingerprinted after it settles, so a future date is either clock
/// skew (small — allow it) or wrong (reject it, before it fails the page).
pub const DEFAULT_FUTURE_SKEW_SECS: i64 = 300;

/// Why a record cannot be fingerprinted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ineligible {
    /// No settlement instant — a pending record has not settled, and the settlement
    /// date is what selects the epoch key. Never fingerprintable in this state; it
    /// becomes eligible once the provider posts it.
    NotSettled,
    /// Settled too long ago: the epoch key is destroyed and the bucket evicted.
    /// Permanent — no later sync can recover it.
    TooOld {
        /// Age of the settlement instant in whole days.
        age_days: i64,
    },
    /// Dated further ahead than [`DEFAULT_FUTURE_SKEW_SECS`] allows. Transient: the
    /// record becomes eligible once local time reaches it.
    FutureDated {
        /// How far ahead of `now` the settlement instant is, in seconds.
        ahead_secs: i64,
    },
}

impl Ineligible {
    /// Whether a later sync could find this record eligible.
    ///
    /// [`TooOld`](Self::TooOld) is terminal — the window only moves away from it.
    /// The other two resolve on their own, so they are not worth alerting on.
    pub fn is_transient(&self) -> bool {
        match self {
            Self::NotSettled | Self::FutureDated { .. } => true,
            Self::TooOld { .. } => false,
        }
    }

    /// A short stable label, for metric dimensions and log fields.
    pub fn label(&self) -> &'static str {
        match self {
            Self::NotSettled => "not_settled",
            Self::TooOld { .. } => "too_old",
            Self::FutureDated { .. } => "future_dated",
        }
    }
}

/// Bounds on what may be sent, resolved from configuration.
#[derive(Debug, Clone, Copy)]
pub struct Window {
    /// Maximum settlement age in days. See [`MAX_SETTLEMENT_AGE_DAYS`].
    pub max_age_days: i64,
    /// Permitted clock skew for a future-dated settlement, in seconds.
    pub future_skew_secs: i64,
}

impl Default for Window {
    fn default() -> Self {
        Self {
            max_age_days: MAX_SETTLEMENT_AGE_DAYS,
            future_skew_secs: DEFAULT_FUTURE_SKEW_SECS,
        }
    }
}

/// Decide whether one record may be sent, returning its settlement instant as Unix
/// seconds — the form the wire wants — when it may.
///
/// `now` is passed in rather than read here so the pipeline stage timestamps a whole
/// page against one instant, and so the boundaries are directly testable.
pub fn check(
    settlement: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    window: Window,
) -> Result<u64, Ineligible> {
    let Some(settlement) = settlement else {
        return Err(Ineligible::NotSettled);
    };

    let ahead_secs = (settlement - now).num_seconds();
    if ahead_secs > window.future_skew_secs {
        return Err(Ineligible::FutureDated { ahead_secs });
    }

    // Whole days, truncating toward zero — matching the service's day-granular
    // window. A record aged 21 days and 23 hours still counts as 21.
    let age_days = (now - settlement).num_days();
    if age_days > window.max_age_days {
        return Err(Ineligible::TooOld { age_days });
    }

    // Negative only inside the skew tolerance, where the service's own clock is
    // ahead of ours; the wire field is unsigned, so clamp rather than wrap.
    Ok(settlement.timestamp().max(0).unsigned_abs())
}

/// Whether a settlement instant is inside the window — [`check`] without the
/// converted value, for callers that only need the predicate.
pub fn is_eligible(settlement: Option<DateTime<Utc>>, now: DateTime<Utc>, window: Window) -> bool {
    check(settlement, now, window).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(secs, 0).expect("valid timestamp")
    }

    fn days(n: i64) -> Duration {
        Duration::days(n)
    }

    /// One settlement carries at most `MAX_SEALS` pool seals, and a sync
    /// that would need more fails (RFC-0015). The window is what keeps a
    /// sync inside that bound: it accepts settlements from just under 22
    /// days back to a few minutes ahead, and an interval that long touches
    /// at most five weekly pools however the weeks fall.
    #[test]
    fn one_sync_claims_in_no_more_weekly_pools_than_a_settlement_carries() {
        let now = at(1_800_000_000);
        let window = Window::default();
        let second = Duration::seconds(1);
        let oldest = now - days(MAX_SETTLEMENT_AGE_DAYS + 1) + second;
        let newest = now + Duration::seconds(DEFAULT_FUTURE_SKEW_SECS);
        assert!(is_eligible(Some(oldest), now, window));
        assert!(!is_eligible(Some(oldest - second), now, window));
        assert!(is_eligible(Some(newest), now, window));
        assert!(!is_eligible(Some(newest + second), now, window));

        // Pages are read at different moments, so allow the sync a day.
        let span = (newest + days(1) - oldest).num_seconds();
        let week = days(7).num_seconds();
        // An interval touches at most ceil(span / week) + 1 weeks.
        let pools = (span + week - 1) / week + 1;
        let max = i64::try_from(bdp_seal_codec::settlement::MAX_SEALS).expect("small");
        assert!(pools <= max, "{pools} weekly pools > MAX_SEALS {max}");
    }

    #[test]
    fn pending_records_are_not_settled() {
        let now = at(1_800_000_000);
        assert_eq!(
            check(None, now, Window::default()),
            Err(Ineligible::NotSettled)
        );
    }

    #[test]
    fn a_record_settled_now_is_eligible() {
        let now = at(1_800_000_000);
        assert_eq!(check(Some(now), now, Window::default()), Ok(1_800_000_000));
    }

    #[test]
    fn the_inclusive_age_boundary_is_twenty_one_days() {
        let now = at(1_800_000_000);
        let window = Window::default();

        // 21 days exactly: accepted under every epoch phase.
        assert!(check(Some(now - days(21)), now, window).is_ok());

        // A few hours past 21 days still truncates to 21 whole days.
        assert!(check(Some(now - days(21) - Duration::hours(23)), now, window).is_ok());

        // 22 days: the first age the service can refuse, for a record settled on
        // its epoch's last day. Refusing it here is what keeps the page alive.
        assert_eq!(
            check(Some(now - days(22)), now, window),
            Err(Ineligible::TooOld { age_days: 22 })
        );
    }

    #[test]
    fn an_ancient_record_is_permanently_ineligible() {
        let now = at(1_800_000_000);
        let err = check(Some(now - days(400)), now, Window::default())
            .expect_err("400 days is far outside the window");
        assert_eq!(err, Ineligible::TooOld { age_days: 400 });
        assert!(!err.is_transient(), "an expired epoch never comes back");
    }

    #[test]
    fn small_clock_skew_is_tolerated_but_real_future_dates_are_not() {
        let now = at(1_800_000_000);
        let window = Window::default();

        let skewed = now + Duration::seconds(DEFAULT_FUTURE_SKEW_SECS);
        assert!(
            check(Some(skewed), now, window).is_ok(),
            "skew within tolerance"
        );

        let ahead = now + Duration::seconds(DEFAULT_FUTURE_SKEW_SECS + 1);
        let err = check(Some(ahead), now, window).expect_err("beyond tolerance");
        assert_eq!(
            err,
            Ineligible::FutureDated {
                ahead_secs: DEFAULT_FUTURE_SKEW_SECS + 1
            }
        );
        assert!(err.is_transient(), "local time will reach it");
    }

    #[test]
    fn a_pre_epoch_settlement_clamps_instead_of_wrapping() {
        // Before 1970: nonsensical, but the wire field is unsigned and must not wrap.
        let now = at(-1_000);
        let settled = at(-2_000);
        assert_eq!(check(Some(settled), now, Window::default()), Ok(0));
    }

    #[test]
    fn a_tightened_window_is_honoured() {
        let now = at(1_800_000_000);
        let window = Window {
            max_age_days: 7,
            ..Window::default()
        };
        assert!(check(Some(now - days(7)), now, window).is_ok());
        assert_eq!(
            check(Some(now - days(8)), now, window),
            Err(Ineligible::TooOld { age_days: 8 })
        );
    }
}
