//! Which records may be fingerprinted.
//!
//! Two rules, and neither reads a clock:
//!
//! - **A record must have settled.** The settlement instant selects the key
//!   epoch, so a record without one has nothing to be fingerprinted under.
//! - **Nothing settled after the request's end is claimed** (RFC-0019 B4). A
//!   sync settles under the day its request names, and its window ends at
//!   `end_timestamp`; a record that settled later belongs to a later day's
//!   sync, and the adapter keeps it for that sync. Transient.
//!
//! # No age filter
//!
//! How old a record may be is the service's rule, applied per key epoch by
//! its consensus clock: a request for an epoch past its retention comes back
//! refused (`EPOCH_REFUSAL_EXPIRED`), and so does one for an epoch the
//! service does not serve yet (`EPOCH_REFUSAL_AHEAD`), while the page's other
//! epochs are claimed. The second is never this rule's
//! [`Ineligible::FutureDated`]: it says the service's time lags, and the
//! pipeline stage fails the sync on it for a retry. The enclave derives a
//! record's epoch from the deployment's calendar, but which epochs are
//! served is a question of the service's own applied time, which no
//! wall-clock filter here could answer without disagreeing with it at the
//! edges and under any clock skew.

use chrono::{DateTime, Utc};

/// Why a record cannot be fingerprinted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ineligible {
    /// No settlement instant — a pending record has not settled, and the settlement
    /// date is what selects the epoch key. Never fingerprintable in this state; it
    /// becomes eligible once the provider posts it.
    NotSettled,
    /// Settled after the request's `end_timestamp`: the record belongs to a later
    /// day's sync (RFC-0019 B4). Transient: the sync whose window covers it claims
    /// it.
    FutureDated {
        /// How far after `end_timestamp` the settlement instant is, in seconds.
        after_end_secs: i64,
    },
}

impl Ineligible {
    /// Whether a later sync could find this record eligible. Both reasons
    /// resolve on their own, so neither is worth alerting on.
    pub fn is_transient(&self) -> bool {
        match self {
            Self::NotSettled | Self::FutureDated { .. } => true,
        }
    }

    /// A short stable label, for metric dimensions and log fields.
    pub fn label(&self) -> &'static str {
        match self {
            Self::NotSettled => "not_settled",
            Self::FutureDated { .. } => "future_dated",
        }
    }
}

/// Decide whether one record may be fingerprinted, returning its settlement
/// instant as Unix seconds — the form the preimage wants — when it may.
///
/// `end_timestamp` is the request's: the end of the local day the sync settles
/// under. A record settled exactly at it is inside the window.
pub fn check(
    settlement: Option<DateTime<Utc>>,
    end_timestamp: DateTime<Utc>,
) -> Result<u64, Ineligible> {
    let Some(settlement) = settlement else {
        return Err(Ineligible::NotSettled);
    };

    let after_end_secs = (settlement - end_timestamp).num_seconds();
    if settlement > end_timestamp {
        return Err(Ineligible::FutureDated { after_end_secs });
    }

    // A pre-1970 instant is nonsensical, but the preimage field is unsigned,
    // so clamp rather than wrap.
    Ok(settlement.timestamp().max(0).unsigned_abs())
}

/// Whether a settlement instant may be fingerprinted — [`check`] without the converted
/// value, for callers that only need the predicate.
pub fn is_eligible(settlement: Option<DateTime<Utc>>, end_timestamp: DateTime<Utc>) -> bool {
    check(settlement, end_timestamp).is_ok()
}

#[cfg(test)]
mod tests {
    use chrono::Duration;

    use super::*;

    fn at(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(secs, 0).expect("valid timestamp")
    }

    #[test]
    fn pending_records_are_not_settled() {
        let end = at(1_800_000_000);
        assert_eq!(check(None, end), Err(Ineligible::NotSettled));
    }

    #[test]
    fn a_record_settled_at_the_end_is_inside_the_window() {
        let end = at(1_800_000_000);
        assert_eq!(check(Some(end), end), Ok(1_800_000_000));
    }

    #[test]
    fn a_record_settled_after_the_end_waits_for_a_later_sync() {
        let end = at(1_800_000_000);
        let err = check(Some(end + Duration::seconds(1)), end).expect_err("after the end");
        assert_eq!(err, Ineligible::FutureDated { after_end_secs: 1 });
        assert!(err.is_transient(), "the next day's sync claims it");
    }

    #[test]
    fn age_is_the_services_rule_not_this_one() {
        // A year old: the service refuses its epoch if that is past
        // retention; this side asks.
        let end = at(1_800_000_000);
        assert!(is_eligible(Some(end - Duration::days(365)), end));
    }

    #[test]
    fn a_pre_epoch_settlement_clamps_instead_of_wrapping() {
        assert_eq!(check(Some(at(-2_000)), at(-1_000)), Ok(0));
    }
}
