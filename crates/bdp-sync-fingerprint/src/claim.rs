//! Which records may be claimed, and why one could not be.
//!
//! Every reason a record reaches a consumer without a fingerprint is decided
//! here, and named by one enum. That matters beyond tidiness: the same value
//! labels the stage's metrics *and* travels on the wire, so an operator's
//! dashboards and a consumer's report can never disagree about why a record was
//! left out — and a rule added here appears in both without being wired twice.
//!
//! The checks fall into two groups, and the split is not arbitrary:
//!
//!   - **Before the call** — the record is not something to claim
//!     ([`NotConsumption`](NotFingerprinted::NotConsumption),
//!     [`Cancelled`](NotFingerprinted::Cancelled),
//!     [`ZeroAmount`](NotFingerprinted::ZeroAmount),
//!     [`NotSettleable`](NotFingerprinted::NotSettleable)), it is not this
//!     sync's to claim (not settled, or settled after the request's end), or
//!     no party can fingerprint it consistently (the currency and
//!     bank-identifier checks).
//!   - **After the call** — the network answered, and its answer was not a
//!     claim for this batch: another party holds the record, or the service
//!     refused the record's key epoch as past its retention (RFC-0019),
//!     which it does per epoch while claiming the rest of the page. A
//!     refusal of an epoch *ahead* of the service's is not a reason a record
//!     goes unclaimed: it fails the request ([`fails_the_request`]).
//!
//! A record filtered before the call is one no party should claim, so filtering
//! it is not a loss: it leaves the record free of a claim that would never
//! settle, rather than winning it and stranding it.

use chrono::{DateTime, Utc};

use bdp_fingerprint::eligibility::Ineligible;
use bdp_fingerprint::{ClaimRefusal, DedupVerdict, FingerprintRequestItem, Unsendable};
use bdp_integration::transaction::{Transaction, TransactionStatus};
use bdp_integration::types::Money;
use bdp_sync_exchange_rate::{NotConverted, Settlement};

/// Why a record carries no fingerprint.
///
/// Every variant is **permanent for this delivery**: a transient failure of the
/// fingerprint service never produces one of these, because it fails the whole
/// request instead (see the crate docs). So a consumer can act on any of these
/// immediately — skip the record, report it, move its cursor on — without
/// wondering whether waiting would have helped.
///
/// [`NotSettled`](Self::NotSettled) and [`FutureDated`](Self::FutureDated) are
/// the two that resolve on their own, and they do so through a *later* delivery
/// of the same record, not through a retry of this one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotFingerprinted {
    /// The change carries no record — a removal names only an id.
    NoRecord,
    /// Not a consumption record. Which records belong in a claim batch is
    /// itself how the settled design expresses spending classification, so
    /// this is batch scoping rather than an inability to fingerprint.
    NotConsumption,
    /// The record was cancelled, so it is not consumption that will ever
    /// settle. Claiming it would win a record nobody can settle, including us.
    Cancelled,
    /// The record's amount is zero, so there is nothing to settle. Amounts are
    /// unsigned on this wire, which is why zero is the whole of the check.
    ZeroAmount,
    /// The record has not settled: it carries no settlement date, which is what
    /// selects the epoch key, or it has not posted yet — a record that has not
    /// posted is not settled even where its provider already stamps a date on
    /// it. Resolves once the provider posts the record.
    NotSettled,
    /// Settled after the request's `end_timestamp` (RFC-0019 B4). Resolves
    /// through a later day's sync, which the adapter keeps the record for.
    /// Decided before the call only: a record the service refuses as in an
    /// epoch ahead of its own fails the request instead
    /// ([`fails_the_request`]).
    FutureDated,
    /// The service refused the record's key epoch as past its retention
    /// (`EPOCH_REFUSAL_EXPIRED`). The epoch key is destroyed, so this
    /// record's fingerprint is not computable by anyone, ever — no later
    /// delivery recovers it.
    SettledTooLongAgo,
    /// The currency is not one the deduplication network knows, so no party
    /// can fingerprint the record consistently.
    UnsupportedCurrency,
    /// The bank identifier is not one the canonical preimage can hold — no
    /// `scheme:value` form, or an empty scheme or value — so the record has
    /// no fingerprint any party would agree on.
    UnsupportedBankIdentifier,
    /// The request named a settlement currency and the record has no
    /// amount in it (RFC-0017): no rate for its pair or instant, a rate
    /// service that failed permanently, an amount that overflows, or — in
    /// `refuse` mode — a rate the reference check refused or could not
    /// judge (RFC-0018). A record belongs in a settlement batch only when
    /// it can be settled, so it is not claimed; the settlement skip reason
    /// beside it says why it has no amount. A request naming no settlement
    /// currency never produces this.
    NotSettleable,
    /// Another party claimed this record first. It belongs to that party's
    /// batch, not this one.
    ClaimedElsewhere,
    /// The fingerprint service failed in a way retrying cannot fix — a
    /// malformed or incomplete response, or a verdict this build cannot read.
    /// A *retryable* failure never reaches here: it fails the request.
    ServiceError,
}

impl NotFingerprinted {
    /// A short stable label, for metric dimensions and log fields.
    ///
    /// These are the dimension values operators chart, so they are part of the
    /// component's observable surface: rename one and someone's dashboard goes
    /// blank.
    pub fn label(self) -> &'static str {
        match self {
            Self::NoRecord => "no_record",
            Self::NotConsumption => "not_consumption",
            Self::Cancelled => "cancelled",
            Self::ZeroAmount => "zero_amount",
            Self::NotSettled => "not_settled",
            Self::FutureDated => "future_dated",
            Self::SettledTooLongAgo => "too_old",
            Self::UnsupportedCurrency => "unsupported_currency",
            Self::UnsupportedBankIdentifier => "unsupported_bank_identifier",
            Self::NotSettleable => "not_settleable",
            Self::ClaimedElsewhere => "duplicate",
            Self::ServiceError => "service_error",
        }
    }

    /// Whether a later delivery of the same record could carry a fingerprint.
    ///
    /// Not on the wire: a consumer that acts on it would be guessing at how
    /// this provider schedules its syncs. It exists so an operator can tell a
    /// coverage gap that will close from one that will not.
    pub fn resolves_itself(self) -> bool {
        matches!(self, Self::NotSettled | Self::FutureDated)
    }

    /// Why a verdict denies this batch the record, or `None` when the verdict
    /// *is* a claim.
    fn from_verdict(verdict: DedupVerdict) -> Option<Self> {
        match verdict {
            claimed if claimed.is_claimed() => None,
            DedupVerdict::Duplicate => Some(Self::ClaimedElsewhere),
            // The service's per-epoch rule, by its consensus clock (RFC-0019).
            DedupVerdict::Refused(ClaimRefusal::EpochExpired) => Some(Self::SettledTooLongAgo),
            // `NotRun`, a refusal or a verdict this build does not know — or
            // an epoch ahead, which the stage fails the request on before it
            // reads any record's outcome (`fails_the_request`). The service gave
            // no usable answer, which is not the same as another party holding
            // the record — reporting it as though it were would tell a consumer
            // something about other participants that never happened.
            _ => Some(Self::ServiceError),
        }
    }
}

impl From<Ineligible> for NotFingerprinted {
    fn from(reason: Ineligible) -> Self {
        match reason {
            Ineligible::NotSettled => Self::NotSettled,
            Ineligible::FutureDated { .. } => Self::FutureDated,
        }
    }
}

impl From<Unsendable> for NotFingerprinted {
    fn from(reason: Unsendable) -> Self {
        match reason {
            Unsendable::Ineligible(reason) => reason.into(),
            Unsendable::UnsupportedCurrency { .. } => Self::UnsupportedCurrency,
            Unsendable::UnsupportedBankIdentifier => Self::UnsupportedBankIdentifier,
        }
    }
}

/// Whether a verdict fails the whole request instead of leaving its record
/// unclaimed: the service refused the record's key epoch as ahead of its own
/// (`EPOCH_REFUSAL_AHEAD`, RFC-0019).
///
/// No record this stage claims can be ahead of a service that is keeping
/// time: none settled after the request's end is claimed (B4), that end lies at
/// most the provider's tolerance past its clock (B5), and the service is
/// dealt the next epoch's key `rollover_lead_days` before that epoch opens.
/// So the refusal says the service's applied time lags by about a week, not
/// that the record is early. Leaving the record unclaimed would let the
/// cursor move past it and lose it for good; failing the request retryably
/// keeps it for the retry, which claims it once the service catches up.
pub(crate) fn fails_the_request(verdict: DedupVerdict) -> bool {
    matches!(verdict, DedupVerdict::Refused(ClaimRefusal::EpochAhead))
}

/// A record ready to be claimed: what it is fingerprinted from, and the
/// amount the seal totals for it — the record's settlement amount, so a
/// claimed record always has one.
#[derive(Debug, Clone)]
pub struct ClaimRequest {
    /// The record's id, canonical preimage and settlement instant.
    pub item: FingerprintRequestItem,
    /// The record's amount in the request's settlement currency.
    pub amount: Money,
}

/// Build the claim request for one record, or say why the record has none.
///
/// `settlement` is the exchange-rate stage's verdict on the record
/// (RFC-0017): only a record with a settlement amount is claimed, and that
/// amount is what the claim carries. `end_timestamp` is the request's: a
/// record settled after it is not claimed (RFC-0019 B4).
pub fn request_for(
    record: Option<&Transaction>,
    settlement: Result<&Settlement, NotConverted>,
    end_timestamp: DateTime<Utc>,
) -> Result<ClaimRequest, NotFingerprinted> {
    let tx = record.ok_or(NotFingerprinted::NoRecord)?;

    // Only consumption records enter a claim batch, which is also why the
    // preimage can state a single direction — see `bdp_fingerprint::client`.
    if !tx.is_spending {
        return Err(NotFingerprinted::NotConsumption);
    }

    // A cancelled record can carry a settlement date, so the window check below
    // would let it through. It is tested by status rather than by the absence
    // of a settlement date for that reason.
    if matches!(tx.status, TransactionStatus::TransactionStatusCancelled) {
        return Err(NotFingerprinted::Cancelled);
    }

    // A record that has not posted yet can still carry a settlement date — some
    // providers stamp one on every record whatever its status — so the window
    // check below would let it through and claim it. Tested by status for the
    // same reason `Cancelled` is, one check above.
    if !matches!(tx.status, TransactionStatus::TransactionStatusPosted) {
        return Err(NotFingerprinted::NotSettled);
    }

    if tx.amount.base == 0 && tx.amount.atto == 0 {
        return Err(NotFingerprinted::ZeroAmount);
    }

    // The constructor applies the window, currency and bank-identifier
    // checks, so an item that has no fingerprint cannot be built at all.
    let item = FingerprintRequestItem::new(
        tx.id.clone(),
        &tx.bank_identifier,
        i32::from(tx.amount.currency as u16),
        tx.amount.base,
        tx.amount.atto,
        tx.settlement_date,
        end_timestamp,
    )
    .map_err(NotFingerprinted::from)?;

    // Last, so the more specific reasons above keep their identity — a
    // record settled after the request's end has no fingerprint whatever its
    // amount, and that is what a consumer should hear. A record belongs in a
    // settlement batch only when it was settled: one the stage below left
    // without an amount is not claimed. `NoRecord` and `NotConsumption`
    // were turned away above under this stage's own names.
    let settled = settlement.map_err(|_| NotFingerprinted::NotSettleable)?;
    Ok(ClaimRequest {
        item,
        amount: settled.amount.clone(),
    })
}

/// Read one record's outcome out of the page's answers.
///
/// A record absent from `outcomes` was in a request that failed in a way
/// retrying cannot fix — the client answers a request with every record or
/// an error — so it is
/// [`ServiceError`](NotFingerprinted::ServiceError): the service fault it
/// is, rather than a record nobody claimed.
pub(crate) fn outcome_for(
    item_id: &str,
    outcomes: &std::collections::HashMap<String, bdp_fingerprint::FingerprintOutcome>,
) -> Result<bdp_fingerprint::RecordFingerprint, NotFingerprinted> {
    let outcome = outcomes
        .get(item_id)
        .ok_or(NotFingerprinted::ServiceError)?;

    match NotFingerprinted::from_verdict(outcome.dedup) {
        None => Ok(outcome.fingerprint),
        Some(reason) => Err(reason),
    }
}

#[cfg(test)]
mod tests {
    use bdp_integration::types::{Currency, Money};
    use chrono::Duration;

    use super::*;

    fn tx(status: TransactionStatus, amount: Money, settled: Option<DateTime<Utc>>) -> Transaction {
        Transaction::new(
            "tx-1".to_string(),
            "dbc:GB:NWBK".to_string(),
            amount,
            None,
            settled,
            "a purchase".to_string(),
            status,
            true,
            false,
        )
    }

    fn money(base: u64, atto: u64) -> Money {
        Money::new(Currency::Euro, base, atto).expect("valid money")
    }

    /// The verdict of a record the stage below settled: the neutral one
    /// for tests about this stage's own rules.
    fn settled() -> Result<&'static Settlement, NotConverted> {
        Ok(Box::leak(Box::new(settled_in(Currency::UsDollar))))
    }

    #[test]
    fn a_removal_has_no_record_to_claim() {
        let now = Utc::now();
        assert_eq!(
            request_for(None, settled(), now).expect_err("a removal has no record"),
            NotFingerprinted::NoRecord
        );
    }

    #[test]
    fn a_cancelled_record_is_not_claimed_even_though_it_settled() {
        let now = Utc::now();
        let record = tx(
            TransactionStatus::TransactionStatusCancelled,
            money(12, 0),
            Some(now - Duration::days(1)),
        );

        assert_eq!(
            request_for(Some(&record), settled(), now).expect_err("cancelled"),
            NotFingerprinted::Cancelled
        );
    }

    #[test]
    fn a_zero_amount_record_has_nothing_to_settle() {
        let now = Utc::now();
        let record = tx(
            TransactionStatus::TransactionStatusPosted,
            money(0, 0),
            Some(now - Duration::days(1)),
        );

        assert_eq!(
            request_for(Some(&record), settled(), now).expect_err("nothing to settle"),
            NotFingerprinted::ZeroAmount
        );
    }

    #[test]
    fn a_sub_unit_amount_is_not_mistaken_for_zero() {
        let now = Utc::now();
        let record = tx(
            TransactionStatus::TransactionStatusPosted,
            money(0, 1),
            Some(now - Duration::days(1)),
        );

        assert!(request_for(Some(&record), settled(), now).is_ok());
    }

    #[test]
    fn a_pending_record_is_not_claimed_even_when_it_carries_a_settlement_date() {
        let now = Utc::now();
        // Well inside the window, so nothing but the status stands between this
        // record and a claim. Providers that date every record, posted or not,
        // deliver exactly this shape.
        let pending = tx(
            TransactionStatus::TransactionStatusPending,
            money(12, 0),
            Some(now - Duration::days(1)),
        );

        assert_eq!(
            request_for(Some(&pending), settled(), now).expect_err("not posted yet"),
            NotFingerprinted::NotSettled,
            "claiming a record before it posts strands it: posting does not change \
             the fingerprint, so the delivery that posts it loses first-claim to \
             this one and no party can ever claim the record again",
        );

        // The same record, once posted, is claimable — the wait is all that was
        // being asked for.
        let posted = tx(
            TransactionStatus::TransactionStatusPosted,
            money(12, 0),
            Some(now - Duration::days(1)),
        );
        assert!(request_for(Some(&posted), settled(), now).is_ok());
    }

    #[test]
    fn a_record_of_unknown_status_is_not_claimed() {
        let now = Utc::now();
        // An integration maps a status it does not recognise to `Unspecified`.
        // Unconfirmed is not settled, and claiming it carries the same risk of
        // stranding the record that claiming a pending one does.
        let unknown = tx(
            TransactionStatus::TransactionStatusUnspecified,
            money(12, 0),
            Some(now - Duration::days(1)),
        );

        assert_eq!(
            request_for(Some(&unknown), settled(), now).expect_err("not known to be posted"),
            NotFingerprinted::NotSettled
        );
    }

    #[test]
    fn a_posted_record_inside_the_window_is_claimable() {
        let now = Utc::now();
        let record = tx(
            TransactionStatus::TransactionStatusPosted,
            money(12, 0),
            Some(now - Duration::days(1)),
        );

        let request = request_for(Some(&record), settled(), now).expect("claimable");
        assert_eq!(request.item.item_id(), "tx-1");
    }

    #[test]
    fn the_window_reasons_keep_their_own_identity() {
        let now = Utc::now();
        // Posted, so the status guard lets it reach the window check this test is
        // about; a pending record would be turned away before ever getting there.
        let undated = tx(
            TransactionStatus::TransactionStatusPosted,
            money(12, 0),
            None,
        );
        assert_eq!(
            request_for(Some(&undated), settled(), now).expect_err("no settlement date"),
            NotFingerprinted::NotSettled
        );

        let later = tx(
            TransactionStatus::TransactionStatusPosted,
            money(12, 0),
            Some(now + Duration::seconds(1)),
        );
        assert_eq!(
            request_for(Some(&later), settled(), now).expect_err("after the request's end"),
            NotFingerprinted::FutureDated
        );

        // Age is the service's per-epoch rule (RFC-0019): an old record is
        // asked for, and the service refuses its epoch if it is past
        // retention.
        let ancient = tx(
            TransactionStatus::TransactionStatusPosted,
            money(12, 0),
            Some(now - Duration::days(400)),
        );
        assert!(request_for(Some(&ancient), settled(), now).is_ok());
    }

    #[test]
    fn only_the_two_that_resolve_say_they_do() {
        assert!(NotFingerprinted::NotSettled.resolves_itself());
        assert!(NotFingerprinted::FutureDated.resolves_itself());

        for permanent in [
            NotFingerprinted::NoRecord,
            NotFingerprinted::NotConsumption,
            NotFingerprinted::Cancelled,
            NotFingerprinted::ZeroAmount,
            NotFingerprinted::SettledTooLongAgo,
            NotFingerprinted::UnsupportedCurrency,
            NotFingerprinted::UnsupportedBankIdentifier,
            NotFingerprinted::NotSettleable,
            NotFingerprinted::ClaimedElsewhere,
            NotFingerprinted::ServiceError,
        ] {
            assert!(!permanent.resolves_itself(), "{permanent:?}");
        }
    }

    #[test]
    fn a_claim_yields_no_reason_and_a_duplicate_names_the_other_party() {
        assert_eq!(NotFingerprinted::from_verdict(DedupVerdict::First), None);
        assert_eq!(
            NotFingerprinted::from_verdict(DedupVerdict::Idempotent),
            None
        );
        assert_eq!(
            NotFingerprinted::from_verdict(DedupVerdict::Duplicate),
            Some(NotFingerprinted::ClaimedElsewhere)
        );
    }

    /// RFC-0019: the service's refusal of an expired epoch
    /// arrives under the reason a consumer already acts on, and is no claim.
    /// An epoch ahead is no reason a record goes unclaimed: it fails the
    /// request, and nothing else does.
    #[test]
    fn a_refused_epoch_is_named_for_what_it_means() {
        assert_eq!(
            NotFingerprinted::from_verdict(DedupVerdict::Refused(ClaimRefusal::EpochExpired)),
            Some(NotFingerprinted::SettledTooLongAgo)
        );
        assert!(fails_the_request(DedupVerdict::Refused(
            ClaimRefusal::EpochAhead
        )));
        for verdict in [
            DedupVerdict::First,
            DedupVerdict::Idempotent,
            DedupVerdict::Duplicate,
            DedupVerdict::NotRun,
            DedupVerdict::Refused(ClaimRefusal::EpochExpired),
            DedupVerdict::Refused(ClaimRefusal::Unknown(9)),
            DedupVerdict::Unknown(42),
        ] {
            assert!(!fails_the_request(verdict), "{verdict:?}");
        }
        assert_eq!(
            NotFingerprinted::from_verdict(DedupVerdict::Refused(ClaimRefusal::Unknown(9))),
            Some(NotFingerprinted::ServiceError)
        );
    }

    #[test]
    fn an_unreadable_verdict_is_a_service_fault_not_another_party() {
        assert_eq!(
            NotFingerprinted::from_verdict(DedupVerdict::NotRun),
            Some(NotFingerprinted::ServiceError)
        );
        assert_eq!(
            NotFingerprinted::from_verdict(DedupVerdict::Unknown(42)),
            Some(NotFingerprinted::ServiceError)
        );
    }

    /// A record whose bank identifier the canonical preimage cannot hold is
    /// that record's own reason, decided before any call.
    #[test]
    fn a_record_without_a_scheme_prefixed_bank_identifier_is_not_claimable() {
        let now = Utc::now();
        let mut record = tx(
            TransactionStatus::TransactionStatusPosted,
            money(12, 0),
            Some(now - Duration::days(1)),
        );
        record.bank_identifier = "NWBK".to_string();
        assert_eq!(
            request_for(Some(&record), settled(), now).expect_err("no scheme"),
            NotFingerprinted::UnsupportedBankIdentifier
        );
    }

    // ── the settlement rule (RFC-0017) ───────────────────────────────────

    fn settled_in(currency: Currency) -> Settlement {
        Settlement {
            source: Currency::Euro,
            amount: Money::new(currency, 13, 0).expect("valid money"),
            rate: bdp_exchange_rate::Rate::one(currency, Utc::now()),
        }
    }

    /// A record belongs in a settlement batch only when it can be settled:
    /// under a settlement currency, one the stage below left without an
    /// amount is not claimed, whatever the reason it has none.
    #[test]
    fn a_record_without_a_settlement_amount_is_not_claimable() {
        let now = Utc::now();
        let record = tx(
            TransactionStatus::TransactionStatusPosted,
            money(12, 0),
            Some(now - Duration::days(1)),
        );
        for reason in [
            NotConverted::UnsupportedPair,
            NotConverted::RateUnavailable,
            NotConverted::ServiceError,
            NotConverted::AmountOverflow,
            NotConverted::RateOutOfTolerance,
            NotConverted::RateUnchecked,
            // Turned away by this stage's own rules first in practice; the
            // rule holds for them too.
            NotConverted::NotSettled,
            NotConverted::NoQuoteInstant,
        ] {
            assert_eq!(
                request_for(Some(&record), Err(reason), now).expect_err("no amount, no claim"),
                NotFingerprinted::NotSettleable,
                "{reason:?}"
            );
        }
    }

    /// A settled record is claimed on this stage's own rules alone, and the
    /// claim carries its settlement amount — not the record's own — for the
    /// seal to total.
    #[test]
    fn a_settled_record_is_claimed_with_its_settlement_amount() {
        let now = Utc::now();
        let record = tx(
            TransactionStatus::TransactionStatusPosted,
            money(12, 0),
            Some(now - Duration::days(1)),
        );
        let settled = settled_in(Currency::UsDollar);
        let request = request_for(Some(&record), Ok(&settled), now).expect("claimable");
        assert_eq!(request.amount, settled.amount);
        assert_eq!(request.amount.currency, Currency::UsDollar);
    }

    /// The rule runs last: a record that has no fingerprint for a more
    /// specific reason keeps that reason, since it tells the consumer more
    /// than "not settleable" would.
    #[test]
    fn a_more_specific_reason_wins_over_not_settleable() {
        let now = Utc::now();
        let later = tx(
            TransactionStatus::TransactionStatusPosted,
            money(12, 0),
            Some(now + Duration::days(1)),
        );
        assert_eq!(
            request_for(Some(&later), Err(NotConverted::RateUnchecked), now)
                .expect_err("after the request's end"),
            NotFingerprinted::FutureDated
        );
        let non_consumption = Transaction::new(
            "tx-2".to_string(),
            "dbc:GB:NWBK".to_string(),
            money(12, 0),
            None,
            Some(now - Duration::days(1)),
            "a refund".to_string(),
            TransactionStatus::TransactionStatusPosted,
            false,
            false,
        );
        assert_eq!(
            request_for(
                Some(&non_consumption),
                Err(NotConverted::NotConsumption),
                now
            )
            .expect_err("not consumption"),
            NotFingerprinted::NotConsumption
        );
    }
}
