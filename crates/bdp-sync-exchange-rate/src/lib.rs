//! Settlement-amount pipeline stage (RFC-0017).
//!
//! Converts each consumption record's amount into the currency the caller
//! settles the consent in, and delivers the converted amount and the rate
//! beside the change — or the reason the record has neither.
//!
//! # Placement
//!
//! ```text
//! provider adapter → commitment → exchange-rate → fingerprint → prover → gRPC
//! ```
//!
//! Below the commitment stage, for the reason the fingerprint stage gives for
//! itself: a derived value has no place in the authenticated state whose
//! roots chain across syncs, and a value that depends on an upstream's
//! reachability must not move a record's hash.
//!
//! **Above the fingerprint stage** — this stage runs first, and the
//! fingerprint stage wraps its change — because a record belongs in a
//! settlement batch only when it can be settled. The fingerprint stage
//! claims a record into the deduplication batch — a claim that cannot be
//! undone, and one the batch's certified total is made over — so it must
//! know first whether the record has a settlement amount, and under
//! `refuse` mode whether its rate was checked and passed. This stage
//! decides that, and the fingerprint stage reads the verdict through
//! [`HasSettlement`] before it sends a claim: a record with a settlement
//! currency and no amount is delivered unclaimed,
//! `FINGERPRINT_SKIP_REASON_NOT_SETTLEABLE`, beside the reason it has no
//! amount. The fingerprint itself does not depend on the rate, so nothing
//! about the claim changes for a record that is settled.
//!
//! Above the prover, delegating [`ProvedChange`](bdp_sync_prover::ProvedChange)
//! through the fingerprint stage to the commitment change, so the RFC-0004
//! signing payload is byte-identical. The settlement amount is not under
//! the per-change signature yet, for the same reason the fingerprint is
//! not. The seal's certified total is: the fingerprint stage's claim carries
//! this stage's amount, so a batch with claimed records always totals in the
//! request's currency.
//!
//! # What the settlement currency is
//!
//! A property of the request, not of the consent: the caller names it on
//! every `ListTransactions`, the provider stores nothing about it, and it
//! reaches this stage in [`LoadingOptions`](bdp_integration::LoadingOptions)
//! beside `end_timestamp` — a request constant every stage forwards, not
//! batch state that changes between pages. Every request names one: the
//! gRPC surface rejects a request without it, so the type here is a
//! `Currency`, not an option.
//!
//! # The quote instant
//!
//! A record is quoted at its settlement time, and only once it has settled
//! (it is posted): a record still pending, or cancelled, is
//! [`NotConverted::NotSettled`] and carries no rate, and a posted record
//! without a settlement time is [`NotConverted::NoQuoteInstant`]. Settlement
//! is the instant the record's fingerprint and claim pool are already taken
//! from, so the rate, the reference check's quote day and the seal all
//! read one instant. It is a property of the record and never the wall
//! clock, so a retried sync converts to the same amount and the seal total
//! it feeds is reproducible.
//!
//! A settlement day the banks publish nothing on — a weekend, a holiday —
//! is served by the latest publication within `lookback_days` before it;
//! see `bdp-reference-rate`.
//!
//! # One lookup per page
//!
//! The stage decides every record's fate first — same currency, nothing to
//! convert, or a rate needed — and collects the distinct `(currency, instant)`
//! pairs the page needs, in page order: records booked at one instant are one
//! query. It then asks the [`ExchangeRateSource`](bdp_exchange_rate::ExchangeRateSource)
//! for all of them at once (`rates`) and applies each answer to the records
//! that share it. What the source does with the set — one batch call, several
//! chunks, single calls against a service without the batch method — is the
//! source's business; the stage never asks which.
//!
//! The rates a sync obtains are cached for the sync. The cache is a
//! [`RateSession`](bdp_exchange_rate::RateSession) the stage creates when the
//! sync starts and carries from page to page in its batch state
//! ([`ConversionBatchInfo`]), so the stage owns its lifetime: a rate whose
//! validity window covers a later page's record answers without a call, and
//! nothing outlives the sync. The session also tallies what the lookups
//! cost, which the stage turns into the `exchange_rate_*` metrics once per
//! page.
//!
//! # Failure
//!
//! The fingerprint stage's policy, for the fingerprint stage's reasons. A
//! **retryable** failure — service unreachable, deadline elapsed, a status
//! that means "not now" — fails the whole request as `UNAVAILABLE`, so the
//! consumer retries it and never has to tell a lost amount from an absent
//! one; and because this stage runs before the fingerprint stage, it fails
//! before any claim of the page goes out. A **permanent** failure serves
//! the page with the reason on the record: for one query alone — a pair the
//! service does not quote, an instant it holds no rate for — on the records
//! that share that query; for the call as a whole — an answer whose `ref`s
//! cannot be matched to the queries, a settlement currency the service does
//! not quote into — on every record that needed a rate, while records
//! needing none are unaffected. Such a record is then **not claimed**: the
//! fingerprint stage delivers it with `NOT_SETTLEABLE` beside this stage's
//! reason, and the batch's total ranges over the records that were.
//!
//! # The reference check
//!
//! When the source is a [`CheckedExchangeRateSource`](bdp_reference_rate::CheckedExchangeRateSource)
//! (RFC-0018), every rate it returns has been held against a central-bank
//! reference, and what the check said is in the sync's
//! [`ReferenceSession`](bdp_reference_rate::ReferenceSession). The stage
//! reads it back per query: a computed reference becomes the record's
//! [`ReferenceRoute`] — indices into the sync's [`ReferenceEvidence`] rows,
//! in route order — and an absent one its [`ReferenceSkip`]. A rate the
//! decorator refused is delivered with [`NotConverted::RateOutOfTolerance`]
//! (a breach) or [`NotConverted::RateUnchecked`] (under `refuse`, a rate
//! the check could not judge) and still carries the rate and its route, or
//! the skip, in [`ConvertedChange::quoted`]; the fingerprint stage then
//! leaves the record unclaimed. With the sync's final page, the evidence
//! goes up to the prover in [`ConversionSummary`], through the fingerprint
//! stage's summary; a source without the decorator leaves every record at
//! `ReferenceSkip::Disabled` and hands up no evidence.

mod stage;

pub use bdp_reference_rate::{ReferenceEvidence, ReferenceSkip};
pub use stage::{
    ConversionBatchInfo, ConversionSummary, ConvertedChange, HasRecord, HasSettlement,
    NotConverted, Quoted, ReferenceRoute, Settlement, TransactionSyncExchangeRate,
};
