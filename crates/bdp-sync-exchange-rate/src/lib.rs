//! Settlement-amount pipeline stage (RFC-0017).
//!
//! Converts each consumption record's amount into the currency the caller
//! settles the consent in, and delivers the converted amount and the rate
//! beside the change — or the reason the record has neither.
//!
//! # Placement
//!
//! ```text
//! provider adapter → commitment → fingerprint → exchange-rate → prover → gRPC
//! ```
//!
//! Below the commitment stage, for the reason the fingerprint stage gives for
//! itself: a derived value has no place in the authenticated state whose
//! roots chain across syncs, and a value that depends on an upstream's
//! reachability must not move a record's hash.
//!
//! Below the fingerprint stage, because the fingerprint is a function of the
//! record as the bank reported it and does not depend on the rate. This stage
//! wraps the fingerprint stage's change and so knows whether the record was
//! claimed, which is what a batch total needs.
//!
//! Above the prover, delegating [`ProvedChange`](bdp_sync_prover::ProvedChange)
//! to the change it wraps so the RFC-0004 signing payload is byte-identical.
//! The settlement amount is not under the per-change signature yet, for the
//! same reason the fingerprint is not.
//!
//! # What the settlement currency is
//!
//! A property of the request, not of the consent: the caller names it on
//! every `ListTransactions`, the provider stores nothing about it, and it
//! reaches this stage in [`LoadingOptions`](bdp_integration::LoadingOptions)
//! beside `end_timestamp` — a request constant every stage forwards, not
//! batch state that changes between pages. A request that names none gets
//! every record back with [`NotConverted::NoSettlementCurrency`].
//!
//! # The quote instant
//!
//! A record is quoted at its initialization time — when the bank booked it,
//! which is also when the transacting party saw the price — falling back to
//! its settlement time only when it carries no initialization time. The
//! instant is a property of the record and never the wall clock, so a retried
//! sync converts to the same amount and the seal total it feeds is
//! reproducible.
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
//! one. A **permanent** failure serves the page with the reason on the
//! record: for one query alone — a pair the service does not quote, an
//! instant it holds no rate for — on the records that share that query; for
//! the call as a whole — an answer whose `ref`s cannot be matched to the
//! queries, a settlement currency the service does not quote into — on every
//! record that needed a rate, while records needing none are unaffected. The
//! record is still fingerprinted and claimed: whether it can be converted has
//! no bearing on whether it is this batch's record. (A claimed record with no
//! amount leaves its batch without a total, which is the seal's concern, not
//! this stage's.)

mod stage;

pub use stage::{
    ConversionBatchInfo, ConvertedChange, NotConverted, Settlement, TransactionSyncExchangeRate,
};
