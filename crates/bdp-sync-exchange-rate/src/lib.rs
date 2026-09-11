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
//! reaches this stage through the batch info
//! ([`BatchInfo::try_from_start`](bdp_integration::BatchInfo::try_from_start))
//! because that is where per-sync state travels. A request that names none
//! gets every record back with [`NotConverted::NoSettlementCurrency`].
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
//! # Failure
//!
//! The fingerprint stage's policy, for the fingerprint stage's reasons. A
//! **retryable** failure — service unreachable, deadline elapsed, a status
//! that means "not now" — fails the whole request as `UNAVAILABLE`, so the
//! consumer retries it and never has to tell a lost amount from an absent
//! one. A **permanent** failure — a pair the service does not quote, an
//! instant it holds no rate for, an answer that is malformed — serves the
//! page, and the record carries the reason. The record is still fingerprinted
//! and claimed: whether it can be converted has no bearing on whether it is
//! this batch's record. (A claimed record with no amount leaves its batch
//! without a total, which is the seal's concern, not this stage's.)

mod stage;

pub use stage::{
    ConvertedBatchInfo, ConvertedChange, NotConverted, Settlement, TransactionSyncExchangeRate,
};
