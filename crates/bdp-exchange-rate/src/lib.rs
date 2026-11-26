//! Client for the exchange-rate service (RFC-0017).
//!
//! The sync pipeline converts each consumption record's amount into the
//! currency the caller settles the consent in. This crate is the part that
//! obtains the rate: one trait the pipeline depends on, one gRPC
//! implementation of the exchange-rate service contract, the configuration
//! that names the service, and the arithmetic that applies a rate to an
//! amount.
//!
//! # The contract
//!
//! The service speaks `net.pso.sra.exchange_rate.v1.CurrencyExchangeRateService`.
//! The contract is published to the Buf Schema Registry as
//! `buf.build/psonet/pso-currency-exchange-rate`; `build.rs` exports it at a
//! pinned commit and generates the volo bindings from it at build time
//! (everything under [`net`] and [`google`]); nothing of it is committed
//! here. `GetExchangeRate` asks for one pair at one instant;
//! `BatchGetExchangeRates` asks for many pairs into one settlement currency
//! in one round trip. Both answer with the rate as the shared
//! `net.pso.common.v1.Money`: `1 source = rate`, `rate.currency` the
//! settlement currency, `(units, atto)` an 18-decimal fixed point. A
//! historical instant answers identically on every call — the pipeline
//! re-derives converted amounts on retry and the enclave signs totals over
//! them, so a rate that drifted for a past instant would make an honest
//! retry state a different number.
//!
//! Failures are gRPC statuses, as everywhere in the SRA API. Where the
//! service can say more than the code it packs one typed detail into the
//! `grpc-status-details-bin` trailer; [`ExchangeRateError`] reads it. A
//! batch reports what can fail for one query alone — no such currency, no
//! rate at that instant — per item, as a closed enum; everything retryable
//! fails the call.
//!
//! # One call per page
//!
//! [`ExchangeRateSource::rates`] takes every rate a page of records needs.
//! The gRPC implementation deduplicates the queries, answers from the sync's
//! [`RateSession`] cache what an earlier answer's `time_window` covers, and
//! asks for the rest in batches of [`MAX_BATCH`]. A service that answers the
//! batch method with `UNIMPLEMENTED` is remembered as lacking it and asked
//! one rate at a time; `exchange_rate.batch = false` forces that. See
//! [`client`](GrpcExchangeRateSource) for the deadline rule and
//! [`session`](RateSession) for what the cache reuses and why.
//!
//! # Building against an unpublished contract
//!
//! The pin in `build.rs` is a BSR commit. While a contract change is not yet
//! published, `BDP_IDL_SOURCE_PSO_CURRENCY_EXCHANGE_RATE=<dir>` points the
//! build at a local checkout of the contract instead (see `bdp-idl-build`);
//! the build then warns that it did not use the pin.
//!
//! # What this crate does not decide
//!
//! Which records to convert, at which instant, and what to do when a rate
//! cannot be obtained is the pipeline stage's business (`bdp-sync-exchange-rate`).
//! This crate answers one question — what is the rate — and one calculation —
//! what is this amount at that rate.

#[allow(
    clippy::all,
    clippy::pedantic,
    dead_code,
    missing_docs,
    unreachable_pub,
    unused_imports,
    unused_qualifications
)]
#[rustfmt::skip]
mod r#gen {
    include!(concat!(env!("OUT_DIR"), "/proto_gen.rs"));
}

mod client;
mod config;
mod error;
#[cfg(feature = "test-util")]
pub mod fake;
mod rate;
mod session;

pub use client::{
    per_query_answer, ExchangeRateSource, GrpcExchangeRateSource, RateQuery, RatesResult,
    MAX_BATCH, QUERIES_PER_DEADLINE_UNIT,
};
pub use config::{ExchangeRateConfig, ReferenceConfig, ReferenceMode, TlsConfig};
pub use error::ExchangeRateError;
pub use r#gen::proto_gen::*;
pub use rate::{convert, ConversionError, Rate};
pub use session::{CallRecord, RateSession, Tally};
