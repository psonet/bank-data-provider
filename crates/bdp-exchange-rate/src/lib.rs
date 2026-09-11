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
//! `buf.build/psonet/pso-currency-exchange-rate`; `proto/` is its `buf export`
//! at the commit `scripts/sync-idl.sh` pins, and this crate generates the
//! volo bindings from it at build time (everything under [`net`] and
//! [`google`]). One call asks for one pair at one instant and gets back the
//! rate as the shared `net.pso.common.v1.Money`: `1 source = rate`,
//! `rate.currency` the settlement currency, `(units, atto)` an 18-decimal
//! fixed point. A
//! historical instant answers identically on every call — the pipeline
//! re-derives converted amounts on retry and the enclave signs totals over
//! them, so a rate that drifted for a past instant would make an honest
//! retry state a different number.
//!
//! Failures are gRPC statuses, as everywhere in the SRA API. Where the
//! service can say more than the code it packs one typed detail into the
//! `grpc-status-details-bin` trailer; [`ExchangeRateError`] reads it.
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
mod rate;

pub use client::{ExchangeRateSource, GrpcExchangeRateSource};
pub use config::{ExchangeRateConfig, TlsConfig};
pub use error::ExchangeRateError;
pub use r#gen::proto_gen::*;
pub use rate::{convert, ConversionError, Rate};
