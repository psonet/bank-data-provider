//! Central-bank reference rates for the exchange-rate stage (RFC-0018).
//!
//! RFC-0017 converts every consumption record at a rate one exchange-rate
//! service quotes, and the enclave signs the converted amounts. This crate
//! holds each quoted rate against an independent reference — the rates the
//! central banks publish — and makes the check itself verifiable: which bank
//! said what, under which certificate, is disclosed with the sync as
//! evidence a reader can recompute from.
//!
//! # Pieces
//!
//! - [`ReferenceRates`]: one in-memory table of published rows per
//!   configured bank, warm-started at boot over `[today − window_days −
//!   lookback_days, today]`, refreshed every `refresh_interval_secs` with
//!   `[last held value date, today]` (a held day is never refetched: first
//!   value wins), evicted below the window. From it, [`ReferenceRates::check`]
//!   computes a record's reference: the UTC quote day, one carry-forward
//!   snapshot per bank, a day graph over the snapshot rows
//!   (`pso_cbr_core::route`), the route with the fewest banks from the
//!   record's currency to the settlement currency, its cross rate in
//!   `Decimal`, and the deviation of the quoted rate from it in basis points.
//! - [`CheckedExchangeRateSource`]: the decorator around the gRPC source,
//!   checking every returned rate; under `refuse` a breach is the query's
//!   permanent `RateOutOfTolerance` and a rate the check could not judge
//!   its permanent `RateUnchecked` — only a checked rate within tolerance
//!   settles a record, and only a settled record is claimed into the
//!   deduplication batch — under `warn` both pass and are counted.
//! - [`ReferenceSession`]: what one sync's checks used, kept in the sync's
//!   `RateSession`: the outcome per query, and the distinct rows and
//!   sources in canonical order, as [`ReferenceEvidence`] for the prover.
//! - [`ChainStore`] and [`reference_certs_router`]: every certificate chain
//!   a bank presented, kept under its leaf hash and served at
//!   `GET /tee/reference-certs/{leaf_sha256_hex}`.
//!
//! # What is fixed and what is observed
//!
//! Banks are fetched through a `pso-cbr-providers` recording client, built
//! afresh for every fetch, over the TLS stack's bundled roots: the endpoints
//! are compiled-in constants and the roots are compiled in, so both are
//! under the launch measurement and nothing about the connection is
//! configurable. A fetch answers its rows together with the chain that
//! served them ([`Fetched`]), and every held row keeps that chain. What is
//! *observed* — the certificate the bank presented, the rows it published —
//! is a sync fact,
//! and travels as evidence beside the commitment rather than in the boot
//! manifest. The configuration ([`ReferenceConfig`], the
//! `exchange_rate.reference` section) chooses the banks, the tolerance and
//! the mode, and shapes the cache.
//!
//! # What this crate does not do
//!
//! The applied rate is always the service's; a reference decides only
//! whether it is accepted, warned about or refused. A bank that cannot be
//! reached is an absent reference, never a failed conversion. The canonical
//! bytes of the evidence, their digest in the commitment signature and the
//! verifier are RFC-0018 stage 3.

mod cache;
pub mod checked;
pub mod error;
#[cfg(feature = "test-util")]
pub mod fake;
pub mod http;
pub mod reference;
pub mod session;
pub mod source;
pub mod store;

pub use bdp_exchange_rate::{ReferenceConfig, ReferenceMode};
pub use bdp_seal_codec::reference::{ReferenceEvidence, ReferenceRow, ReferenceSource};
pub use checked::CheckedExchangeRateSource;
pub use error::ReferenceError;
pub use http::{reference_certs_router, REFERENCE_CERTS_ROUTE};
pub use reference::{
    FetchOutcome, Policy, ReferenceCheck, ReferenceOutcome, ReferenceRates, ReferenceRatesBuilder,
    ReferenceSkip, FETCH_TIMEOUT,
};
pub use session::{Judged, ReferenceSession};
pub use source::{
    configured_keys, resolve_sources, EvidencedSource, FetchError, Fetched, RecordedSource,
    SourceObservation,
};
pub use store::{
    chain_to_pem, BoxFuture, ChainStore, ChainStoreError, InMemoryChainStore, KvChainStore,
};
