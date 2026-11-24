//! Bank data provider core — orchestration services and domain re-exports.
//!
//! Domain types, traits, and store contracts are defined in `bdp-integration`.
//! This crate re-exports them for backward compatibility and adds
//! orchestration services:
//!
//! - [`ConsentService`](consent::ConsentServiceOrchestrator) — consent lifecycle orchestration
//! - [`AccountService`](account::AccountServiceOrchestrator) — account listing orchestration
//! - [`RawTransactionOrchestrator`](raw_transaction::RawTransactionOrchestrator) — the
//!   date-range read beside the sync (RFC-0021)

#![cfg_attr(test, allow(clippy::unimplemented))]

// ── Local modules with orchestration services ──────────────────────────────

pub mod account;
pub mod consent;
pub mod raw_transaction;
pub mod transaction;

// Re-export account and consent at crate root (services + types).
pub use account::*;
pub use consent::*;
pub use raw_transaction::*;
pub use transaction::*;

pub use bdp_integration::{self as integration};
