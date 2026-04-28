//! Bank data provider core — orchestration services and domain re-exports.
//!
//! Domain types, traits, and store contracts are defined in `bdp-integration`.
//! This crate re-exports them for backward compatibility and adds
//! orchestration services:
//!
//! - [`ConsentService`](consent::ConsentServiceOrchestrator) — consent lifecycle orchestration
//! - [`AccountService`](account::AccountServiceOrchestrator) — account listing orchestration

#![cfg_attr(test, allow(clippy::unimplemented))]

// ── Local modules with orchestration services ──────────────────────────────

pub mod account;
pub mod consent;
pub mod transaction;

// Re-export account and consent at crate root (services + types).
pub use account::*;
pub use consent::*;
pub use transaction::*;

pub use bdp_integration::{self as integration};
