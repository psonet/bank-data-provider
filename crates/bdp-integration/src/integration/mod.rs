//! Traits that bank/aggregator integrations implement.
//!
//! This module defines the provider-side interfaces for both consent
//! lifecycle management and transaction data loading.

mod account;
mod consent;
mod raw_transaction;
mod transaction;

// Re-export integration traits
pub use account::*;
pub use consent::*;
pub use raw_transaction::*;
pub use transaction::*;
