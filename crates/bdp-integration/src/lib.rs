//! Integration traits, domain models, and error types.
//!
//! This crate defines the foundational abstractions for the bank data
//! provider system:
//!
//! - **Integration traits** — `ConsentIntegration`, `AccountIntegration`,
//!   `TransactionIntegration`, `TransactionSyncIntegration`,
//!   `RawTransactionIntegration`
//! - **Domain models** — `Transaction`, `Account`, `ConsentRecord`, `Money`
//! - **Orchestration traits** — `ConsentOperations`, `AccountOperations`
//! - **Error types** — `DomainError`
//!
//! Store traits live in the crates that own them:
//! - `ConsentStore` — `bdp-core`
//! - `SnapshotStore` — `bdp-sync-adapter`
//! - `SyncCommitmentStore` — `bdp-sync-commitment`
//!
//! Concrete implementations (services, stores, pipeline stages) live in
//! separate crates (`bdp-core`, `bdp-store`, `bdp-sync-adapter`, etc.).

pub mod account;
pub mod bank_identifier;
pub mod consent;
pub mod error;
pub mod instance;
pub mod integration;
pub mod processing_version;
pub mod redirect;
pub mod transaction;
pub mod types;
pub mod worldwide_day;

// Re-export integration traits at crate root for convenience.
pub use integration::*;

// Re-export consent types and traits at crate root.
pub use consent::*;

// Re-export account types and traits at crate root.
pub use account::*;

// Re-export domain error at crate root.
pub use error::DomainError;
