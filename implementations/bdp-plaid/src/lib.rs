//! Plaid bank data provider — Path B (Native Sync) implementation.
//!
//! Implements the Plaid banking aggregator integration as a Path B
//! provider per RFC-0002. Plaid's `/transactions/sync` endpoint returns
//! pre-computed Added/Modified/Removed changes, so this provider
//! implements [`TransactionSyncIntegration`] directly — bypassing
//! `TransactionSyncAdapter` and eliminating the need for `SnapshotStore`.
//!
//! # Pipeline Architecture
//!
//! ```text
//! PlaidIntegration (TransactionSyncIntegration)
//!   → TransactionSyncCommitment (KZG proofs over Verkle tree)
//!     → TransactionSyncProver (Ed25519 signing + TEE attestation)
//!       → TransactionSyncOrchestrator (consent resolution, pagination)
//! ```
//!
//! # Consent Flow
//!
//! Uses Plaid Hosted Link — the server creates a Plaid-hosted URL,
//! the user completes authorization there, and Plaid redirects the user
//! back to the server's callback endpoint. The server then exchanges
//! the `public_token` for a permanent `access_token`.

pub mod client;
pub mod config;
pub mod consent_callback_handler;
pub(crate) mod cursor;
pub(crate) mod date_filter;
pub mod integration;
pub(crate) mod sync_state;
pub(crate) mod sync_store;
pub(crate) mod webhook;

pub use client::{InstitutionsGetPage, PlaidClient, PlaidInstitution};
pub use consent_callback_handler::{callback_router, PlaidCallbackHandler};
pub use date_filter::PlaidDateRangeFilter;
pub use integration::{PlaidBatchInfo, PlaidIntegration, PlaidProviderData, PlaidRawPage};
pub use sync_state::AccountSyncState;
pub use sync_store::{PlaidSyncStore, PlaidSyncStoreKv, PLAID_SYNC_NAMESPACE};
pub use webhook::{webhook_router_raw, JwkKeyCache, PlaidWebhookHandler};
