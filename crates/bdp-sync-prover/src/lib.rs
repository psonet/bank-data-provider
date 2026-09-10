//! TEE prover pipeline stage (RFC-0004).
//!
//! Signs each commitment-proved change with the enclave's Ed25519 key
//! and generates a TEE attestation report at sync completion.  The
//! attestation binds the final commitment root and enclave public key
//! to a measured binary.
//!
//! # Pipeline position
//!
//! ```text
//! TransactionSyncAdapter  (raw changes)
//!   → TransactionSyncCommitment  (commitment proofs — RFC-0003)
//!     → TransactionSyncProver  (enclave signatures + attestation — RFC-0004)
//!       → TransactionSyncOrchestrator  (pagination, streaming)
//! ```
//!
//! # Modules
//!
//! - [`attestation`] — domain types (`AttestationReport`, `EnclaveType`,
//!   `TeePlatform`, `AttestedBatchCommitment`).
//! - [`enclave`] — `EnclaveOperations` trait and `EnclaveError`.
//! - [`signing`] — per-change signing (`SignedChange`, `signing_payload`,
//!   and the `ProvedChange` seam that lets a stage sit under the prover).
//! - [`prover`] — `TransactionSyncProver` pipeline stage.
//! - [`verification`] — `EnclaveVerifier` trait and
//!   `EnclaveVerifierRegistry` for multi-enclave attestation dispatch.
//!
//! The local development enclave (`LocalEnclave`) lives in the separate
//! `bdp-sync-prover-local` crate to keep heavy crypto dependencies
//! (P-384, CBOR, HKDF) out of this crate.

pub mod attestation;
pub mod enclave;
pub mod prover;
pub mod signing;
pub mod verification;

// Re-export the main types at crate root.
pub use attestation::{AttestationReport, AttestedBatchCommitment, EnclaveType, TeePlatform};
pub use enclave::{EnclaveError, EnclaveOperations};
pub use prover::TransactionSyncProver;
pub use signing::{ProvedChange, SignedChange};
pub use verification::{
    EnclaveVerificationError, EnclaveVerificationPolicy, EnclaveVerifier, EnclaveVerifierRegistry,
};
