//! TEE prover pipeline stage (RFC-0004, RFC-0008).
//!
//! Signs each commitment-proved change with the enclave's Ed25519 key,
//! bound to the sync session, and signs the session-level commitment at
//! sync completion. The enclave's one-per-boot IDENTITY report binds the
//! signing key and the runtime-manifest digest to the measured binary.
//!
//! # Pipeline position
//!
//! ```text
//! TransactionSyncAdapter  (raw changes)
//!   → TransactionSyncCommitment  (commitment proofs — RFC-0003)
//!     → TransactionSyncProver  (enclave signatures + identity — RFC-0004/0008)
//!       → TransactionSyncOrchestrator  (pagination, streaming)
//! ```
//!
//! # Modules
//!
//! - [`attestation`] — domain types (`AttestationReport`, `EnclaveType`,
//!   `TeePlatform`, `TcbComponent`, `PolicyFlags`, `AttestedBatchCommitment`).
//! - [`identity`] — domain separation, IDENTITY `report_data`, session
//!   context and the commitment payload (the cross-repo byte contract).
//! - [`manifest`] — the attested runtime manifest (`RuntimeManifest`) whose
//!   digest the IDENTITY report binds (design §4.5).
//! - [`registration`] — the attester root's certification of the enclave
//!   key (`DeploymentRegistration`, `AttesterKey`, design §2.2).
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
pub mod identity;
pub mod manifest;
pub mod prover;
pub mod registration;
pub mod seal;
pub mod signing;
pub mod verification;

// Re-export the main types at crate root.
pub use attestation::{
    AttestationReport, AttestedBatchCommitment, BatchSeal, EnclaveType, IdentityRequest,
    PolicyFlags, TcbComponent, TeePlatform,
};
pub use enclave::{EnclaveError, EnclaveOperations};
pub use identity::{
    identity_report_data, settlement_signing_message, CommitmentPayload, SessionContext,
    SettlementPayload, SigningTag, DOMAIN_SEPARATOR, NO_RUNTIME_MANIFEST,
};
pub use manifest::{BuildProfile, RuntimeManifest, MANIFEST_SCHEMA_VERSION};
pub use prover::{SealInput, SealSource, TransactionSyncProver};
pub use registration::{
    AttesterAddress, AttesterKey, DeploymentRegistration, RegistrationError, RegistrationPayload,
    RegistrationSlot,
};
pub use seal::{
    seal_id, tally_claimed, verify_handle, ClaimedBatch, CommitteeHandle, CommitteeKeys,
    CommitteeSealSource, CommitteeSealer, NotServedYet, SealError, SealRequest, DEFAULT_HANDLE_DST,
};
pub use signing::{ProvedChange, SignedChange};
pub use verification::{
    EnclaveVerificationError, EnclaveVerificationPolicy, EnclaveVerifier, EnclaveVerifierRegistry,
};
