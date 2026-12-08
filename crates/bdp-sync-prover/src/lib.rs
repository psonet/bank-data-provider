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
//! - [`registration`] — the SRA attester key's certification of the enclave
//!   key (`DeploymentRegistration`, `AttesterKey`, design §2.2).
//! - [`enclave`] — `EnclaveOperations` trait and `EnclaveError`.
//! - [`request_signer`] — the enclave's signatures over the evaluate pages,
//!   fingerprint claims and seal proposals it sends the deduplication
//!   service (`RequestSigner`).
//! - [`oprf`] — the client half of the fingerprint OPRF (RFC-0020): hash a
//!   record's canonical preimage to the curve, blind it, and unblind and
//!   finalize the service's evaluation into the fingerprint.
//! - [`seal`] — the committee's seal of one claim pool, verified in the
//!   enclave; [`settlement`] — the one signature over a sync's seals.
//! - [`signing`] — per-change signing (`SignedChange`, `signing_payload`,
//!   and the `ProvedChange` seam that lets a stage sit under the prover).
//! - [`prover`] — `TransactionSyncProver` pipeline stage. Verification
//!   lives in `bdp-sync-validator`, the one verifier library.
//!
//! The enclave implementations live in their own crates over the traits
//! here: `bdp-tee-local` (development, software keys), `bdp-tee-snp` (AMD
//! SEV-SNP); `bdp-tee-boot` selects one from the `tee` section and runs the
//! boot sequence the provider binaries share.

pub mod attestation;
pub mod enclave;
pub mod fold;
pub mod identity;
pub mod manifest;
pub mod oprf;
pub mod prover;
pub mod registration;
pub mod request_signer;
pub mod seal;
pub mod settlement;
pub mod signing;

/// The wire cursor every canonical encoding is written and read with
/// (shared with every verifier through `bdp-seal-codec`).
pub use bdp_seal_codec::wire;

// Re-export the main types at crate root.
pub use attestation::{
    AttestationReport, AttestedBatchCommitment, BatchSeal, BatchSettlement, CommitmentSummary,
    EnclaveType, IdentityRequest, IdentityRequestError, PolicyFlags, TcbComponent, TeePlatform,
};
pub use bdp_seal_codec::epoch_entry::{EpochEntry, SignedEpochEntry};
/// The reference evidence a sync's commitment carries (RFC-0018), shared
/// with every verifier through `bdp-seal-codec`.
pub use bdp_seal_codec::reference::{ReferenceEvidence, ReferenceRow, ReferenceSource};
pub use enclave::{EnclaveError, EnclaveOperations};
pub use identity::{
    identity_report_data, settlement_claim_signing_message, settlement_signing_message,
    CommitmentPayload, SessionContext, SettlementClaimPayload, SettlementPayload, SigningTag,
    DOMAIN_SEPARATOR, NO_REFERENCE_EVIDENCE, NO_RUNTIME_MANIFEST,
};
pub use manifest::{BuildProfile, ReferenceMode, RuntimeManifest, MANIFEST_SCHEMA_VERSION};
pub use prover::{SealInput, TransactionSyncProver};
pub use registration::{
    attester_prehash, sign_registration, AttesterAddress, AttesterKey, AttesterKeyError,
    AttesterSigner, DeploymentRegistration, RegistrationError, RegistrationPayload,
    RegistrationSlot,
};
pub use request_signer::{RequestSignError, RequestSignature, RequestSigner};
pub use seal::{
    seal_id, tally_claimed, verify_handle, ClaimedBatch, CommitteeHandle, CommitteeSealSource,
    CommitteeSealer, SealError, SealRequest,
};
pub use settlement::{settle, SettleError, Settled};
pub use signing::{Claim, ClaimedRecord, ProvedChange, SignedChange};
