//! Client for the fingerprint service's v2 surface.
//!
//! A record's fingerprint (`F`) is computed in the enclave, where the record
//! data already is (RFC-0020): this crate builds the canonical preimage a
//! record is fingerprinted from, has the service evaluate the blinded points
//! the enclave derives from it, and records the fingerprints the enclave
//! finalizes from the answer. The service is sent no transaction field.
//!
//! Failures are **classified, not absorbed**: [`FingerprintError::is_retryable`]
//! separates a service that is down, slow or answered incompletely from a
//! request it refused on its merits. The pipeline stage acts on that split — a
//! retryable failure fails the sync request so retrying it recovers the
//! fingerprints, a permanent one serves the page and says why the fingerprints
//! are missing. This crate makes the distinction; it does not decide what to
//! do with it.
//!
//! # Layout
//!
//! - [`config`] — connection and TLS settings, the attester, the L2 chain id
//!   and the epoch calendar, deserialized from the app config.
//! - [`eligibility`] — which records may be fingerprinted: settled, and not
//!   after the request's end (RFC-0019); how old is the service's per-epoch
//!   rule.
//! - [`client`] — the client itself and its wire mapping: the blinded
//!   evaluation and the claim (RFC-0020), the two-step batch seal (RFC-0015:
//!   propose, and recover a lost answer) and the read of the committee's
//!   epoch directory (`GetEpoch`).
//! - [`error`] — failure classification for metrics and logs.
//!
//! The wire types are the fingerprint service's own, taken from its
//! `fp-client` crate and re-exported as [`v2`] and [`common`].
//!
//! # Usage
//!
//! ```ignore
//! let client = FingerprintClient::new(&config)?;
//!
//! let mut items = Vec::new();
//! for record in page {
//!     match FingerprintRequestItem::new(/* record fields */, end_timestamp) {
//!         Ok(item) => items.push(item),
//!         // Not settled yet, or settled after the request's end: a later
//!         // sync claims it.
//!         Err(reason) => debug!(id = %record.id, reason = reason.label(), "not sendable"),
//!     }
//! }
//!
//! // One key epoch at a time: `client.pool_epoch(item.settlement_secs())`.
//! // The enclave blinds each preimage and signs the page as built.
//! let page = UnsignedEvaluatePage::new(client.l2_chain_id(), &attester, &enclave_pk, epoch, &blinded);
//! let page_sig = enclave_sign_evaluate_page(&page.signing_body());
//! let evaluated = client.evaluate_blinded(page.signed(&page_sig)).await?;
//!
//! // The enclave unblinds and finalizes each point into `F`, then claims.
//! let claim = UnsignedFingerprintClaim::new(client.l2_chain_id(), &ctx, &attester, &enclave_pk, epoch, ids_and_fingerprints);
//! let claim_sig = enclave_sign_fingerprint_claim(&claim.signing_body());
//! // Attach a fingerprint only where the verdict `is_claimed()`: a record
//! // another party won is not this batch's to deliver.
//! let verdicts = client.claim_batch(claim.signed(&claim_sig)).await?;
//! ```

pub mod client;
pub mod config;
pub mod eligibility;
pub mod error;

pub use client::ClaimRefusal;
pub use client::{
    DedupVerdict, EpochEntry, EvaluatePage, FingerprintClaim, FingerprintClient,
    FingerprintOutcome, FingerprintRequestItem, RecordFingerprint, SealAnswer, SealProposal,
    Unsendable, UnsignedEvaluatePage, UnsignedFingerprintClaim, ATTESTER_ADDRESS_LEN,
    BLINDED_POINT_LEN, ENCLAVE_PK_LEN, ENCLAVE_SIG_LEN,
};
pub use config::FingerprintConfig;
pub use eligibility::Ineligible;
pub use error::FingerprintError;
/// The fingerprint service's wire types: its shared messages and typed
/// error details, and the `fingerprint.v2` messages, clients and servers.
pub use fp_client::{common, v2};
