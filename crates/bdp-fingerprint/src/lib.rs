//! Client for the fingerprint service's v2 surface.
//!
//! Computes a fingerprint (`F`) for each pulled record by calling the fingerprint
//! service once per page, so the value is produced where the record data already
//! is rather than by a downstream consumer re-deriving it.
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
//! - [`config`] — connection and TLS settings, deserialized from the app config.
//! - [`eligibility`] — which records may be sent: settled, and not after the
//!   request's end (RFC-0019); how old is the service's per-record rule.
//! - [`client`] — the client itself and its wire mapping, including the
//!   two-step batch seal (RFC-0015: propose, and recover a lost answer) and
//!   the read of the committee's epoch directory (`GetEpoch`).
//! - [`error`] — failure classification for metrics and logs.
//!
//! The generated bindings are re-exported at the crate root; the IDL they come from
//! is vendored under `proto/` (see `proto/VENDORED.md`).
//!
//! # Usage
//!
//! ```ignore
//! let client = FingerprintClient::new(&config);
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
//! // The enclave signs the page as built: what it signs is what is sent.
//! let page = UnsignedClaimPage::new(&ctx, &attester, &enclave_pk, &items);
//! let page_sig = enclave_sign_claim_page(&page.signing_body());
//! match client.compute_batch(page.signed(&page_sig)).await {
//!     // Attach a fingerprint only where `outcome.dedup.is_claimed()`: a record
//!     // another party won, or one whose epoch the service refused, is not this
//!     // batch's to deliver.
//!     Ok(outcomes) => { /* attach each claimed fingerprint to its record */ }
//!     Err(e) => warn!(error = %e, "page has no fingerprints"),
//! }
//! ```

mod r#gen {
    include!(concat!(env!("OUT_DIR"), "/proto_gen.rs"));
}

pub mod client;
pub mod config;
pub mod eligibility;
pub mod error;

pub use client::ClaimRefusal;
pub use client::{
    ClaimPage, DedupVerdict, EpochEntry, FingerprintClient, FingerprintOutcome,
    FingerprintRequestItem, RecordFingerprint, SealAnswer, SealProposal, Unsendable,
    UnsignedClaimPage, ATTESTER_ADDRESS_LEN, ENCLAVE_PK_LEN, ENCLAVE_SIG_LEN,
};
pub use config::FingerprintConfig;
pub use eligibility::Ineligible;
pub use error::FingerprintError;
pub use r#gen::proto_gen::*;
