//! Fingerprinting pipeline stage, and the batch seal that closes it.
//!
//! Enriches each pulled record with its cross-SRA deduplication fingerprint
//! (`F`), computed where the record data already is rather than by a downstream
//! consumer re-deriving it from the fields on the wire.
//!
//! When the sync finishes, [`seal`] asks the same service to certify what the
//! whole batch won — the distinct fingerprints and their fold, signed with the
//! organisation's attester key (RFC-0015). The claim and the seal live in one
//! crate because they are one conversation, with one service, about one batch:
//! the seal's `count` and `f_fold` are meaningful only over the records this
//! stage was told it claimed.
//!
//! # Placement
//!
//! This stage sits **between the exchange-rate stage and the prover**:
//!
//! ```text
//! provider adapter → commitment → exchange-rate → fingerprint → prover → gRPC
//! ```
//!
//! Below the commitment stage, because `F` is a derived value and has no place
//! in the authenticated state whose roots chain across syncs. Folding it into a
//! content hash would rewrite every record's hash for something the record does
//! not contain — and, because this stage fails open, the same record would hash
//! differently depending on whether the service was reachable, so the next sync
//! would report it as modified when nothing about it had changed.
//!
//! Below the exchange-rate stage (RFC-0017) — this stage wraps its change,
//! so the conversion has run first — because a record belongs in a
//! settlement batch only when it can be settled. A claim cannot be undone
//! and the batch's certified total is made over the claimed records, so
//! the settlement verdict must exist before the claim goes out: this stage
//! reads it through [`HasSettlement`](bdp_sync_exchange_rate::HasSettlement)
//! and, under a settlement currency, claims only a record that carries an
//! amount — one whose rate was obtained and, in `refuse` mode, checked and
//! passed. The rest are delivered with
//! [`NotFingerprinted::NotSettleable`](crate::claim::NotFingerprinted::NotSettleable)
//! beside the reason they have no amount. A request that names no
//! settlement currency claims as it always did. The consequence for the
//! seal: with a settlement currency named, every claimed record carries an
//! amount in that currency, so every batch with claimed records totals and
//! seals.
//!
//! Above the prover, so that inserting it costs the pipeline nothing: the prover
//! signs through [`ProvedChange`](bdp_sync_prover::ProvedChange), which this
//! stage implements by delegating to the change it wraps, leaving the RFC-0004
//! signing payload byte-identical.
//!
//! `F` itself is **not** covered by that signature yet. Binding it is part of
//! the wider attestation and identity work — it changes the payload for every
//! change on the wire, so producer and verifiers move together, which is that
//! feature's coordination to carry rather than this stage's. Until then a
//! delivered `F` is trusted-by-transport, mitigated by the field being optional:
//! a consumer may always compute its own.
//!
//! # Failure
//!
//! A **retryable** failure — service unreachable, name unresolvable, deadline
//! elapsed — fails the whole request. That is deliberate, and it is the one
//! place this stage is allowed to stop a sync.
//!
//! The reason is that absence is not a neutral signal downstream. A consumer
//! that skips unfingerprinted records also advances its cursor past them, and a
//! batch's claims are keyed to the cursor it started from: once that cursor
//! moves, the records it covered can never be claimed by anyone again. Serving
//! a page whose fingerprints were merely lost for a minute would therefore
//! spend those records permanently, and no consumer could tell that from a page
//! of records that were never claimable. Failing the request costs a retry
//! instead — and the retry is free of side effects, because the context derives
//! from the batch's starting cursor, so a re-fetch re-derives it and whatever
//! the failed page already claimed returns as an idempotent re-claim.
//!
//! A **non-retryable** failure — a malformed or incomplete response, a verdict
//! this build cannot read — indicates a bug that retrying only repeats. The
//! page is served, and every record on it carries
//! [`NotFingerprinted::ServiceError`](crate::claim::NotFingerprinted::ServiceError).
//!
//! Everything else about absence stays routine. Most of a first historical sync
//! is not fingerprintable at all, because records settled outside the service's
//! epoch window cannot be fingerprinted by anyone.
//!
//! # What a delivered fingerprint means
//!
//! Presence is the consumer's signal, and it carries one meaning: **this record
//! is in this batch's claim pool.** A record the service reports as a duplicate
//! — one another party claimed first — is delivered with no fingerprint even
//! though the service returned one for it, because it belongs to that party's
//! batch and not to ours.
//!
//! That keeps the wire honest for the settlement path this feeds: a total
//! computed over the fingerprinted records is a total over exactly the records
//! the deduplication network agrees this batch won.
//!
//! Absence travels with the reason for it — see
//! [`NotFingerprinted`](crate::claim::NotFingerprinted). Every reason that can
//! reach a consumer is permanent for that delivery, which is what makes the
//! reason safe to publish: it tells a consumer what kind of record was left out
//! without ever asking it to decide whether waiting would help.
//!
//! # Batch context
//!
//! One `ctx` spans a whole batch — every record in the requested window, across
//! however many pages that takes — because the service scopes its deduplication
//! claims to it. It is the settled protocol's `hash(attester ‖ prev_cursor)`,
//! with `prev_cursor` qualified by the consent and account whose cursor it is,
//! because this provider's cursors are per-account and identify nothing on
//! their own. So it is *derived*, never minted: a context that depended on the
//! clock would make every retry a new batch, and every record of that retry
//! would lose first-claim to the attempt that failed.
//!
//! The preimage is a contract shared with whoever derives it independently — a
//! single byte of disagreement is a silently split claim pool — and is pinned,
//! with the reason for each departure from the protocol's two-field form, in
//! `derive_ctx` in this crate's `stage` module.
//!
//! # Sealing
//!
//! [`FingerprintSealer`] is the production
//! [`CommitteeSealer`](bdp_sync_prover::CommitteeSealer): it proposes a seal
//! per claimed batch and is installed when the deployment holds an attester key
//! (`fingerprint.attester_key_file`). Without one, nothing can be signed, so
//! `NotServedYet` stays and syncs complete without a settlement certificate.
//! See [`seal`] for the canonical bytes, what a refusal means, and why a
//! timeout costs one read rather than a second proposal.

pub mod claim;
pub mod seal;

mod stage;

pub use claim::NotFingerprinted;
pub use seal::{seal_request_message, FingerprintSealer, SEAL_REQUEST_DOMAIN};
pub use stage::{FingerprintBatchInfo, FingerprintedChange, TransactionSyncFingerprinter};
