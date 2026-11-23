//! Fingerprinting pipeline stage, and the batch seal that closes it.
//!
//! Enriches each pulled record with its cross-SRA deduplication fingerprint
//! (`F`), computed where the record data already is rather than by a downstream
//! consumer re-deriving it from the fields on the wire.
//!
//! The fingerprint is computed in the enclave (RFC-0020). Per page, the
//! stage builds each record's canonical preimage, takes its key epoch from
//! the deployment's calendar, and groups the page by epoch; per epoch it
//! blinds the records' points, has the fingerprint service evaluate them,
//! unblinds and finalizes each answer into `F`, and claims the fingerprints
//! in the epoch's pool. The service is sent blinded points and, later,
//! fingerprints: no field of a transaction. A blinding scalar and the point
//! it unblinds live for one evaluation and are never logged or stored.
//!
//! When the sync finishes, [`seal`] asks the same service to certify what the
//! whole batch won — the distinct fingerprints and their fold, signed by the
//! enclave (RFC-0015). The claim and the seal live in one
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
//! and claims only a record that carries an amount — one whose rate was
//! obtained and, in `refuse` mode, checked and passed. The rest are
//! delivered with
//! [`NotFingerprinted::NotSettleable`](crate::claim::NotFingerprinted::NotSettleable)
//! beside the reason they have no amount. Every request names a settlement
//! currency, and the claim carries the record's amount in it
//! ([`Claimed`]), so every batch with claimed records
//! totals and seals.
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
//! # Authentication
//!
//! An evaluation applies the epoch's key to the points it is handed, and a
//! claim writes to the service's replicated state — the first claim of a
//! fingerprint wins it — so the service accepts either only with the
//! enclave's signature over it (`page_sig` under tag `0x18`, `claim_sig`
//! under `0x19`; the layouts are the service's own), from a key L2's
//! `EnclaveRegistry` records as an active deployment of
//! `fingerprint.attester`. The stage signs each request with the
//! [`RequestSigner`](bdp_sync_prover::RequestSigner) boot hands it, over the
//! bytes the client rebuilds from the request it is about to send.
//!
//! An **unregistered** deployment signs nothing and sends nothing: the
//! service would refuse the request, and refused records are served without
//! fingerprints, which spends them. The stage fails the request as
//! unavailable instead, like any other retryable failure, until the operator
//! installs the registration.
//!
//! # Failure
//!
//! A **retryable** failure — service unreachable, name unresolvable, deadline
//! elapsed, deployment not yet registered — fails the whole request. That is
//! deliberate, and it is the one place this stage is allowed to stop a sync.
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
//! An answer that leaves a record out, names one twice or evaluates one to
//! something that is no point of the group is asked for again, twice at
//! most — an evaluation blinded again, a claim re-claiming idempotently —
//! and then fails the request too: it may be a service that broke
//! mid-answer, and serving it would spend the epoch's records. An
//! evaluation is not a claim, so a request that fails between the two has
//! recorded nothing.
//!
//! A **non-retryable** failure — a request the service refused on its merits,
//! a verdict this build cannot read — is not repeated. The page is served, and
//! every record of the epoch whose request failed carries
//! [`NotFingerprinted::ServiceError`](crate::claim::NotFingerprinted::ServiceError);
//! the page's other epochs are requests of their own and keep their answers.
//!
//! Everything else about absence stays routine. A key epoch the service no
//! longer serves comes back refused, on the evaluation or on the claim, and
//! each of its records is delivered as
//! [`SettledTooLongAgo`](crate::claim::NotFingerprinted::SettledTooLongAgo),
//! while the page's other epochs are claimed (RFC-0019); a record settled
//! after the request's end waits for a later day's sync as
//! [`FutureDated`](crate::claim::NotFingerprinted::FutureDated), and one
//! whose bank identifier the canonical preimage cannot hold is delivered as
//! [`UnsupportedBankIdentifier`](crate::claim::NotFingerprinted::UnsupportedBankIdentifier).
//! An epoch the service refuses as *ahead* of its own is not routine: the
//! service's time lags, and the request fails retryably like a page the
//! service could not answer.
//!
//! # What a delivered fingerprint means
//!
//! Presence is the consumer's signal, and it carries one meaning: **this record
//! is in this batch's claim pool.** A record the service reports as a duplicate
//! — one another party claimed first — is delivered with no fingerprint even
//! though the enclave computed one for it, because it belongs to that party's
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
//! [`CommitteeSealer`](bdp_sync_prover::CommitteeSealer): it sends the seal
//! the prover proposes per claimed batch, already signed by the enclave. See
//! [`seal`] for the signed bytes, what a refusal means, how a seal is retried
//! within the sync, and why a sync re-run from the same cursor is a new
//! attempt.

pub mod claim;
pub mod seal;

mod stage;

pub use claim::ClaimRequest;
pub use claim::NotFingerprinted;
pub use seal::FingerprintSealer;
pub use stage::{Claimed, FingerprintBatchInfo, FingerprintedChange, TransactionSyncFingerprinter};
