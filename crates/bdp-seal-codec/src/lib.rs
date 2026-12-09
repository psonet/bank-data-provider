//! Byte layouts the enclave and every verifier must agree on.
//!
//! The enclave (`bdp-sync-prover`) signs statements and verifiers
//! (`bdp-sync-validator`, the CLI, L2) rebuild the exact bytes to check the
//! signatures. Each layout lives here once, so the two sides cannot drift:
//!
//! - [`address`]: the attester address both sides derive from a key;
//! - [`domain`]: the RFC-0008 domain separator and purpose tags, and the
//!   `DST ‖ tag ‖ body` framing;
//! - [`wire`]: the little-endian, length-prefixed cursor every canonical
//!   encoding is written and read with;
//! - [`settlement`]: the seal and settlement ids and the settlement
//!   statement the enclave signs once per sync (RFC-0015);
//! - [`claim`]: the statement a consumer claims a settled sync's total with
//!   (RFC-0023);
//! - [`request`]: what the enclave signs to authorise a seal proposal it
//!   sends the deduplication service;
//! - [`handle`]: the message the deduplication committee signs for a seal;
//! - [`group_key`]: decoding of the committee key a seal discloses;
//! - [`epoch_entry`]: the fingerprint service's epoch directory entry, the
//!   statement that a committee key is the key of an epoch, and the checks
//!   the enclave runs on one before a seal carries it.
//! - [`reference`](mod@reference): the central-bank rows and certificates a sync's
//!   reference checks used (RFC-0018), in the order the evidence digest
//!   and the wire fix.
//!
//! This crate is a leaf: it depends on the BLS12-381 arithmetic the
//! committee key needs and on nothing else in the workspace, so a verifier
//! built from `bdp-sync-validator` still does not link the enclave code.

pub mod address;
pub mod claim;
pub mod domain;
pub mod epoch_entry;
pub mod group_key;
pub mod handle;
pub mod reference;
pub mod request;
pub mod settlement;
pub mod wire;
