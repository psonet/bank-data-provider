//! The SRA's attester key held by a remote signing service — a
//! [Pop Signer](https://github.com/celestiaorg/popsigner) — rather than by
//! this process.
//!
//! [`PopSigner`] implements [`AttesterSigner`](bdp_sync_prover::AttesterSigner)
//! over the signer's REST API, so whatever signs as the attester (the batch
//! sealer, the CLI) signs the same bytes whether the key is a seed file here
//! or a key id there. The key never leaves the signer: this process holds an
//! API key bound to it, which signs on request and can be revoked and
//! replaced without changing the attester.
//!
//! ```hocon
//! attester_signer {
//!     url = "https://signer.example"     # https, unless a private IP (below)
//!     key_id = "<the key's UUID>"
//!     api_key = ${?POPSIGNER_API_KEY}    # a secret: from the environment
//!     # allow_private_ips = false        # http:// to a non-global IP literal
//!     # timeout_secs = 10
//! }
//! ```
//!
//! # What the signer must do
//!
//! Sign the 32-byte prehash it is given **as is** (`prehashed = true`):
//! every attester signature is over `keccak256(message)`, and a signer that
//! hashed it again would sign a different digest. A Pop Signer control plane
//! honours the flag from psonet/popsigner commit `0db26f73`; an older one
//! hashes again, and every signature then fails the address check at
//! [`PopSigner::sign_prehash`](bdp_sync_prover::AttesterSigner::sign_prehash)
//! instead of reaching a verifier.
//!
//! The signer answers `r ‖ s` without a recovery id; the parity is recovered
//! here against the key's public key, read once at
//! [`connect`](PopSigner::connect).

mod config;
mod signer;

pub use config::{SignerConfig, SignerConfigError, DEFAULT_TIMEOUT_SECS};
pub use signer::{ConnectError, PopSigner, SignError};
