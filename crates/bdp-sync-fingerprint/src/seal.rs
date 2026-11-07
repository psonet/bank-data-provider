//! Proposing a batch seal to the deduplication committee (RFC-0015).
//!
//! This is the other half of the fingerprint stage. The stage claims records
//! under a context, one page at a time; when the sync finishes, the prover
//! tallies what the whole batch won and asks for a seal over it. What travels
//! is a statement the service can check against its own finalized claims —
//! how many distinct fingerprints the batch won and their fold — signed by the
//! **enclave** (`bdp_seal_codec::request::SealRequestFields`):
//!
//! ```text
//! enclave_sig = Ed25519( "bdp-enclave-v1" ‖ 0x17 ‖ attester(20) ‖ ctx(32) ‖ seal_id(32)
//!                        ‖ u64le(count) ‖ f_fold(32) ‖ u32le(pool_epoch) )
//! ```
//!
//! The service verifies it under the request's `enclave_pk` and requires that
//! key to be an active L2 `EnclaveRegistry` deployment of the declared
//! `attester`. Every value that decides what the seal is — who, the cursor,
//! the attempt, the count, the fold and the pool — is inside the signature, so
//! a request altered in flight does not verify. The proposal arrives here
//! already signed: the prover signs it, in the enclave, where the count and
//! the fold were tallied ([`CommitteeSealSource`](bdp_sync_prover::CommitteeSealSource)),
//! and proposes nothing while the deployment is unregistered.
//!
//! # What comes back, and what is done with it
//!
//! The committee's certificate, made under the attestation key of the
//! pool's own epoch (RFC-0019): the group key, tag and signature the handle
//! is verified under, and the pool epoch's directory entry, which says the
//! key is the committee's for that epoch. It names no epoch and no day: the
//! handle message binds the pool epoch, and a seal carries no day. Nothing
//! here verifies any of it — [`CommitteeSealSource`](bdp_sync_prover::CommitteeSealSource)
//! does, in the enclave: it verifies the handle as a certificate for the
//! pool it asked to seal, under exactly the key and tag delivered, so one
//! made for another pool fails the pairing; it checks the entry names that
//! key and tag for the pool's epoch, and the seal it signs discloses all of
//! it, together with the count and fold the certificate commits to. An empty `handle_sig` is an
//! answer and not an error: the batch is sealed, no certificate exists for it,
//! and the sync completes without one —
//! and the recovery read may return one for the same batch later.
//!
//! # The call is bounded, and retried inside it
//!
//! The sync request waits on the seal, so [`FingerprintSealer`] bounds it:
//! up to `fingerprint.seal_attempts` proposals per pool, each under the
//! client's deadline plus **one** recovery read, with a growing pause
//! between them. It spends that budget only on failures a retry can fix,
//! and every proposal re-sends the **identical** request — within one sync
//! the `seal_id` is fixed — which the service answers idempotently, with
//! the attempt's original record and certificate:
//!
//! - **The answer was lost** (a timeout). The seal may well have been made,
//!   so the recovery read (`GetSealedBatch`, naming the attempt by its
//!   `seal_id`) settles it from finalized state; a certificate found there
//!   is the one the lost answer carried. Nothing found, or a read that
//!   fails, means proposing again.
//! - **The service failed transiently**: unreachable, or a status it
//!   reports as retryable.
//! - **The attempt is recorded but not certified** (an empty `handle_sig`):
//!   the committee's round or its apply did not complete, and re-sending
//!   the proposal runs the round again.
//!
//! A refusal ends the pool at once: the service refused the batch on its
//! merits or did not accept the enclave, and no retry changes that. A pool
//! still unsealed when the budget is spent is [`SealError::Unavailable`],
//! which fails the sync so the consumer runs it again.
//!
//! That re-run is a new **attempt**: the commitment sequence advanced when
//! the commitment was emitted, so the same cursor derives the same context
//! and a new `seal_id`. The service accepts a new attempt over the batch's
//! claim pool while the batch is only proposed — a seal request no longer
//! freezes the pool; settlement does — so a re-run seals every pool again,
//! the ones the failed run sealed included, as long as the pool still holds
//! exactly the records the re-run claims.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tracing::{debug, warn};

use bdp_fingerprint::{FingerprintClient, FingerprintError, SealAnswer, SealProposal};
use bdp_sync_prover::seal::{CommitteeHandle, CommitteeSealer, SealError, SealRequest};

/// The pause before the second proposal of a pool; each later one doubles it.
const FIRST_RETRY_PAUSE: Duration = Duration::from_millis(500);

/// The production [`CommitteeSealer`]: sends a proposal the enclave signed
/// to the fingerprint service, retrying within its budget (see the module
/// docs).
///
/// Every provider installs one. It shares the client the fingerprinting
/// stage claims with, so a seal goes to the same service, over the same
/// connection settings and under the same deadline as the claims it seals.
pub struct FingerprintSealer {
    client: Arc<FingerprintClient>,
    attester: [u8; 20],
    attempts: u32,
    first_pause: Duration,
}

/// What one proposal came to, short of a certificate.
enum Miss {
    /// A later proposal of the identical request can still succeed.
    Retry(String),
    /// No proposal can: the pool ends without a seal.
    Final(SealError),
}

impl std::fmt::Debug for FingerprintSealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FingerprintSealer")
            .field("attester", &hex::encode(self.attester))
            .finish_non_exhaustive()
    }
}

impl FingerprintSealer {
    /// A sealer proposing as `attester`, up to `attempts` proposals per pool
    /// (`fingerprint.seal_attempts`; at least one is always made).
    ///
    /// A proposal for any other attester is refused here rather than sent:
    /// the service would refuse it as an enclave registered under another
    /// attester.
    pub fn new(client: Arc<FingerprintClient>, attester: [u8; 20], attempts: u32) -> Self {
        Self {
            client,
            attester,
            attempts: attempts.max(1),
            first_pause: FIRST_RETRY_PAUSE,
        }
    }

    /// The same sealer pausing `first_pause` before its second proposal,
    /// doubling from there; tests set it to zero.
    #[must_use]
    pub fn with_first_pause(mut self, first_pause: Duration) -> Self {
        self.first_pause = first_pause;
        self
    }

    /// The attester this sealer proposes as.
    pub fn attester(&self) -> [u8; 20] {
        self.attester
    }

    /// The certificate an answer carries, or `None` when it carries none.
    ///
    /// The handle is built from the values **this side sent**, not from the
    /// response: the committee's signature covers the attester, the context,
    /// the seal id, the count, the fold and the pool epoch, so a certificate
    /// over a different tuple fails the pairing check the enclave then runs.
    /// The answer names no epoch: the enclave verifies the handle under the
    /// pool epoch of its own batch.
    fn handle_of(request: &SealRequest, answer: SealAnswer) -> Option<CommitteeHandle> {
        if answer.handle_sig.is_empty() {
            return None;
        }
        Some(CommitteeHandle {
            attester: request.attester,
            ctx: request.ctx,
            seal_id: request.seal_id.to_vec(),
            count: request.count,
            f_fold: request.f_fold,
            group_key: answer.group_key,
            dst: answer.dst.into_bytes(),
            signature: answer.handle_sig,
            epoch_entry: answer.epoch_entry,
        })
    }

    /// One `GetSealedBatch` for this attempt, the whole of what a timed-out
    /// proposal costs before the next one.
    async fn recover(&self, request: &SealRequest) -> Result<CommitteeHandle, Miss> {
        match self
            .client
            .get_sealed_batch(&request.ctx, request.pool_epoch, &request.seal_id)
            .await
        {
            // Recorded and certified: the certificate the lost answer carried,
            // stored on the attempt's record.
            Ok(Some(answer)) => Self::handle_of(request, answer).ok_or_else(|| {
                Miss::Retry("timed out; the attempt is recorded but not certified yet".into())
            }),
            // The proposal did not land; proposing it again is the retry.
            Ok(None) => Err(Miss::Retry(
                "timed out; the attempt was not recorded".into(),
            )),
            // Whether the proposal landed is unknown; the next proposal is
            // answered idempotently either way.
            Err(e) => Err(Miss::Retry(format!(
                "timed out; the recovery read failed: {e}"
            ))),
        }
    }

    /// One proposal of `proposal`, and the recovery read if it timed out.
    async fn propose(
        &self,
        request: &SealRequest,
        proposal: &SealProposal,
    ) -> Result<CommitteeHandle, Miss> {
        match self.client.seal_batch(proposal).await {
            Ok(answer) => Self::handle_of(request, answer)
                .ok_or_else(|| Miss::Retry("the attempt is recorded but not certified yet".into())),
            // The answer was lost, which does not mean the seal was: one read
            // of finalized state settles it.
            Err(FingerprintError::Timeout { .. }) => self.recover(request).await,
            Err(e @ FingerprintError::EnclaveRejected { .. }) => {
                Err(Miss::Final(SealError::Committee(format!(
                    "enclave rejected: {e} (is this enclave registered and active on L2 \
                     under fingerprint.attester?)"
                ))))
            }
            Err(e) if e.is_retryable() => Err(Miss::Retry(e.to_string())),
            Err(e) => Err(Miss::Final(SealError::Committee(e.to_string()))),
        }
    }
}

impl CommitteeSealer for FingerprintSealer {
    fn seal<'a>(
        &'a self,
        request: &'a SealRequest,
    ) -> Pin<Box<dyn Future<Output = Result<CommitteeHandle, SealError>> + Send + 'a>> {
        Box::pin(async move {
            if request.attester != self.attester {
                return Err(SealError::Committee(
                    "request is for another attester".into(),
                ));
            }

            let proposal = SealProposal {
                ctx: request.ctx,
                pool_epoch: request.pool_epoch,
                seal_id: request.seal_id,
                count: request.count,
                f_fold: request.f_fold,
                attester: self.attester,
                enclave_pk: request.enclave_pk,
                enclave_sig: request.enclave_sig,
            };

            debug!(
                ctx = %hex::encode(request.ctx),
                count = request.count,
                "proposing a batch seal",
            );

            let mut pause = self.first_pause;
            let mut last = String::new();
            for attempt in 1..=self.attempts {
                if attempt > 1 {
                    tokio::time::sleep(pause).await;
                    pause = pause.saturating_mul(2);
                }
                match self.propose(request, &proposal).await {
                    Ok(handle) => return Ok(handle),
                    Err(Miss::Final(e)) => return Err(e),
                    Err(Miss::Retry(why)) => {
                        // The last miss is reported once, by the prover, as
                        // the pool's outcome.
                        if attempt < self.attempts {
                            warn!(
                                ctx = %hex::encode(&request.ctx[..8]),
                                pool_epoch = request.pool_epoch,
                                attempt,
                                of = self.attempts,
                                reason = %why,
                                "batch seal not obtained, proposing again",
                            );
                        }
                        last = why;
                    }
                }
            }
            Err(SealError::Unavailable(format!(
                "no certificate after {} proposals: {last}",
                self.attempts
            )))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CTX: [u8; 32] = [0xC7; 32];

    fn seal_id() -> [u8; 32] {
        [0x51; 32]
    }

    fn client() -> Arc<FingerprintClient> {
        Arc::new(
            bdp_fingerprint::FingerprintClient::new(
                &bdp_fingerprint::FingerprintConfig::new("127.0.0.1:9091").expect("valid endpoint"),
            )
            .expect("plaintext needs no TLS setup"),
        )
    }

    #[test]
    fn test_an_answer_without_a_certificate_seals_nothing() {
        let request = SealRequest {
            attester: [0xA7; 20],
            ctx: CTX,
            pool_epoch: 7,
            seal_id: seal_id(),
            count: 3,
            f_fold: [0xF0; 32],
            enclave_pk: [0x42; 32],
            enclave_sig: [0x5A; 64],
        };
        let answer = SealAnswer {
            applied_height: 12,
            group_key: vec![0xAA; 96],
            dst: "PSO-FP-v1-SEAL_BLS12381G1_XMD:SHA-256_SSWU_RO_".to_string(),
            handle_sig: Vec::new(),
            epoch_entry: None,
        };
        assert!(
            FingerprintSealer::handle_of(&request, answer.clone()).is_none(),
            "an empty handle_sig is no certificate, and no error either",
        );

        // With one, the handle names what this side sent and carries the key
        // and tag the enclave will verify under.
        let handle = FingerprintSealer::handle_of(
            &request,
            SealAnswer {
                handle_sig: vec![0xBB; 48],
                ..answer.clone()
            },
        )
        .expect("a certificate");
        assert_eq!(handle.attester, request.attester);
        assert_eq!(handle.ctx, request.ctx);
        assert_eq!(handle.seal_id, request.seal_id.to_vec());
        // The count and the fold come from the request, not the response:
        // the committee signed the values this side sent, so a certificate
        // over any other tuple fails the pairing check in the enclave.
        assert_eq!(
            (handle.count, handle.f_fold),
            (request.count, request.f_fold)
        );
        assert_eq!(handle.group_key, vec![0xAA; 96]);
        assert_eq!(
            handle.dst,
            b"PSO-FP-v1-SEAL_BLS12381G1_XMD:SHA-256_SSWU_RO_"
        );
        assert_eq!(handle.signature, vec![0xBB; 48]);
        assert_eq!(handle.epoch_entry, None, "the answer carried no entry");

        // An entry travels into the handle untouched: the enclave checks it.
        let entry = bdp_sync_prover::seal::stand_in::StandInCommittee::new(1, 7).epoch_entry();
        let handle = FingerprintSealer::handle_of(
            &request,
            SealAnswer {
                handle_sig: vec![0xBB; 48],
                epoch_entry: Some(entry.clone()),
                ..answer
            },
        )
        .expect("a certificate");
        assert_eq!(handle.epoch_entry, Some(entry));
    }

    #[tokio::test]
    async fn test_a_request_for_another_attester_is_not_sent() {
        // The service would refuse it as an enclave registered under another
        // attester; it is refused here rather than sent to be refused there.
        let attester = [0xA7; 20];
        let sealer = FingerprintSealer::new(client(), attester, 3);
        assert_eq!(sealer.attester(), attester);

        let request = SealRequest {
            attester: [0xB0; 20],
            ctx: CTX,
            pool_epoch: 7,
            seal_id: seal_id(),
            count: 1,
            f_fold: [0xF0; 32],
            enclave_pk: [0x42; 32],
            enclave_sig: [0x5A; 64],
        };
        // Nothing is listening, so reaching the network would hang until the
        // deadline; this must not reach it at all.
        assert!(matches!(
            sealer.seal(&request).await,
            Err(SealError::Committee(_))
        ));
    }
}
