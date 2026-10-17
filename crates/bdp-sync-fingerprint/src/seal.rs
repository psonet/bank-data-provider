//! Proposing a batch seal to the deduplication committee (RFC-0015).
//!
//! This is the other half of the fingerprint stage. The stage claims records
//! under a context, one page at a time; when the sync finishes, the prover
//! tallies what the whole batch won and asks for a seal over it. What travels
//! is a statement the service can check against its own finalized claims —
//! how many distinct fingerprints the batch won and their fold — signed by the
//! **organisation's attester key**, the identity L2's registry lists.
//!
//! ```text
//! seal_request_message = "pso-fp-seal-request-v2" ‖ ctx(32) ‖ seal_id(32)
//!                        ‖ u64le(count) ‖ f_fold(32)
//! attester_sig         = secp256k1 recoverable ECDSA over keccak256(message),
//!                        r(32) ‖ s(32) ‖ v(1), low-s, no EIP-191 prefix
//! ```
//!
//! The service holds no public key for anyone: it recovers the signer's
//! Ethereum address from that signature and requires it to equal the
//! `attester` the request declares *and* to be an attester it accepts. So all
//! four values that decide what the seal is — the cursor, the attempt, the
//! count and the fold — are inside the signature, and a request altered in
//! flight authenticates as nobody.
//!
//! The key signs either here, loaded from `fingerprint.attester_key_file`,
//! or in a remote signing service named by `fingerprint.attester_signer`,
//! which holds it so this process never does; the signature is the same
//! bytes either way. A deployment with neither proposes the same request
//! **unsigned**, with an empty `attester_sig`. A
//! service configured not to authenticate attesters (`attesters {
//! authenticate = false }`) accepts it and records the declared attester as
//! is; any other refuses it, and the pool ends without a seal.
//!
//! # What comes back, and what is done with it
//!
//! The committee's certificate: the signing epoch it certified under, the day
//! it established, the group key, tag and signature the handle is verified
//! under, and the signing epoch's directory entry, which says that key is the
//! committee's for that epoch. Nothing here verifies any of it —
//! [`CommitteeSealSource`](bdp_sync_prover::CommitteeSealSource) does, in the
//! enclave, under exactly the key and tag delivered, checks the entry names
//! that key, and the seal it signs discloses all of it, together with the
//! count and fold the certificate commits to. An empty `handle_sig` is an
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
//! - **The attester signer did not sign**: a remote signer that is
//!   unreachable, slow or refuses the credential costs the attempt, and the
//!   next one asks it again. The request is signed once, so a signer that
//!   answered is not asked again for the proposals after it.
//!
//! A refusal ends the pool at once: the service refused the batch on its
//! merits or did not accept the attester, and no retry changes that. A pool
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

use bdp_fingerprint::{
    FingerprintClient, FingerprintError, SealAnswer, SealProposal, ATTESTER_SIG_LEN,
};
use bdp_sync_prover::seal::{CommitteeHandle, CommitteeSealer, SealError, SealRequest};
use bdp_sync_prover::{attester_prehash, AttesterSigner};

/// Domain tag of the bytes an attester signs to ask for a seal, distinct from
/// the handle's so neither statement can ever be replayed as the other.
pub const SEAL_REQUEST_DOMAIN: &[u8] = b"pso-fp-seal-request-v2";

/// The canonical bytes an attester signs on a seal proposal.
///
/// ```text
/// "pso-fp-seal-request-v2" ‖ ctx(32) ‖ seal_id(32) ‖ u64le(count) ‖ f_fold(32) ‖ u32le(fs_epoch)
/// ```
///
/// **A cross-repo wire contract**: the fingerprint service rebuilds these
/// bytes from the request's own fields, Keccak-256-hashes them and recovers
/// the signer (`fp-core`'s `seal::seal_request_message`). A byte of drift
/// refuses every seal. Little-endian `count`, like the handle message and for
/// the same reason — this is the consumer-facing format, not any repo's
/// internal convention. `seal_id` is fixed-width here, not length-prefixed as
/// in the handle, because the service requires exactly 32 bytes before
/// anything is verified.
pub fn seal_request_message(
    ctx: &[u8; 32],
    seal_id: &[u8; 32],
    count: u64,
    f_fold: &[u8; 32],
    fs_epoch: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(SEAL_REQUEST_DOMAIN.len() + 32 + 32 + 8 + 32 + 4);
    out.extend_from_slice(SEAL_REQUEST_DOMAIN);
    out.extend_from_slice(ctx);
    out.extend_from_slice(seal_id);
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(f_fold);
    out.extend_from_slice(&fs_epoch.to_le_bytes());
    out
}

/// The pause before the second proposal of a pool; each later one doubles it.
const FIRST_RETRY_PAUSE: Duration = Duration::from_millis(500);

/// The production [`CommitteeSealer`]: signs a proposal as the
/// organisation's attester, when the deployment holds an attester
/// credential, and sends it to the fingerprint service, retrying within its
/// budget (see the module docs).
///
/// `S` is what signs: the attester key held in this process, a signing
/// service that holds it instead, or
/// [`NoSigner`](bdp_sync_prover::NoSigner) for a deployment that proposes
/// unsigned.
///
/// Every provider installs one. It shares the client the fingerprinting
/// stage claims with, so a seal goes to the same service, over the same
/// connection settings and under the same deadline as the claims it seals.
pub struct FingerprintSealer<S> {
    client: Arc<FingerprintClient>,
    /// `None`: proposals go unsigned.
    signer: Option<S>,
    attester: [u8; 20],
    attempts: u32,
    first_pause: Duration,
}

/// The certificate an answer carries, or `None` when it carries none.
///
/// The handle is built from the values **this side sent**, not from the
/// response: the committee's signature covers the attester, the context,
/// the seal id and — since the v3 handle message — the count and the
/// fold, so a certificate over a different tuple fails the pairing check
/// the enclave then runs. There is nothing to echo-check that the
/// signature does not already bind.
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
        fs_epoch: answer.fs_epoch,
        group_key: answer.group_key,
        dst: answer.dst.into_bytes(),
        signature: answer.handle_sig,
        worldwide_day: answer.worldwide_day,
        epoch_entry: answer.epoch_entry,
    })
}

/// What one proposal came to, short of a certificate.
enum Miss {
    /// A later proposal of the identical request can still succeed.
    Retry(String),
    /// No proposal can: the pool ends without a seal.
    Final(SealError),
}

impl<S: AttesterSigner> std::fmt::Debug for FingerprintSealer<S> {
    // The signer is not printed: the attester is all there is to show, and a
    // signer's own fields may hold a credential.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FingerprintSealer")
            .field("attester", &hex::encode(self.attester))
            .field("signs", &self.signs())
            .finish_non_exhaustive()
    }
}

impl<S: AttesterSigner> FingerprintSealer<S> {
    /// A sealer proposing as `attester`, signing through `signer` or
    /// unsigned without one, up to `attempts` proposals per pool
    /// (`fingerprint.seal_attempts`; at least one is always made).
    ///
    /// `attester` must be `signer`'s own address — it is the identity the
    /// request declares, and the service recovers the signer and compares —
    /// which the binary establishes at startup by refusing to start
    /// otherwise. A proposal for any other attester is refused here rather
    /// than sent.
    pub fn new(
        client: Arc<FingerprintClient>,
        signer: Option<S>,
        attester: [u8; 20],
        attempts: u32,
    ) -> Self {
        Self {
            client,
            signer,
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

    /// Whether this sealer signs its proposals.
    pub fn signs(&self) -> bool {
        self.signer.is_some()
    }

    /// The attester signature `proposal` goes out with: `None` unsigned,
    /// else the one `signed` holds or, the first time, the signer's.
    ///
    /// Signed once per pool, then re-sent with every proposal of it: the
    /// request is identical each time, so is the signature. A signer that
    /// fails costs the attempt and is asked again on the next one — an
    /// unreachable signer is a failure a retry can fix, and so is a
    /// credential the operator replaces, so neither ends the pool without
    /// a seal.
    async fn attester_sig(
        &self,
        request: &SealRequest,
        signed: &mut Option<[u8; ATTESTER_SIG_LEN]>,
    ) -> Result<Option<[u8; ATTESTER_SIG_LEN]>, Miss> {
        let Some(signer) = &self.signer else {
            return Ok(None);
        };
        if let Some(sig) = *signed {
            return Ok(Some(sig));
        }
        let prehash = attester_prehash(&seal_request_message(
            &request.ctx,
            &request.seal_id,
            request.count,
            &request.f_fold,
            request.fs_epoch,
        ));
        let sig = signer
            .sign_prehash(prehash)
            .await
            .map_err(|e| Miss::Retry(format!("the attester signer did not sign: {e}")))?;
        *signed = Some(sig);
        Ok(Some(sig))
    }

    /// One `GetSealedBatch` for this attempt, the whole of what a timed-out
    /// proposal costs before the next one.
    async fn recover(&self, request: &SealRequest) -> Result<CommitteeHandle, Miss> {
        match self
            .client
            .get_sealed_batch(&request.ctx, request.fs_epoch, &request.seal_id)
            .await
        {
            // Recorded and certified: the certificate the lost answer carried,
            // stored on the attempt's record.
            Ok(Some(answer)) => handle_of(request, answer).ok_or_else(|| {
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
            Ok(answer) => handle_of(request, answer)
                .ok_or_else(|| Miss::Retry("the attempt is recorded but not certified yet".into())),
            // The answer was lost, which does not mean the seal was: one read
            // of finalized state settles it.
            Err(FingerprintError::Timeout { .. }) => self.recover(request).await,
            Err(e @ FingerprintError::AttesterRejected { .. }) => {
                let hint = if self.signs() {
                    ""
                } else {
                    " (the proposal was unsigned: neither fingerprint.attester_key_file nor \
                     fingerprint.attester_signer, which only a service that does not \
                     authenticate attesters accepts)"
                };
                Err(Miss::Final(SealError::Committee(format!(
                    "attester rejected: {e}{hint}"
                ))))
            }
            Err(e) if e.is_retryable() => Err(Miss::Retry(e.to_string())),
            Err(e) => Err(Miss::Final(SealError::Committee(e.to_string()))),
        }
    }
}

impl<S: AttesterSigner> CommitteeSealer for FingerprintSealer<S> {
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

            debug!(
                ctx = %hex::encode(request.ctx),
                count = request.count,
                signed = self.signs(),
                "proposing a batch seal",
            );

            let mut pause = self.first_pause;
            let mut last = String::new();
            let mut signed = None;
            for attempt in 1..=self.attempts {
                if attempt > 1 {
                    tokio::time::sleep(pause).await;
                    pause = pause.saturating_mul(2);
                }
                let outcome = match self.attester_sig(request, &mut signed).await {
                    Ok(attester_sig) => {
                        let proposal = SealProposal {
                            ctx: request.ctx,
                            fs_epoch: request.fs_epoch,
                            seal_id: request.seal_id,
                            count: request.count,
                            f_fold: request.f_fold,
                            attester: self.attester,
                            attester_sig,
                        };
                        self.propose(request, &proposal).await
                    }
                    Err(miss) => Err(miss),
                };
                match outcome {
                    Ok(handle) => return Ok(handle),
                    Err(Miss::Final(e)) => return Err(e),
                    Err(Miss::Retry(why)) => {
                        // The last miss is reported once, by the prover, as
                        // the pool's outcome.
                        if attempt < self.attempts {
                            warn!(
                                ctx = %hex::encode(&request.ctx[..8]),
                                pool_epoch = request.fs_epoch,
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
    use bdp_sync_prover::AttesterKey;

    /// The 20-byte attester and 32-byte cursor of the cross-repo pin, and the
    /// seal id they go with — the same fixed values the fingerprint
    /// service's `fp-core::seal` tests use.
    const CTX: [u8; 32] = [0xC7; 32];
    const SEAL_ID_HEX: &str = "10c3e8b104695f5a9ec6401c657e31d8f7bccd06bdd6e0878a1f5f34fe05369b";

    /// The vector's seal id, shared with the service's tests as opaque
    /// bytes (it was `seal_id(CTX, 5)` under the v1 derivation).
    fn seal_id() -> [u8; 32] {
        hex::decode(SEAL_ID_HEX)
            .expect("hex")
            .try_into()
            .expect("32 bytes")
    }

    /// **Byte-for-byte pin of what the attester signs.** The verifier is the
    /// fingerprint service, which rebuilds these bytes from the request's own
    /// fields and recovers the signer from them; a byte of drift refuses every
    /// seal this provider proposes. The vector is the one pinned on that side
    /// (`fp-core`, `seal::tests::seal_request_message_layout_is_pinned`).
    #[test]
    fn test_the_seal_request_message_matches_the_service_vector() {
        assert_eq!(hex::encode(seal_id()), SEAL_ID_HEX, "the seal id");
        let msg = seal_request_message(&CTX, &seal_id(), 42, &[0xF0; 32], 7);
        assert_eq!(msg.len(), 22 + 32 + 32 + 8 + 32 + 4);
        assert_eq!(&msg[..22], b"pso-fp-seal-request-v2");
        assert_eq!(&msg[22..54], &CTX, "loader_context");
        assert_eq!(&msg[54..86], &seal_id(), "seal_id");
        assert_eq!(&msg[86..94], &42u64.to_le_bytes(), "u64le count");
        assert_eq!(&msg[94..126], &[0xF0; 32], "f_fold");
        assert_eq!(&msg[126..], &7u32.to_le_bytes(), "u32le fs_epoch");
        assert_eq!(
            hex::encode(&msg),
            "70736f2d66702d7365616c2d726571756573742d7632\
             c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7\
             10c3e8b104695f5a9ec6401c657e31d8f7bccd06bdd6e0878a1f5f34fe05369b\
             2a00000000000000\
             f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0\
             07000000"
                .replace(['\n', ' '], "")
        );
    }

    #[test]
    fn test_every_field_of_the_request_message_is_bound() {
        // A seal cannot be re-pointed at another cursor, attempt, count or
        // fold under one signature: each of the four moves the bytes signed.
        let base = seal_request_message(&CTX, &seal_id(), 42, &[0xF0; 32], 7);
        assert_ne!(
            base,
            seal_request_message(&[0xC8; 32], &seal_id(), 42, &[0xF0; 32], 7)
        );
        assert_ne!(
            base,
            seal_request_message(&CTX, &[0u8; 32], 42, &[0xF0; 32], 7)
        );
        assert_ne!(
            base,
            seal_request_message(&CTX, &seal_id(), 43, &[0xF0; 32], 7)
        );
        assert_ne!(
            base,
            seal_request_message(&CTX, &seal_id(), 42, &[0xF1; 32], 7)
        );
        assert_ne!(
            base,
            seal_request_message(&CTX, &seal_id(), 42, &[0xF0; 32], 8)
        );
        // And it is not the handle message: the domain tags differ, so the
        // committee's statement and the proposer's cannot be confused.
        assert_ne!(
            &base[..16],
            &bdp_sync_prover::seal::handle_message(
                &[0xA7; 20],
                &CTX,
                &seal_id(),
                42,
                &[0xF0; 32],
                9,
                20_331
            )[..16]
        );
    }

    /// The producer's half of the service's rule, checked with the recovery
    /// the service itself performs: `keccak256` of the canonical bytes, no
    /// EIP-191 prefix, low-s, `v ∈ {27, 28}`, and the address is the last 20
    /// bytes of `keccak256` over the uncompressed public key.
    #[test]
    fn test_the_signature_recovers_the_attesters_address() {
        use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
        use sha3::{Digest, Keccak256};

        let key = AttesterKey::from_seed([0x11; 32]).expect("a valid secp256k1 scalar");
        let message = seal_request_message(&CTX, &seal_id(), 7, &[0xAB; 32], 7);
        let sig = key.sign_message(&message);

        assert_eq!(sig.len(), 65);
        assert!(matches!(sig[64], 27 | 28), "v is Ethereum's, not raw");
        let signature = Signature::from_slice(&sig[..64]).expect("well-formed scalars");
        assert!(
            signature.normalize_s().is_none(),
            "already the low-s half; high-s is the same signature twice and is refused",
        );
        let recovered = VerifyingKey::recover_from_prehash(
            &Keccak256::digest(&message),
            &signature,
            RecoveryId::try_from(sig[64] - 27).expect("a recovery id"),
        )
        .expect("the signer is recoverable");
        let uncompressed = recovered.to_encoded_point(false);
        let address = &Keccak256::digest(&uncompressed.as_bytes()[1..])[12..];
        assert_eq!(
            address,
            key.address().as_bytes(),
            "the address the service recovers is this key's",
        );

        // A single altered byte of the request recovers somebody else.
        let tampered = seal_request_message(&CTX, &seal_id(), 8, &[0xAB; 32], 7);
        let other = VerifyingKey::recover_from_prehash(
            &Keccak256::digest(&tampered),
            &signature,
            RecoveryId::try_from(sig[64] - 27).expect("a recovery id"),
        );
        assert!(
            other.map_or(true, |k| k != recovered),
            "a count altered after signing must not recover this attester",
        );
    }

    #[test]
    fn test_an_answer_without_a_certificate_seals_nothing() {
        let request = SealRequest {
            attester: [0xA7; 20],
            ctx: CTX,
            fs_epoch: 7,
            seal_id: seal_id(),
            count: 3,
            f_fold: [0xF0; 32],
        };
        let answer = SealAnswer {
            applied_height: 12,
            fs_epoch: 9,
            worldwide_day: 20_260_910,
            group_key: vec![0xAA; 96],
            dst: "PSO-FP-v1-SEAL_BLS12381G1_XMD:SHA-256_SSWU_RO_".to_string(),
            handle_sig: Vec::new(),
            epoch_entry: None,
        };
        assert!(
            handle_of(&request, answer.clone()).is_none(),
            "an empty handle_sig is no certificate, and no error either",
        );

        // With one, the handle names what this side sent and carries the key
        // and tag the enclave will verify under.
        let handle = handle_of(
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
        assert_eq!((handle.fs_epoch, handle.worldwide_day), (9, 20_260_910));
        assert_eq!(handle.group_key, vec![0xAA; 96]);
        assert_eq!(
            handle.dst,
            b"PSO-FP-v1-SEAL_BLS12381G1_XMD:SHA-256_SSWU_RO_"
        );
        assert_eq!(handle.signature, vec![0xBB; 48]);
        assert_eq!(handle.epoch_entry, None, "the answer carried no entry");

        // An entry travels into the handle untouched: the enclave checks it.
        let entry = bdp_sync_prover::seal::stand_in::StandInCommittee::new(1, 9).epoch_entry();
        let handle = handle_of(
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
        // The identity is declared in the request and recovered from the
        // signature; a proposal this key cannot authenticate is refused here
        // rather than sent to be refused there.
        let key = AttesterKey::from_seed([0x11; 32]).expect("a valid secp256k1 scalar");
        let attester = *key.address().as_bytes();
        let client = Arc::new(
            bdp_fingerprint::FingerprintClient::new(
                &bdp_fingerprint::FingerprintConfig::new("127.0.0.1:9091").expect("valid endpoint"),
            )
            .expect("plaintext needs no TLS setup"),
        );
        let sealer = FingerprintSealer::new(client, Some(key), attester, 3);
        assert_eq!(sealer.attester(), attester);
        assert!(sealer.signs());

        let request = SealRequest {
            attester: [0xB0; 20],
            ctx: CTX,
            fs_epoch: 7,
            seal_id: seal_id(),
            count: 1,
            f_fold: [0xF0; 32],
        };
        // Nothing is listening, so reaching the network would hang until the
        // deadline; this must not reach it at all.
        assert!(matches!(
            sealer.seal(&request).await,
            Err(SealError::Committee(_))
        ));
    }

    #[test]
    fn test_the_sealer_prints_no_key_material() {
        let key = AttesterKey::from_seed([0x11; 32]).expect("a valid secp256k1 scalar");
        let attester = *key.address().as_bytes();
        let client = Arc::new(
            bdp_fingerprint::FingerprintClient::new(
                &bdp_fingerprint::FingerprintConfig::new("127.0.0.1:9091").expect("valid endpoint"),
            )
            .expect("plaintext needs no TLS setup"),
        );
        let shown = format!(
            "{:?}",
            FingerprintSealer::new(client, Some(key), attester, 3)
        );
        assert!(shown.contains(&hex::encode(attester)));
        assert!(!shown.contains("11111111"), "the seed is not printable");
    }
}
