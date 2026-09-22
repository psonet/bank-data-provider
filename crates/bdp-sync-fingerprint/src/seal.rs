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
//! # The call is bounded
//!
//! [`CommitteeSealer`] requires it: the seal happens inside the sync's
//! RFC-0012 lease, so a call that does not return holds the account's lease
//! until it expires and no other instance can sync that account meanwhile.
//! The budget here is the client's deadline plus **one** recovery read.
//!
//! That read is what a timeout costs rather than a re-proposal. A `SealBatch`
//! that timed out may well have sealed — the answer was lost, not the seal —
//! and the certificate is recoverable from finalized state
//! (`GetSealedBatch`), byte-identical, because the committee re-signs a
//! message rebuilt from the record's own facts and threshold BLS is
//! deterministic.
//!
//! Proposing again is not a second attempt at the same thing: the id is the
//! *batch's*, derived from the context and the commitment sequence, and both
//! are stable until the batch commits. So an honest re-run of a failed sync
//! sends the identical `(ctx, seal_id, count, f_fold)` tuple, which the
//! service answers idempotently; a re-proposal whose tuple differs over a
//! cursor already sealed is equivocation, refused, and that batch completes
//! uncertified.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use tracing::debug;

use bdp_fingerprint::{FingerprintClient, FingerprintError, SealAnswer, SealProposal};
use bdp_sync_prover::seal::{CommitteeHandle, CommitteeSealer, SealError, SealRequest};
use bdp_sync_prover::AttesterKey;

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

/// The production [`CommitteeSealer`]: signs a proposal with the
/// organisation's attester key and sends it to the fingerprint service.
///
/// Installed in place of `NotServedYet` when the deployment holds an attester
/// key (`fingerprint.attester_key_file`). It shares the client the
/// fingerprinting stage claims with, so a seal goes to the same service, over
/// the same connection settings and under the same deadline as the claims it
/// seals.
pub struct FingerprintSealer {
    client: Arc<FingerprintClient>,
    key: AttesterKey,
    attester: [u8; 20],
}

impl std::fmt::Debug for FingerprintSealer {
    // The key prints as its address and nothing else; see `AttesterKey`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FingerprintSealer")
            .field("attester", &hex::encode(self.attester))
            .finish_non_exhaustive()
    }
}

impl FingerprintSealer {
    /// A sealer proposing as `attester`, signing with `key`.
    ///
    /// `attester` must be `key`'s own address — it is the identity the request
    /// declares, and the service recovers the signer and compares — which the
    /// binary establishes at startup by refusing to start otherwise. A
    /// proposal for any other attester is refused here rather than sent.
    pub fn new(client: Arc<FingerprintClient>, key: AttesterKey, attester: [u8; 20]) -> Self {
        Self {
            client,
            key,
            attester,
        }
    }

    /// The attester this sealer proposes as.
    pub fn attester(&self) -> [u8; 20] {
        self.attester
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

    /// One `GetSealedBatch`, the whole of what a timed-out proposal costs.
    async fn recover(&self, request: &SealRequest) -> Result<Option<CommitteeHandle>, SealError> {
        match self
            .client
            .get_sealed_batch(&request.ctx, request.fs_epoch)
            .await
        {
            // Sealed and certified: the same certificate the lost answer
            // carried, re-signed deterministically over the same message.
            Ok(Some(answer)) => Self::handle_of(request, answer).map(Some).ok_or_else(|| {
                SealError::Committee(
                    "timed out; the batch is sealed but carries no certificate".into(),
                )
            }),
            // Not sealed: the proposal did not land, and it is not this
            // sealer's business to decide when to try again — the next sync of
            // this account re-derives the same context and proposes afresh.
            Ok(None) => Err(SealError::Committee(
                "timed out; the batch is not sealed".into(),
            )),
            Err(e) => Err(SealError::Committee(format!(
                "timed out; the recovery read failed: {e}"
            ))),
        }
    }
}

impl CommitteeSealer for FingerprintSealer {
    fn seal<'a>(
        &'a self,
        request: &'a SealRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Option<CommitteeHandle>, SealError>> + Send + 'a>> {
        Box::pin(async move {
            if request.attester != self.attester {
                return Err(SealError::Committee(
                    "request is for another attester".into(),
                ));
            }

            let proposal = SealProposal {
                ctx: request.ctx,
                fs_epoch: request.fs_epoch,
                seal_id: request.seal_id,
                count: request.count,
                f_fold: request.f_fold,
                attester: self.attester,
                attester_sig: self.key.sign_message(&seal_request_message(
                    &request.ctx,
                    &request.seal_id,
                    request.count,
                    &request.f_fold,
                    request.fs_epoch,
                )),
            };

            debug!(
                ctx = %hex::encode(request.ctx),
                count = request.count,
                "proposing a batch seal",
            );

            match self.client.seal_batch(&proposal).await {
                Ok(answer) => Ok(Self::handle_of(request, answer)),
                // The answer was lost, which does not mean the seal was: one
                // read of finalized state settles it, and it is the only
                // retry this call is allowed.
                Err(FingerprintError::Timeout { .. }) => self.recover(request).await,
                Err(e @ FingerprintError::AttesterRejected { .. }) => {
                    Err(SealError::Committee(format!("attester rejected: {e}")))
                }
                Err(e) => Err(SealError::Committee(e.to_string())),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let sealer = FingerprintSealer::new(client, key, attester);
        assert_eq!(sealer.attester(), attester);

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
        let shown = format!("{:?}", FingerprintSealer::new(client, key, attester));
        assert!(shown.contains(&hex::encode(attester)));
        assert!(!shown.contains("11111111"), "the seed is not printable");
    }
}
