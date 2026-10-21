//! The fingerprinting decorator and the types it threads through the pipeline.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use tracing::{debug, warn};

use bdp_fingerprint::{
    ClaimPage, FingerprintClient, FingerprintError, FingerprintOutcome, FingerprintRequestItem,
    RecordFingerprint, UnsignedClaimPage,
};
use bdp_integration::error::DomainError;
use bdp_integration::transaction::{After, Transaction, TransactionChange};
use bdp_integration::types::Money;
use bdp_integration::{
    BatchInfo, BatchLoadingState, ChangeBatch, LoadingOptions, TransactionSyncIntegration,
};
use bdp_metrics::{Metrics, OutcomeLabel};
use bdp_sync_commitment::CommitmentChange;
use bdp_sync_exchange_rate::{HasRecord, HasSettlement};
use bdp_sync_prover::{Claim, ProvedChange, RequestSigner};

use crate::claim::{self, ClaimRequest, NotFingerprinted};

/// Domain separation for batch-context derivation, so no other hash over the
/// same bytes can coincide with a context. Named in the deduplication network's
/// own tag style, since the derivation is a contract shared with it.
const CTX_DOMAIN: &[u8] = b"PSO-FP-v1-BDP-CTX";

/// How many more times a page is asked for when the answer leaves a record
/// out or cuts its fingerprint short. A re-ask under the same context
/// re-claims idempotently.
const INCOMPLETE_ANSWER_RETRIES: usize = 2;

/// A change carrying the fingerprint of the record it concerns, or the reason
/// it has none.
///
/// A reason rather than a bare absence, and a `Result` rather than two fields,
/// because every record has exactly one of the two: pairing them in one value
/// makes "absent, and nobody recorded why" unrepresentable instead of merely
/// discouraged.
///
/// An `Err` is the common case rather than the exceptional one — see the crate
/// docs.
#[derive(Debug, Clone)]
pub struct FingerprintedChange<C> {
    /// The change this stage received.
    pub change: C,
    /// The record's claim — its fingerprint and the amount the seal totals
    /// for it — or why it has none.
    pub claim: Result<Claimed, NotFingerprinted>,
    /// The deduplication context the record was claimed under (RFC-0015):
    /// what a batch seal is made for.
    pub ctx: [u8; 32],
}

/// What a claimed record carries: the fingerprint the service recorded,
/// and the amount the seal totals for it — the record's settlement amount
/// (RFC-0017), decided once by [`claim::request_for`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claimed {
    /// The record's fingerprint.
    pub fingerprint: RecordFingerprint,
    /// The record's amount in the request's settlement currency.
    pub amount: Money,
}

impl<C: ProvedChange> bdp_sync_prover::signing::ClaimedRecord for FingerprintedChange<C> {
    fn claimed(&self) -> Option<Claim> {
        // The fingerprint is the claim's identity, not an attribute of it: the
        // seal's count and fold range over the distinct fingerprints the batch
        // won, so a record with none is not in the batch at all.
        let Ok(Claimed {
            fingerprint,
            amount,
        }) = &self.claim
        else {
            return None;
        };
        if let TransactionChange::Removed { .. } = &self.change.commitment_change().change {
            return None;
        }
        Some(Claim {
            ctx: self.ctx,
            pool_epoch: fingerprint.pool_epoch(),
            fingerprint: *fingerprint.as_bytes(),
            units: amount.base,
            atto: amount.atto,
        })
    }
}

impl<C: HasRecord> HasRecord for FingerprintedChange<C> {
    fn record(&self) -> Option<&Transaction> {
        self.change.record()
    }
}

impl<C: ProvedChange> ProvedChange for FingerprintedChange<C> {
    fn commitment_change(&self) -> &CommitmentChange<TransactionChange> {
        self.change.commitment_change()
    }
}

/// Per-batch state: the batch's starting position, plus the inner stage's own state.
///
/// The starting position is what the context is derived from, so it travels with
/// the batch — every page of one batch derives the same context from the same
/// `after`, rather than one page minting a value the others inherit.
#[derive(Debug)]
pub struct FingerprintBatchInfo<BI> {
    /// Where this batch started: the cursor being resumed from, or the initial
    /// load's start instant.
    pub after: After,
    /// The wrapped stage's batch state.
    pub inner: BI,
}

impl<BI: BatchInfo> BatchInfo for FingerprintBatchInfo<BI> {
    fn try_from_after(after: After) -> Result<Self, DomainError> {
        Ok(Self {
            after: after.clone(),
            inner: BI::try_from_after(after)?,
        })
    }
}

/// Derive the deduplication context for one batch.
///
/// The settled protocol defines it as
///
/// ```text
/// ctx = batch_id = hash(attester ‖ prev_cursor)
/// ```
///
/// and this is that, with `prev_cursor` spelled out as what a batch's starting
/// position actually is here:
///
/// ```text
/// ctx          = SHA-256( CTX_DOMAIN ‖ attester ‖ prev_cursor )
/// prev_cursor  = kind ‖ lp(consent_id) ‖ lp(account_id) ‖ lp(position)
/// kind         = 0x01 resumed cursor · 0x02 initial load
/// position     = the cursor's bytes, or the start instant as i64 big-endian
/// lp(x)        = len(x) as u64 big-endian ‖ x
/// ```
///
/// The attester is bound in because two SRAs must never share a claim pool, and
/// the starting position because a batch *is* its starting cursor — which is
/// also what keeps this off the clock. A retried sync re-derives the same
/// context and its records re-claim idempotently; deriving from the current
/// instant would mint a fresh context per attempt and lose every record of the
/// retry to the attempt that failed, for the full claim window, with no way to
/// recover what was stranded there.
///
/// # What `prev_cursor` is here, and why it is qualified
///
/// The protocol assumes one cursor chain per attester: `prev_cursor →
/// collect_txs → next_cursor`, the chosen attempt's `next_cursor` becoming the
/// next batch's `prev_cursor`. This provider has no such chain. Its cursor is
/// per `(consent_id, account_id)` and opaque to it — RFC-0005 keys stored state
/// by that triple precisely because the cursor alone does not identify anything
/// — so hashing the bare cursor would give two accounts of one SRA the same
/// context whenever their providers' cursors coincided, merging two batches'
/// claim pools into one that the service would bind to a single owner.
///
/// Qualifying the cursor with the consent and account is therefore not an
/// embellishment of the formula but a statement of which starting position is
/// meant, in a provider whose batches are per-account. If the batch boundary
/// moves to the consumer — which owns the ingestion this provider only ever
/// sees one account of — the context should come in on the request and this
/// derivation should go away entirely.
///
/// The `kind` byte covers the other thing the chain model assumes: that a
/// starting cursor always exists. An initial load has none, and the byte keeps
/// a date-started batch from ever colliding with a cursor-started one.
///
/// # Cross-repo contract
///
/// The protocol pins neither the hash nor the encoding, so both are pinned
/// here: SHA-256, which this pipeline already uses everywhere, under a domain
/// tag in the network's own style so that no other hash over the same bytes can
/// ever coincide with a context. Length-prefixing is what makes the qualified
/// cursor unambiguous — without it `("ab", "c")` and `("a", "bc")` are the same
/// preimage. A consumer deriving this value independently must reproduce these
/// bytes exactly; a single byte of disagreement is a silently split claim pool.
fn derive_ctx(attester: &[u8; 20], consent_id: &str, account_id: &str, after: &After) -> [u8; 32] {
    /// Distinguishes a resumed cursor from an initial load's start instant.
    const KIND_CURSOR: u8 = 0x01;
    const KIND_INITIAL_LOAD: u8 = 0x02;

    let (kind, position): (u8, Vec<u8>) = match after {
        After::Cursor(cursor) => (KIND_CURSOR, cursor.as_bytes().to_vec()),
        After::StartDate(start) => (KIND_INITIAL_LOAD, start.timestamp().to_be_bytes().to_vec()),
    };

    // `prev_cursor`: this batch's starting position, qualified by the account
    // whose cursor it is.
    let mut prev_cursor = vec![kind];
    for part in [consent_id.as_bytes(), account_id.as_bytes(), &position] {
        prev_cursor.extend_from_slice(&(part.len() as u64).to_be_bytes());
        prev_cursor.extend_from_slice(part);
    }

    let mut hasher = Sha256::new();
    hasher.update(CTX_DOMAIN);
    hasher.update(attester);
    hasher.update(&prev_cursor);
    hasher.finalize().into()
}

/// Fingerprinting pipeline stage.
///
/// Wraps any stage whose changes expose a record and adds that record's
/// fingerprint. See the crate docs for placement and failure behaviour.
pub struct TransactionSyncFingerprinter<B> {
    inner: Arc<B>,
    client: Arc<FingerprintClient>,
    /// The enclave's signer for claim pages, and the attester they are
    /// claimed for.
    signer: RequestSigner,
    /// This SRA's attester address, bound into every batch context.
    attester: [u8; 20],
    metrics: Arc<Metrics>,
}

impl<B> TransactionSyncFingerprinter<B> {
    /// The stage over `inner`, claiming through `client` for `signer`'s
    /// attester, each page signed by `signer`'s enclave.
    pub fn new(
        inner: Arc<B>,
        client: Arc<FingerprintClient>,
        signer: RequestSigner,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self {
            inner,
            client,
            attester: signer.attester(),
            signer,
            metrics,
        }
    }

    fn count_record(&self, outcome: &str) {
        self.metrics
            .fingerprint_records_total
            .get_or_create(&OutcomeLabel {
                outcome: outcome.to_string(),
            })
            .inc();
    }

    fn count_page(&self, outcome: &str) {
        self.metrics
            .fingerprint_pages_total
            .get_or_create(&OutcomeLabel {
                outcome: outcome.to_string(),
            })
            .inc();
    }

    /// One `compute_batch` call, timed.
    async fn compute(
        &self,
        page: ClaimPage,
    ) -> Result<HashMap<String, FingerprintOutcome>, FingerprintError> {
        let started = Instant::now();
        let result = self.client.compute_batch(page).await;
        self.metrics
            .fingerprint_call_duration_seconds
            .observe(started.elapsed().as_secs_f64());
        result
    }
}

impl<B> TransactionSyncIntegration for TransactionSyncFingerprinter<B>
where
    B: TransactionSyncIntegration + 'static,
    B::Change: HasRecord + HasSettlement,
{
    type BatchInfo = FingerprintBatchInfo<B::BatchInfo>;
    type Change = FingerprintedChange<B::Change>;
    type Summary = B::Summary;

    async fn load_changes(
        &self,
        consent_id: &str,
        account_id: &str,
        consent_token: &str,
        options: LoadingOptions<Self::BatchInfo>,
    ) -> Result<ChangeBatch<Self::Change, Self::BatchInfo, Self::Summary>, DomainError> {
        let LoadingOptions {
            batch_info,
            end_timestamp,
            worldwide_day,
            settlement_currency,
            processing_version,
            bank_identifier,
        } = options;
        let FingerprintBatchInfo {
            after,
            inner: inner_batch_info,
        } = batch_info;

        // Derived, not minted: every page of this batch — and every retry of it —
        // claims under the same context.
        let ctx = derive_ctx(&self.attester, consent_id, account_id, &after);

        let batch = self
            .inner
            .load_changes(
                consent_id,
                account_id,
                consent_token,
                LoadingOptions {
                    batch_info: inner_batch_info,
                    end_timestamp,
                    worldwide_day,
                    settlement_currency,
                    processing_version,
                    bank_identifier,
                },
            )
            .await?;

        // Decide every record's fate before the call, in one place: `claim`
        // owns both the rules and the vocabulary they are reported in. Nothing
        // settled after the request's end is claimed (RFC-0019 B4): it belongs
        // to a later day's sync. How old a record may be is the service's
        // rule, which it applies per record and reports as a refusal. The
        // settlement verdict is the stage below's: a record that cannot be
        // settled is not claimed (RFC-0017).
        let prepared: Vec<Result<ClaimRequest, NotFingerprinted>> = batch
            .changes
            .iter()
            .map(|change| claim::request_for(change.record(), change.settlement(), end_timestamp))
            .collect();
        let items: Vec<FingerprintRequestItem> = prepared
            .iter()
            .filter_map(|prepared| prepared.as_ref().ok().map(|r| r.item.clone()))
            .collect();

        // `None` once the page has been through the service and lost: every
        // record it carried is a service fault rather than an unclaimed record.
        let outcomes = if items.is_empty() {
            // Routine: a page of removals, or of records this sync does not claim.
            self.count_page("nothing_to_send");
            Some(Default::default())
        } else {
            // Signed by the enclave over the page exactly as it will be sent.
            // Unregistered, nothing is sent: the service would refuse the page,
            // and serving a refused page spends its records, so the request
            // fails retryably instead (see the crate docs).
            let page =
                UnsignedClaimPage::new(&ctx, &self.attester, &self.signer.enclave_pk(), &items);
            let signature = match self.signer.sign_claim_page(&page.signing_body()) {
                Ok(signature) => signature,
                Err(e) => {
                    warn!(
                        consent_id,
                        account_id,
                        records = items.len(),
                        error = %e,
                        "page not sent: the enclave does not sign it; failing the request so it can be retried",
                    );
                    self.count_page(e.label());
                    return Err(DomainError::TemporarilyUnavailable {
                        message: format!("fingerprinting unavailable: {e}"),
                    });
                }
            };
            let page = page.signed(&signature.signature);
            let mut result = self.compute(page.clone()).await;
            for _ in 0..INCOMPLETE_ANSWER_RETRIES {
                let Err(e) = &result else { break };
                if e.request_item().is_none() {
                    break;
                }
                warn!(consent_id, account_id, error = %e, "fingerprint answer incomplete; asking again");
                result = self.compute(page.clone()).await;
            }
            if let Some(request_item) = result
                .as_ref()
                .err()
                .and_then(FingerprintError::request_item)
            {
                // Records filtered above are not in the request, so map back.
                let page_position = prepared
                    .iter()
                    .enumerate()
                    .filter(|(_, prepared)| prepared.is_ok())
                    .nth(request_item)
                    .map(|(position, _)| position);
                debug!(
                    request_item,
                    ?page_position,
                    "fingerprint error names this record"
                );
            }

            match result {
                Ok(outcomes) => {
                    for outcome in outcomes.values() {
                        self.metrics
                            .fingerprint_dedup_verdicts_total
                            .get_or_create(&OutcomeLabel {
                                outcome: outcome.dedup.label().to_string(),
                            })
                            .inc();
                    }
                    // RFC-0019: a record refused as in an epoch ahead of the
                    // service's means the service's applied time lags, not
                    // that the record is early (see `claim::fails_the_request`).
                    // Served unclaimed, the record would be spent once the
                    // cursor moves past it, so the request fails retryably,
                    // like a page the service could not answer; the retry
                    // re-claims the rest of the page idempotently.
                    let ahead = outcomes
                        .values()
                        .filter(|outcome| claim::fails_the_request(outcome.dedup))
                        .count();
                    if ahead > 0 {
                        warn!(
                            consent_id,
                            account_id,
                            records = items.len(),
                            ahead,
                            "the fingerprint service refused records as in a key epoch ahead of \
                             its own; failing the request so it can be retried",
                        );
                        self.count_page("refused_epoch_ahead");
                        return Err(DomainError::TemporarilyUnavailable {
                            message: format!(
                                "fingerprinting unavailable: the service refused {ahead} record(s) \
                                 as settled in a key epoch it does not serve yet; its applied \
                                 time lags"
                            ),
                        });
                    }
                    self.count_page("ok");
                    Some(outcomes)
                }

                // Retryable: fail the whole request rather than serve a page
                // whose fingerprints are merely missing for now.
                //
                // Serving it would hand a consumer an absence indistinguishable
                // from a permanent one, and the consumer's response to a
                // permanent absence — skip the record and let its cursor move
                // past it — is irreversible: this batch's claims are keyed to
                // the cursor it started from, so once that cursor advances the
                // records it covered can never be claimed again. Failing here
                // costs a retry. Serving here costs the records.
                //
                // The retry is free of side effects by construction: the
                // context derives from the batch's starting cursor, so a
                // re-fetch re-derives it and whatever this page already claimed
                // comes back as an idempotent re-claim.
                Err(e) if e.is_retryable() => {
                    warn!(
                        consent_id,
                        account_id,
                        records = items.len(),
                        error = %e,
                        "fingerprinting failed retryably; failing the request so it can be retried",
                    );
                    self.count_page(e.label());
                    // `TemporarilyUnavailable`, not `Internal`: it reaches the
                    // consumer as `UNAVAILABLE`, the status a retry policy acts
                    // on. Under `INTERNAL` a conforming client would treat the
                    // batch as permanently failed and never come back for the
                    // records this page could not fingerprint.
                    return Err(DomainError::TemporarilyUnavailable {
                        message: format!("fingerprinting unavailable: {e}"),
                    });
                }

                // Not retryable: the service refused the request on its merits,
                // or this deployment's TLS setup is wrong; repeating it changes
                // nothing. The page is served, and every record on it says the
                // fingerprint is missing because the service failed.
                Err(e) => {
                    warn!(
                        consent_id,
                        account_id,
                        records = items.len(),
                        error = %e,
                        "fingerprinting failed permanently; page carries no fingerprints",
                    );
                    self.count_page(e.label());
                    None
                }
            }
        };

        let changes: Vec<Self::Change> = batch
            .changes
            .into_iter()
            .zip(prepared)
            .map(|(change, prepared)| {
                let claim = prepared.and_then(|ClaimRequest { item, amount }| {
                    claim::outcome_for(item.item_id(), outcomes.as_ref()).map(|fingerprint| {
                        Claimed {
                            fingerprint,
                            amount,
                        }
                    })
                });

                self.count_record(match claim {
                    Ok(_) => "delivered",
                    Err(reason) => reason.label(),
                });

                FingerprintedChange { change, claim, ctx }
            })
            .collect();

        debug!(
            consent_id,
            account_id,
            page_size = changes.len(),
            fingerprinted = changes.iter().filter(|c| c.claim.is_ok()).count(),
            "fingerprinting stage completed a page",
        );

        let state = match batch.state {
            BatchLoadingState::HasMore(next) => {
                BatchLoadingState::HasMore(FingerprintBatchInfo { after, inner: next })
            }
            BatchLoadingState::Finished(summary) => BatchLoadingState::Finished(summary),
        };

        Ok(ChangeBatch { changes, state })
    }
}

#[cfg(test)]
mod tests {
    use bdp_sync_prover::request_signer::test_util::StandInEnclave;
    use bdp_sync_prover::AttesterKey;
    use std::sync::Mutex;

    use bdp_exchange_rate::Rate;
    use bdp_integration::transaction::TransactionStatus;
    use bdp_integration::types::{Currency, Money};
    use bdp_sync_exchange_rate::{ConvertedChange, NotConverted, Settlement};
    use chrono::Duration;

    use super::*;

    #[derive(Debug)]
    struct TestBatchInfo;

    impl BatchInfo for TestBatchInfo {
        fn try_from_after(_after: After) -> Result<Self, DomainError> {
            Ok(TestBatchInfo)
        }
    }

    /// What the stage below hands up: a change and its settlement verdict.
    type Converted = ConvertedChange<TransactionChange>;

    /// A change the stage below could not settle, for `reason`.
    fn unsettled(change: TransactionChange, reason: NotConverted) -> Converted {
        ConvertedChange {
            change,
            settlement: Err(reason),
            quoted: None,
        }
    }

    /// A change settled at one into its own currency.
    fn settled(change: TransactionChange) -> Converted {
        let tx = change.record().expect("a record").clone();
        ConvertedChange {
            change,
            settlement: Ok(Settlement {
                source: tx.amount.currency,
                rate: Rate::one(tx.amount.currency, Utc::now()),
                amount: tx.amount,
            }),
            quoted: None,
        }
    }

    /// Inner stage returning one prepared page of converted changes.
    struct MockInner {
        batch: Mutex<Option<ChangeBatch<Converted, TestBatchInfo, ()>>>,
    }

    impl TransactionSyncIntegration for MockInner {
        type BatchInfo = TestBatchInfo;
        type Change = Converted;
        type Summary = ();

        async fn load_changes(
            &self,
            _consent_id: &str,
            _account_id: &str,
            _consent_token: &str,
            _options: LoadingOptions<Self::BatchInfo>,
        ) -> Result<ChangeBatch<Self::Change, Self::BatchInfo, Self::Summary>, DomainError>
        {
            self.batch
                .lock()
                .expect("lock poisoned")
                .take()
                .ok_or(DomainError::Internal {
                    message: "no batch prepared".into(),
                })
        }
    }

    fn tx(id: &str, settled: Option<DateTime<Utc>>, is_spending: bool) -> Transaction {
        Transaction::new(
            id.to_string(),
            "dbc:GB:NWBK".to_string(),
            Money::new(Currency::Euro, 12, 0).expect("valid money"),
            None,
            settled,
            "a purchase".to_string(),
            TransactionStatus::TransactionStatusPosted,
            is_spending,
            false,
        )
    }

    // ── batch context ───────────────────────────────────────────────────

    const ATTESTER: [u8; 20] = [0xAB; 20];
    const OTHER_ATTESTER: [u8; 20] = [0xCD; 20];

    fn cursor(value: &str) -> After {
        After::Cursor(value.to_string())
    }

    #[test]
    fn the_same_batch_always_derives_the_same_context() {
        // The property the whole design rests on: a retried sync re-claims its
        // records idempotently instead of losing them to an abandoned attempt.
        assert_eq!(
            derive_ctx(&ATTESTER, "consent", "account", &cursor("c1")),
            derive_ctx(&ATTESTER, "consent", "account", &cursor("c1")),
        );
    }

    #[test]
    fn two_accounts_never_share_a_batch_context() {
        assert_ne!(
            derive_ctx(&ATTESTER, "consent", "account-a", &cursor("c1")),
            derive_ctx(&ATTESTER, "consent", "account-b", &cursor("c1")),
            "a shared context would merge two accounts' claim pools — and a \
             provider cursor is not unique on its own (RFC-0005)",
        );

        assert_ne!(
            derive_ctx(&ATTESTER, "consent-a", "account", &cursor("c1")),
            derive_ctx(&ATTESTER, "consent-b", "account", &cursor("c1")),
        );
    }

    #[test]
    fn two_attesters_never_share_a_batch_context() {
        assert_ne!(
            derive_ctx(&ATTESTER, "consent", "account", &cursor("c1")),
            derive_ctx(&OTHER_ATTESTER, "consent", "account", &cursor("c1")),
            "the context is bound to the SRA that claims under it",
        );
    }

    #[test]
    fn a_later_sync_of_the_same_account_is_a_new_batch() {
        // Distinct because the batch resumes from a different cursor, not
        // because time passed.
        assert_ne!(
            derive_ctx(&ATTESTER, "consent", "account", &cursor("c1")),
            derive_ctx(&ATTESTER, "consent", "account", &cursor("c2")),
        );
    }

    #[test]
    fn the_attester_is_bound_at_a_fixed_width() {
        // The protocol's `hash(attester ‖ prev_cursor)` needs no prefix on the
        // attester because an address is exactly 20 bytes; this pins that, since
        // a variable-width attester would need one to stay unambiguous.
        assert_eq!(ATTESTER.len(), 20);
        assert_ne!(
            derive_ctx(&ATTESTER, "consent", "account", &cursor("c1")),
            derive_ctx(&OTHER_ATTESTER, "consent", "account", &cursor("c1")),
        );
    }

    #[test]
    fn the_context_is_length_prefixed_against_boundary_collisions() {
        assert_ne!(
            derive_ctx(&ATTESTER, "ab", "c", &cursor("c1")),
            derive_ctx(&ATTESTER, "a", "bc", &cursor("c1")),
            "concatenation without length prefixes would collide here",
        );
    }

    #[test]
    fn a_cursor_cannot_collide_with_an_initial_load() {
        // The tag is what separates them: an initial load whose start instant
        // encoded to the same bytes as some cursor would otherwise share a pool.
        let start = DateTime::from_timestamp(1_800_000_000, 0).expect("valid timestamp");
        let as_bytes = String::from_utf8_lossy(&start.timestamp().to_be_bytes()).to_string();
        assert_ne!(
            derive_ctx(&ATTESTER, "consent", "account", &After::StartDate(start)),
            derive_ctx(&ATTESTER, "consent", "account", &After::Cursor(as_bytes)),
        );
    }

    // ── the stage: failure handling, and context threading ───────────────

    fn stage(
        changes: Vec<Converted>,
        state: BatchLoadingState<TestBatchInfo, ()>,
    ) -> TransactionSyncFingerprinter<MockInner> {
        stage_signing_with(
            changes,
            state,
            bdp_sync_prover::request_signer::test_util::registered_signer(
                Arc::new(StandInEnclave::new([0x21; 32])),
                &AttesterKey::from_seed([0x11; 32]).expect("a valid secp256k1 scalar"),
            ),
        )
    }

    fn stage_signing_with(
        changes: Vec<Converted>,
        state: BatchLoadingState<TestBatchInfo, ()>,
        signer: RequestSigner,
    ) -> TransactionSyncFingerprinter<MockInner> {
        let inner = Arc::new(MockInner {
            batch: Mutex::new(Some(ChangeBatch { changes, state })),
        });
        // Nothing is listening on this port, so every call fails: exactly the
        // failure path under test.
        let client = Arc::new(
            FingerprintClient::new(
                &bdp_fingerprint::FingerprintConfig::new("127.0.0.1:1").expect("valid endpoint"),
            )
            .expect("plaintext needs no TLS setup"),
        );
        TransactionSyncFingerprinter::new(inner, client, signer, Arc::new(Metrics::new()))
    }

    #[tokio::test]
    async fn an_unregistered_deployment_sends_nothing_and_fails_the_request() {
        // The service would refuse an unregistered enclave's page, and a
        // refused page is served without fingerprints — spending its records.
        // So nothing is sent and the request fails retryably instead.
        let now = Utc::now();
        let changes = vec![settled(TransactionChange::Added(tx(
            "t1",
            Some(now - Duration::days(1)),
            true,
        )))];
        let signer = RequestSigner::new(
            Arc::new(StandInEnclave::new([0x21; 32])),
            bdp_sync_prover::RegistrationSlot::empty(),
            ATTESTER,
        );
        let stage = stage_signing_with(changes, BatchLoadingState::Finished(()), signer);

        let error = stage
            .load_changes("consent", "account", "token", options())
            .await
            .expect_err("an unregistered deployment cannot claim");
        assert!(
            matches!(error, DomainError::TemporarilyUnavailable { .. }),
            "{error:?}"
        );
        assert_eq!(
            stage
                .metrics
                .fingerprint_pages_total
                .get_or_create(&OutcomeLabel {
                    outcome: "unregistered".to_string(),
                })
                .get(),
            1,
            "counted as unregistered, not as a service fault",
        );
    }

    #[tokio::test]
    async fn an_unregistered_deployment_still_streams_a_page_with_nothing_to_claim() {
        // Only a page that would claim needs the enclave's signature: a page
        // of removals is served as before.
        let changes = vec![unsettled(
            TransactionChange::Removed {
                id: "gone".to_string(),
                id_hash: [1u8; 32],
            },
            NotConverted::NoRecord,
        )];
        let signer = RequestSigner::new(
            Arc::new(StandInEnclave::new([0x21; 32])),
            bdp_sync_prover::RegistrationSlot::empty(),
            ATTESTER,
        );
        let stage = stage_signing_with(changes, BatchLoadingState::Finished(()), signer);
        let batch = stage
            .load_changes("consent", "account", "token", options())
            .await
            .expect("nothing to claim needs no signature");
        assert_eq!(batch.changes.len(), 1);
    }

    /// The next page's batch state, if the batch has one.
    fn next_page<S>(
        state: BatchLoadingState<FingerprintBatchInfo<TestBatchInfo>, S>,
    ) -> Option<FingerprintBatchInfo<TestBatchInfo>> {
        match state {
            BatchLoadingState::HasMore(next) => Some(next),
            BatchLoadingState::Finished(_) => None,
        }
    }

    fn options() -> LoadingOptions<FingerprintBatchInfo<TestBatchInfo>> {
        LoadingOptions {
            batch_info: FingerprintBatchInfo {
                after: cursor("c1"),
                inner: TestBatchInfo,
            },
            end_timestamp: Utc::now(),
            worldwide_day: bdp_integration::worldwide_day::utc_day_ending_at(Utc::now()),
            settlement_currency: bdp_integration::types::Currency::UsDollar,
            processing_version: Default::default(),
            bank_identifier: None,
        }
    }

    #[tokio::test]
    async fn an_unreachable_service_fails_the_request_rather_than_the_records() {
        // The claim is keyed to the cursor this batch started from, so serving
        // the page would let a consumer advance past records that could still
        // have been claimed a minute later. Failing costs a retry; serving
        // costs the records.
        let now = Utc::now();
        let changes = vec![settled(TransactionChange::Added(tx(
            "t1",
            Some(now - Duration::days(1)),
            true,
        )))];
        let stage = stage(changes, BatchLoadingState::Finished(()));

        let error = stage
            .load_changes("consent", "account", "token", options())
            .await
            .expect_err("an unreachable service is retryable, so the request must fail");

        assert!(
            matches!(error, DomainError::TemporarilyUnavailable { .. }),
            "the consumer retries the request, so it must arrive as a retryable status: {error:?}",
        );
    }

    #[tokio::test]
    async fn a_settled_record_reaches_the_service() {
        // The service is unreachable here, so the request fails: what
        // matters is that the record was not filtered out before the call.
        let now = Utc::now();
        let change = settled(TransactionChange::Added(tx(
            "t1",
            Some(now - Duration::days(1)),
            true,
        )));
        let stage = stage(vec![change], BatchLoadingState::Finished(()));
        let error = stage
            .load_changes("consent", "account", "token", options())
            .await
            .expect_err("the record was sent to a service that is not there");
        assert!(matches!(error, DomainError::TemporarilyUnavailable { .. }));
    }

    /// A record belongs in a settlement batch only when it can be settled:
    /// under a settlement currency, a record the stage below left without
    /// an amount is not sent to the service at all, and says so beside the
    /// reason it has no amount. No call is made, so the unreachable service
    /// is never noticed.
    #[tokio::test]
    async fn a_record_without_a_settlement_amount_is_not_claimed() {
        let now = Utc::now();
        let eligible = || tx("t", Some(now - Duration::days(1)), true);
        let changes = vec![
            unsettled(
                TransactionChange::Added(eligible()),
                NotConverted::RateOutOfTolerance,
            ),
            unsettled(
                TransactionChange::Added(eligible()),
                NotConverted::RateUnchecked,
            ),
            unsettled(
                TransactionChange::Added(eligible()),
                NotConverted::UnsupportedPair,
            ),
            unsettled(
                TransactionChange::Added(eligible()),
                NotConverted::RateUnavailable,
            ),
            unsettled(
                TransactionChange::Added(eligible()),
                NotConverted::ServiceError,
            ),
            unsettled(
                TransactionChange::Added(eligible()),
                NotConverted::AmountOverflow,
            ),
        ];
        let stage = stage(changes, BatchLoadingState::Finished(()));

        let batch = stage
            .load_changes("consent", "account", "token", options())
            .await
            .expect("nothing to send is routine, not a failure");

        assert_eq!(batch.changes.len(), 6);
        for change in &batch.changes {
            assert_eq!(
                change.claim,
                Err(NotFingerprinted::NotSettleable),
                "{:?}",
                change.change.settlement
            );
            assert!(
                change.change.settlement.is_err(),
                "the reason it has no amount travels beside it"
            );
        }
        assert_eq!(
            stage
                .metrics
                .fingerprint_records_total
                .get_or_create(&OutcomeLabel {
                    outcome: "not_settleable".to_string(),
                })
                .get(),
            6
        );
    }

    #[tokio::test]
    async fn a_page_with_nothing_eligible_makes_no_call_and_still_streams() {
        // Nothing this sync claims: the service is never contacted. A record
        // settled after the request's end belongs to a later day's sync
        // (RFC-0019 B4).
        let now = Utc::now();
        let changes = vec![
            settled(TransactionChange::Added(tx(
                "tomorrow",
                Some(now + Duration::days(1)),
                true,
            ))),
            unsettled(
                TransactionChange::Removed {
                    id: "gone".to_string(),
                    id_hash: [1u8; 32],
                },
                NotConverted::NoRecord,
            ),
        ];
        let stage = stage(changes, BatchLoadingState::Finished(()));

        let batch = stage
            .load_changes("consent", "account", "token", options())
            .await
            .expect("no eligible records is routine");

        assert_eq!(batch.changes.len(), 2);
        assert_eq!(
            batch
                .changes
                .iter()
                .map(|c| c.claim.clone().expect_err("no fingerprint"))
                .collect::<Vec<_>>(),
            vec![NotFingerprinted::FutureDated, NotFingerprinted::NoRecord],
            "each record says why it has none, and neither reason is a service fault",
        );
    }

    #[tokio::test]
    async fn the_next_page_derives_the_same_context_as_this_one() {
        let stage = stage(Vec::new(), BatchLoadingState::HasMore(TestBatchInfo));

        let batch = stage
            .load_changes("consent", "account", "token", options())
            .await
            .expect("empty page");

        let next = next_page(batch.state).expect("expected another page");
        assert_eq!(
            next.after,
            options().batch_info.after,
            "the starting position travels with the batch, so every page of it \
             derives one context — splitting a batch across two claim pools \
             would make its seal unbindable",
        );
    }
}
