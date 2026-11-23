# bdp-sync-fingerprint

Fingerprinting pipeline stage. Enriches each pulled record with its
cross-provider deduplication fingerprint, computed where the record data
already is rather than by a downstream consumer re-deriving it from the
fields on the wire.

The fingerprint is computed in the enclave (RFC-0020): the fingerprint
service evaluates blinded points and records the fingerprints the enclave
computed from them. It is sent no field of a transaction.

The crate also holds the other half of that exchange: the **batch seal**
(RFC-0015). The stage claims records one page at a time; when the sync
finishes, `FingerprintSealer` asks the same service to certify what the
whole batch won. Every request is signed by the enclave, and none is
sent until the deployment is registered. The two live together because
they are one conversation with one service about one batch.

## Architecture

```mermaid
graph TD
    PROVER["TransactionSyncProver<br/><i>bdp-sync-prover</i>"]
    FP["TransactionSyncFingerprinter<br/><i>bdp-sync-fingerprint</i>"]
    XR["TransactionSyncExchangeRate<br/><i>bdp-sync-exchange-rate</i>"]
    TSC["TransactionSyncCommitment<br/><i>bdp-sync-commitment</i>"]
    CLIENT["FingerprintClient<br/><i>bdp-fingerprint</i>"]
    OPRF["oprf<br/><i>bdp-sync-prover:<br/>blind, unblind, finalize</i>"]
    FS["Fingerprint Service<br/><i>threshold OPRF, first-claim dedup</i>"]

    SEALER["FingerprintSealer<br/><i>bdp-sync-fingerprint</i>"]

    PROVER --> FP
    PROVER -->|"one seal per claimed batch"| SEALER
    FP -->|"claims settled records only"| XR
    XR --> TSC
    FP --> OPRF
    FP --> CLIENT
    SEALER --> CLIENT
    CLIENT -->|"per key epoch of a page:<br/>blinded points, then fingerprints"| FS

    style FP fill:#e1f5fe,stroke:#0288d1
```

### Placement

```
TransactionSyncAdapter                 (raw bank API -> TransactionChange)
  -> TransactionSyncCommitment         (enriches with proofs -> CommitmentChange)
    -> TransactionSyncExchangeRate     (settlement amount and rate -> ConvertedChange, RFC-0017)
      -> TransactionSyncFingerprinter  (this crate)
        -> TransactionSyncProver       (Ed25519 signature + TEE attestation)
          -> TransactionSyncOrchestrator  (consent + pagination + streaming -> gRPC)
```

**Below the commitment stage**, because the fingerprint is a derived value
with no place in the authenticated state whose roots chain across syncs.
Folding it into a content hash would rewrite every record's hash for
something the record does not contain -- and, because this stage fails open,
the same record would hash differently depending on whether the service was
reachable, so the next sync would report it as modified when nothing about it
had changed.

**Below the exchange-rate stage** — this stage wraps its change, so the
conversion has run first — because a record belongs in a settlement batch
only when it can be settled. A claim cannot be undone, and the batch's
certified total is made over the claimed records, so the settlement verdict
has to exist before the claim goes out. The stage reads it through
`HasSettlement`: it claims only a record that carries an amount — one whose
rate was obtained and, in `refuse` mode, checked and passed — and delivers
the rest with `NOT_SETTLEABLE` beside the reason they have no amount. Every
request names a settlement currency, and the claim carries the settlement
amount (`claim::request_for` decides it once), so every batch with claimed
records totals in that currency and seals.

**Above the prover**, at no cost to the signing payload: the stage implements
`ProvedChange` by delegating to what it wraps, so the prover signs straight
through it and the RFC-0004 bytes are unchanged. The
fingerprint itself is not yet covered by that signature -- binding it belongs
to the wider attestation and identity work, since it moves the payload for
every consumer at once.

## The claim path

Per page, the stage:

1. decides which records it claims (`claim::request_for`) and builds each
   one's canonical preimage with the service's own `fp-canonical`
   (`FingerprintRequestItem`). A record the preimage cannot hold — a bank
   identifier that is not scheme-prefixed — is delivered with
   `UNSUPPORTED_BANK_IDENTIFIER`; it is that record's reason, never the
   page's failure;
2. takes each record's key epoch from the deployment's calendar
   (`fingerprint.calendar`, disclosed in the runtime manifest) and groups the
   page by epoch, since a request names one epoch;
3. per epoch, blinds each record's point under a fresh scalar
   (`bdp_sync_prover::oprf`), signs the page of blinded points and sends it
   (`EvaluateBlinded`);
4. unblinds each evaluated point — refusing one that is malformed, outside
   the prime-order subgroup or the identity — and finalizes it into `F`;
5. signs and sends the claim of `(item id, F)` pairs into the
   `(ctx, epoch)` pool (`ClaimBatch`), and reads each record's verdict;
6. assembles the outcomes back in the page's order.

The service learns how many records each epoch of a page holds, their item
ids and their fingerprints. A blinding scalar and the point it unblinds are
drawn and consumed inside one evaluation; neither is logged or stored. An
evaluation records nothing, so a sync that fails between the two calls has
claimed nothing, and its retry blinds again and re-claims the same
fingerprints idempotently.

## Failure

A **retryable** failure — the service unreachable, its name unresolvable, the
deadline elapsed — fails the whole sync request. That is deliberate: serving the
page anyway would hand the consumer records it cannot claim and cannot ask for
again, because delta sync never re-sends a record that did not change. Failing
costs a retry; serving costs the records. The retry is free of side effects by
construction — the context derives from the batch's starting cursor, so a
re-fetch re-derives it and whatever the failed page already claimed comes back as
an idempotent re-claim. It reaches the consumer as `UNAVAILABLE`, the status a
retry policy acts on.

An incomplete answer — an evaluation that is short or holds something that
is no point of the group, a claim answer that leaves an item out or names one
twice — is asked for again within the request, twice at most, an evaluation
under a fresh blinding. Still incomplete, it fails the request the same way:
it may be a service that broke mid-answer, and serving it would spend the
epoch's records.

A **non-retryable** failure — a request the service refused on its merits —
serves the page, with every record of the epoch whose request failed
reporting `SERVICE_ERROR` as the reason it carries no fingerprint. Retrying
only repeats it. The page's other epochs are requests of their own and keep
their answers.

Records that simply cannot be fingerprinted are neither: not settled — no
settlement date, or not posted yet — settled after the request's
`end_timestamp` (`FUTURE_DATED`, claimed by a later day's sync), not
consumption, cancelled, zero-amount, an unknown currency, a bank identifier
that is not scheme-prefixed, or — under a settlement currency — not
settleable, because the exchange-rate stage below left the record without an
amount. The service adds its own refusal of a key epoch past its retention
(`EPOCH_REFUSAL_EXPIRED`, RFC-0019), on the evaluation or on the claim:
every record of that epoch is reported as `SETTLED_TOO_LONG_AGO` while the
page's other epochs are claimed. Those are routine, and the page is served
with each record's own reason.

| The service answers | Outcome |
|---------------------|---------|
| `EPOCH_REFUSAL_EXPIRED` on either call | every record of that epoch: `SETTLED_TOO_LONG_AGO` |
| `EPOCH_REFUSAL_AHEAD` on either call | the sync fails with `UNAVAILABLE` |
| a malformed, non-subgroup or short evaluation | asked again, then the sync fails with `UNAVAILABLE` |
| a claim answer that misses an item or names one twice | asked again, then the sync fails with `UNAVAILABLE` |
| `UNIMPLEMENTED` on either call (a service that does not serve it) | the sync fails with `UNAVAILABLE` until the service is upgraded |
| any other status the service refuses a request with on its merits | every record of that epoch: `SERVICE_ERROR`; the page's other epochs keep their answers |

A key epoch the service refuses as **ahead** of its own
(`EPOCH_REFUSAL_AHEAD`) is not routine: it fails the sync with
`UNAVAILABLE`, like a retryable failure. Nothing settled after the request's
end is claimed, that end lies at most the tolerance past the provider's clock,
and the service is dealt the next epoch's key `rollover_lead_days` ahead, so
the refusal means the service's applied time lags, not that the record is
early. Served unclaimed, the record would be lost once the cursor moved past
it; the retry claims it once the service catches up.

## What a delivered fingerprint means

Presence carries one meaning: **this record is in this batch's claim pool.**
A record the service reports as claimed first by another party is delivered
with *no* fingerprint, even though the enclave computed one for it, because
it belongs to that party's batch. So a total over the fingerprinted records
is a total over exactly the records the deduplication network agrees this
batch won.

Why a fingerprint is absent travels with the record, as
`fingerprint_skip_reason`. It is informational: every value is permanent for
that delivery, so a consumer that only skips unfingerprinted records needs
nothing from it, but one reporting to an end user can say which kind of record
was left out. The same vocabulary labels this stage's metrics, so an operator
reading a consumer's report and this provider's dashboards sees one set of
names.

## Batch context

One `ctx` spans a whole batch, across however many pages it takes, because
the service scopes its deduplication claims to it. It is the settled
protocol's `hash(attester ‖ prev_cursor)`, with `prev_cursor` qualified by the
consent and account whose cursor it is -- this provider's cursors are
per-account and identify nothing on their own.

It is *derived*, never minted. A context that depended on the clock would make
every retry a new batch, and every record of that retry would lose first-claim
to the attempt that failed, for the full claim window, with no way to recover
what was stranded there. `derive_ctx` pins the preimage and the reason for each
departure from the protocol's two-field form; a consumer deriving the value
independently must reproduce those bytes exactly.

## The batch seal

When a sync finishes, the prover tallies what the whole sync claimed per
context — deduplicated by fingerprint, because the service's pool counts a
re-claim of a record it already holds once — and asks the seal source to
certify each batch. `FingerprintSealer` is what answers:

```text
enclave_sig = Ed25519( "bdp-enclave-v1" ‖ 0x17 ‖ attester(20) ‖ ctx(32) ‖ seal_id(32)
                       ‖ u64le(count) ‖ f_fold(32) ‖ u32le(pool_epoch) )
```

`count` is the distinct fingerprints the batch won, `f_fold` their
BN254 Poseidon2 fold under the context (`bdp_sync_prover::fold`) — the
one aggregate the service can recompute from its own finalized claims,
and therefore refute. The prover signs the proposal in the enclave, where
it tallied those numbers (`CommitteeSealSource`, through `RequestSigner`);
the service verifies it under `enclave_pk` and requires that key to be an
active L2 `EnclaveRegistry` deployment of the declared attester, so every
value that decides what the seal is sits inside a signature only the
measured code can make.

What comes back is the committee's certificate — made under the attestation
key of the pool's own epoch, `PK_att(pool_epoch)` (RFC-0019): the group key,
tag and signature the handle verifies under, and the pool epoch's directory
entry, which says that key is the committee's for that epoch. It covers the
count, the fold and the pool epoch (handle message v4), so it is a statement
about *this* batch's contents and not a blanket authorization for the
cursor; it names no epoch and carries no day. Nothing here checks any of
it: `CommitteeSealSource` does, in the enclave: it verifies the handle as a
certificate for the pool it asked to seal, under exactly the key and tag
delivered, so one made for another pool fails the pairing; it checks the
entry names that key and tag for the pool's epoch, and the `BatchSeal` it
hands the prover discloses the key, the tag, the entry, the count and the
fold.
The prover settles the sync once, over every pool's seal (RFC-0015). An empty
signature means the attempt is recorded but not certified yet; re-sending
the proposal runs the committee's round again.

**A seal request proposes an attempt.** The fingerprint service records it
without freezing the claim pool; settlement chooses one attempt later. The
`seal_id` names the attempt: it derives from the context, the commitment
sequence, the pool and the pool's count and fold, and the sequence advances
when the commitment is
emitted, so a sync re-run from the same cursor seals the same batch under a
new id. The service accepts that new attempt while the batch is only
proposed, as long as its count and fold describe the pool as it stands; the
same id with other contents is a conflict.

**The call is retried inside the sync, and bounded.** Up to
`fingerprint.seal_attempts` proposals per pool (default 3), each under the
client's deadline plus one `GetSealedBatch` naming the attempt, with a
growing pause between them. Within one sync every proposal is the identical
request, answered idempotently. The budget is spent only on what a retry
can fix: a timeout whose recovery read finds no certificate, a transient
status, an attempt recorded without a certificate. A refusal ends the pool
at once and the pool is delivered without a seal. A pool still unsealed
when the budget is spent fails the sync with `UNAVAILABLE`, and the
consumer's retry of the same cursor is a new attempt.

## Authentication, and the unregistered deployment

Every evaluate page and every fingerprint claim is signed too:

```text
page_sig  = Ed25519( "bdp-enclave-v1" ‖ 0x18 ‖ u64le(l2_chain_id) ‖ attester(20)
                     ‖ u32le(fs_epoch) ‖ u32le(n) ‖ n × blinded(48) )
claim_sig = Ed25519( "bdp-enclave-v1" ‖ 0x19 ‖ u64le(l2_chain_id) ‖ attester(20)
                     ‖ ctx(32) ‖ u32le(fs_epoch) ‖ u32le(n)
                     ‖ n × ( lp(item_id) ‖ F(32) ) )
```

over the values exactly as sent; the layouts are the service's own
(`fp-canonical`), and the client rebuilds the bytes from the request it is
about to send. `l2_chain_id` is `fingerprint.l2_chain_id`. Refused records
are served without fingerprints and are spent, and a refused seal delivers
its pool unsealed,
so an **unregistered** deployment — no `tee.deployment_registration_file`,
or one for another attester than `fingerprint.attester` — sends neither:
the stage and the seal source fail the sync as `UNAVAILABLE` until the
operator registers the enclave and restarts. A page with nothing to claim
needs no signature and streams as before. See `docs/tee-operations.md` §9.

## Primary Types

| Type | Purpose |
|------|---------|
| `TransactionSyncFingerprinter<B>` | The stage. Wraps any inner stage whose changes expose a record |
| `FingerprintedChange<C>` | A change plus the fingerprint of the record it concerns, if this batch claimed it |
| `FingerprintBatchInfo<BI>` | Per-batch state: the starting position the context derives from |
| `NotFingerprinted` | Why a record carries no fingerprint — the reason delivered on the wire and used as the metric label |
| `HasRecord`, `HasSettlement` (from `bdp-sync-exchange-rate`) | What the stage needs of an inner change: the record, or `None` for a removal, and the exchange-rate stage's verdict on settling it |
| `FingerprintSealer` | The production `CommitteeSealer`: sends the seal proposal the enclave signed |

## Dependencies

| Dependency | Purpose |
|------------|---------|
| `bdp-integration` | `TransactionSyncIntegration`, `TransactionChange`, `DomainError` |
| `bdp-fingerprint` | The fingerprint-service client, eligibility rules, dedup verdicts and refusals |
| `bdp-sync-commitment` | `CommitmentChange`, `BatchCommitment` |
| `bdp-sync-prover` | `ProvedChange` -- the seam that lets this stage sit under the prover; `oprf`, the client half of the fingerprint OPRF; `RequestSigner`, which signs each evaluate page and fingerprint claim; `CommitteeSealer` and the fold, for the seal |
| `bdp-sync-exchange-rate` | `HasRecord` and `HasSettlement` -- the seams this stage reads the record and its settlement verdict through; `Settlement`, whose amount the claim carries |
| `bdp-metrics` | Page, record, verdict and latency metrics |
| `sha2` | Batch-context derivation |
| `hex` | Contexts and attester addresses in logs |
| `chrono` | Settlement-age eligibility |

## Tests

`tests/against_a_fake_service.rs` runs the stage against a stand-in
fingerprint service over real gRPC. The stand-in evaluates blinded points
under one fixed key (`bdp_sync_prover::oprf::stand_in`) and records claims
in memory, so a delivered fingerprint is checked against the key applied to
the record's canonical preimage. Covered: won, idempotent, duplicate and
unrecognised verdicts; that the bytes the service receives hold no
transaction field; a page spanning two key epochs; an epoch refused as
expired on the evaluation and on the claim, and as ahead on either; a short,
garbage or truncated evaluation and a claim answer missing an item, each
asked for again and then failing the sync; a three-page batch claiming under
one context; and a retried batch re-claiming the same fingerprints under the
context it used before, from a fresh blinding.

`examples/fs_standin.rs` is the same stand-in as a process, for end-to-end
runs without a committee.

The stand-in authenticates every page, claim and proposal the way the real service
does — the enclave signature over the bytes it rebuilds, under a key it
holds as an active deployment of the declared attester. The seal tests take
the whole path through the prover against it: it checks the count and the
fold against the claims it recorded and certifies with a stand-in
committee; a sync's `settle_sig` is verified with
`bdp-sync-validator`, and an unregistered deployment, an enclave the
service does not hold, one retired before its seal, a batch it holds
differently, a committee that
cannot certify, a lost answer, a briefly unavailable service, a
certificate a first round missed, a re-run from the same cursor and a
re-run that claims fewer records each end where they should.
