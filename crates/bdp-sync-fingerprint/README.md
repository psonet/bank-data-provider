# bdp-sync-fingerprint

Fingerprinting pipeline stage. Enriches each pulled record with its
cross-provider deduplication fingerprint, computed where the record data
already is rather than by a downstream consumer re-deriving it from the
fields on the wire.

## Architecture

```mermaid
graph TD
    PROVER["TransactionSyncProver<br/><i>bdp-sync-prover</i>"]
    FP["TransactionSyncFingerprinter<br/><i>bdp-sync-fingerprint</i>"]
    TSC["TransactionSyncCommitment<br/><i>bdp-sync-commitment</i>"]
    CLIENT["FingerprintClient<br/><i>bdp-fingerprint</i>"]
    FS["Fingerprint Service<br/><i>threshold OPRF, first-claim dedup</i>"]

    PROVER --> FP
    FP --> TSC
    FP --> CLIENT
    CLIENT -->|"one call per page"| FS

    style FP fill:#e1f5fe,stroke:#0288d1
```

### Placement

```
TransactionSyncAdapter               (raw bank API -> TransactionChange)
  -> TransactionSyncCommitment       (enriches with proofs -> CommitmentChange)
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

**Above the prover**, at no cost to the signing payload: the stage implements
`ProvedChange` by delegating to what it wraps, so the prover signs straight
through it and the RFC-0004 bytes are unchanged. The
fingerprint itself is not yet covered by that signature -- binding it belongs
to the wider attestation and identity work, since it moves the payload for
every consumer at once.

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

A **non-retryable** failure — a malformed or incomplete response — serves the
page, with every record on it reporting `SERVICE_ERROR` as the reason it carries
no fingerprint. Retrying only repeats it.

Records that simply cannot be fingerprinted are neither: not settled — no
settlement date, or not posted yet — outside the window, not consumption,
cancelled, zero-amount, an unknown currency. Those are
routine — most of a first historical sync is not fingerprintable at all — and the
page is served with each record's own reason.

## What a delivered fingerprint means

Presence carries one meaning: **this record is in this batch's claim pool.**
A record the service reports as claimed first by another party is delivered
with *no* fingerprint, even though the service returned one for it, because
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

## Primary Types

| Type | Purpose |
|------|---------|
| `TransactionSyncFingerprinter<B>` | The stage. Wraps any inner stage whose changes expose a record |
| `FingerprintedChange<C>` | A change plus the fingerprint of the record it concerns, if this batch claimed it |
| `FingerprintBatchInfo<BI>` | Per-batch state: the starting position the context derives from |
| `NotFingerprinted` | Why a record carries no fingerprint — the reason delivered on the wire and used as the metric label |
| `HasRecord` | What the stage needs of an inner change: the record, or `None` for a removal |

## Dependencies

| Dependency | Purpose |
|------------|---------|
| `bdp-integration` | `TransactionSyncIntegration`, `TransactionChange`, `DomainError` |
| `bdp-fingerprint` | The fingerprint-service client, eligibility window, dedup verdicts |
| `bdp-sync-commitment` | `CommitmentChange`, `BatchCommitment` |
| `bdp-sync-prover` | `ProvedChange` -- the seam that lets this stage sit under the prover |
| `bdp-metrics` | Page, record, verdict and latency metrics |
| `sha2` | Batch-context derivation |
| `chrono` | Settlement-age eligibility |

## Tests

`tests/against_a_fake_service.rs` runs the stage against a stand-in
fingerprint service over real gRPC: won, idempotent, duplicate and
unrecognised verdicts; the wire mapping; a three-page batch claiming under one
context; and a retried batch re-claiming under the context it used before.

## Not here yet

The settlement certificate on the closing message (`BatchSeal`) is empty. Its
batch total waits on currency conversion -- a batch whose records span several
currencies has no total until they are converted into the one it settles in --
and the rest of the certificate on the two-step seal, which the deduplication
network does not serve yet.
