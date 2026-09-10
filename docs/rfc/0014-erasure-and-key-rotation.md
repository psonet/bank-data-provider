# RFC-0014: Erasure and Key Rotation

- **Status**: Implemented (two stacked PRs; see "Stages"). **Revised
  2026-09-10**: the epoch ledger, the re-wrap sweep and key retirement are
  replaced by per-namespace sealing strategies and daily epoch rows
  (PL-407); Stage 1 below describes what is built now.
- **Created**: 2026-09-03
- **Depends on**: RFC-0010 (store envelope), RFC-0012 (versioned CAS)
- **Implements**: `docs/tee-state-integrity-design.md` §5.5 / G8
  (retention as cryptography), OQ-K5 (`delete_consent` leaving
  snapshots), and the residuals of P0-2 (key rotation, consent
  retention)

## Problem Statement

RFC-0010 sealed the consent store under one key encryption key (KEK) per
deployment, derived from the enclave seed. That closed the plaintext
finding but left three things open:

1. **The KEK cannot be rotated.** There is exactly one, forever, unless
   the enclave identity changes, which makes every record unreadable. The
   record format already carries a `kek_id` for exactly this purpose;
   nothing uses it.
2. **Nothing is ever erased on purpose.** `delete_consent` removes the
   consent record and its provider reference, but the consent's snapshots,
   tree states and sync head stay until the 21-day TTL (OQ-K5). Consents
   in a terminal state (revoked, expired, errored, never authorized) stay
   forever.
3. **Erasure is not cryptographic.** The design's G8 wants retention to be
   a provable inability to derive keys, enforced by measured code, not the
   operator deleting rows.

## Non-Goals

- Threshold derivation of epoch keys (OPRF across instances, design §5.2):
  needs the DKG stack. This RFC's epoch keys are random secrets sealed
  under an enclave-derived key; "forgetting" one is deleting its row from
  the live store, which is not destruction of every copy. The section
  "What dropping an epoch does and does not prove" states this plainly.
- Record-level erasure by destroying the wrap while keeping the
  ciphertext (§5.5 first bullet). We control the store, so a record is
  erased by deleting it and everything derived from it.
- Blinding index keys (§6.4).

## Design

### Sealing strategies and epoch keys (Stage 1, revised)

Every namespace value is sealed with the RFC-0010 envelope (random DEK per
record, DEK wrapped under a KEK, `kek_id` in the header). What changed is
which KEK wraps the DEK, chosen **per namespace** by configuration:

```text
seed  KEK   = HKDF(enclave_seed, "bdp-store-kek-v1")          kek_id = SHA-256(KEK)[..8]
wrap  KEK   = HKDF(enclave_seed, "bdp-store-epoch-wrap-v1")
epoch KEK_d = 32 random bytes, stored as store_meta/epoch:<d> sealed under the wrap KEK
              d = UTC day number (days since the Unix epoch)
```

```hocon
tee.store_envelope {
  epoch_retention_days = 60
  namespaces {
    consent_records    = "seed"    # readable for the life of the enclave identity
    pending_index      = "seed"
    provider_ref_index = "seed"
    sync_heads         = "seed"    # sequence + commitment root: losing one breaks the chain
    snapshots          = "epoch"   # loss = a fresh load, absorbed by the fingerprint dedup
    sync_state         = "epoch"
    instances          = "none"    # 15 s heartbeat, nothing to protect
  }
}
```

The defaults are built in; a configuration names only what it changes.
`store_meta` is always sealed under the wrap KEK and cannot be configured.

- **`seed`** namespaces hold what must outlive any window: a consent can be
  extended every 180 days for years, and a sync head is only rewritten when
  its account syncs. The key is derivable by every attested instance for as
  long as the enclave identity exists; nothing ever retires it. Erasure is
  what it already was: `DeleteConsent`'s cascade and the retention janitor
  delete rows.
- **`epoch`** namespaces hold TTL-bounded working state. Each UTC day has
  its own random KEK. The first instance to seal on a new day generates the
  secret, seals it under the wrap KEK and inserts `epoch:<d>` with a
  compare-and-swap at version 0; a loser opens the winner's row. There is
  no ledger and no "current epoch" agreement: every instance computes the
  day from its own clock, and two instances disagreeing near midnight just
  means two live epochs, both readable. At boot every epoch row (at most the
  retention window's worth) is opened into memory; a reader that meets a
  `kek_id` it does not hold re-lists the rows once (another instance may
  have opened a new day) and then reports the record **erased**, which the
  snapshot and commitment stores read as absent — a fresh load.
- **Erasure of an epoch is deleting its row.** An hourly janitor on every
  instance deletes `epoch:<d>` for `d < today − epoch_retention_days` and
  forgets the key. Records under it are unreadable from that moment and go
  with their namespace TTL (`commitment.retention_days`, which should stay
  at or below the epoch retention). Nothing re-wraps, nothing sweeps, no
  restart order exists.
- **`none`** is plaintext; a sealed record read from such a namespace is an
  error, so the setting cannot silently downgrade a sealed namespace.

**What dropping an epoch does and does not prove.** Deleting the row erases
its records for an honest enclave reading the live store: no instance holds
the key once its memory copy is gone, and the key cannot be re-derived. It
does not erase a backup taken before the drop, which still holds the sealed
row, and an instance that already has the key in memory keeps it until its
next prune. The same held for the earlier retirement design. Deleting an
epoch row is the janitor's job, never a manual statement; operators should
not hold `DELETE` on `store_meta`.

**What was removed (2026-09-10).** The `store_meta` epoch ledger
(`current_epoch`, `retired_epochs`, `rewrapped_through`, `erased_through`,
the recorded key ids), `tee.store_envelope.epoch` and `retired_epochs`, the
re-wrap sweep, deferred and refused retirement, the straggler residual and
the wedged-ledger runbook. They existed to make retirement safe for
consents, and consents no longer live under a key that can be retired.

### Erasure and retention (Stage 2)

`delete_consent` erases everything the consent left behind: snapshots,
tree states and the sync head, for every account of the consent, before
the provider is told and before the record itself. A `ConsentEraser`
collects the stores that hold per-consent state; the consent service
calls it and reports how many records went. Erasure comes first because
it carries the lease check below: a refusal must not leave the
provider-side item already deleted, and erasure is idempotent, so the
retry repeats the whole operation safely.

**A record that does not read is still erased.** A consent whose record
is missing — deleted already by another instance — would otherwise keep
its sync head for good: that
namespace has no TTL, and the janitor cannot see the record either. So
`delete_consent` runs the eraser on a missing record too and only then
returns `ConsentNotFound`: the caller is told the truth and nothing is
left behind. Erasing a consent that never synced is a no-op, so the rule
costs a scan on an ordinary "unknown id" call. The retention janitor
treats a `ConsentNotFound` from its own delete as success — another
instance's sweep got there first.

A **retention janitor** is available in every binary, **off by default**
(consent-service owns the consent lifecycle today; a deployment turns it
on deliberately): every
`consent.retention.sweep_interval_secs` it deletes, through the same
`delete_consent` path (so the provider is told and everything cascades),
consents that are `Revoked`, `Expired` or `Error` for longer than
`consent.retention.terminal_days` (default 30), and consents still
`AwaitingAuthorization` `consent.retention.pending_hours` (default 24)
after their last update — not after creation, so a consent that
`RecoverConsent` moved back into the pending state gets a fresh window
instead of being swept mid-authorization. Authorized consents are never
touched. Deletion is logged per consent with the reason and the counts.
Erasure refuses (`SyncInProgress`) while a sync holds one of the
consent's account leases (RFC-0012); the caller retries after the lease.
The refusal is **best-effort**: the check is a read taken before the
deletions, not one transaction with them, so a sync that acquires a lease
in between is not seen. Its head is deleted under it and the `advance` at
the end of its page then fails the compare-and-swap, so that sync ends in
error rather than writing onto an erased consent; what can survive is
what it wrote after the corresponding namespace was scanned — snapshots
and tree states, both TTL-bounded. Closing the window entirely means
stopping the syncs first (revoke the consent, wait out
`commitment.sync_lease_secs`); a versioned delete of each key would be
the alternative if the window ever matters.

Together with Stage 1 this gives the two erasure levels the design names:
a consent's data is gone when deleted (record level, by deletion rather
than wrap destruction), and a day's working state is unreadable once its
epoch row is dropped (epoch level, by key deletion from the live store).

## Stages

Two stacked pull requests on RFC-0013's stack (PR #94).

### Stage 1 — Sealing strategies and epoch keys — *implemented (revised)*

- `SealStrategy` per namespace (`tee.store_envelope.namespaces`); the
  keyring holds the seed KEK, the wrap KEK and the epoch keys; `store_meta`
  epoch rows created by compare-and-swap; the hourly epoch janitor with
  `epoch_retention_days`; every namespace wrapped in all four binaries.
- **Milestone**: a consent sealed on day 1 opens on day 1000; a snapshot
  sealed on day 1 reads as absent after the janitor runs on day 62 with a
  60-day retention, and a fresh boot sees the same; two instances racing
  the same new day agree on one secret and open each other's records,
  including an epoch created after one of them booted; a record moved
  between namespaces fails to open; a `none` namespace is plaintext and
  refuses sealed records; another deployment's epoch rows are named at
  boot; a configuration naming an unknown namespace is refused.

### Stage 2 — Erasure and retention — *implemented*

- `ConsentEraser` over snapshots, tree states and sync heads; the consent
  service cascades; the retention janitor and its configuration;
  operations guide section 6 (rotation, retirement, retention) and the
  design status.
- **Milestone**: deleting a consent with two synced accounts leaves no
  key with its prefix in `snapshots`, `sync_state` or `sync_heads`; the
  janitor deletes a revoked consent older than the horizon and a stale
  pending one, and leaves an authorized one and a recent revoked one; a
  consent whose record reads as absent still has its leftovers erased and
  answers `ConsentNotFound`; an erasure refused by a live lease leaves the
  provider-side item in place.
