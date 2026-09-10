# RFC-0014: Erasure and Key Rotation

- **Status**: Implemented (two stacked PRs; see "Stages")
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
  needs the DKG stack. This RFC's epoch keys are derived by the enclave
  from its seed; "forgetting" a key is therefore a refusal enforced by
  attested code, not destruction of key material. The section "What
  retiring an epoch does and does not prove" states this plainly.
- Record-level erasure by destroying the wrap while keeping the
  ciphertext (§5.5 first bullet). We control the store, so a record is
  erased by deleting it and everything derived from it.
- Blinding index keys (§6.4).

## Design

### Epoch keys (Stage 1)

```text
KEK_1 = HKDF(enclave_seed, "bdp-store-kek-v1")          (the RFC-0010 key, unchanged)
KEK_e = HKDF(enclave_seed, "bdp-store-kek-v1/" ‖ e)     e ≥ 2
kek_id(e) = SHA-256(KEK_e)[..8]
```

```hocon
tee.store_envelope {
  enabled          = true
  accept_plaintext = true
  epoch            = 1        # the key new writes are sealed under
  retired_epochs   = []       # epochs the enclave refuses to derive
}
```

The keyring holds the **current** KEK and every **open** KEK (epochs
`1..=epoch` not retired). Writes seal under the current key; reads look the
record's `kek_id` up: current or open opens it, retired fails with
`KeyRetired { epoch }`, unknown fails as before ("another deployment's
key").

**Rotation** is raising `epoch` and restarting. The deployment records the
epoch it runs in a `store_meta` record (versioned CAS): a configured
epoch below the recorded one is a rollback and the instance refuses to
start; a higher one records the new epoch and starts a **re-wrap sweep**
over the consent namespaces. The sweep unwraps each record's data key
under its old KEK and wraps it under the current one, conditioned on the
record's version, so a record updated concurrently is left for its own
write to re-seal; payloads are untouched. Plaintext records from before
RFC-0010 are sealed by the same sweep. When every target is clean the
ledger marks the epoch re-wrapped; the operator can then retire the old
epoch.

**Retiring** an epoch (listing it in `retired_epochs`) makes the enclave
refuse to derive its KEK. Every record still wrapped under it becomes
unreadable, with a distinct error naming the epoch. The ledger refuses a
retirement of the current epoch, and warns when the retired epoch's sweep
never completed (records will be lost, which is the point only if it was
meant).

**What retiring an epoch does and does not prove.** The KEK is a function
of the enclave seed and the epoch; the material to re-derive it exists as
long as the seed does. What prevents derivation is the attested binary
reading its configuration and refusing, and the configuration is not in
the runtime manifest. So a verifier cannot tell from the wire that an
epoch is retired; the guarantee is that the code a verifier *can* measure
does not derive retired keys, on any instance of the deployment, since
all instances read the same configuration to share one identity. The
design's threshold variant would make retirement a destruction; that
waits for the DKG stack.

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
is missing — deleted already, or sealed under a retired epoch, which
reads as absent — would otherwise keep its sync head for good: that
namespace has no TTL, and the janitor cannot see the record either. So
`delete_consent` runs the eraser on a missing record too and only then
returns `ConsentNotFound`: the caller is told the truth and nothing is
left behind. Erasing a consent that never synced is a no-op, so the rule
costs a scan on an ordinary "unknown id" call. The retention janitor
treats a `ConsentNotFound` from its own delete as success — another
instance's sweep got there first.

A **retention janitor** runs in every binary: every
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
than wrap destruction), and an epoch's data is unreadable once retired
(epoch level, by derivation refusal).

## Stages

Two stacked pull requests on RFC-0013's stack (PR #94).

### Stage 1 — Epoch keys, rotation, re-wrap — *implemented*

- Envelope keyring with current, open and retired epochs; `rewrap`; the
  `store_meta` epoch ledger; the re-wrap sweep; `tee.store_envelope.epoch`
  and `retired_epochs`; all four binaries.
- **Milestone**: a record sealed under epoch 1 opens after rotation to
  epoch 2 and is re-wrapped in place with the payload bytes unchanged;
  after retiring epoch 1 a record still under it fails with
  `KeyRetired { epoch: 1 }` and a re-wrapped one opens; a configured epoch
  below the recorded one refuses to start; a record updated during the
  sweep is left to its own write; the sweep also seals a pre-RFC-0010
  plaintext record.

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
