# RFC-0012: State Continuity — CAS, Per-Consent Serialization, Cursor Monotonicity

- **Status**: Implemented (three stacked PRs; see "Stages")
- **Created**: 2026-09-02
- **Depends on**: RFC-0003 (commitment), RFC-0008 (signed commitment),
  RFC-0010 (proofs against the batch roots), RFC-0011 (stem tree)
- **Implements**: `docs/tee-state-integrity-design.md` §12.9 P1-6 (CAS and
  per-consent serialization, OQ-S1 / OQ-D1) and the sync-path half of
  §7.5 / §7.6 (cursor monotonicity in the enclave, quarantine of a
  restored-behind instance)

## Problem Statement

Every guarantee built so far is a statement about one sync: the proofs
open the two roots, the roots are signed by an attested key, the key is
registered. Nothing says how syncs of one consent relate to each other:

1. **The store is last-writer-wins.** The KV backends expose `get` /
   `put` / `delete` / `list_all`; the PostgreSQL `put` is a blind upsert.
   Two instances of a deployment syncing the same consent and account
   from the same cursor each read the same tree state, each produce a
   valid, signed `SyncCommitment` with the same `prev_commitment_root`
   and different `commitment_root`s, and each persist a state. The
   enclave has equivocated, and neither consumer can tell.
2. **The enclave has no notion of "behind".** A guest restored from a
   snapshot, or an instance whose database was rolled back, resumes from
   an old cursor and signs a fresh successor of a root that already has
   one. The design (§7.6) says such an instance must quarantine; today it
   serves.

Neither is visible on the wire, which is what makes them worse than the
findings the earlier RFCs closed.

## Non-Goals

- An external head (L2, a transparency log). The design retired it (R2,
  R4); read rollback stays a *detectable, bounded* residual and this RFC
  makes it detectable within a deployment and to consumers.
- Settlement nullifiers and `ClaimAfterSeal` (§7.3): the settlement path
  does not exist yet.
- Reconciling a restored guest against the fingerprint committee's
  finalized claims; the quarantine here is deployment-local.
- Cross-consent ordering of any kind. Distinct consents never coordinate.

## Design

### Compare-and-swap in the KV layer (Stage 1)

Every record gets a version, and writers may condition on it:

```rust
struct Versioned { value: Vec<u8>, version: u64 }
enum CasOutcome { Stored { version: u64 }, Conflict { current: Option<Versioned> } }

fn get_versioned(&self, key) -> Result<Option<Versioned>>;
fn put_if_version(&self, key, expected: Option<u64>, value) -> Result<CasOutcome>;
```

`expected = None` means "the key must be absent"; `Some(v)` means "the
record must still be at version `v`". Versions start at 1 and every write,
conditional or not, increments them. PostgreSQL gains a `version BIGINT`
column (added in place on existing tables) and the conditional write is
one `UPDATE … WHERE key = $1 AND version = $2`; the in-memory backend keeps
the version next to the value; the store envelope (RFC-0010) passes
versions through unchanged. A TTL-expired row counts as absent.

### The sync head (Stage 2)

One record per `(consent_id, account_id)` in a new namespace,
`sync_heads`, is the deployment's authority on where that account's chain
of commitments stands. Persistent records (`SyncHead`, the heartbeat's
`Beat`, RFC-0014's epoch ledger) carry a four-byte kind tag and a version
byte ahead of their bincode body (AR-5); untagged records from the first
releases are still read, and tagged on their next write.

```rust
struct SyncHead {
    sequence: u64,          // number of commitments emitted for this account
    cursor: String,         // next_cursor of the last one
    commitment_root: Vec<u8>,
    updated_at: i64,
    lease: Option<Lease { holder: [u8; 16], expires_at: i64 }>,
}
```

A sync **takes the lease** before it reads any state (`put_if_version` on
the head's current version) and **advances the head** when it finishes
(`sequence + 1`, the new cursor and root, lease cleared, again conditioned
on the version it holds). A second sync of the same account that arrives
while the lease is held fails immediately with `SyncInProgress` (gRPC
`ABORTED`), which a client retries. The lease is **renewed on every page**
(`SyncHeadStore::renew`), so a sync holds its account for as long as it
runs and a takeover can only follow a crash or an abandoned stream: a
lease outlives its holder by `commitment.sync_lease_secs` (default 120;
zero is refused) and is then taken over. A running sync whose lease was
nevertheless taken over fails at its next page, not after streaming
everything. A lease that expires more than *twice* `sync_lease_secs`
ahead of the reader's clock is treated as stale: no instance grants a
lease longer than `sync_lease_secs`, and the second one is the skew
tolerance, so a reader whose clock lags a holder's by up to one lease
still honours the holder's fresh lease instead of stealing it. No two
ingestions of one account overlap across the instances of a deployment,
and none across distinct accounts wait for each other.

**Cursor monotonicity in the enclave.** The stage remembers, in process
memory, the highest `sequence` it has advanced each account to. A head
read from the store below that mark means the store went backwards under
a running enclave (a rollback, or a replaced database): the sync is
refused with `StateRegressed` and logged, rather than re-emitting a
successor of a root that already has one.

**On the wire.** `SyncCommitment.sequence` joins the commitment and its
signature (RFC-0008 payload gets `u64le(sequence)` appended). Two
commitments for one account with the same `prev_commitment_root` and the
same `sequence` but different roots are an equivocation a consumer can
now name; a consumer that pins the last `(sequence, commitment_root)` it
accepted checks the next one is `(sequence + 1, prev = root)`. The CLI
prints the sequence and, given `--after <sequence>:<root>`, enforces it
against the **last** `SyncCommitment` of the stream (earlier
commitments of a multi-page stream are not chained). A stream that ends
without a commitment carries nothing to check and is refused under
`--after` or `--require-production`.

Continuing from a cursor other than the head's is still allowed (a
consumer may have lost the last response): the resulting commitment gets
the next sequence number and its `prev_commitment_root` shows what it
forked from, so the fork is visible rather than silent.

### Quarantine of a cloned or restored instance (Stage 3)

Each instance draws a random `instance_id` at boot and keeps it in guest
memory. A background task writes `instances/<instance_id>` with
`put_if_version` every `tee.heartbeat_secs`, always expecting the version
it wrote last. A guest restored from a snapshot of a running instance
carries the same `instance_id` and the same expected version; the first
of the two to heartbeat wins the CAS and the other's write conflicts. An
instance whose heartbeat conflicts **quarantines**: it stops accepting
syncs (`Quarantined`, gRPC `UNAVAILABLE`), reports the transaction
service `NOT_SERVING` on the health service, keeps its identity and its
listener, and logs why (a clone, or — when the record is *older* than the
instance last wrote it — a store restored from backup). An operator
resolves it by stopping one of the two. A store rollback that removes the
instance record entirely is treated the same way (the expected version is
gone). A store that is merely unreachable is **not** a clone: the
heartbeat retries with backoff and the next successful write decides;
quarantine never fires on an I/O error.

This is the deployment-local form of §7.6's "a restored-behind instance
quarantines rather than re-emitting"; reconciliation against an external
finalized state is left for the settlement path.

### Configuration

```hocon
commitment {
  sync_lease_secs = 120     # Stage 2: how long a crashed sync blocks its account
}
tee {
  heartbeat_secs  = 15      # Stage 3: instance heartbeat; 0 disables the clone check
}
```

## Stages

Three stacked pull requests on RFC-0011's stack (PR #86).

### Stage 1 — CAS in the KV layer — *implemented*

- `bdp-kv-store`: `Versioned`, `CasOutcome`, `get_versioned`,
  `put_if_version`; PostgreSQL (`version` column, in-place migration,
  conditional `UPDATE`), in-memory, and the RFC-0010 envelope.
- **Milestone**: the KV contract tests gain CAS cases (absent-only insert,
  stale version conflict with the current record returned, plain `put`
  bumping the version, expired rows counting as absent) and pass on both
  backends and through the envelope; the PostgreSQL tables of an existing
  deployment gain the column without data loss.

### Stage 2 — Sync head, lease, sequence — *implemented*

- `SyncHead` store and trait; the commitment stage takes the lease, refuses
  a regressed head, advances the head with CAS; `sequence` on the wire
  and in the commitment signature; validator and CLI (`--after`).
- **Milestone**: two concurrent syncs of one account through the stage
  yield one commitment and one `SyncInProgress`; a crashed holder's lease
  is taken over after the timeout; a head rolled back beneath the stage's
  mark is refused; the CLI rejects a stream whose `sequence` or
  `prev_commitment_root` does not follow `--after`.

### Stage 3 — Quarantine and documentation — *implemented*

- Instance heartbeat with CAS; `Quarantined` refusal in the transaction
  service; operations guide sections on concurrency, database restore and
  clone recovery; design status.
- **Milestone**: two stages sharing an `instance_id` against one store end
  with exactly one quarantined; a quarantined instance answers syncs with
  `UNAVAILABLE` and still serves its key to peers.
