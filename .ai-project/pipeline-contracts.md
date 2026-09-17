---
description: Pipeline stage ordering, pre/post-conditions, trait dependency graph, registered invariants
alwaysApply: true
---

# Pipeline Contracts

---

### REQ-P1: Fixed stage ordering `[CONVENTION]`

The pipeline stages **must** be composed in this exact order. Reordering
stages is a protocol-breaking change requiring an RFC:

1. `TransactionIntegration` (or native `TransactionSyncIntegration`)
2. `TransactionSyncAdapter` (only for date-range providers)
3. `TransactionSyncCommitment`
4. `TransactionSyncProver`
5. `TransactionSyncOrchestrator`

Inserting, removing, or reordering a stage requires an RFC.

### REQ-P2: Stage pre/post-conditions `[TEST]` `[CONVENTION]`

Each pipeline stage must satisfy documented invariants at its boundary:

| Stage | Pre-condition | Post-condition | Invariant |
|-------|--------------|----------------|-----------|
| `TransactionSyncAdapter` | Raw `DataBatch` from provider | All changes are `Added`, `Modified`, or `Removed` | `seen_ids ∪ removed_ids = previous_snapshot.keys()` for the final batch |
| `TransactionSyncCommitment` | `TransactionChange` stream | Every change has `prev_proof` + `curr_proof` | Replaying changes against `prev_root` produces `curr_root` |
| `TransactionSyncProver` | `CommitmentChange` stream | Every change has a valid Ed25519 signature; the summary carries the boot identity report and a commitment signature | `verify(public_key, change_signing_message(ctx, signing_payload(change)), signature)` holds with `ctx = SHA-256(consent_id) ‖ SHA-256(account_id)` (RFC-0008) |
| `TransactionSyncOrchestrator` | Proved changes | Changes streamed via bounded channel | All changes forwarded; none dropped or reordered |

### REQ-P3: Trait dependency graph `[COMPILER]`

Each stage's generic bounds are fixed:

| Stage | Requires | Produces |
|-------|----------|----------|
| `TransactionSyncAdapter<T, S>` | `T: TransactionIntegration`, `S: SnapshotStore` | `TransactionSyncIntegration<Change=TransactionChange>` |
| `TransactionSyncCommitment<B, SS, T>` | `B: TransactionSyncIntegration<Change=TransactionChange>`, `SS: SyncCommitmentStore`, `T: SyncCommitment + SyncCommitmentState` | `TransactionSyncIntegration<Change=CommitmentChange>` |
| `TransactionSyncProver<B, E>` | `B: TransactionSyncIntegration<Change=CommitmentChange>`, `E: EnclaveOperations` | `TransactionSyncIntegration<Change=SignedChange>` |
| `TransactionSyncOrchestrator<C, B>` | `C: ConsentOperations`, `B: TransactionSyncIntegration` | `SyncHandle` |

The compiler enforces these bounds: mismatched associated types cause
type errors.

### REQ-P5: Registered invariants `[TEST]`

The following invariants should be checked in integration tests:

1. **Snapshot completeness**: After sync, `new_snapshot.keys()` contains
   exactly the mutable transaction IDs from the current fetch.
2. **Tree consistency**: `tree.len()` equals the number of live
   transactions (Added or Modified, not Removed) across all syncs.
3. **Commitment continuity**: `prev_commitment_root` in `BatchCommitment`
   equals the previous sync's `commitment_root` (or identity for
   initial sync).
4. **Signing coverage**: Every `CommitmentChange` in `Finished` has a
   corresponding `SignedChange`. No change is unsigned.
5. **Proof completeness**: Replaying all changes against `prev_root`
   produces exactly `curr_root`.

Partially enforced by existing tests in `bdp-sync-adapter`,
`bdp-sync-commitment-verkle`, and `bdp-sync-commitment/tests/`.

---

## Enforcement Summary

| Status | Count | Rules |
|--------|-------|-------|
| `[COMPILER]` | 1 | REQ-P3 |
| `[TEST]` | 2 | REQ-P2, REQ-P5 |
| `[CONVENTION]` | 2 | REQ-P1, REQ-P2 |
