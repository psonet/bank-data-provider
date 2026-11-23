# RFC-0019: Settlement Day — The Enclave Dates the Batch, the Committee States Transaction Facts

- **Status**: Accepted, in progress
- **Created**: 2026-11-04
- **Depends on**: RFC-0009 (stable enclave identity: a derived key survives a
  reboot), RFC-0010 (`EnclaveOperations::derive_key`, the single derivation
  point), RFC-0015 (batch seal, settlement, committee handle)
- **Revises**: RFC-0015 — where the seal's and the settlement's
  `worldwide_day` come from, the handle message (v3), and the signing epoch
  (`fs_epoch`); the adapters' cursor integrity keys
- **Revised by**: [RFC-0020](0020-enclave-side-fingerprint.md) — where a
  claim refusal is reported (per request, as `EpochRefusal` on
  `EvaluateBlinded` and `ClaimBatch`, each naming one key epoch, in place
  of the per-item `ClaimRefusal` on `ComputeBatchFingerprint`) and who
  derives a record's key epoch (the enclave, from the deployment's
  calendar). Where this RFC and RFC-0020 differ on those points, RFC-0020
  holds.

## Problem Statement

A settled batch carries one worldwide day: the day its spending unit is
offered under, and the day a tribute draft built from the unit carries to L1.
Four things are wrong with where that day comes from:

1. **The committee's clock dates it.** The fingerprint service dates each
   seal to the UTC+14 calendar date of the moment the seal applied
   (`fp-canonical::worldwide_day`) and signs that day into the handle (v3).
   The enclave signs the latest seal day into the settlement after a soft
   check that only logs a mismatch (`prover_seal_day_mismatches_total`), and
   L2 stores it on the unit. The day therefore depends on when the seal
   landed, not on the records or on the day the submitter processed. A
   submitter that processes day D as soon as D has ended everywhere, at
   (D+1) 12:00Z, gets units dated D+2, and two days processed back to back
   get the same day. A draft takes one day across all its units, and L1
   checks that day against its own bounds, so units come out on days nobody
   chose.
2. **A retired key still certifies.** `SpendingUnitV2` checks only that a
   seal's day lies inside its signing epoch's window, and
   `FsEpochRegistry.keyFor` serves every registered epoch's key without end.
   Nothing compares either with time, so a retired epoch's key can still
   certify a seal dated inside that epoch's old window.
3. **Two clocks decide "too old".** The service refuses a claim into an epoch
   past its retention (`ClaimEpochExpired`, after genesis day 7e + 27) by its
   consensus clock, and the refusal fails the whole claim page. The provider
   avoids that with a wall-clock filter of its own
   (`eligibility::MAX_SETTLEMENT_AGE_DAYS = 21`), conservative by up to six
   days because the service publishes no calendar. The two disagree at the
   edges and under any clock skew.
4. **The cursor cannot carry a fact the submitter must not change.** The
   adapters MAC their cursors under keys compiled into the source (for
   example `plaid-cursor-integrity-key-v1`). That catches corruption, not the
   submitter, so no rule can rest on a value inside a cursor.

## Requirements

What each party can be trusted with:

- The **submitter** runs outside the enclave and is not trusted: an SRA could
  try to bend the rules through it.
- The **enclave** is trusted: a check it makes is applied, and a statement it
  signs is the measured code's.
- The **committee** is trusted for what it certifies, under the epoch keys
  the L2 registry holds.
- **L2** decides at settlement, by its own clock (`block.timestamp`).

Constraints:

- **C1.** The service refuses a record settled more than N = 3 epochs before
  its current epoch: the retention window, W = 21 days after a 7-day epoch.
- **C2.** L1 refuses a tribute draft whose day lies too far in the past or the
  future.
- **C3.** A submitter that failed a day retries the next one from the same
  cursor. The provider then delivers and settles the older records too, for as
  long as the service still claims them.

Goals:

- **G1.** L2 settles a unit only when every constraint holds: its records were
  fingerprinted, and its data was made in the enclave.
- **G2.** The service, the provider and the submitter agree on every date.
- **G3.** The service states only facts derived from transaction data: no day,
  and nothing derived from the time it processed a request.

## Non-Goals

- **Mirroring L1's bounds on L2.** L2 does not check the unit's day against
  the bounds L1 applies to a draft. A unit whose day L1 refuses can still
  settle; the draft built from it then fails at L1. Binding L1's rules into
  L2 is left out deliberately.
- **Trusted time in the enclave.** The enclave's clock is set by the host. The
  one check here that reads it (B5) is a sanity check, and nothing else rests
  on it.
- **Pinning the user's UTC offset across syncs.** A submitter may name a
  different offset on every request; see "Threats and residuals".
- Changing the fingerprint preimage, the epoch length or the retention window.

## Design

### One owner per date

| Date | Named by | Bound into the data by | Checked against time by |
|---|---|---|---|
| A record's settlement instant | the bank, through the provider (`settlement_date`; a booking date without a time is that date at 00:00Z) | the service: the fingerprint preimage and the record's pool epoch | the service, by its consensus clock (C1); L2 at settlement, through the pool's retention (L2.3a) |
| The unit's day D | the submitter (`ListTransactionsRequest.worldwide_day`) | the enclave, in `settle_sig` | L1, for the draft (C2) |
| The service's consensus time | the service | — | the service's own admission of claims; never returned |

RFC-0015 let the committee date a batch because the committee has trusted
time and the enclave's clock is the host's. L2 has trusted time as well, at
the moment that decides, the settlement. Every check against time therefore
moves to L2 or stays inside the service. What the enclave has to establish
about D needs no clock: that the window it read is day D, that the account's
days only move forward, and that no claimed record settled after day D ended.

Every party uses the day arithmetic RFC-0015 states. Day D spans
`[(D−1) 10:00Z, (D+1) 12:00Z)`. Local day D at UTC offset `o`
(−12:00 ≤ `o` ≤ +14:00) is `[D 00:00 − o, (D+1) 00:00 − o)`. "Today" at an
instant is its calendar date at UTC+14, as `fp-canonical::worldwide_day`
computes it.

### The fingerprint service

**F1. No day.** The seal record carries no day on the wire.
`SealBatchResponse.worldwide_day` (4) and `GetSealedBatchResponse.worldwide_day`
(8) are reserved, and the handle drops it:

```text
handle_message = "bdp-fs-handle-v4" ‖ attester(20) ‖ ctx(32) ‖ u32le(len(seal_id)) ‖ seal_id
               ‖ u64le(count) ‖ f_fold(32) ‖ u32le(pool_epoch)
verify: e(handle_sig, G2) == e(H2C(handle_message, dst), PK_att(pool_epoch))
```

The apply day the service partitions seal records by for eviction stays
internal.

**F2. C1 per record.** `ComputeBatchFingerprint` already evaluates a page one
key epoch at a time. An epoch the service refuses (past its retention, or
ahead of the applying block's epoch plus one) refuses its own items only: each
carries a refusal instead of a fingerprint, and the page's other epochs are
claimed. Today the refusal fails the whole page, which is why the provider
filters by its own clock first. (RFC-0020: the provider sends one request
per key epoch, so the refusal is the request's, `EpochRefusal`, on the
evaluation or on the claim; the page's other epochs are requests of their
own.)

The service judges an epoch against the day of the last block it applied, and
a node keeps no applied day across a restart. Until it applies its first
block, it cannot tell an epoch it may claim into from one whose keys are
already erased, so it answers the whole page `UNAVAILABLE`
(`ConsensusClockUnavailableError`) before any OPRF round. Going on to the
OPRF instead would turn a claim into an erased epoch into `KeyUnavailable`
(`FAILED_PRECONDITION`), which the provider reads as final. The provider
treats the page like any other the service could not answer: the sync fails
with `UNAVAILABLE`, and a retry from the same cursor claims it.

**F3. Each pool is certified under its own epoch's key.** The committee signs
a pool's handle with the attestation key of the pool's epoch,
`PK_att(pool_epoch)`, not with the epoch live at certification. That key is
dealt in the same ceremony as the pool's OPRF key and retained exactly as long
(both end after genesis day 7e + 27). Every pool the service can still claim
into can therefore be sealed, and a pool past its retention cannot be.

No seal response echoes the epoch: `SealBatchResponse.fs_epoch` (3) and
`GetSealedBatchResponse.fs_epoch` (7) are reserved. A certificate is only ever
made under the requested pool's key, and the handle binds `pool_epoch`, so the
echo stated nothing the request did not. A verifier takes the pool epoch from
the batch it asked to seal (`SealBatchRequest.fs_epoch`), and the epoch entry
delivered with a certificate is that epoch's. The certificate the service
stores is the group key and the handle signature, with no epoch of its own.
`ItemFingerprint.fs_epoch` (a record's settlement epoch) and
`SealBatchRequest.fs_epoch` (the requested pool) stay. (RFC-0020: a record's
settlement epoch is the enclave's, named as `fs_epoch` on the evaluation
and the claim.) A seal then holds
nothing derived from processing time: the pool epoch, the count, the fold,
and a handle under the pool's own key.

### The provider

**B1. The request names the day.**

```protobuf
message ListTransactionsRequest {
  // ...fields 1–6 unchanged...

  // REQUIRED. The worldwide day (YYYYMMDD) this sync settles under. The
  // window must be that day in one UTC offset (B2), the cursor must carry an
  // earlier day (B3), and the settlement signs it (B6).
  uint64 worldwide_day = 7;
}
```

**B2. The window is local day D.** `end_timestamp` must be `(D+1) 00:00` in
some offset between −12:00 and +14:00, so it falls in
`[D 10:00Z, (D+1) 12:00Z]`. A first sync's `start_timestamp` must be
`end_timestamp − 24h`. Anything else is `INVALID_ARGUMENT` with the generic
`InvalidRequestError`.

**B3. Days move forward along a cursor chain.** Every cursor the provider
issues carries the day of the sync that produced it, under a MAC key only the
enclave holds, `EnclaveOperations::derive_key("bdp-cursor-mac-v1")` (RFC-0010),
in place of the adapters' compiled-in keys. A cursor that does not decode or
verify under that key is an invalid cursor (`INVALID_ARGUMENT`,
`InvalidRequestError`); there is no other cursor format (see "Resolved
Questions"). A request must name a later day than its cursor carries,
otherwise `INVALID_ARGUMENT` with a typed detail, not retryable:

```protobuf
// net.pso.sra.provider.common.v1
message WorldwideDayNotAfterCursorError {
  string consent_id = 1;
  uint32 cursor_day = 2;     // YYYYMMDD: the day the cursor was issued for
  uint32 requested_day = 3;  // YYYYMMDD: the day the request named
}
```

- A day retried from the same cursor passes as often as needed.
- C3 passes: a cursor the submitter never moved past still carries the last
  day it saved.
- A cursor saved after day D's sync refuses D, so a cursor chain settles at
  most one sync per day.

The sync head (RFC-0012) is the wrong place for this rule. It records the last
commitment emitted, and a day retried after a failed attempt would read as
done.

**B4. Nothing settled after the day is claimed.** A record that settled after
`end_timestamp` is not claimed. It is `FUTURE_DATED`, which is transient, and
the adapter keeps it for the next sync: Plaid's date filter already holds such
records back, and every adapter must. `FUTURE_DATED` means only this. The
age bound is the service's per-record refusal (F2): an item refused as
`CLAIM_REFUSAL_EPOCH_EXPIRED` is delivered as `SETTLED_TOO_LONG_AGO`.
(RFC-0020: the refusal is per key epoch, `EPOCH_REFUSAL_EXPIRED` on either
call, and every record of that epoch is delivered so.)
`MAX_SETTLEMENT_AGE_DAYS` and the wall-clock filter go. A filter looser than
the service's window may stay, to spare calls.

An item refused as `CLAIM_REFUSAL_EPOCH_AHEAD` (RFC-0020: a key epoch
refused as `EPOCH_REFUSAL_AHEAD` on either call) is never early. No record
settled after `end_timestamp` is sent, `end_timestamp` lies at most B5's
tolerance past the provider's clock, and the service is dealt the next
epoch's key `rollover_lead_days` before that epoch opens. The refusal
therefore says the service's applied time lags by about a week. Served
unclaimed, the record would be lost once the cursor moved past it, so the
provider fails the sync with `UNAVAILABLE` and counts the page
(`fingerprint_pages_total{outcome="refused_epoch_ahead"}`). A retry from the
same cursor claims the record once the service has caught up, and re-claims
the rest of the page idempotently.

**B5. A day that has not ended is refused.** An `end_timestamp` more than a
configured tolerance after the enclave's clock is `FAILED_PRECONDITION` with a
typed detail, retryable: the same request passes once the day has ended.

```protobuf
// net.pso.sra.provider.common.v1
message DayNotEndedError {
  uint32 worldwide_day = 1;                     // YYYYMMDD: the day the request named
  google.protobuf.Timestamp end_timestamp = 2;  // the request's
  google.protobuf.Timestamp provider_time = 3;  // the enclave's clock at the refusal
}
```

The default tolerance is one hour, for a submitter that starts a day shortly
before the last time zone finishes it. The check reads the host's clock and is
a sanity check only.

Both typed details, B3's and B5's, are listed in `ListTransactions`'
`method_errors`, so a submitter reads a refusal from its detail, never from the
message text. A window that is not day D (B2) stays the generic
`InvalidRequestError`.

**B6. The settlement signs D.** `BatchSettlement.worldwide_day` is the day the
request named, no longer the latest of the seals' days. The `settle_sig`
layout does not change: it already ends
`‖ u64le(worldwide_day) ‖ u64le(count) ‖ f_fold`, and only the value's source
changes. The enclave verifies the v4 handle under the key the service
delivered, and checks that the epoch entry certifies that key and tag for
`pool_epoch`, the pool of its own batch: the seal response names no epoch
(F3). The soft day check and `prover_seal_day_mismatches_total` go.
`BatchSeal` loses its day and its signing epoch, since `pool_epoch` now names
the pool and its key:

```protobuf
message BatchSeal {
  reserved 1, 3, 4, 5, 6, 7, 8, 9;
  reserved "deployment_id", "handle_signature", "submission_private_key", "certified_total",
           "worldwide_day", "settle_sig", "fs_epoch", "context";

  bytes seal_id = 2;                 // unchanged: bdp-seal-id-v3
  bytes fs_group_key = 10;           // PK_att(pool_epoch), compressed G2
  string handle_dst = 11;
  uint64 count = 12;
  bytes f_fold = 13;
  bytes epoch_entry_canonical = 14;  // pool_epoch's directory entry
  bytes epoch_entry_sig_prev = 15;
  uint32 pool_epoch = 16;            // the claim pool, and the epoch whose key certified it
}
```

### L2

`ISpendingUnitV2.Seal` loses its day and its signing epoch:

```solidity
struct Seal {
    uint32 poolEpoch; // the claim pool; its epoch's key verifies the handle
    uint64 count;
    bytes32 fFold;
    bytes handleSig;  // EIP-2537 G1, 128 bytes
}
```

`Batch` keeps its fields. `batch.worldwideDay` is D as the enclave signed it,
no longer the latest seal day. `submitSU` checks each seal against its pool
epoch's own registry entry, `keyFor(poolEpoch)` → `(pkAtt, dst, startWwd, _)`:

- **L2.1.** The handle verifies as v4 under `pkAtt` and `dst`.
- **L2.3a. The pool is not retired at settlement.** `today ≤ startWwd + 28
  days`, where `today` is the calendar date of `block.timestamp` at UTC+14,
  and 28 days is the pool's epoch plus the three the service still claims in
  (C1). Otherwise `PoolEpochRetired(poolEpoch)`. This is the job
  `DayOutsideEpochWindow` was meant to do: a retired epoch's key cannot
  certify a new unit. It reads L2's clock for the service's rule, not for
  L1's.
- **L2.3b. The pool holds nothing settled after D.** `startWwd ≤ D + 2 days`.
  A record claimed for D settled by the end of local day D, at the latest
  (D+1) 12:00Z, whose date at UTC+14 is D+2, and its pool's epoch opened no
  later. Otherwise `PoolEpochAfterDay(poolEpoch, worldwideDay)`.

Both compare day numbers derived from the `YYYYMMDD` values, so neither D's
epoch nor today's has to be registered; the pool epochs do, as before. The
service's epochs are genesis-relative and need not open on a day boundary, so
L2.3a errs by at most a day towards accepting. `BatchTotalsMismatch` covers
the counts and the folds only, and `DayOutsideEpochWindow` goes. The settlement
signature, the context-once rule and the minted entity are unchanged, except
that the entity's `worldwideDay` is D. (L2.2, which mirrored L1's bounds, is
not proposed; see "Non-Goals".)

The attester library that re-runs these checks off chain mirrors L2.1 and
L2.3b. Each epoch key it is given carries what those two read from `keyFor`:
the epoch, `pkAtt`, `dst` and `startWwd`. It carries no end day, since no
check reads one. The library has no block time, so it cannot apply L2.3a.

### The submitter

- Names D, the day it is processing, on every `ListTransactions`.
- Starts every cursor chain with a first sync (B2). There are no cursors from
  before this RFC to carry over.
- Never names a day at or before its cursor's; the provider refuses it (B3).
- Reads the provider's refusals from their typed details, never from message
  text. `WorldwideDayNotAfterCursorError` (B3) is final for that request: the
  submitter moves on to a later day. `DayNotEndedError` (B5) is retried once
  the day has ended. `UNAVAILABLE`, which includes a service whose applied
  time lags (B4) or that has applied no block yet (F2), is retried from the
  same cursor.
- Treats a settlement whose `worldwide_day` differs from the day it requested
  as a provider defect.
- Reports a unit under D, the day L2 holds.
- On `PoolEpochRetired`, saves nothing and sends no report for that account's
  day, and reports the day as failed for that account, not as done. It leaves
  its cursor where it was, and the refusal does not stop the account's later
  days: the next day's sync re-claims what the service still accepts, the rest
  comes back as `SETTLED_TOO_LONG_AGO`, and those records are reported with
  that later day.
- Keeps the registry holding every pool epoch it submits
  (`FsEpochRegistry.advance`, as it does today for signing epochs). Pool epochs
  are never ahead of the live epoch, so they are usually registered already,
  and the case of two pools sharing one signing epoch is gone.

### Threats and residuals

- **The submitter delays records.** Not syncing, or not settling, moves
  records into a later day's unit, by at most the service's window. C3
  requires this path.
- **The submitter names a false UTC offset.** B2 accepts any offset, so records
  can move between adjacent days, by up to a day.
- **The submitter settles a day L1 will refuse**, late or stale on a new cursor
  chain. The unit settles and its draft fails at L1; only the SRA's own users
  lose.
- **The host sets the enclave's clock.** It can make B5 pass for a day that
  has not ended. Records settled later that day then move to the next day's
  unit.
- **The service's applied time lags**, or a node has applied no block since it
  started. Syncs fail with `UNAVAILABLE` until it catches up (B4, F2), and no
  record is skipped or lost. This costs liveness, not correctness.
- **Records cannot settle twice.** The service deduplicates fingerprints across
  contexts and L2 settles each context once; this RFC changes neither.
- **A retired committee key certifies nothing L2 accepts** (L2.3a). Before this
  RFC it could certify a seal dated inside its own old window.

## Stages

### Stage 1 — Fingerprint service — *implemented*

F1–F3: handle v4, `worldwide_day` and `fs_epoch` reserved on both seal
responses, per-record refusals on `ComputeBatchFingerprint`, `UNAVAILABLE`
(`ConsensusClockUnavailableError`) for a page before the node's first applied
block, and certification under the pool epoch's attestation key.

### Stage 2 — L2 and the attester library — *implemented*

The `Seal` struct, v4 handle verification under `keyFor(poolEpoch)`, L2.3a,
L2.3b, `BatchTotalsMismatch` without the day, and `DayOutsideEpochWindow`
removed; `SpendingUnitV2.VERSION` is `4.0.0`. The library mirrors L2.1 and
L2.3b, and its epoch key has no end day.

### Stage 3 — Provider — *implemented*

B1–B6: the request field, the window and cursor checks, the enclave-keyed
cursor MAC, the typed refusals `WorldwideDayNotAfterCursorError` and
`DayNotEndedError`, the claim bound at `end_timestamp`, the service's refusals
(`EPOCH_EXPIRED` as `SETTLED_TOO_LONG_AGO`, `EPOCH_AHEAD` failing the sync),
the settlement's day, and the reserved seal fields. The tolerance of B5 is
`tee.sync_day.end_timestamp_tolerance_secs` (default 3600). The provider reads
only the enclave-keyed cursor format.

### Stage 4 — Submitters — *external*

The obligations in "The submitter".

### Deployment

Handle v4, the seal responses without a day or an epoch, the request field,
the typed refusals, the enclave-keyed cursors, the `Seal` ABI and the
service's signing key change break the wire together. All the components
(L2, the service, the provider, the attester library and the submitters) are
deployed together from a fresh genesis. No state or cursor from before this
RFC carries over, so no component reads an older format.

## Resolved Questions

1. **Cursors issued before this RFC** carry no day and a compiled-in MAC.
   Resolved: there are none to accept. Every component is deployed from a
   fresh genesis (see "Deployment"), so the provider knows one cursor format,
   B3's. A cursor that does not decode or verify under the enclave's key is
   an invalid cursor (`INVALID_ARGUMENT`), whatever it was meant to be, and
   every cursor chain starts with a first sync.
2. **The refusal on `ComputeBatchFingerprint`.** Resolved: a new per-item
   field, not new `DedupStatus` values, so a refusal is never read as a
   deduplication verdict:

   ```protobuf
   message ItemFingerprint {
     enum ClaimRefusal {
       CLAIM_REFUSAL_UNSPECIFIED = 0;
       CLAIM_REFUSAL_EPOCH_EXPIRED = 1;  // past retention (genesis day > 7e + 27)
       CLAIM_REFUSAL_EPOCH_AHEAD = 2;    // beyond the applying block's epoch + FUTURE_EPOCH_SLACK
     }
     ClaimRefusal refusal = 23;
   }
   ```

   A refused item has no fingerprint, `dedup_status` UNSPECIFIED, and
   `fs_epoch` its settlement epoch; the page's other epochs are claimed.
   The provider reports `EPOCH_EXPIRED` as `SETTLED_TOO_LONG_AGO` and fails
   the sync with `UNAVAILABLE` on `EPOCH_AHEAD`, which can only mean the
   service's applied time lags (B4). (RFC-0020: the provider reads the
   refusal off `EvaluateBlindedResponse.refusal` and
   `ClaimBatchResponse.refusal`, an `EpochRefusal` with the same two
   values, and maps it the same way.)
