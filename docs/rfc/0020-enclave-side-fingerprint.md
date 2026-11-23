# RFC-0020: Enclave-Side Fingerprint — The Service Evaluates Blinded Points

- **Status**: Implemented
- **Created**: 2026-11-23
- **Depends on**: RFC-0008 (runtime manifest), RFC-0015 (batch seal, claim
  pools, enclave-signed requests), RFC-0019 (settlement day, claim refusals)
- **Revises**: RFC-0015 — who computes a record's fingerprint and who names
  its claim pool; RFC-0019 — where a claim refusal is reported; RFC-0008 —
  the runtime manifest (schema 8)

## Problem Statement

`ComputeBatchFingerprint` sends the fingerprint service every record's bank
identifier, amount, settlement instant and direction. The service
canonicalizes them, blinds, evaluates, unblinds and finalizes, so it sees
each transaction in the clear and the fingerprint it yields.

1. **The service reads bank data it does not need.** The threshold
   evaluation needs one curve point per record. Everything else the service
   receives is there only because it runs the client half of the protocol.
2. **The link between enclave and service carries the same data.** With
   `fingerprint.tls_enabled = false` the page crosses the host in the clear.
3. **The preimage is fixed outside the measured code.** Which bytes stand for
   a transaction is decided by the service's build and configuration, not by
   the enclave whose measurement a verifier checks.

## Requirements

- The service receives no transaction field: only blinded points, and later
  the fingerprints to record.
- A fingerprint is the same value the service computes today for the same
  record, so pools filled before and after agree.
- The unblinded point never leaves the enclave.
- Everything that decides a fingerprint's bytes (the canonical preimage, the
  accepted bank-identifier schemes, the epoch calendar) is either measured
  code or disclosed in the runtime manifest.
- Deduplication, pools, seals and settlement are unchanged.

## Non-Goals

- Hiding the fingerprint from the service. It records `(pool_epoch, F)` to
  deduplicate, as today.
- Changing the seal (`SealBatch`, `GetSealedBatch`, `GetEpoch`) or the
  settlement statement.
- Authenticating which L2 a request belongs to. `l2_chain_id` is signed and
  carried; the service interprets it when it serves more than one L2.

## Design

### One owner per step

| Step | Owner |
| --- | --- |
| `canonical(tx)`, the record's key epoch, `H1`, blind | enclave |
| threshold evaluation of the blinded point, verified against `PK_e` | service |
| unblind, finalize to `F` | enclave |
| record `(ctx, pool_epoch, F)`, first-or-duplicate | service |

### The fingerprint service

Two RPCs of `fingerprint.v2` replace `ComputeBatchFingerprint` for the
provider:

```protobuf
service EvaluationService {
  rpc EvaluateBlinded(EvaluateBlindedRequest) returns (EvaluateBlindedResponse);
}
service FingerprintService {
  rpc ClaimBatch(ClaimBatchRequest) returns (ClaimBatchResponse);
}
```

A request names **one** key epoch. Both are signed by the enclave key, under
the domain every other enclave statement uses:

```text
evaluate page = "bdp-enclave-v1" ‖ 0x18 ‖ u64le(l2_chain_id) ‖ attester(20)
              ‖ u32le(fs_epoch) ‖ u32le(n) ‖ n × blinded(48)
claim         = "bdp-enclave-v1" ‖ 0x19 ‖ u64le(l2_chain_id) ‖ attester(20)
              ‖ ctx(32) ‖ u32le(fs_epoch) ‖ u32le(n) ‖ n × ( lp(item_id) ‖ F(32) )
```

The service checks the signature and the enclave's registration before it
evaluates or records anything, as it does for a claim page (`0x16`) and a
seal (`0x17`).

A refusal is per request, not per item, because a request is one epoch:
`EpochRefusal { EXPIRED, AHEAD }` on either response. An evaluation the
service refuses returns no points; a claim it refuses records nothing.

### The provider

**The preimage.** The enclave builds `canonical(tx)` with the service's own
`fp-canonical` crate, taken through `fp-client` with
`default-features = false`: the generated clients, the canonical preimage,
the calendar and the signed-message layouts, without the committee's
cryptography. The vendored IDL goes; the dependency is a git dependency
pinned to a commit.

**The key epoch.** `pool_epoch = calendar.epoch_of(settlement instant)`,
where the calendar is the deployment's `(genesis_secs, day_secs)`. The
enclave groups a page by epoch and sends one evaluation and one claim per
group.

**The OPRF client half** runs on the arkworks BLS12-381 the enclave already
links for the committee handle:

```text
P = H1(canonical(tx))          RFC 9380 hash-to-G1, the service's DST
B = [ρ]P                       ρ a fresh non-zero scalar per record
σ = EvaluateBlinded(B)         the service's answer, = [k_e]B
U = [ρ⁻¹]σ                     = [k_e]P; refused if σ is not a subgroup point
F = finalize(U)                Poseidon2 over BN254 of the compressed point, as `fp-core`
```

`ρ` and `U` are dropped when `F` is produced. The implementation is pinned to
the service's frozen vectors (`preimage → P → [k]P → F`), which hold for any
`ρ`.

**The claim.** `ClaimBatch(ctx, pool_epoch, [(item_id, F)])` returns each
item's `dedup_status` and, for a duplicate, the context that holds it. The
tally, the fold and the seal proposal are built from those answers as they
are from `ComputeBatchFingerprint`'s today.

**Refusals and faults.**

| Answer | Outcome |
| --- | --- |
| `EpochRefusal.EXPIRED` on either call | every record of that epoch: `SETTLED_TOO_LONG_AGO` |
| `EpochRefusal.AHEAD` on either call | the sync fails with `UNAVAILABLE` |
| a malformed, non-subgroup or short evaluation | retryable, as an incomplete answer |
| a claim answer that misses an item or names one twice | retryable, as an incomplete answer |
| `UNIMPLEMENTED` on either call (a service that does not serve it) | the sync fails with `UNAVAILABLE` |
| any other status the service refuses a request with on its merits | every record of that epoch: `SERVICE_ERROR`; the page's other epochs keep their answers |

An evaluation is not a claim: a sync that fails between the two calls has
recorded nothing, and its retry blinds again.

### The runtime manifest (schema 8)

The calendar decides which key a record is evaluated under. A wrong calendar
yields a fingerprint that deduplicates against nothing and raises no error,
so it is disclosed:

```text
… schema 7 fields …
‖ u64le(fingerprint_genesis_secs)                      (schema 8, RFC-0020)
‖ u32le(fingerprint_day_secs)                          (schema 8, RFC-0020)
```

Both come from `fingerprint.calendar { genesis_secs, day_secs }`. `day_secs`
is 86 400 on every network; a compressed value exists for test clusters. A
verifier's manifest policy names the network's calendar and refuses any
other.

`bank_identifier_scheme` keeps its meaning: it now also names the scheme the
enclave itself puts into the preimage.

### Threats and residuals

- **The service learns** the number of records per epoch per page, their
  item ids, and their fingerprints. It does not learn a record's fields.
- **A wrong answer** from the service cannot forge a fingerprint the enclave
  accepts as another record's: `F` is a function of the enclave's own `P`
  and `ρ`. It can make a record's `F` wrong, which the claim then records as
  a first sighting; the service already holds that power over its own pool.
- **The evaluation is an oracle on the epoch key** for any registered
  enclave: the service evaluates every point such an enclave signs. Bounding
  it is the service's (a quota per enclave per epoch).
- **A calendar the verifier does not check** splits deduplication silently.
  The manifest policy is what closes it.

## Stages

### Stage 1 — Fingerprint service — *implemented*

`EvaluateBlinded`, `ClaimBatch`, tags `0x18` and `0x19`, and the `fp-client`
build without the committee's cryptography.

### Stage 2 — Manifest schema 8 — *implemented*

The calendar in `fingerprint.calendar`, in `RuntimeManifest`, in the
validator's canonical form and policy, and in the RA-TLS evidence.

### Stage 3 — The enclave computes the fingerprint — *implemented*

The OPRF client half, the two calls, the refusal mapping, the stand-in
service and the fake-service tests. `ComputeBatchFingerprint`, claim-page
signing (`0x16`) and the vendored IDL are removed.

### Deployment

The provider needs a service that serves the two RPCs. The service keeps
`ComputeBatchFingerprint` until every provider has moved, and both paths
record into the same pools, so providers move one at a time.
