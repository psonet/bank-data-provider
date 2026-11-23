# RFC-0015: The Batch Seal — One Enclave Signature per Settled Batch

- **Status**: Implemented, BDP side (see "Stages"); the committee's two-step seal is implemented on the service and the L2 contract is external
- **Created**: 2026-09-03
- **Depends on**: RFC-0008 (enclave identity, tag space, registration),
  RFC-0013 (verifier registry)
- **Implements**: `docs/tee-state-integrity-design.md` §7.3 (verification
  rule at L2) and §4.0 ("settlement is a signature under the boot-attested
  key, no per-batch quote"); revises `docs/blind-batch-sealing-plan.md`
  §4–§6
- **Revised by**: [RFC-0019](0019-settlement-day.md) — where the seal's
  and the settlement's `worldwide_day` come from (the request names it; no
  seal carries one), the handle message (v4: no day, the pool epoch), the
  signing epoch (each pool is certified under its own epoch's key, so
  neither the committee's seal responses nor `BatchSeal` carry `fs_epoch`
  or `worldwide_day`), the provider's age filter (replaced by the service's
  per-record refusal) and the adapters' cursor keys. Where this RFC and RFC-0019 differ on those
  points, RFC-0019 holds.
  [RFC-0020](0020-enclave-side-fingerprint.md) — who computes a record's
  fingerprint (the enclave: it blinds, the service evaluates, the enclave
  finalizes), who names its claim pool (the enclave, from the deployment's
  calendar), and the requests that claim (an evaluate page, tag `0x18`, and
  a fingerprint claim, tag `0x19`, in place of the claim page, tag `0x16`,
  and `ComputeBatchFingerprint`). Where this RFC and RFC-0020 differ on
  those points, RFC-0020 holds.

## Problem Statement

`SyncCommitment.seals` has carried a `BatchSeal` message since the sealing
plan, and nothing has ever produced one. Reviewed against the rest of the
wire it has three problems:

1. **It duplicates the commitment.** `deployment_id` names the enclave
   whose key produced `settle_sig`; the `SyncCommitment` that carries the
   seal already identifies that key twice, as `enclave_public_key` bound
   into the boot report and as the attester's `deployment_registration`.
   A second identifier is a copy the prover wrote.
2. **It carries a private key.** `submission_private_key` is the private
   half of a one-time key the submitter is meant to sign the settlement
   with. A signing key in a message of certificates, whose single use is
   enforced by whoever reads the stream, is the wrong shape.
3. **Its signature is defined by another document.** The plan has L2
   verify the committee's threshold signature itself and the enclave sign
   a payload the plan pins by prose; the RFC-0008 tag `0x12` was reserved
   for it and never given a body.

## The trust model this RFC writes down

Two keys, two roles:

- **The attester key is the organisation.** One SRA runs BDP deployments
  and a batch submitter; the attester key is what the L2 registry
  authenticates the organisation by. Under one attester several BDP
  deployments may exist, each with its own enclave key, each registered
  by the attester (RFC-0008) — L2's `EnclaveRegistry` records which
  enclaves speak for which attester. The BDP **does not hold the attester
  key**: it registers the enclave (`cli attester sign`/`register`) and signs
  the SRA's L2 transactions, wherever the organisation keeps it.
  Compromising it is compromising the organisation's identity and is
  handled like any organisational credential, but it does not make an
  enclave, and it does not let its holder claim or seal anything at the
  fingerprint service: those are enclave statements (below). A
  registration is only ever signed **from a verified attestation**:
  `cli attester sign` takes the enclave's identity request
  (`tee.identity_request_file`, the attestation document and its chain),
  verifies the document binds the enclave key and manifest digest, and
  signs the measurement and TCB read out of it; L2 verifies the report
  again at registration. Whoever holds the key can therefore certify
  enclaves that measured code produced, not keys of their own making.
- **The enclave key is the hardware-rooted statement.** `enclave_pk` is
  generated in the TEE, bound into the boot report with the runtime
  manifest, certified by the attester. A signature under it says: this
  measured code, on this hardware, with this data source, certifies these
  facts. That includes the BDP's requests to the fingerprint service: every
  claim page (tag `0x16`) and every seal proposal (tag `0x17`) is signed
  by the enclave (`bdp_seal_codec::request`), and the service accepts one
  only under a key L2 records as an active deployment of the declared
  attester (Stage 4). (RFC-0020 replaces the claim page: the enclave signs
  an evaluate page, tag `0x18`, and a fingerprint claim, tag `0x19`.) The numbers a seal certifies were therefore tallied
  by measured code, not stated by whoever holds an organisational key.

A settled batch therefore needs **one enclave signature** for the facts and
**the attester's signature on the submission** for the organisation. L2
checks that the transaction is signed by a registered attester and that
`settle_sig` verifies under an `enclave_pk` registered under that same
attester. Nobody without the attester key can submit; another attester
cannot submit this one's seal because the registration names its owner.
No ephemeral submission key, no private key on the wire, and the
beneficiary follows from the attester.

## Design

> **Amended by Stage 6.** A sync is settled once: each claim pool keeps a
> `BatchSeal` of the committee's facts, without `settle_sig`,
> `certified_total` or `context`, and one `BatchSettlement` carries the
> enclave's signature over the totals of all of them. `seal_id` is derived
> under v3 and L2 settles each context once, by `settlement_id`. The seal
> message and the `settle_sig` layout just below, and the per-pool
> settle-once rule in "What L2 keeps", are kept as the record of Stages 1
> to 5; Stage 6 states what replaces them.

### The seal

```protobuf
message BatchSeal {
  reserved 1, 3, 4;                              // deployment_id, handle_signature, submission_private_key
  bytes seal_id = 2;                             // this attempt at the batch (enclave-derived; new per sync)
  Money certified_total = 5;                     // the sum of the claimed records, in the settlement currency
  uint64 worldwide_day = 6;                      // the settlement day the enclave certified
  bytes settle_sig = 7;                          // Ed25519 under SyncCommitment.enclave_public_key, tag 0x12
  uint32 fs_epoch = 8;                           // which committee signing epoch verified the batch (selector)
  bytes context = 9;                             // the deduplication context the seal covers
  bytes fs_group_key = 10;                       // the committee key the enclave verified the handle under (G2, compressed)
  string handle_dst = 11;                        // the RFC 9380 tag that key was used with
  uint64 count = 12;                             // the distinct fingerprints the batch claimed
  bytes f_fold = 13;                             // their fold under the context (32 bytes)
  uint32 pool_epoch = 16;                        // the claim pool sealed (TransactionChange.claim_pool_epoch)
}
```

```text
settle_sig = Ed25519( "bdp-enclave-v1" ‖ 0x12
                      ‖ ctx(32) ‖ lp(seal_id) ‖ u32le(fs_epoch) ‖ lp(fs_group_key) ‖ rm_digest(32)
                      ‖ lp(commitment_root) ‖ u64le(sequence)
                      ‖ u16le(currency) ‖ u64le(units) ‖ u64le(atto) ‖ u64le(worldwide_day)
                      ‖ u64le(count) ‖ f_fold(32) ‖ u32le(pool_epoch) )
```

### The seal discloses what the batch contained

`count` and `f_fold` are on the wire and inside `settle_sig`. They are the
two statements about the batch's contents — how many **distinct
fingerprints** the sync won under `ctx`, and their fold under that same
context — which the BDP tallies in the enclave, the fingerprint service
checks against the claims it finalized for the cursor, and the committee
now signs (handle message v3, below). Three things follow, and none of
them held while the two values were only a propose-time check:

- **The certificate is about this batch.** A threshold signature over
  `{attester, ctx, seal_id, epoch, day}` alone says "a batch under this
  cursor was sealed"; the same signature would authorize a seal over any
  contents at all. With the two aggregates inside the message, a
  certificate cannot be re-used over a batch of another size or another
  set of fingerprints, and the enclave refuses one that tries.
- **A consumer can check the disclosure against the stream.** The claimed
  records travel in the same `ListTransactions` response, so anyone can
  recount the distinct fingerprints and recompute the fold, and compare
  both with what the seal states.
- **The provider is not trusted for them.** `settle_sig` covers them, so
  they are the enclave's statement; the handle covers them, so they are
  also the committee's.

A seal produced before this contract carries neither field. Its
settlement message is not rebuildable — the missing values were never in
the bytes anyone signed — so a verifier **refuses** it by name
(`bdp_sync_validator::decode_seal_fold`) rather than guessing a layout.
The signed encoding carries no version number of its own to bump: it is
versioned by the RFC-0008 domain separator and tag, and it is *rebuilt*
by verifiers rather than parsed, so the disclosure on the wire is what
tells the two encodings apart.

`lp` is the RFC-0008 length prefix. `commitment_root` and `sequence` are
the enclosing `SyncCommitment`'s: the seal names the committed state its
total was computed from. The transaction processor between the BDP and L2
is a scheduler whose checks nobody relies on, so the link from a
settlement back to the records it settles has to be cryptographic:
anyone holding the stream can verify the RFC-0003 proofs against the root
the seal names, and L2 records that root with the settlement. The
submitter carries both values to L2 with the seal.

`fs_group_key` **is** on the wire, in the seal (`BatchSeal.fs_group_key`,
with `handle_dst` beside it): it is the key the enclave verified the
committee's handle under, as the fingerprint service delivered it, and it
is bound into `settle_sig` so a verifier rebuilds the payload with the key
the seal names and with no other. It is not a copy of something a verifier
holds — nobody in the BDP holds a committee key — it is the enclave saying
which key it checked against. Whose key that is is answered where the
committee's epoch directory lives; see "The committee is disclosed, not
configured" below.

Two more signed values are **not on the wire**, by the RFC-0008 rule
that a copy the prover wrote is not evidence, and every verifier supplies
its own:

- `rm_digest`, the digest of the runtime manifest the enclave booted with:
  L2 from the enclave's registration (RFC-0008 binds it there), a consumer
  by recomputing it from the disclosed manifest. The stable identity of
  RFC-0009 lets the same enclave key boot again under another manifest, a
  sandbox data source for instance; without this, L2 could not tell such a
  seal from a production one. With it, the seal states the data source the
  same way the commitment does.
- the enclave identity, which is the `SyncCommitment`'s.

### What L2 keeps

The contract verifies `settle_sig` against the registration of
`enclave_pk` it holds itself (owner attester, measurements, `rm_digest`),
rebuilt with the committee key the seal discloses. It also verifies the
committee's handle itself, under the key its epoch directory holds for
`fs_epoch`, after checking `worldwide_day` falls in that epoch's window —
see below.

*(Superseded by Stage 6: L2 settles each context once.)* It settles each
**pool** once: its set-once key is `(ctx, pool_epoch)`,
read from the signed payload. Not `ctx` alone, because one sync seals one
batch per claim pool under one context, and a key on the context would
refuse every pool after the first. Not `seal_id` alone, because `seal_id`
names an attempt: a sync re-run from the same cursor proposes a sibling
attempt over the same pool under a new id (Stage 2d), and both attempts
carry valid certificates until settlement chooses one. The pool is the
unit the fingerprint service freezes on confirmation, so L2 and the
service agree on what was settled. `fs_epoch` is no substitute: it is the
epoch that *signed*, so a sibling sealed after a key rotation would carry
a different one over the same records, and two pools sealed in the same
epoch would share one.

The contract records which attempt settled each pool: the pool's entry
holds that seal's `seal_id`, zero while the pool is open, so a zero
`seal_id` is refused as malformed. A sibling submitted after it is refused
with `AlreadySettled(ctx, pool_epoch, settled_seal_id)`, which names the
attempt that won rather than the one just submitted — what a submitter
holding several attempts needs to stop retrying, and what the fingerprint
service needs to confirm the chosen attempt by its `(ctx, pool, seal_id)`.

Two consequences for the registry:

- **Registrations are history, not a single current value.** A deployment
  changes its manifest (a new peer allow-list, a new SRS, a new upstream)
  or its binary (a new measurement) by having the attester sign a new
  registration, while the enclave key stays the same (RFC-0009). A seal
  made under an earlier manifest must still verify, so L2 keeps every
  registration of an enclave key with its validity, and the submitter
  names which one applies, a selector like `fs_epoch`; L2 rebuilds the
  payload with the digest *it* recorded, never with one the submitter
  supplies.
- **Inert settings never reach L2.** Bind addresses, store connection,
  heartbeat, retention and lease timings are not in the manifest; changing
  them changes nothing here.

### The committee's handle is verified in the enclave

The **enclave** verifies the committee's threshold BLS signature over the
handle before it signs anything, and binds the key it verified under into
`settle_sig` as above, so a seal never states a batch the committee did
not certify. L2 verifies the handle **again**, on its own: `SpendingUnitV2`
takes the handle signature as a separate argument of `submitSU` (the
`BatchSeal` does not carry it) and checks it under the key its epoch
directory holds for `fs_epoch` — one pairing check — after checking the
day against that epoch's window. The committee's statement therefore does
not rest on the enclave alone, and a committee key the enclave was handed
that is not the directory's fails there. L2 keeps its set-once nullifier on
`(ctx, pool_epoch)` and its posting window; they never depended on the
handle and remain the structural guard against double settlement and
forks.

### The committee is disclosed, not configured

**The BDP holds no committee configuration at all**: no group key, no
committee id, no hash-to-curve tag, no pin. The fingerprint service
returns, with every seal it signs, the group key it signed under and the
DST the signature is to be verified under. The enclave verifies the handle
under exactly what it received — refusing a key that is not a point of the
prime-order G2 subgroup, an empty or non-ASCII tag (RFC 9380), an identity
signature — and puts both on the wire with the seal, bound into
`settle_sig` for the key.

What each party then knows:

- **A consumer of the stream** verifies `settle_sig` under the disclosed
  key. What it learns is complete and modest: *this measured enclave
  certified this total for this context against this committee key*. It
  configures nothing, and a key that does not decode is a failed seal
  rather than one it cannot judge.
- **L2** does the same and additionally checks that the key is the
  committee's key for `fs_epoch`, against the committee's on-chain epoch
  directory. That is the only place the question "is this the real
  committee?" can be answered, because that is where the answer is
  maintained; a directory copied into a provider's manifest and into every
  consumer's registry file is the same fact stored in the places least able
  to keep it current.

This replaces the manifest pin (`fs_committee = SHA-256(…)`) and the
verifier registry's `fs_committees` list of the first draft of this RFC.
Both said which committee a deployment *intended* to seal against; neither
could say whether the key behind that intention was the committee's, and
both had to be re-issued — a new manifest digest, a new registration, a new
registry file at every consumer — whenever the committee rotated a key.
The manifest field is gone as of schema 6: it was reserved zero from this
RFC on, nothing reads it, and with no deployment to keep the old canonical
form for there is nothing to preserve. Field 11 of the proto message is
reserved.

### Where the numbers come from

- `ctx` is the deduplication context the fingerprint stage already derives
  (`SHA-256(CTX_DOMAIN ‖ attester ‖ prev_cursor)`, bound to consent and
  account).
- `seal_id` is the **batch's** id, not an attempt counter: it is derived
  in the enclave from `ctx`, the account's commitment sequence
  (`sync_heads`) and the pool's `pool_epoch`. Every input is known to the
  transaction processor, so the id is not a secret; what binds it is the
  committee's signature over it and the enclave's over the seal. See
  "Retrying a seal" below for what the derivation buys.
- `pool_epoch` is the claim pool the service recorded the records in: the
  key epoch their settlement dates selected, reported per item by
  `ComputeBatchFingerprint` (the service's `ItemFingerprint.fs_epoch`; the
  BDP names it `pool_epoch` throughout, keeping `fs_epoch` for the
  committee's signing epoch). (RFC-0020: the enclave derives the epoch
  from the deployment's calendar and names it in the requests it sends;
  `ComputeBatchFingerprint` is not called.) The tally groups claims by `(ctx, pool_epoch)`,
  so a sync whose records settled in two epochs (a provider delivering a
  backlog, any sync crossing a boundary) yields **two batches** under one
  context, each sealed on its own pool's count and fold and each with its
  own seal id. The BDP holds no calendar; the service is the authority on
  which pool a record is in.
- `count` and `f_fold` are what the batch **won**: the distinct
  fingerprints the deduplication service recorded as this context's. The
  tally deduplicates on the fingerprint, because the service's pool does —
  a record delivered twice in one sync is one claim there (`Idempotent`),
  and a proposal that counted, folded or totalled it twice describes a
  batch the service does not hold and is refused. The fold is defined
  under "What the fingerprint service must provide" below. Both are signed
  by the committee's handle and disclosed in the seal ("The seal discloses
  what the batch contained", above).
- `certified_total` is the sum over exactly those records, stated in one
  currency, computed in the enclave from the same records the commitment
  covers. Conversion (RFC-0017) claims a record only once it is settled
  in the request's settlement currency, so every batch totals in that
  currency.
- A `Modified` record contributes its **full amount**, exactly as an added
  one does: the enclave sums amounts, it never computes deltas. A
  modification that changes the amount is a different record to the
  deduplication service — a new fingerprint — so the batch settles the
  whole new amount rather than the difference, and the service's verdict on
  the old fingerprint, not arithmetic here, is what stands between the two
  amounts. A `Removed` record carries no fingerprint and contributes
  nothing.
- `worldwide_day` and `fs_epoch` come from the committee's seal response
  **and are covered by the committee's signature** (`handle_message`, v3,
  below): the enclave certifies a day the committee stated, never one the
  host put in the response. A response whose day or epoch was edited fails
  the pairing check.
- **`worldwide_day` is checked, and signed through as received.** It is
  the `YYYYMMDD` local calendar date the committee dates the batch to. Day
  `D` is the span during which that date exists somewhere on Earth — from
  `D 00:00` at UTC+14 to `D 24:00` at UTC−12, that is
  `[(D−1) 10:00Z, (D+1) 12:00Z)`, about 50 hours — so consecutive days
  overlap and one instant is dated by either of two days. After the handle
  verifies, the enclave checks the day against what it knows: it is a
  **`YYYYMMDD` calendar date** (four-digit year from 1970, a month and day
  that exist), and its span **meets `[earliest settlement of the claimed
  records, now + future skew]`**. A day that fails is a **soft** finding:
  the seal is made with the day exactly as the committee stated it, the
  log carries the reason, and `prover_seal_day_mismatches_total{reason}`
  counts it (`not_a_date`, `out_of_span`) for the operator to alert on.
  It is not a refusal because which day a batch is offered under is the
  committee's and L2's call, and a provider that delivers records days
  late must not lose their seal to the enclave's own calendar — such a
  batch passes anyway (its settlement opens the window, and any later day
  meets it); what the check catches is a day before the batch existed, a
  day not yet begun, or a value that is no date. The skew is the
  eligibility window's `future_skew_secs` (300s by default). The earliest
  settlement is the enclave's own: every claimed record settled, or it
  would not have been fingerprinted. The check is meaningful once the
  fingerprint service exports `YYYYMMDD` days (PL-406); the genesis-relative
  index it sends today counts as `not_a_date` on every seal.
  `fs_epoch` is the committee's **signing epoch at
  certification time** — the epoch of the key `handle_sig` was made under,
  which is what a verifier needs to look the key up. It is *not* the epoch
  of the claim pool the batch accumulated in, and no verification step
  reads it as one: key legitimacy is settled against L2's epoch directory
  and nowhere else.
- A batch is sealed only if its total is exact: a record whose `atto` is
  not below 10^18, or a total that does not fit a `u64`, marks the batch
  unsealable (`invalid_amount`) rather than wrapping. Each claimed batch's
  outcome is counted in `prover_seals_total{outcome}` (`sealed`,
  `unavailable`, `invalid_amount`, `handle_invalid`,
  `epoch_entry_invalid`, `committee_error`).
- The tally is per `(ctx, pool_epoch)`: the records claimed under one
  context in one sync, split by the claim pool the service recorded each
  in (`ItemFingerprint.fs_epoch`). A sync whose claimed records straddle
  an epoch boundary yields two batches under one context, each proposed
  against its own pool with its own `seal_id`, and each sealed on its own.
  The BDP holds no calendar, so which pool a record is in is the service's
  statement, made when the record was claimed (PL-408). (RFC-0020 gives the
  BDP the calendar, disclosed in the runtime manifest: which pool a record
  is in is the enclave's statement, and the claim names it.)
- `BatchSeal` aligned; `SettlementPayload` and tag `0x12` in
  `bdp-sync-prover`; `verify_settlement_signature` and `SettlementFields`
  in `bdp-sync-validator`; the prover signs seals handed to it by a
  `SealSource` (none in production yet); the CLI verifies every seal on a
  stream.
- **Milestone**: a seal signed by the local enclave verifies under the
  stream's `enclave_public_key` with the committee key the seal discloses,
  and fails under another committee key, another context, another amount or
  another epoch; the layout is pinned by a byte-exact test; the CLI shows
  `Seals: n/n verified` against a stand-in seal source.

### Stage 2 — The enclave side — *implemented*

- BLS12-381 handle verification (RFC 9380 hash-to-curve) under the key and
  tag the handle carries, the attester key as a BDP credential
  (`fingerprint.attester_key_file`; retired in Stage 4), `seal_id` derivation, the certified
  total over claimed records, and `CommitteeSealSource` behind a
  `CommitteeSealer` interface. The runtime manifest carries no committee
  field: `fs_committee` was reserved zero from this RFC on and dropped
  outright in schema 6.
- **Milestone**: against a stand-in committee with a generated BLS key, a
  sync produces a seal whose handle verified and whose `settle_sig` the CLI
  accepts under the key the seal discloses; a handle whose key did not sign
  it, whose key is not a G2 point, or whose tag is empty, produces no seal
  and says why.

### Stage 2b — The proposal — *implemented*

- The fold and the deduplicated tally (`bdp_sync_prover::fold`,
  `tally_claimed`), `seal_batch`/`get_sealed_batch` on the v2 client with
  the typed refusals decoded, and `FingerprintSealer` — the production
  `CommitteeSealer` — signing the canonical request bytes with the
  attester key and installed by every binary that holds one (Stage 4 moved
  the signature to the enclave).
- **Milestone**: against a stand-in service that recovers the signer the
  way the real one does, checks the count and the fold against the claims
  it recorded, and certifies with a stand-in committee, a full sync
  produces a `BatchSeal` the standalone verifier accepts under the
  enclave key; an attester the service does not accept, a batch it holds
  differently, a committee that cannot certify, and a lost answer each
  end where they should, and the fold matches vectors taken from the
  service's own accumulator.

### Stage 2c — The certificate commits to the batch — *implemented*

- Handle message **v3** (`count` and `f_fold` inside the committee's
  signature), `count`/`f_fold` on `BatchSeal` and inside `settle_sig`,
  `fs_epoch` documented as the signing epoch at certification time, and
  the retry rule pinned where the id is derived. A seal that discloses no
  fold is refused by the verifier rather than checked under a guessed
  message.
- **Milestone**: a full sync's seal states the tally its own records
  produce, the standalone verifier accepts `settle_sig` over the v3
  fields, a certificate over another count or fold seals nothing, and the
  handle point is pinned against the fingerprint service's vector.

### Stage 2d — Attempts, retries and the pool on the wire — *implemented*

The fingerprint service's two-step seal reached the BDP: a `SealBatch`
**proposes an attempt** and no longer freezes the claim pool; the pool
freezes only when settlement confirms one attempt. That changes what a
retry is, and the BDP follows it.

- **`seal_id` names an attempt, not the batch.** Its derivation is
  unchanged — `SHA-256("bdp-seal-id-v2" ‖ ctx ‖ u64le(sequence) ‖
  u32le(pool_epoch))` — but the stated property was wrong: the commitment
  sequence advances when the commitment is emitted, before anything is
  sealed (RFC-0012), so a sync re-run from the same cursor keeps the
  context and derives a new id. The service accepts that new attempt
  while the batch is only proposed, over the pool as it stands, and keeps
  it beside the earlier ones; the same id with other contents is a
  conflict. Within one sync the id is fixed.
- **The seal is retried inside the sync.** `FingerprintSealer` makes up to
  `fingerprint.seal_attempts` proposals per pool (default 3), each the
  identical request, answered idempotently, with a growing pause between
  them. A timeout costs a recovery read of the attempt by its `seal_id`
  (`GetSealedBatchRequest.seal_id`) before the next proposal; an empty
  `handle_sig` is retried, since re-sending runs the committee's round
  again. A refusal ends the pool at once.
- **A retryable failure fails the sync.** A pool still unsealed when the
  budget is spent is `SealError::Unavailable`, and the prover fails the
  sync with `UNAVAILABLE` instead of delivering the pool without a seal.
  A pool missing from `seals` is therefore final for that delivery, and a
  consumer skips its records. The re-run seals every pool again as a new
  attempt, the ones the failed run sealed included, unless a pool now
  holds claims the re-run does not make (a record the bank dropped
  between the runs), which the service refuses.
- **The pool is on the wire.** `TransactionChange.claim_pool_epoch` (12)
  carries each fingerprinted record's pool and `BatchSeal.pool_epoch` (16)
  the pool a seal certifies, so a consumer groups records by pool and
  finds each group's seal without inferring it from dates; `fs_epoch`
  stays the signing epoch. (Stage 5 signs `pool_epoch` into
  `settle_sig`; here it was only bound through `seal_id`.)
- **Every claimed pool is proposed.** A provider without
  `fingerprint.attester_key_file` proposes its seals unsigned (an empty
  `attester_sig`) instead of none: a fingerprint service configured not
  to authenticate attesters (`attesters { authenticate = false }`) seals
  them under the declared attester, and any other refuses them as an
  attester rejection, final for the pool. `NotServedYet` and the
  `not_served` outcome are gone. (Superseded by Stage 4: proposals are
  signed by the enclave, and none is sent unregistered.)
- **Milestone**: against a stand-in service that keeps attempts, a
  briefly unavailable service and a certificate a first round missed seal
  within the sync, a committee that never certifies fails it with
  `UNAVAILABLE` after the whole budget, a re-run from the same cursor seals
  as a sibling attempt, and a re-run that claims fewer records leaves the
  pool unsealed.

### Stage 4 — Enclave-signed requests — *implemented*

Supersedes the attester-key authentication of Stages 2, 2b and 2d: anyone
holding the attester key could seal a batch with arbitrary contents, and
claim pages were not authenticated at all.

- **Both writes are signed by the enclave.** A claim page carries
  `page_sig` over `DST ‖ 0x16 ‖ attester ‖ loader_context ‖ u32le(n) ‖ items`
  (the raw values as sent, no normalisation) with `attester` and
  `enclave_pk` (RFC-0020 retires the claim page and its layout: an evaluate
  page is signed under `0x18` and a fingerprint claim under `0x19`, both
  laid out by the service's `fp-canonical`, and no transaction value is
  sent); a seal proposal carries `enclave_sig` over
  `DST ‖ 0x17 ‖ attester ‖ ctx ‖ seal_id ‖ u64le(count) ‖ f_fold ‖ u32le(pool_epoch)`
  with `enclave_pk`. Both layouts live in `bdp_seal_codec::request` and are
  pinned against the fingerprint service's vectors. The service verifies
  the signature, then requires `enclave_pk` to be active in L2's
  `EnclaveRegistry` (deployment status, attester active, provider, TCB
  floor, measurement allowlist, revoked chips) and registered under the
  declared `attester`. A refusal is `PERMISSION_DENIED`
  (`EnclaveRejectedError`); a service whose view of L2 is unavailable
  answers `UNAVAILABLE` (`EnclaveRegistryUnavailableError`), retryable.
- **The attester address stays the identity** everywhere it is recorded:
  the batch context, the handle message, the pool's attester binding. A
  new enclave key — an upgrade, a restart without the identity cache —
  changes nothing about an open pool.
- **Nothing is sent unregistered.** The enclave key exists only once the
  deployment has booted, so a first start necessarily runs unregistered.
  A refused page spends its records and a refused seal delivers its pool
  unsealed, so while no registration for `fingerprint.attester` is
  installed the fingerprint stage and the seal source send nothing and
  fail the sync as `UNAVAILABLE`; the consumer retries once the operator
  has registered the enclave and restarted.
- **`fingerprint.attester_key_file` is retired.** A config that still sets
  it stops the process at startup, so a stale key does not stay on the host
  unnoticed.

### Stage 5 — The pool in the settlement statement — *superseded by Stage 6*

L2 settled once per `ctx`, but a sync whose claimed records settled in
two key epochs is sealed once per pool under one context, so its second
seal could never settle. The settle-once key is the pool,
`(ctx, pool_epoch)`, and L2 can key on a value only once it is signed.

- **`settle_sig` appends `u32le(pool_epoch)`** after `f_fold`, the way v3
  appended `count` and `f_fold`: every earlier byte is unchanged, and the
  two layouts differ in length, so a signature under one never verifies
  under the other. The value is the enclave's own tally of the pool the
  service recorded each claim in, the one `seal_id` derives from and
  `enclave_sig` already covered on the proposal.
- **No wire change.** `BatchSeal.pool_epoch` (16) has carried the pool
  since Stage 2d; it is now inside the signature.
- **L2 keys on `(ctx, pool_epoch)`** instead of `ctx`, and reads the pool
  from the payload it verified. Recomputing `seal_id` would also
  authenticate the pool, but it would make the contract depend on this
  provider's private id derivation. The pool's entry holds the `seal_id`
  of the attempt that settled it, and `AlreadySettled` reports it.
- **A shared vector.** `bdp-seal-codec`'s
  `tests/fixtures/settlement_parity.json` pins the statement's bytes; this
  repo encodes every vector to its `signing_message`, and the contract's
  parity test, over a verbatim copy, settles every vector against the
  message it rebuilds. A drift on either side fails a test rather than
  every seal on chain.
- **A hard cutover.** A seal signed under the old layout fails on the new
  contract and the reverse, so the provider and the contract move
  together, and seals pending submission are submitted before the switch.

### Stage 6 — One settlement per sync — *implemented, BDP side*

Stage 5 settled each pool on its own. A sync spanning k weekly pools then
minted k settlement units and wrote k replay slots on L2, and since a
committee handle never expires, every slot stays forever. A sync is one
batch of one context; it now settles once, over every pool it sealed.

- **`seal_id` v3.** `SHA-256("bdp-seal-id-v3" ‖ ctx ‖ u64le(sequence) ‖
  u32le(pool_epoch) ‖ u64le(count) ‖ f_fold)`. The pool's count and fold
  are known after the tally and before the proposal, so the id is still
  fixed within a sync and a retried proposal re-sends the identical tuple.
  The id is now a function of the contents, so the same id with other
  contents cannot exist, and L2 **recomputes** it rather than reading it:
  for one `(ctx, sequence)`, each pool has exactly one id the chain
  accepts. The fingerprint service treats the id as opaque and the handle
  message is unchanged.
- **`settlement_id`** `= SHA-256("bdp-settlement-id-v1" ‖ ctx ‖
  u64le(sequence))` names the sync's settlement. L2 stores it per context,
  set once.
- **One `settle_sig` per sync**, tag `0x12`, over the batch totals:

  ```text
  settle_sig = Ed25519( "bdp-enclave-v1" ‖ 0x12
                        ‖ ctx(32) ‖ rm_digest(32)
                        ‖ lp(commitment_root) ‖ u64le(sequence)
                        ‖ u16le(currency) ‖ u64le(units) ‖ u64le(atto)
                        ‖ u64le(worldwide_day) ‖ u64le(count) ‖ f_fold(32) )
  ```

  `count` is the sum of the seals' counts, `f_fold` the sum of their folds
  modulo the BN254 scalar field order (the fold is a sum of Poseidon2
  leaves in that field, so the batch fold is the sum of the pool folds),
  `worldwide_day` the latest seal day, and `units`/`atto` the batch total
  in the request's settlement currency. `seal_id`, `fs_epoch`,
  `fs_group_key` and `pool_epoch` are gone from the statement: L2 verifies
  every seal's handle under the key its own epoch directory holds, so the
  enclave restating the key adds nothing, and the sums bind the pools.
  L2 has never deployed the Stage 5 layout, so the tag stays `0x12`; the
  two layouts differ in length, so neither signature verifies under the
  other.
- **No partial batch is signed.** `bdp_sync_prover::settlement::settle`
  takes every seal attempt of the sync and refuses to sign while any
  failed retryably; the sync fails with `UNAVAILABLE` and a re-run seals
  again under a new sequence. A pool the service refused for good is left
  out, its records spent. With no sealed pool there is no settlement. The
  check sits in the function that signs, not in the orchestration around
  it, and is tested there: L2's per-context set-once is only safe because
  a settlement can never omit a pool a retry could have sealed.
- **At most five seals** (`bdp_seal_codec::settlement::MAX_SEALS`). The
  eligibility window takes records settled under 22 days ago and up to five
  minutes ahead; with pages read at different moments a sync spans a
  little over 22 days, which touches at most five weekly pools. A sync that
  would need more fails rather than drop pools; `bdp-fingerprint` has a
  test tying the window to the bound. (RFC-0019 removes that window: the
  bound now follows from the service's retention and epoch slack, and
  `bdp-seal-codec` has the test tying them to it.)
- **Wire.** `BatchSeal` keeps the per-pool facts (`seal_id`, `pool_epoch`,
  `fs_epoch`, `worldwide_day`, `count`, `f_fold`, `fs_group_key`,
  `handle_dst`, the epoch entry) and reserves `certified_total` (5),
  `settle_sig` (7) and `context` (9). `SyncCommitment.settlement` (15) is a
  new `BatchSettlement { context, settlement_id, certified_total,
  worldwide_day, count, f_fold, settle_sig }`, present exactly when `seals`
  is not empty. The committee's handle signature is still not on the wire:
  the submitter takes it from the fingerprint service, as before.
- **L2** (`SpendingUnitV2.submitSU(mint, batch, seals[], settleSig)`)
  checks, per seal, the recomputed id, the day against the signing epoch's
  window and the handle under that epoch's key; then that the seals' sums
  and latest day equal the batch's; then `settle_sig`; then that
  `settlements[ctx]` is unset, and stores `settlement_id`. It emits one
  `SealSettled(ctx, seal_id, pool_epoch)` per seal, which is how the
  fingerprint service learns which attempt settled each pool.
- **Shared vectors.** `tests/fixtures/settlement_parity.json` (schema 2)
  pins v3 seal ids, settlement ids, a two-pool batch whose folds sum past
  the modulus, and its full signing message with every input; the
  contract's parity test consumes a verbatim copy.
- **A hard cutover**, as in Stage 5: the provider and the contract move
  together, and settlements pending submission are submitted before the
  switch.

### Stage 3 — Documents — *implemented*

- `blind-batch-sealing-plan.md` §4–§6 revised to this RFC; RFC-0008's
  attester custody wording corrected to the organisational-credential
  model; operations guide section on settlement; design status.
