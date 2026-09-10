# RFC-0015: The Batch Seal — One Enclave Signature per Settled Batch

- **Status**: Implemented, BDP side (see "Stages"); the committee's two-step seal is implemented on the service and the L2 contract is external
- **Created**: 2026-09-03
- **Depends on**: RFC-0008 (enclave identity, tag space, registration),
  RFC-0013 (verifier registry)
- **Implements**: `docs/tee-state-integrity-design.md` §7.3 (verification
  rule at L2) and §4.0 ("settlement is a signature under the boot-attested
  key, no per-batch quote"); revises `docs/blind-batch-sealing-plan.md`
  §4–§6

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

- **The attester key is the organisation.** One SRA runs a BDP, a
  transaction processor and a batch submitter; all of them speak for the
  organisation with the attester key, which is what the L2 registry and
  the fingerprint service authenticate. Under one attester several BDP
  deployments may exist, each with its own enclave key, each registered
  by the attester (RFC-0008). The BDP therefore **holds the attester key**
  like any other system of the organisation, for authenticating to the
  fingerprint service; compromising it is compromising the organisation's
  identity and is handled like any organisational credential. It does not
  make an enclave: the enclave key does. Because the same key signs
  deployment registrations, a registration is only ever signed **from a
  verified attestation**: `cli attester sign` takes the enclave's identity
  request (`tee.identity_request_file`, the attestation document and its
  chain), verifies the document binds the enclave key and manifest digest,
  and signs the measurement and TCB read out of it. Whoever holds the key
  can therefore certify enclaves that measured code produced, not keys of
  their own making.
- **The enclave key is the hardware-rooted statement.** `enclave_pk` is
  generated in the TEE, bound into the boot report with the runtime
  manifest, certified by the attester. A signature under it says: this
  measured code, on this hardware, with this data source, certifies these
  facts.

A settled batch therefore needs **one enclave signature** for the facts and
**the attester's signature on the submission** for the organisation. L2
checks that the transaction is signed by a registered attester and that
`settle_sig` verifies under an `enclave_pk` registered under that same
attester. Nobody without the attester key can submit; another attester
cannot submit this one's seal because the registration names its owner.
No ephemeral submission key, no private key on the wire, and the
beneficiary follows from the attester.

## Design

### The seal

```protobuf
message BatchSeal {
  reserved 1, 3, 4;                              // deployment_id, handle_signature, submission_private_key
  bytes seal_id = 2;                             // this batch (enclave-derived; stable across retries)
  Money certified_total = 5;                     // the sum of the claimed records, in the settlement currency
  uint64 worldwide_day = 6;                      // the settlement day the enclave certified
  bytes settle_sig = 7;                          // Ed25519 under SyncCommitment.enclave_public_key, tag 0x12
  uint32 fs_epoch = 8;                           // which committee signing epoch verified the batch (selector)
  bytes context = 9;                             // the deduplication context the seal covers
  bytes fs_group_key = 10;                       // the committee key the enclave verified the handle under (G2, compressed)
  string handle_dst = 11;                        // the RFC 9380 tag that key was used with
  uint64 count = 12;                             // the distinct fingerprints the batch claimed
  bytes f_fold = 13;                             // their fold under the context (32 bytes)
}
```

```text
settle_sig = Ed25519( "bdp-enclave-v1" ‖ 0x12
                      ‖ ctx(32) ‖ lp(seal_id) ‖ u32le(fs_epoch) ‖ lp(fs_group_key) ‖ rm_digest(32)
                      ‖ lp(commitment_root) ‖ u64le(sequence)
                      ‖ u16le(currency) ‖ u64le(units) ‖ u64le(atto) ‖ u64le(worldwide_day)
                      ‖ u64le(count) ‖ f_fold(32) )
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
`enclave_pk` it holds itself (owner attester, measurements, `rm_digest`)
and against the committee key the seal discloses, which it checks is the
committee's key for `fs_epoch` in the committee's epoch directory. Two
consequences for the registry:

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

The sealing plan had L2 verify the committee's threshold BLS signature
over the handle. Here the **enclave** verifies it, before it signs
anything; L2 trusts the enclave signature for the deduplication claim
exactly as it trusts it for the amount, since the same measured code
produced both, and the key the enclave used is bound into the signature as
above. L2 keeps its set-once nullifiers on `ctx` and `seal_id` and its
posting window; they never depended on the handle and remain the
structural guard against double settlement and forks. The contract does no
pairing.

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
  in the enclave from `ctx` and the account's commitment sequence
  (`sync_heads`). Both inputs are known to the transaction processor, so
  the id is not a secret; what binds it is the committee's signature over
  it and the enclave's over the seal. See "Retrying a seal" below for what
  the derivation buys.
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
  covers. A batch whose claimed records span currencies has no total until
  they are converted; until conversion exists such a batch is **not
  sealed**, and the commitment says so.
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
  `not_served`, `mixed_currencies`, `invalid_amount`, `handle_invalid`,
  `committee_error`).
- The tally is per `ctx`, and a `ctx` is a fingerprint batch: records
  claimed under one context in one sync. The committee's pool is per
  `(ctx, fs_epoch)`; a sync whose claimed records straddle an epoch
  boundary proposes one count for two pools and the committee refuses
  it. Such a batch is not sealed. Returning the epoch per record from the
  claim response, and keying the tally by `(ctx, epoch)`, is the
  follow-up.

### What the BDP sends, and what the service must provide

The proposal is `SealBatch` on the service's v2 surface, sent once per
claimed batch at the end of a sync, from the same client the fingerprint
stage claimed the records with:

| Field | What it is |
|---|---|
| `loader_context` | the 32-byte deduplication context the batch claimed under |
| `seal_id` | `SHA-256("bdp-seal-id-v1" ‖ ctx ‖ u64le(sequence))`, the enclave's id for the batch — stable until the batch commits |
| `count` | the distinct fingerprints this batch won under the context |
| `f_fold` | the fold of those fingerprints (below) |
| `attester` | the organisation's 20-byte Ethereum address |
| `attester_sig` | the attester's recoverable signature over the canonical bytes |

```text
seal_request_message = "pso-fp-seal-request-v1" ‖ ctx(32) ‖ seal_id(32)
                       ‖ u64le(count) ‖ f_fold(32)
attester_sig         = secp256k1 recoverable ECDSA over keccak256(seal_request_message):
                       r(32) ‖ s(32) ‖ v(1), v ∈ {27, 28}, low-s, no EIP-191 prefix
```

The service holds no public key for anyone: it **recovers** the signer's
address from `attester_sig` and requires it to equal `attester` and to be
an attester it accepts. All four values that decide what the seal is —
the cursor, the attempt, the count and the fold — are inside the
signature, so a request altered in flight authenticates as nobody. The
key is the organisation's attester key, never an enclave key: an enclave
quote authenticates the enclave's *statement*, not this request, and
reaches the service only through `attestation` (carried, not yet
verified).

`f_fold` is the one aggregate on the request the service can **recompute
and refute**, because it holds every finalized `F`:

```text
f_fold = Σ Poseidon2( domain, F[0..16], F[16..32], ctx[0..16], ctx[16..32] )   (BN254 Fr)
domain = Fr( SHA-256("PSO-FP-v1-DEDUP-LEAF")[0..31] )
```

serialised as 32 bytes big-endian, over the batch's won fingerprints.
Each 32-byte value is absorbed as two 16-byte limbs so every limb is
below the field modulus whatever the bytes are; the sum is commutative,
so both sides compute the same value from a set without agreeing on an
order. `(F, ctx)` pairs are folded rather than `F` alone: the cursor is
inside every leaf, so the fold states not merely which fingerprints the
batch claims but that they were claimed under *this* cursor. It is the
service's own per-`(ctx, fs_epoch)` pool accumulator, reused rather than
a second structure; the BDP reproduces it bit-exactly
(`bdp_sync_prover::fold`, pinned against vectors from the service's
accumulator). A fold or a count that is not the service's is
`ABORTED`/`DedupRejectedError` and the batch is not sealed — which says
the BDP's view of the batch differs from the service's finalized claims,
not that the seal may be retried into agreement.

A refusal on identity is `PERMISSION_DENIED`/`AttesterRejectedError`,
whose `reason` names which of the three it was (no signer recovered, a
different address recovered, an address not accepted). Both details are
read out of the status trailer and surface as
`prover_seals_total{outcome="committee_error"}` with the service's own
wording.

### Retrying a seal

**The seal id is the batch's, and it is stable until the batch commits.**
`ctx` is derived from the previous cursor and `seal_id` from `ctx` and the
account's commitment sequence; the sequence advances only when the
commitment commits (RFC-0012, `sync_heads`) and the cursor moves only with
it. So a sync that fails and is run again re-derives the identical
`(ctx, seal_id, count, f_fold)` tuple over the same records, and the
service answers it **idempotently** with the certificate it already made.
That is the whole retry rule, and it is why nothing here needs a
retry-counter, a nonce or a backoff schedule.

The other side of the same rule: a proposal whose tuple **differs** over a
cursor already sealed is not a retry but **equivocation** — two
incompatible statements about one batch — and the service refuses it. Such
a batch completes **uncertified**; it is not retried into agreement, and
the next sync of the account proceeds under a new context. A count or fold
that is not the service's is the same situation reached from the other
direction and has the same outcome.

A `SealBatch` that **times out** costs exactly one `GetSealedBatch(ctx)`.
The answer may have been lost rather than the seal, and the read returns
the identical certificate — the committee re-signs a message rebuilt from
the record's own facts and threshold BLS is deterministic. Re-proposing
instead would be one round-trip spent to learn what the read tells us, and
the sealer's whole budget is the client deadline plus that one read,
because the call happens inside the sync's RFC-0012 lease.

The sealing response (`SealBatchResponse`) carries:

| Field | What it is |
|---|---|
| `fs_epoch` | the committee signing epoch that produced the signature |
| `worldwide_day` | the settlement day the committee dates the batch to |
| `group_key` | the committee's threshold public key the signature was made under: BLS12-381 **G2, compressed, 96 bytes** |
| `dst` | the RFC 9380 hash-to-curve domain separation tag the signature is verified under: non-empty ASCII |
| `handle_sig` | the threshold signature over the handle message below: BLS12-381 **G1, compressed, 48 bytes** |

```text
handle_message = "bdp-fs-handle-v3" ‖ attester(20) ‖ ctx(32) ‖ u32le(len(seal_id)) ‖ seal_id
                 ‖ u64le(count) ‖ f_fold(32)
                 ‖ u32le(fs_epoch) ‖ u64le(worldwide_day)
verify:  e(handle_sig, G2) == e(H2C(handle_message, dst), group_key)
```

`{attester, ctx, seal_id, count, f_fold}` are the enclave's own proposal,
echo-checked against the response before anything is signed: a valid
signature over a different tuple unlocks nothing. `count` and `f_fold` are
in the message (v3) so the certificate **commits to the batch's contents**
and not merely to the fact that a batch under this cursor was sealed;
`fs_epoch` and `worldwide_day` are the two facts only the committee can
state, and signing them is what lets the enclave certify a day the
committee dated rather than one the host put in the response. The
ephemeral key `N` the plan bound into the handle is no longer needed.

The message is a **cross-repo wire contract**: both sides pin its bytes,
and both pin the hash-to-curve point they derive from one fixed vector —
attester `0xA7`×20, ctx `0xC7`×32, `seal_id(ctx, 5)`, `count = 42`,
`f_fold = 0xF0`×32, `fs_epoch = 9`, `worldwide_day = 20331`, under
`PSO-FP-v1-SEAL_BLS12381G1_XMD:SHA-256_SSWU_RO_` — computed with arkworks
here and blst there, so an implementation difference shows up as a failing
test rather than as a certificate nobody can verify.

An **empty `handle_sig` is an answer, not an error**: the batch is
sealed, the committee could not sign for its epoch (no key, no quorum,
or a retired epoch on the recovery path), and the sync completes with no
certificate — `prover_seals_total{outcome="not_served"}`, the same place
a deployment that proposes nothing at all ends up. It is not a permanent
answer either: the batch stays sealed on the service, and a later
`GetSealedBatch` may return a certificate for it. What is fixed is that
*this sync* completes uncertified — seals are attached by the sync that
claimed the batch, or not at all.

`group_key` and `dst` travel **with every seal** rather than being
configured once, for the reason above: the BDP is not a place where a
committee's key set can be kept current, and the enclave's statement is
about the key it actually verified against, which is what a verifier needs
and what L2 can check.

Both halves of this are now **vendored and implemented on both sides**:
the IDL under `crates/bdp-fingerprint/proto` is the service's own
(`pso-transaction-fingerprinting-research`, image
`fingerprint-service-next`), the request and handle layouts are pinned by
byte-exact tests in each repo against the other's vector, and the plan's
step 2 (`blind-batch-sealing-plan.md` §4) is superseded by this RFC. The
plan's `worldwide_day` on the request is gone: the pool selector is the
service's to establish, and it states the day it dated the batch to in
the signed handle instead.

**`NotServedYet` is now the no-key fallback only.** A deployment without
`fingerprint.attester_key_file` cannot sign a proposal, so it sends
none, logs so once and completes syncs without a certificate; a
deployment with the key installs `FingerprintSealer` and proposes a seal
per claimed batch. Nothing else selects between them — see
`docs/tee-operations.md` §9.

## Stages

Three stacked pull requests on RFC-0014's stack (PR #97).

### Stage 1 — Wire, signature, verification — *implemented*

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
  (`fingerprint.attester_key_file`), `seal_id` derivation, the certified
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
  attester key and installed by every binary that holds one.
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

### Stage 3 — Documents — *implemented*

- `blind-batch-sealing-plan.md` §4–§6 revised to this RFC; RFC-0008's
  attester custody wording corrected to the organisational-credential
  model; operations guide section on settlement; design status.
