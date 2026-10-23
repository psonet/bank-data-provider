# Batch Sealing — Settlement Commitment Path

> **Status:** revised 2026-08-26 to align with what the fingerprint service actually
> implements (its seal checks 1–4 have landed) **and with the attestation/identity design
> — SNP-first; one boot IDENTITY quote per deployment, not a per-batch settlement quote;
> settlement is a signature under the boot-attested `enclave_pk` verified against the L2
> registry.**
> Supersedes the 2026-07-30 proposal in this file, whose headline — the FS homomorphically
> verifying a blinded amount sum — was **dropped deliberately** (§7). It builds on the
> settled sealing protocol (agreed 2026-07-12), which is the base design this document
> amends rather than restates.
>
> **One-line summary:** the FS verifies by consensus *which records* a batch won and signs
> an authorization-only handle; the enclave certifies *what they are worth* with a signature
> under its registered, boot-attested key; L2 checks both against its deployment registry and
> nothing else. Per-record structures (IMT `R_P`, `cFold`, the leaf layer) and the Pedersen
> commitment path are removed entirely.

> **Revision note (2026-09-03, RFC-0015).** Steps 3–6 below are revised by
> [`rfc/0015-batch-seal.md`](rfc/0015-batch-seal.md): the committee's
> handle is verified inside the enclave, under the group key and
> hash-to-curve tag the FS delivers with it (the BDP configures no
> committee), the handle carries no ephemeral submission key, the
> submission is signed with the organisation's attester key, and L2
> verifies one Ed25519 settlement signature plus its nullifiers. Sections
> 1–2 and the claim step are unchanged.

## 1. Goals and non-goals

Properties this design preserves or strengthens:

- **FS blindness (structural):** the FS never learns per-record amounts *or* batch totals —
  not because it holds hiding commitments, but because it holds no amount material at all.
  It does learn `worldwide_day` (it needs the epoch to look up the claim pool) and nothing
  else financial.
- **Consensus-verified record set:** `f_fold` over the batch's won `(F, ctx)` pairs is a fact
  the FS *checked* against its own finalized claim pool, not a value it echoed. This replaces
  the settled design's unverified `cFold`.
- **Dedup machinery unchanged:** OPRF fingerprinting, first-claim consensus, epochs/eviction,
  cursor chain — all as settled.
- **No party signs a fact it did not verify.** The FS signature covers authorization only;
  the enclave's settlement signature covers the financial facts it originates; the signed
  body contains only fields L2 itself checks.
- **TP holds no trust and no secrets required for safety** (the ephemeral submission key it
  carries grants no power it didn't already have — it composes the SU payload in every design).

Explicit non-goals (decided during review):

- **No hidden amounts on L2, ever.** `SU.amount` stays plaintext. This is what makes the
  signature-bound total sufficient and the commitment path unnecessary.
- **No per-record proving on L2.** Aggregate-only settlement stands.

## 2. What is removed relative to the settled design

| Removed | Why it can go |
|---|---|
| **The provider-side indexed Merkle tree `R_P`** | Its only consumer was the TP's per-record membership proof, deleted when settlement went aggregate-only. Struck, not built. The Verkle/KZG sync commitment (RFC-0003) **stays** — it serves delta-sync integrity/completeness, a different layer, and is shipped. |
| **`cFold` + the leaf layer `Poseidon2(F‖C‖batchId)`** | The FS never holds `C`, so `cFold` could only ever be stored, never validated — a record field whose reader could not tell whether it meant anything. Binding the settled value to the won record set moves to the enclave settlement signature (§4, step 4). Removed from the seal record, from `FsCommand::Seal` and from the `GetSealedBatch` response (proto fields 2/3 reserved); still *accepted* on `SealBatchRequest` for producer compatibility, read by nothing. |
| **`total_c`** | Same reasoning as `cFold`, same disposition. |
| **Per-record Pedersen commitments `C_j` in claims and FS state** | Never adopted. See §7 — the FS verifying `Σ C_j` does not verify amounts, and what it did bind (aggregate ↔ record set) is what `f_fold` binds one layer down, for free. |
| **`msg.sender == attester` as the load-bearing submitter check** | Kept, and simplified (RFC-0015): the submission is signed with the organisation's attester key, the same credential the fingerprint service authenticates. The ephemeral one-time submission key of an earlier draft is gone — nothing private travels on the wire. |

## 3. Actors and trust assumptions

- **BDP** — the only TEE-resident component. Trust residue unchanged from the settled design:
  truthful amounts, honest eligibility/FX, journal integrity, cursor monotonicity
  (the settled protocol's own conclusion: nobody can verify an amount is *truthful*, with
  or without commitments).
- **FS** — t-of-n quorum (5-of-7). API is **attester-authenticated**: only registered
  attesters can call it, which closes seal-squatting and claim pollution at the
  authentication layer. The attester registry it consults **is L2's** (one registry, not
  two, per the attestation/identity design); the FS follows L2. Holds fingerprints and claim
  accounting only.
- **TP** — untrusted, not in a TEE. Client of the BDP: schedules ingestions, receives the
  streamed batches, composes the SU payload (including `derivedOwner` — its own liability, as
  in the settled design), computes the raw sum, submits to L2.
- **L2** — objective rules + precompiles; **the single deployment/attester registry.** Sovereign
  chain: custom precompiles are available, so native-cost verification (the boot IDENTITY
  SNP/VCEK quote at registration, EC ops) is acceptable. Per-settlement it verifies a signature
  under the **registered** `enclave_pk` and re-checks that registration's TCB/lifecycle against
  the current floor — no per-batch quote. Removing an attester from the registry **cascades
  revocation** to all its deployments.

## 4. The protocol

### Step 1 — Claims (fingerprinting as settled)

The BDP enclave computes `F_j` per eligible transaction via the threshold OPRF (unchanged:
2HashDH on BLS12-381, Poseidon2 finalization, pairing-verified at the client). Claims carry
`(F_j)` under the FR-2 **page signature**; the FS runs first-claim consensus as settled.

No amount material — plaintext or committed — is sent to or stored by the FS. SEC-2 keeps
its original wording.

The FS maintains, per `(ctx, fs_epoch)` pool, a count and an order-independent
`SumAccumulator` over the pool's `(F, ctx)` leaves — O(1) per claim, 32 bytes per ctx, no
new domain tags. Both are folded at claim time, so the seal-time checks cost no new
construction. `ClaimAfterSeal` freezes new first-claims under a `SEALED` ctx;
`ClaimEpochExpired`/`ClaimEpochFuture` bound `fs_epoch` on both sides so a future-dated
claim cannot outlive its seal bucket.

### Step 2 — ProposeSeal

At batch end the BDP proposes:

```
ProposeSeal' {
    attester, ctx, seal_id,
    count, f_fold,
    worldwide_day: names the fs_epoch for the exact per-(ctx, fs_epoch) pool lookup
    attester_sig:  the organisation's attester-key signature over ALL fields above
                   (RFC-0015: the same credential the FS authenticates every
                   request with; the ephemeral N of earlier drafts is gone)
}
```

`currency` and the batch total never travel to the FS. `worldwide_day` does: it is the epoch
key, and carrying it under `attester_sig` supersedes the I0 fallback of requiring the cursor to
occupy exactly one live pool (including the rollover overlap I0 conservatively rejects).

FS apply-time checks:

1. `attester_sig` by an attester registered on L2 (the `AttestersRegistry`; never an enclave key); ctx→attester binding;
2. ctx not SEALED, `seal_id` fresh;
3. `count == n_claims(ctx, fs_epoch)` — **nonzero**, bound to a *single* epoch's pool, and
   **never the cross-epoch sum** (summing would let boundary duplicates inflate the count);
   else `SealCountMismatch`;
4. recomputed pool fold `== f_fold`; else `SealFoldMismatch`.

Ahead of all of these, the **sum binding** runs first: every live claim bucket's pool table
must be trustworthy (else `SealPoolUnsound` — fail-closed, since pool membership in an
untrustworthy bucket is unknowable) and the live pool's bucket decomposition must re-fold to
the committed bucket accumulator (else `SealSumMismatch`). All are deterministic
`FsRejection` values, never a storage halt, so replay stays convergent.

**The fold construction** (cross-repo contract, pin this):

```
f_fold = Σ Poseidon2(domain, F_hi, F_lo, ctx_hi, ctx_lo)   over won records
domain = Field(SHA-256("PSO-FP-v1-DEDUP-LEAF")[0..31])
wire   = 32-byte big-endian field element
```

This binds `(F, ctx)` **pairs**, not bare fingerprints — strictly stronger than the settled
protocol's "fold over the batch's `F` values alone", and a producer implementing that text
literally computes a different value and has every seal refused. The settled protocol owes
the amendment (§6).

What check 4 establishes: the seal's declared contents are exactly the records the batch won
— omit one, add one, or substitute one lost to another batch and the fold differs. Only
`Claimed` outcomes populate a pool, so duplicate losers and idempotent re-claims contribute
nothing by construction. What it does **not** establish: anything about amounts. The FS is
amount-blind; binding settled value to this verified set is the enclave signature's job, downstream.

### Step 3 — Threshold-signed handle

> **Revised by RFC-0015.** The handle no longer carries an ephemeral
> submission key, and it is verified in the enclave rather than on L2.

On success, ≥t validators BLS-sign (partials under `PK_att(fs_epoch)`,
Lagrange-combined):

```
handle' = { attester, ctx (batchId), seal_id, count, f_fold, fs_epoch, worldwide_day }
handle_message = "bdp-fs-handle-v3" ‖ attester(20) ‖ ctx(32) ‖ lp(seal_id)
                                    ‖ u64le(count) ‖ f_fold(32)
                                    ‖ u32le(fs_epoch) ‖ u64le(worldwide_day)
```

**The handle signs exactly these seven fields** (the message RFC-0015
specifies and `bdp-sync-prover`'s `seal.rs` implements), and carries
beside them the group key and hash-to-curve tag the signature is to be
verified under, since the BDP configures no committee. The FS signs only facts it *establishes*,
and its signature is both authorization and a **statement about the batch's
contents**: the party it authenticated (`attester`), the batch and its seal
id (`ctx`, `seal_id`), the two aggregates it checked against its own
finalized claims (`count`, `f_fold` — see the revision under the dropped-field
table below), and the two facts only the FS can state — the signing epoch
that certified the batch (`fs_epoch`, which selects the group key) and the
day it dated the batch to (`worldwide_day`), so the enclave certifies a day
the committee stated rather than one an untrusted host supplied. `N` is gone:
the submission is authenticated
by the organisation's attester key (step 5), which the FS authenticated
in the first place, so a separate one-time key bound into the handle
protects nothing the attester key does not.

The response carries, besides the signature, **the key and the tag it is
to be verified under** — `fs_epoch`, `worldwide_day`, `group_key`
(BLS12-381 G2 compressed, 96 bytes), `dst` (a non-empty ASCII RFC 9380
tag) and `handle_sig` (G1 compressed, 48 bytes), verified as
`e(handle_sig, G2) == e(H2C(handle_message, dst), group_key)`. The BDP
configures no committee: it verifies under what it was handed and
discloses both values with the seal, so the question of whether the key is
the committee's is answered against the committee's on-chain epoch
directory, at L2 (RFC-0015). These handle fields are the **BDP's
proposal**: the FS's own sealing plan
(`pso-transaction-fingerprinting-research/docs/sealing-implementation-plan.md`,
Phase 3) has not fixed them yet.

| Dropped field | Where its duty moves |
|---|---|
| `currency`, `worldwideDay` | the enclave's settlement signature (step 4) |
| `count`, `f_fold` | ~~propose-time FS checks only~~ — **revised**: the certificate commits to both (handle message v3), and the seal discloses them |
| `state` | FS-internal lifecycle |
| `fs_epoch` | on the closing message as a **selector**: which committee key a verifier rebuilds the settlement payload with (step 4) |
| `N` | removed; the attester signs the L2 transaction (step 5) |

### Step 4 — In-enclave verification and the closing message

The BDP enclave, **inside the TEE** (the host is untrusted):

1. **Verifies the threshold signature** under the `group_key` and `dst`
   the response carries, refusing a key that is not a point of the
   prime-order G2 subgroup, an empty or non-ASCII tag, and an identity
   signature. Nothing about the committee is configured in the deployment
   (RFC-0015); the key actually used is bound into `settle_sig` below and
   disclosed with the seal, so every verifier checks the enclave signature
   under the same key, and L2 additionally checks that key against the
   committee's epoch directory.
2. **Echo-checks every field** against its own proposal: `attester`, `ctx`,
   `seal_id`. A valid signature over a *different* tuple unlocks nothing.
3. Sums the **certified total** over exactly the records this sync claimed
   (delivered with a fingerprint), in one currency; a batch spanning
   currencies is not sealed until conversion exists.
4. Signs, under its boot-attested `enclave_pk` (one hardware report per
   boot, registered on L2; no per-batch quote):

> **Superseded by RFC-0015 Stage 6.** The enclave now signs once per sync,
> over the totals of every claim pool it sealed, and the seals carry no
> signature of their own; the layout below and the `BatchSeal` that
> follows are the first draft's. See `docs/rfc/0015-batch-seal.md`.

```
settle_sig = Sign_enclave_pk( "bdp-enclave-v1" ‖ 0x12
             ‖ ctx ‖ lp(seal_id) ‖ u32le(fs_epoch) ‖ lp(fs_group_key) ‖ rm_digest
             ‖ lp(commitment_root) ‖ u64le(sequence)
             ‖ u16le(currency) ‖ u64le(units) ‖ u64le(atto) ‖ u64le(worldwide_day) )
```

The signed body holds three kinds of values. Facts L2 recomputes from the
submission (`ctx`, `seal_id`, `fs_epoch`, amount, currency, day,
`commitment_root`, `sequence`, and `fs_group_key`, which the seal
discloses and L2 checks against the committee's epoch directory for
`fs_epoch`). A value L2 holds itself and **never takes from the submitter**
(`rm_digest`, from the enclave's registration): a seal by the same enclave
key booted under another manifest fails the signature. And the committed state the total was computed from
(`commitment_root`, `sequence`), so a settlement leads back to records
anyone with the stream can verify through the RFC-0003 proofs, with no
intermediary's word in between.

**Closing message**: the `SyncCommitment` (enclave-signed) carries one
`BatchSeal` per sealed context:

```
BatchSeal { seal_id, context, fs_epoch, certified_total, worldwide_day, settle_sig,
            fs_group_key, handle_dst }
```

No winner set travels separately: the records that carry a fingerprint on
the stream are the winner set, and the seal names the commitment they are
proved against.

### Step 5 — TP submission

The TP is a scheduler, not a verifier: nothing downstream relies on any
check it makes. It builds the SU from the seal and the commitment
(`ctx`, `seal_id`, `fs_epoch`, amount, currency, day, `commitment_root`,
`sequence`, the registration to verify against) and submits it in a
transaction **signed with the organisation's attester key**, the same
credential the FS authenticated and the enclave's registration names.
Nobody without that key can submit; another attester cannot submit this
one's seal because the registration of `enclave_pk` names its owner.

### Step 6 — L2 verification

| # | Check | Cost |
|---|---|---|
| 1 | Transaction signed by a registered attester | 1 `ecrecover` |
| 2 | `settle_sig` under an `enclave_pk` registered **under that attester**, rebuilt with the registered `rm_digest` (the registration the submitter names; L2 keeps registrations as history) and the committee key for `fs_epoch` from L2's key registry; the registration active and its `measurement` / `platform_tcb` within the current floor | 1 Ed25519 verify, SLOADs |
| 2a | The committee's handle signature under the epoch directory's key for `fs_epoch`, with `worldwide_day` inside that epoch's window | 1 BLS pairing check, SLOADs |
| 3 | Set-once per context: `settlements[ctx]` holds the settlement id of the one sync that settled it, whose seals add up to the signed totals (RFC-0015 Stage 6) | SLOADs |
| 4 | Posting window: `SU.worldwideDay ∈ [start_wwd, end_wwd]` of the committee epoch; `SU.amount > 0` | SLOADs |

No ephemeral key: the enclave's signature carries the amount, which the
same measured code computed. The committee's authorization is checked twice
— by the enclave before it signs, and by L2 against its own epoch directory
(2a) — so it does not rest on the enclave alone.

## 5. Security argument (delta vs settled design)

**Strengthened:**

- *Record-set binding:* moves from BDP-attested-and-unverified (`cFold`, which the FS could
  not check at all) to consensus-verified (`f_fold` over `(F, ctx)` pairs, check 4). A
  proposal that omits, adds, or substitutes a record is refused by the FS.
- *Certification split:* the FS signs only what it establishes by consensus and only as
  authorization; the enclave's `settle_sig` (under its boot-attested `enclave_pk`) certifies
  only what the BDP originates (amount, currency, worldwideDay); the signed body carries only
  what L2 checks. No party's signature covers a fact it did not verify, and no bound field
  lacks a verifier.
- *Key theft / TCB tightening:* handled by **identity**, not a per-batch quote. A stolen
  `enclave_pk` is out of scope under SNP-first (defending AMD/SNP compromise is a non-goal:
  a boot-bound key in enclave memory is as unstealable as the ability to mint a quote), and
  fail-closed-on-TCB-tightening / measurement-retirement is enforced by the **L2 registry**
  re-checking the registered `enclave_pk`'s `platform_tcb`/measurement against the current
  floor on every settlement, per the attestation/identity design. Revocation is a
  registry op — attester-signed, governance-signed, or **cascaded automatically when the
  attester is removed from the registry** (all its deployments revoke at once).
- *Wallet compromise:* the attester key is the organisation's credential (RFC-0015); its
  compromise is handled like any organisational credential (rotate, re-register). It cannot
  mint value on its own: settlement needs the enclave's `settle_sig` under a registered,
  live `enclave_pk`, and a registration is only ever signed from a verified attestation.
- *Availability:* nothing secret is unrecoverable — `seal_id` is derived from `ctx` and
  the commitment sequence; the TP needs no witness custody that can strand a batch.

**Unchanged:**

- Trust residue: bank honesty + BDP enclave (truthful amounts, eligibility, FX, cursor
  monotonicity). No commitment scheme can reduce this (§17.2).
- Dedup: in-epoch by FS consensus, cross-epoch by attested cursor chain.
- A corrupt FS (≥t) still moves nothing alone: value requires the enclave's signed proposal,
  its `settle_sig` under a registered/live `enclave_pk`, and its ephemeral key.

**Consciously accepted:**

- **L2 cannot see that the certified total ranges over the deduplicated record set.** The FS
  verifies the record set (`f_fold`) and the enclave certifies the total, but no on-chain
  check ties the two: `f_fold` is not signed into the handle and not into `settle_sig`,
  because L2 holds no independent value to compare it against. That link is **TEE-rooted** —
  an honest enclave computes both over the same winner set. A compromised-but-still-signing
  enclave would declare a consistent pair anyway, so binding `f_fold` on-chain would buy
  auditability, not security; off-chain auditors can get the same by comparing a batch's
  `settle_sig` against `GetSealedBatch(ctx)`.
- **`settle_sig` body encoding/order** must be pinned bit-exactly between the enclave and
  the contract (`DST_SETTLEMENT` tag, amount scalar, currency code, day encoding) —
  conformance vectors alongside the `canonical(tx)` vectors.

## 6. Open items / engineering checklist

1. **`PK_att` handoff chain** — extends open §19.4; two verifiers: the L2 contract and the
   BDP enclave (genesis key in measured config).
2. **Quote precompile — SNP (VCEK) first**, used at **deployment registration** to verify the
   boot IDENTITY report (not per settlement); **collateral as chain state** (AMD ARK/ASK + VCEK,
   TCB/CRL freshness vs block time, fail closed); versioned input envelope for later TDX/DCAP
   and Nitro (COSE/CBOR) support. *(Was "DCAP (TDX) first" — corrected to SNP-first with the
   attestation/identity design.)* Per-settlement L2 does a signature verify + registry
   lookup, no quote.
3. **`settle_sig` layout** — as implemented in RFC-0015: the enclave signs
   `DST ‖ 0x12 ‖ ctx ‖ lp(seal_id) ‖ u32le(fs_epoch) ‖ lp(fs_group_key) ‖ rm_digest ‖
   lp(commitment_root) ‖ u64le(sequence) ‖ u16le(currency) ‖ u64le(units) ‖ u64le(atto) ‖
   u64le(worldwide_day)` under the registered `enclave_pk`; the tag, field encoding and
   order are pinned as conformance vectors in both crates. The open `addKey` layout question
   is unchanged.
4. **Settled-protocol amendment** — `f_fold` binds `(F, ctx)` pairs, not `F` alone; pin
   the domain tag and wire encoding from §4, step 2.
5. **`worldwide_day` on `ProposeSeal`** — FS phase 3; supersedes the I0 single-live-pool
   fallback, including the rollover overlap I0 rejects.
6. **Winner-set delivery** — closing-message schema; invariant: the BDP's certified total
   ranges over exactly the FS's winner set, across duplicate losses and multi-attempt
   merges. This is where the hard design/testing work lives.
7. **Design-corpus updates** (read-only from here): strike the provider-side IMT,
   retire `cFold` + leaf layer + `total_c`, amend `ProposeSeal`/handle shapes, note the FX
   rule unchanged (`F` over raw currency, settled total over converted).
8. **Cross-repo changes owed** — the handle shape (five fields → three signed
   fields plus the disclosed `group_key`/`dst`, RFC-0015), L2's check
   table (row 3: quote → `settle_sig` + registry), the BDP's `settle_sig` layout, and the L2
   deployment/attester **registry** (record fields incl. `platform_tcb`, lifecycle status,
   attester-removal cascade, per the attestation/identity design). Explicitly *not* done in
   the fingerprint service.

## 7. Decision log (why not the alternatives)

- **Fresh per-batch TEE quote for settlement (this file's own earlier revision):** **rejected**
  in favor of a **signature under the boot-attested `enclave_pk` + L2 registry**, per the
  attestation/identity design. Under SNP-first with an L2 registry the per-batch
  quote's two benefits collapse: key-theft is out of scope if we trust SNP (a boot-bound key
  is as unstealable as the ability to mint a quote), and fail-closed-on-TCB-tightening is the
  registry re-checking the registered `enclave_pk`'s `platform_tcb` against the current floor
  (an SLOAD, not a VCEK verification per settlement). Cost: one boot report + a per-batch
  signature check, vs a `/dev/sev-guest` round-trip and a ~1–2 ms native quote verification
  every settlement. Dependency accepted: the current-policy guarantee now lives in the L2
  registration record (TCB level + `active`/`revoked` lifecycle + attester-removal cascade),
  not in a self-contained quote.
- **FS verifies a blinded amount sum (`Σ C_j == blinded_sum`, the 2026-07-30 proposal's
  check 5):** **rejected**, and this retires that proposal's headline. It does not verify
  amounts — a compromised enclave inflates a per-record `C_j` at claim time and declares the
  matching sum — so what it actually bought was binding the *aggregate* to the *record set*,
  which check 4 already does one layer down and far cheaper. Its price: per-record
  commitments in replicated FS state (a SEC-2 posture change), +50% claim-block bytes, BN254
  group arithmetic inside consensus-critical code, and a new fail-closed rejection surface.
  Consequence: the FS must not threshold-sign `blinded_sum`, or it signs a fact it did not
  verify. The fingerprint service's own implementation plan records the same decision.
- **Keep `blinded_sum` in the settlement binding:** rejected. Beside a signature-certified
  plaintext `total`, a commitment asserted by the same enclave in the same `settle_sig` is
  circular — no party remains that can see the commitment but not the total. Dropping it
  also drops the sum proof, the `G`/`H` nothing-up-my-sleeve ceremony, the
  amount-scalar encoding for BN254 (open #7), the Fiat–Shamir domain tag, and the
  DL-hardness caveat on the settlement value check. `settle_sig` binds only what L2 checks.
- **Bind `f_fold` into the handle or `settle_sig`:** rejected on the same rule. L2 has no
  independent `f_fold` to compare against, so the binding would prove only that two
  enclave-supplied values agree. `GetSealedBatch(ctx)` gives auditors the FS-verified fold
  out of band. Accepted consequence recorded in §5.
- **Full Verkle→IMT replacement (option 1):** rejected — semantic redesign of shipped
  delta-sync (loses `key→0` deletion, non-membership, state queries) for ~0 security delta;
  the IMT's own consumer no longer exists. Verkle stays.
- **Plaintext per-record amounts in claims:** rejected — transaction-grade financial data
  replicated across FS validators is exactly what SEC-2 exists to prevent.
- **Noir/ZK sum proof on L2:** rejected — ~3M gas `zk_verify` to prove a statement whose
  witness is public; only justified by hidden on-chain amounts, which is a declared non-goal.
- **Hash-preimage nullifier for submission auth:** rejected — front-runnable with
  `derivedOwner` substitution (value theft); ephemeral signing key chosen instead.
- **Per-batch quote replacing the key registry:** rejected — quote generation latency is
  wrong for the per-page FS path; the registry stays for high-frequency FS auth. (Settlement
  no longer uses a per-batch quote *at all* now — see the first entry — so this only concerns
  the FS-auth path.)
- **Fat handle (settled-design shape, with `state`/`count`/`currency`/`wwd`/`fs_epoch`):**
  rejected — the FS should sign only facts it verifies, and only for authorization. Echoed
  financial fields moved to the enclave's **settlement signature**. The handle is
  `{attester, ctx, seal_id, fs_epoch, worldwide_day}`, all covered by the committee's
  signature (RFC-0015 as revised by the stack review): the epoch selects the verifying key
  and the day is the settlement date the committee states; the enclave certifies neither
  unless the committee signed it.
