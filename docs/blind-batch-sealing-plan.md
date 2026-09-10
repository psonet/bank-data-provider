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
| **`msg.sender == attester` as the load-bearing submitter check** | Replaced by an ephemeral one-time submission key (§4, step 3). The sender check may be kept as a policy knob but is no longer required for safety. |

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
    N:             ephemeral submission PUBLIC key for this attempt
                   (the "nonce" — MUST be provided here, under bdp_sig,
                   so the FS can bind it into the sealed tuple)
    bdp_sig:       registry-key signature over ALL fields above
}
```

`currency` and the batch total never travel to the FS. `worldwide_day` does: it is the epoch
key, and carrying it under `bdp_sig` supersedes the I0 fallback of requiring the cursor to
occupy exactly one live pool (including the rollover overlap I0 conservatively rejects).

FS apply-time checks:

1. `bdp_sig` by an active registry key; ctx→attester binding;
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

On success, ≥t validators BLS-sign (partials under `PK_att`, Lagrange-combined):

```
handle' = { attester, ctx (batchId), seal_id, N }
```

**The handle contains exactly these four fields — nothing else.** The principle: the FS signs
only facts it *establishes*, and its signature is **authorization**, not certification — the
identity of the party it authenticated (`attester`), the batch and attempt (`ctx`,
`seal_id`), and the submission key it was asked to bind (`N`, taken from the seal request
under `bdp_sig`). Every field the settled design's handle merely *echoed* leaves the
signature, and each has an explicit home:

| Dropped field | Where its duty moves |
|---|---|
| `currency`, `worldwideDay` | bound by the enclave's **settlement signature** (step 4) — trust-neutral, since they were always BDP-originated; the FS never verified them, only relayed them |
| `count`, `f_fold` | propose-time FS checks only (checks 3/4). Verified by the FS, but **not signed**: L2 holds no independent value to compare them against, and `settle_sig` carries only what L2 checks. Externally auditable via `GetSealedBatch(ctx)`, which returns the finalized `{f_fold, count, applied_height}` record |
| `state` | FS-internal lifecycle; the signature itself exists only on sealing success |
| `fs_epoch` | **unsigned calldata hint** for key selection: the submitter names the epoch, the contract verifies against that epoch's registered `PK_att(e)`; a wrong hint simply fails the pairing. The posting window derives from the validating key's registered `[start_wwd, end_wwd]` — no signed field needed |

Notes:

- `N` is an **ephemeral public key**, one per attempt, generated in-enclave (deterministically
  from the attempt counter, so siblings have sibling `N`s and everything is regenerable).
  The FS sees only the public part.
- Why a keypair and not a hash-preimage nullifier: a revealed preimage authorizes *a*
  submission, not *this* submission — a mempool observer could replay the nonce with their
  own `derivedOwner` and steal the settlement. A signature under `N` over the full SU payload
  is malleability-free at the same cost class (one `ecrecover`).
- "Selection replaces revocation" is preserved: an unselected sibling's `N` is never spent and
  goes inert when L2's set-once keys consume the batch.

### Step 4 — In-enclave verification and the closing message

The BDP enclave, **inside the TEE** (the host is untrusted):

1. **Verifies the threshold signature** against `PK_att(fs_epoch)`. Trust anchor: a **signed
   handoff chain** — genesis `PK_att` pinned in the measured config; each epoch's FS key
   threshold-signs `(PK_att(e+1), [start_wwd, end_wwd])` at reshare; the enclave follows the
   chain. (Adds an enclave-side consumer to open item §19.4.)
2. **Echo-checks every field** against its own proposal: `attester`, `ctx`, `seal_id`,
   `N == its own ephemeral pubkey`. A valid signature over a *different* tuple (stale
   sibling, wrong attempt) unlocks nothing.
3. Only then, **atomically**: advance the cursor · emit the closing message.

This gating is load-bearing: cursor monotonicity is the entire cross-epoch dedup guarantee,
and it must not advance on a host-forged "seal success" (silent under-reporting) nor stall on
a forged failure.

**Settlement signature under the boot-attested key (not a fresh per-batch quote).** Aligned
with the attestation/identity design (revised 2026-08-26): SNP is the primary
platform, and there is **one hardware report per boot** (the IDENTITY report binding
`enclave_pk`), registered on L2. Settlement does **not** request a fresh quote per batch;
instead the enclave signs, under its boot-attested `enclave_pk`:

```
handle_hash  = H(attester ‖ ctx ‖ seal_id ‖ N)
               // hash of the sealed four-field tuple — the same message
               // the FS threshold-signs. NOT a batch/record root: no
               // per-record tree exists in this design.
settle_sig   = Sign_enclave_pk( DST_SETTLEMENT ‖ handle_hash ‖ amount ‖ currency ‖ worldwideDay )
```

The signed body contains **only fields L2 verifies**: `handle_hash` (recomputed from the
submitted handle and checked against the FS signature) and the three SU fields (recomputed
from `SU.amount`/`SU.currency`/`SU.worldwideDay`). Nothing L2 has no independent value to
check against belongs here.

The enclave computes `handle_hash` from its own echo-checked values (never from a
host-supplied blob). `settle_sig` carries the **financial facts the thin handle dropped**:
with `currency`/`worldwideDay` out of the FS signature, this binding stops an untrusted TP
from re-currencying or re-dating the SU (declaring a EUR batch as USD would otherwise change
its value at the same numeric amount), and the amount binding stops it inflating the total.
Because `enclave_pk` is hardware-rooted once at boot and registered on L2, a signature under
it is transitively hardware-rooted — the same guarantee the old per-batch quote gave, without
a `/dev/sev-guest` round-trip or a per-settlement quote verification. `handle_hash` binds this
exact batch/attempt; the immutable tuple makes the seal-time/submit-time gap harmless.

*Why not a fresh per-batch quote:* under SNP-first with an L2 registry its two benefits
collapse — key-theft is out of scope if we trust SNP (a boot-bound key in enclave memory is
as unstealable as the ability to mint a quote), and fail-closed-on-TCB-tightening is provided
by the registry re-checking the registered `enclave_pk`'s `platform_tcb` against the current
floor (an SLOAD, not a VCEK-chain verification per settlement). The attestation/identity
design carries the full argument.

**Closing message** (last message of the batch stream to the TP, **enclave-signed** so the
untrusted transport can't forge it):

```
{ winner set (or excluded duplicates), handle', certified total, currency,
  worldwideDay, settle_sig, ephemeral PRIVATE key for N }
```

The winner set is required: the TP's raw sum must range over the *sealed* records, not
everything streamed — records lost to another SRA's earlier claim are excluded.

### Step 5 — TP submission

The TP (untrusted, no TEE):

1. Recomputes the raw sum over the winner set from its plaintext records and compares it
   against the enclave's certified total — a plaintext equality check, so a mismatch fails
   here, at the TP, not as a reverted L2 tx against a live handle;
2. Builds the SU (`derivedOwner`, …), **signs `su_hash` with the ephemeral key**, submits
   from any address (sender is no longer load-bearing — sponsored/relayed submission works),
   passing `fs_epoch` as an unsigned calldata hint for `PK_att` key selection.

### Step 6 — L2 verification

| # | Check | Cost |
|---|---|---|
| 1 | Handle threshold signature vs `PK_att(e)`, `e` from the unsigned `fs_epoch` calldata hint (wrong hint ⇒ pairing fails, nothing to exploit) | 1 pairing (as settled) |
| 2 | Ephemeral-key signature over `su_hash` vs `handle.N` | 1 `ecrecover` |
| 3 | **Settlement signature + registry (no per-batch quote):** verify `settle_sig` over `DST_SETTLEMENT ‖ handle_hash ‖ SU.amount ‖ SU.currency ‖ SU.worldwideDay` under the **registered** `enclave_pk` (looked up via the handle's `attester`); the registration is `active` and its recorded `measurement`/`platform_tcb` still meets the current anchored floor | 1 sig verify + SLOADs |
| 4 | Set-once: `batches[ctx]`, `seal_used[seal_id]`, `N` spent | SLOADs |
| 5 | Posting window: block-day ∧ `SU.worldwideDay` ∈ the validating key's registered `[start_wwd, end_wwd]` | date math |
| 6 | `SU.amount > 0` | trivial |

Note that check 3 subsumes the settled design's separate "`SU.amount == proven total`" row:
the SU fields *are* the signed body, so any substitution fails the signature. There is no sum
proof and no commitment to open. The enclave's boot IDENTITY quote (SNP/VCEK) is verified
**once, at deployment registration** — not per settlement; check 3 is a signature verify plus
registry SLOADs, and the registry lookup is where TCB-floor tightening and revocation take
effect (§3, and the attestation/identity design).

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
- *Wallet compromise:* the attester's L2 account key alone can no longer touch settlement
  (ephemeral key required).
- *Availability:* nothing secret is unrecoverable — `N` is deterministically re-derivable
  in-enclave; the TP needs no witness custody that can strand a batch.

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
3. **`settle_sig` layout** — the enclave signs `DST_SETTLEMENT ‖ handle_hash ‖ amount ‖ currency ‖ worldwideDay`
   under the registered `enclave_pk`; pin the tag, field encoding, and order as a conformance
   vector. The open `addKey` layout question is unchanged.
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
8. **Cross-repo changes owed** — the handle shape (five fields → four), L2's check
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
  financial fields moved to the enclave's **settlement signature**; `fs_epoch` demoted to an
  unsigned key-selection hint; posting window derived from the validating key's epoch registration.
  Handle is exactly `{attester, ctx, seal_id, N}`.
