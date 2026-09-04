# RFC-0015: The Batch Seal — One Enclave Signature per Settled Batch

- **Status**: Implemented, BDP side (three stacked PRs; see "Stages"); the committee's two-step seal and the L2 contract are external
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
  bytes seal_id = 2;                             // this sealing attempt (enclave-derived)
  Money certified_total = 5;                     // the sum of the claimed records, in the settlement currency
  uint64 worldwide_day = 6;                      // the settlement day the enclave certified
  bytes settle_sig = 7;                          // Ed25519 under SyncCommitment.enclave_public_key, tag 0x12
  uint32 fs_epoch = 8;                           // which committee signing epoch verified the batch (selector)
  bytes context = 9;                             // the deduplication context the seal covers
}
```

```text
settle_sig = Ed25519( "bdp-enclave-v1" ‖ 0x12
                      ‖ ctx(32) ‖ lp(seal_id) ‖ u32le(fs_epoch) ‖ lp(fs_group_key) ‖ rm_digest(32)
                      ‖ lp(commitment_root) ‖ u64le(sequence)
                      ‖ u16le(currency) ‖ u64le(units) ‖ u64le(atto) ‖ u64le(worldwide_day) )
```

`lp` is the RFC-0008 length prefix. `commitment_root` and `sequence` are
the enclosing `SyncCommitment`'s: the seal names the committed state its
total was computed from. The transaction processor between the BDP and L2
is a scheduler whose checks nobody relies on, so the link from a
settlement back to the records it settles has to be cryptographic:
anyone holding the stream can verify the RFC-0003 proofs against the root
the seal names, and L2 records that root with the settlement. The
submitter carries both values to L2 with the seal.

Three more signed values are **not on the wire**, by the RFC-0008 rule
that a copy the prover wrote is not evidence, and every verifier supplies
its own:

- `fs_group_key`, the committee's threshold public key for `fs_epoch`: L2
  from the committee's key registry, a consumer from its verifier registry
  file. A seal made after verifying the handle against a different
  committee fails the signature.
- `rm_digest`, the digest of the runtime manifest the enclave booted with:
  L2 from the enclave's registration (RFC-0008 binds it there), a consumer
  by recomputing it from the disclosed manifest. The stable identity of
  RFC-0009 lets the same enclave key boot again under another manifest, a
  sandbox data source for instance; without this, L2 could not tell such a
  seal from a production one. With it, the seal states the data source the
  same way the commitment does.
- the enclave identity, which is the `SyncCommitment`'s.

### What L2 keeps

The contract verifies `settle_sig` against values it holds itself: the
registration of `enclave_pk` (owner attester, measurements, `rm_digest`)
and the committee's key for the epoch. Two consequences for the registry:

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
over the handle. Here the **enclave** verifies it, against the committee
key for the handle's epoch, before it signs anything; L2 trusts the enclave
signature for the deduplication claim exactly as it trusts it for the
amount, since the same measured code produced both, and the committee key
the enclave used is bound into the signature as above. L2 keeps its
set-once nullifiers on `ctx` and `seal_id` and its posting window; they
never depended on the handle and remain the structural guard against
double settlement and forks. The contract does no pairing.

The committee key the enclave verifies against is **pinned in the runtime
manifest**: `fs_committee = SHA-256("bdp-fs-committee-v1" ‖ lp(id) ‖
lp(dst) ‖ [u32le(epoch) ‖ lp(key)]*)` over the committee's identity, its
hash-to-curve tag and its key per signing epoch. It is attested, disclosed
on every stream and bound into the registration through `rm_digest`.

The pin is **recomputable, not opaque**. A verifier's registry names the
committees it trusts (`fs_committees: [{ id, handle_dst, group_keys }]`,
RFC-0013) and hashes each one the same way; a stream therefore tells it
*which* committee this deployment seals against, by name, and not merely
that some committee was pinned. Under the production source policy a pin
that matches no committee in the registry is a violation
(`UnknownCommittee`), alongside the absence of a pin (`NoCommittee`); the
permissive policy checks neither. The same match then selects the
`fs_group_key` for a seal's `fs_epoch`: keys from another committee are
never tried, because the enclave bound the key it verified the handle
against into `settle_sig`. The binding into `settle_sig` makes a swapped
committee detectable; the pin makes the enclave refuse to work with one it
was not registered against.

### Where the numbers come from

- `ctx` is the deduplication context the fingerprint stage already derives
  (`SHA-256(CTX_DOMAIN ‖ attester ‖ prev_cursor)`, bound to consent and
  account).
- `seal_id` is derived in the enclave from `ctx` and the account's
  commitment sequence (`sync_heads`), so retries are distinct. Both inputs
  are known to the transaction processor, so the id is not a secret; what
  binds it is the committee's signature over it and the enclave's over the
  seal.
- `certified_total` is the sum over exactly the records this sync claimed
  (delivered with a fingerprint), stated in one currency, computed in the
  enclave from the same records the commitment covers. A batch whose
  claimed records span currencies has no total until they are converted;
  until conversion exists such a batch is **not sealed**, and the
  commitment says so.
- A `Modified` record contributes its **full amount**, exactly as an added
  one does: the enclave sums amounts, it never computes deltas. A
  modification that changes the amount is a different record to the
  deduplication service — a new fingerprint — so the batch settles the
  whole new amount rather than the difference, and the service's verdict on
  the old fingerprint, not arithmetic here, is what stands between the two
  amounts. A `Removed` record carries no fingerprint and contributes
  nothing.
- `worldwide_day` and `fs_epoch` come from the committee's seal response
  **and are covered by the committee's signature** (`handle_message` =
  `"bdp-fs-handle-v2" ‖ attester ‖ ctx ‖ lp(seal_id) ‖ u32le(fs_epoch) ‖
  u64le(worldwide_day)`): the enclave certifies a day the committee stated,
  never one the host put in the response. A response whose day or epoch was
  edited fails the pairing check.
- A batch is sealed only if its total is exact: a record whose `atto` is
  not below 10^18, or a total that does not fit a `u64`, marks the batch
  unsealable (`invalid_amount`) rather than wrapping. Each claimed batch's
  outcome is counted in `prover_seals_total{outcome}` (`sealed`,
  `not_served`, `mixed_currencies`, `invalid_amount`, `handle_invalid`,
  `unknown_epoch`, `committee_error`).
- The tally is per `ctx`, and a `ctx` is a fingerprint batch: records
  claimed under one context in one sync. The committee's pool is per
  `(ctx, fs_epoch)`; a sync whose claimed records straddle an epoch
  boundary proposes one count for two pools and the committee refuses
  it. Such a batch is not sealed. Returning the epoch per record from the
  claim response, and keying the tally by `(ctx, epoch)`, is the follow-up
  once the committee serves seals.

### What the fingerprint service must provide

The service's two-step seal (`ProposeSeal` → handle) is not served yet.
This RFC states what the BDP will consume: a handle over
`{attester, ctx, seal_id}` with the committee's threshold signature and the
epoch that produced it, requests authenticated with the attester key. The
ephemeral key `N` the plan bound into the handle is no longer needed.

What the BDP holds today is narrower than the plan's `ProposeSeal'`
(`blind-batch-sealing-plan.md` §4 step 2). `SealRequest` is
`{attester, ctx, seal_id, count}`: the plan's `f_fold`, its
`worldwide_day` (the per-`(ctx, fs_epoch)` pool selector) and the
attester signature over the proposal are **not carried**, because nothing
sends a proposal yet — `NotServedYet` is the production sealer and seals
nothing. The plan's step 2 is superseded by this RFC until the committee
serves seals; the missing fields return with the code that sends the
request, signed with the attester credential the BDP already loads.

## Stages

Three stacked pull requests on RFC-0014's stack (PR #97).

### Stage 1 — Wire, signature, verification — *implemented*

- `BatchSeal` aligned; `SettlementPayload` and tag `0x12` in
  `bdp-sync-prover`; `verify_settlement_signature` and `SettlementFields`
  in `bdp-sync-validator`; `fs_committees` in the verifier registry; the
  prover signs seals handed to it by a `SealSource` (none in production
  yet); the CLI verifies every seal on a stream.
- **Milestone**: a seal signed by the local enclave verifies under the
  stream's `enclave_public_key` with the verifier's committee key, and
  fails under another committee key, another context, another amount or
  another epoch; the layout is pinned by a byte-exact test; the CLI shows
  `Seals: n/n verified` against a stand-in seal source.

### Stage 2 — The enclave side — *implemented*

- BLS12-381 handle verification (RFC 9380 hash-to-curve, DST pinned with
  the committee), the attester key as a BDP credential
  (`fingerprint.attester_key_file`), `fs_committee` in the runtime manifest
  (schema 4; the production source policy requires it), `seal_id`
  derivation, the certified total over claimed records, and
  `CommitteeSealSource` behind a `CommitteeSealer` interface whose
  production implementation (`NotServedYet`) seals nothing until the
  committee serves its two-step seal.
- **Milestone**: against a stand-in committee with a generated BLS key, a
  sync produces a seal whose handle verified and whose `settle_sig` the CLI
  accepts; a handle under another key, or a manifest pinned to another
  committee, produces no seal and says why.

### Stage 3 — Documents — *implemented*

- `blind-batch-sealing-plan.md` §4–§6 revised to this RFC; RFC-0008's
  attester custody wording corrected to the organisational-credential
  model; operations guide section on settlement; design status.
