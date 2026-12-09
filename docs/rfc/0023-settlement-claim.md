# RFC-0023: Settlement Claim — The Enclave Signs What a Settled Sync Claims

- **Status**: Implemented
- **Created**: 2026-12-08
- **Depends on**: RFC-0008 (domain separator and tags), RFC-0015 (batch seal,
  settlement), RFC-0017 (settlement amount), RFC-0019 (settlement day)
- **Revises**: nothing; adds a request field and two settlement fields

## Problem Statement

A settled sync is claimed by a party that is not trusted. The submitter
delivers what a sync settled to its own client, and the client carries it to
the verifier that pays out on it. The verifier must be able to check every
value the client presents against something the enclave signed.

`BatchSettlement.settle_sig` (RFC-0015) covers the total and the day, but as
a statement about the batch: a verifier rebuilds it from the commitment root,
the sequence, the count and the fold as well, and it names nobody the claim
is credited to. The referrer a claim names is signed by nothing, so the
client could replace it with any address it likes.

## Requirements

- **R1.** The enclave signs one claim per settlement, under the key the
  settlement is signed with.
- **R2.** The claim names its settlement (`context`, `settlement_id`), so it
  leads to exactly one settlement, and a verifier that settles each context
  once settles a sync's claim once.
- **R3.** The claim binds the total, its currency and the day exactly as the
  settlement states them, and the referrer exactly as the request named it.
- **R4.** Every field is fixed width, so a verifier rebuilds the message
  without parsing lengths.
- **R5.** Every value but `rm_digest` is on the wire beside the signature.
  `rm_digest` the verifier supplies, as for `settle_sig`.

## Non-Goals

- **Judging the referrer.** The enclave has no way to know whether the
  address is right. It signs what the authenticated caller asked for, which
  is what stops the party carrying the claim from changing it.
- **How a verifier pays out** on a claim, or what it does with the referrer.

## Design

### The wire

`ListTransactionsRequest.referrer` (field 8, `bytes`): 20 bytes, or empty for
none. Any other length is `INVALID_ARGUMENT` (`InvalidRequestError`).

`BatchSettlement` gains two fields:

- `referrer` (8): the referrer the request named, echoed as 20 bytes, or
  empty. A consumer treats a settlement whose referrer differs from the one
  it requested as a provider defect, as it does for `worldwide_day`.
- `claim_sig` (9): the enclave's Ed25519 signature over the claim.

### The statement

Tag `SETTLEMENT_CLAIM = 0x1A` in the RFC-0008 tag space:

```text
claim_sig = Ed25519( "bdp-enclave-v1" ‖ 0x1A
                     ‖ ctx(32) ‖ settlement_id(32) ‖ rm_digest(32)
                     ‖ u16le(currency) ‖ u64le(units) ‖ u64le(atto)
                     ‖ u64le(worldwide_day) ‖ referrer(20) )
```

`currency`, `units` and `atto` are `certified_total`'s, `worldwide_day` the
settlement's, and `referrer` is all zero when the request named none. The
body is 142 bytes. The layout lives in `bdp-seal-codec::claim` once, for the
enclave and every verifier.

### The provider

The gRPC layer checks the request's referrer and hands it down the pipeline
on `LoadingOptions.referrer`, a request constant like `worldwide_day`. The
prover passes it to `settle`, which signs the claim right after the
settlement, from the same totals. A sync with no sealed pool has no
settlement and so no claim.

### The verifier

`bdp-sync-validator` exports `SettlementClaimFields` and
`verify_settlement_claim_signature`. A verifier:

1. checks `settlement_id` is `SHA-256("bdp-settlement-id-v1" ‖ ctx ‖
   u64le(sequence))` where it holds the sequence, or takes it as the
   settlement's name where it does not;
2. rebuilds the message with the `rm_digest` it holds for the enclave key
   (registered, or recomputed from the disclosed manifest);
3. verifies `claim_sig` under the enclave key;
4. settles `ctx` once: a re-run of the sync from the same cursor has the same
   context, another sequence and another settlement id, and only one of its
   claims pays out.

The CLI verifies `claim_sig` beside `settle_sig` for the stream it read. It
names no referrer, so it expects none echoed and the all-zero one signed.

### Threats and residuals

- **A client changes the referrer or the amount.** The signature fails.
- **A client presents one sync's claim twice, or both of two sibling
  settlements.** The verifier settles the context once (R2).
- **A claim moved to another deployment.** It verifies only under the
  enclave key that signed it, and only with that enclave's `rm_digest`.
- **A submitter names the wrong referrer.** Signed as named. The submitter
  is the authenticated caller, and this RFC does not make it trusted for the
  referrer; it only stops the parties after it from changing the value.

## Stages

### Stage 1 — Provider — *implemented*

The request field, the statement, the signature in `settle`, the two
settlement fields, the validator and the CLI check.

### Stage 2 — Consumers — *external*

A submitter names the referrer on every request and carries `claim_sig` with
the settled total to its client. A verifier checks it as above.
