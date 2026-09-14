# RFC-0011: Verkle Stem Tree — Collision-Free Keying and True Non-Membership

- **Status**: Implemented (two stacked PRs; see "Stages")
- **Created**: 2026-09-02
- **Depends on**: RFC-0003 (Verkle commitment), RFC-0010 (SRS provenance,
  proofs against the batch roots)
- **Implements**: `docs/tee-state-integrity-design.md` §12.9 P0-5 (stem
  collisions, OQ-S5.3) and P1-8 (true non-membership proofs, OQ-S5.2)

## Problem Statement

The RFC-0003 tree is a fixed four-level structure: the root, level-1 and
level-2 nodes are indexed by `key[0]`, `key[1]`, `key[2]`, and the leaf
slot by `key[31]`. The leaf *node* is looked up by the full 31-byte stem,
but its link from level 2 sits in the single slot `key[2]`. Two keys that
agree on their first three bytes and differ later therefore have two leaf
nodes competing for one slot: the second insert overwrites the first
leaf's link, and the first key silently drops out of the committed root
while still occupying memory and state. Keys are `SHA-256(transaction_id)`,
so a three-byte prefix collision is expected after a few thousand
transactions per account (birthday bound on 2²⁴). Its membership proof
then fails against the root the enclave signed: data loss that looks like
tampering.

Absence is not provable either. `prove(key)` fails when the key's leaf
does not exist, so the only "non-membership proof" is a membership proof
of the zero value at a key that was once present. A verifier cannot be
shown that a key the prover never touched is absent, which is what
RFC-0003's `prev_proof` of an `ADDED` change is supposed to be, and what
the design counts on for omission detection (§10.2).

## Design

### Layout

The tree becomes a variable-depth stem tree, the layout Ethereum's
Verkle design uses, with our two-commitment leaf:

```text
internal node   256 slots, slot b = scalar(commitment of child at path ‖ b); 0 when empty
leaf (stem s)   C_v = Commit(values[0..256])            values indexed by key[31]
                E   = Commit([1, stem_fe(s), scalar(C_v)]) + H   the node's commitment
path            key[0], key[1], … down to the first slot that is empty or holds a leaf
```

A leaf sits as high as its stem is unique: at depth *d* when no other
stem in the tree shares `key[0..d]`. Inserting a key whose path meets a
leaf with a different stem pushes that leaf down: the slot becomes an
internal node with both leaves (or further internal nodes while the stems
keep agreeing) beneath it. Stems are 31 bytes, so the deepest internal
node is at depth 30 and every key has a distinct leaf: no two keys ever
compete for a slot.

`stem_fe` is the 31-byte stem read as a little-endian field element (it is
smaller than the modulus, so the map is injective). Committing the stem
into `E` is what makes non-membership provable: the verifier learns which
stem occupies the end of the path.

`H` is a fixed point with no known discrete log with respect to the SRS
(`hash_to_curve_G1("bdp-verkle-extension-commitment-v1")` under the DST
`BDP-VERKLE-EXT-V1_XMD:SHA-256_SSWU_RO_`, RFC 9380; the same point on every
backend, pinned by test). It separates the two kinds of node a proof path
can contain. Without it a leaf's `E` could be presented as one more
internal node: its vector is `[1, stem_fe, scalar(C_v), 0, …]`, so it opens
to zero at every index ≥ 3, and a prover could "prove" a present key
absent by ending the path there — the omission RFC-0011 exists to detect.
With the offset, `E` has no polynomial a prover knows, so it cannot be
opened at any index; the extension vector opens under `E − H`, which the
verifier computes, and an internal node presented as a leaf fails the
same way (`N − H` has no known polynomial). The parent slot still links
to `scalar(E)`.

### Proofs

One proof is one multiproof over the openings along the path plus the
commitments the verifier needs to recompute the chain:

```text
root[key[0]]            = scalar(N₁)
N₁[key[1]]              = scalar(N₂)
…
N_d[key[d]]             = scalar(E)   | 0            (terminal)
terminal Leaf:            E[0] = 1, E[1] = stem_fe(key), E[2] = scalar(C_v), C_v[key[31]] = value
terminal OtherStem:       E[0] = 1, E[1] = stem_fe(s'),  s' ≠ stem(key)
terminal Empty:           (the last chain opening is to 0)
```

`verify(root, key, Some(v), proof)` accepts only a `Leaf` terminal opening
to `v`. `verify(root, key, None, proof)` accepts a `Leaf` opening to zero,
an `OtherStem` whose committed stem differs from the key's, or `Empty`.
Every key therefore has a proof in every tree, and `prove` no longer fails.

Wire format of `proof_data`: `u8 d ‖ N₁ … N_d ‖ u8 tag ‖ terminal ‖ multiproof`
(`tag` 0 = Empty, 1 = Leaf followed by `E ‖ C_v`, 2 = OtherStem followed by
`E ‖ s'`). Proof size is one multiproof plus `d × 48` bytes for the chain and, per terminal, `2 × 48` (leaf), `48 + 31` (other stem) or nothing (empty), plus two tag bytes; with
SHA-256 keys *d* is 2 or 3 for any realistic account.

### State

`VerkleTreeState` version 3 stores the root, the internal nodes by path
and the leaves by path with their stem, values and `E`. The store is
bincode without a schema, so the blob starts with a magic value
(`VERKLEV3`) that tags the format. Version 3 is the only format read: a
blob carrying any other tag is rejected as unreadable, so a future format
can bump the tag and branch on it. States age out after
`commitment.retention_days`.

### Pipeline

`SyncCommitment::prove` always succeeds. The commitment stage's guard
against `MODIFIED` / `REMOVED` of keys the tree never held uses a new
`SyncCommitment::get` instead of a failed proof. Every `ADDED` change now
carries a `prev_proof` (absence under the previous root); the validator
and the CLI already verify those.

The three-pass proving (pre-mutation proofs, all mutations, post-mutation
proofs) assumes **one change per key per sync**. The adapter diffs each
page against the previous snapshot only, so a transaction reported on two
pages (overlapping provider pagination, or a record edited mid-sync)
would yield two changes of which the first carries a `content_hash` its
`curr_proof` cannot open. The stage therefore coalesces the sync's changes
by key before pass 1, last report wins: `ADDED` then `MODIFIED` stays an
`ADDED` with the later record, `ADDED` then `REMOVED` cancels out.

## Stages

Two stacked pull requests on RFC-0010's stack (PR #84).

### Stage 1 — Stem tree, proofs, state v2 — *implemented*

- `bdp-sync-commitment-verkle::tree` rewritten as above; both KZG backends
  (arkworks and blst) unchanged behind `VectorCommitment`.
- `VerkleTreeState` with the magic prefix.
- **Milestone**: two keys sharing a 3-byte prefix both verify against the
  root (a test that fails on the old layout); 2 000 random keys insert,
  verify, and survive a state round trip; a key with a leaf pushed down
  three levels verifies; absence verifies in all three terminal cases and
  a membership proof presented as absence (or the reverse) fails.

### Stage 2 — Pipeline and verification — *implemented*

- RFC-0003 updated; the validator **fails** an `ADDED` change without a
  previous-state absence proof (`MissingPreviousProof`): the prover cannot
  show the key was new, and no policy flag makes that acceptable. (Before
  the stack review the library reported it and only the CLI rejected it
  under `--require-production`.) `SyncCommitment::get`, the guard and the
  absence proofs themselves landed with stage 1.
- **Milestone**: a mock sync's `ADDED` changes all show
  `previous-state absence proofs` in the CLI; the validator rejects an
  `ADDED` whose previous proof opens to a value.
- Since 3.0.0 (PL-411) a `MODIFIED` or `REMOVED` change also discloses
  `prev_value`, the field element the tree held at the key under the
  previous root, and the validator checks its previous proof as a
  membership proof of that value (`VerifiedMembership`); one that carries a
  previous proof without the value **fails** (`MissingPreviousValue`), by
  the same reasoning as the `ADDED` rule. The value is not signed: the
  signed proof opens to exactly one value, so a substituted `prev_value`
  can only fail. The CLI reports `previous-state proofs: N absence, M
  membership`.
