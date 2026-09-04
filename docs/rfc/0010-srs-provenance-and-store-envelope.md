# RFC-0010: Verkle SRS Provenance and the Token Store Envelope

- **Status**: Implemented (two stacked PRs; see "Stages")
- **Created**: 2026-09-02
- **Depends on**: RFC-0003 (Verkle commitment), RFC-0008 (attestation
  plane, runtime manifest), RFC-0009 (stable enclave identity)
- **Implements**: `docs/tee-state-integrity-design.md` §12.9 P0-1 (insecure
  SRS) and P0-2 (plaintext provider tokens at rest), the §9.3 rule that
  behaviour-determining inputs are bound into the attested manifest, and
  the first, single-key step toward the §6 envelope scheme

## Problem Statement

Two of the design's P0 findings remain open after RFC-0008/0009:

1. **The Verkle SRS has a public trapdoor.** `τ = SHA-256("verkle-kzg-dev-srs")`
   is compiled into every binary. Anyone can forge inclusion and absence
   proofs, so RFC-0003 proofs are not integrity evidence; and because the
   SRS is invisible to verifiers, a prover could switch to any other SRS
   without anyone noticing.
2. **Provider tokens are plaintext at rest.** `consent_records` holds live
   bank-access credentials readable by anyone who can read the database
   (design §3.1: the highest-value asset). The enclave encrypts nothing.

## Non-Goals

- A new trusted-setup ceremony. The production curve is BLS12-381 and a
  widely audited ceremony already exists (below); this RFC consumes it.
- Threshold key management (DKG, epoch KEKs via OPRF, roster) for the
  store key. This RFC derives one deployment key from the enclave
  identity; the design's §5 machinery can replace that derivation later
  without changing the envelope format.
- Encrypting `snapshots` and `sync_state` (hashes and commitments, no
  PFI) or blinding index keys (§6.4).
- Fixing the Verkle stem-collision keying (P0-5) or adding true
  non-membership proofs (P1-8); independent of the SRS.

## Design — SRS provenance (Stage 1)

### The trusted source

The Verkle tree is KZG over BLS12-381 with 256-wide nodes. It needs the
monomial powers `τ⁰·G₁ … τ²⁵⁵·G₁` and `τ·G₂`; its Lagrange basis is over
the integer domain `{0..255}` and is **derived** from the monomial powers
at load time (a fixed 256×256 change of basis, checked against the dev
SRS in tests).

The **Ethereum KZG ceremony** (EIP-4844, >140 000 contributors) produced
exactly this material for BLS12-381: 4096 monomial G₁ points and 65 G₂
points, published by `ethereum/consensus-specs` as
`presets/mainnet/trusted_setups/trusted_setup_4096.json`
(`g1_monomial`, `g1_lagrange`, `g2_monomial`). Its SHA-256 is
`f8e44a31ebf0a6d0734dcb301b0716e2c77f3ae18ed0cab0870fbcc2ca55616f`. The
first 256 monomial points and `g2_monomial[0..2]` are what BDP uses.

The Aztec Ignition SRS is over **BN254**. It fits the crate's optional
BN254 backend, not the production curve; the loader is format-pluggable
so an Ignition transcript parser can be added if BN254 is ever selected,
but nothing in this RFC changes the curve.

### Loading, pinning, disclosing

```hocon
commitment {
  srs {
    source = "https://raw.githubusercontent.com/ethereum/consensus-specs/<commit>/presets/mainnet/trusted_setups/trusted_setup_4096.json"
    # or "file:///etc/bdp/trusted_setup_4096.json", a bare path, or any https:// URL (S3 through its https endpoint)
    format = "ethereum-kzg-json"          # | "bdp-srs-bin" | "embedded-dev"
    sha256 = "f8e44a31…616f"              # of the fetched bytes; mandatory unless embedded-dev
  }
}
```

At startup the binary fetches the source, checks the SHA-256 of the raw
bytes against the pin (a mismatch is a startup failure), parses it,
checks that it is a genuine setup on the standard generators
(`g1_monomial[0] = G₁`, `g2 = G₂`, `e(τ·G₁, G₂) = e(G₁, τ·G₂)`), derives
the Lagrange basis, and **installs** the SRS process-wide. The generator
check is what keeps RFC-0011's extension offset `H` a nothing-up-my-sleeve
point: under a setup on `s·G₁` for a known `s`, `H` would be the
commitment to a known polynomial. The verifier's digest pin is the only
other control against an operator-chosen base; verifiers must keep it. The
installed SRS is canonically serialized (`[256 G₁ Lagrange] [256 G₁
monomial] [τ·G₂] [G₂]`, arkworks compressed) and

```text
srs_digest = SHA-256(canonical SRS bytes)
```

joins the **runtime manifest** (schema 3). The identity report therefore
binds which SRS the prover uses, every `SyncCommitment` discloses it, and
a verifier that loads the same source computes the same digest. The
embedded dev SRS remains available as `format = "embedded-dev"` for the
mock provider and tests; its digest is a known constant that
`SourcePolicy::production` rejects (`forbid_dev_srs`), and the CLI names
it as such.

### Verification

`bdp-sync-validator` and the CLI verify RFC-0003 proofs for the first
time: the CLI loads the SRS (`--srs <file|url>`, `--srs-sha256`), checks
its digest equals the manifest's `srs_digest`, and verifies every change's
`curr_proof` against the stream's `commitment_root` (`prev_proof` against
`prev_commitment_root` where present). A proof under a different SRS, or a
tampered proof, fails. A verifier that never installed an SRS cannot
verify at all (`SrsNotInstalled`): the validator does not default to the
development SRS, so a library consumer that skips `install_srs_from_spec`
fails closed instead of passing a development prover.

## Design — token store envelope (Stage 2)

### Key

```text
store_kek = HKDF-SHA256(enclave_secret, info = "bdp-store-kek-v1")
kek_id    = SHA-256(store_kek)[..8]
```

`enclave_secret` is the 32-byte seed of the deployment's Ed25519 enclave
key in both profiles: for the local profile it is derived from the
sealing key, for SEV-SNP it is the seed RFC-0009 keeps in guest memory,
sealed on disk, and shares with attested joiners. The KEK therefore
exists only where `enclave_sk` exists, never on disk in plaintext, and
every instance of a deployment derives the same one.
`EnclaveOperations::derive_key(label)` is the single derivation point
(`derive_key_from_seed` in `bdp-sync-prover`); the store never sees the
enclave secret. Because the stores are constructed before the enclave
boots, the binary hands every wrapped namespace an `EnvelopeKeyring` and
installs the derived key into it right after `build_enclave`; reads and
writes before that fail closed.

### Envelope

Per record, following design §6.3 with one key partition instead of
epochs:

```text
dek        = random 32 bytes
wrap       = XChaCha20-Poly1305(store_kek, wrap_nonce, dek,   aad = ns ‖ key ‖ "wrap" ‖ v1)
ciphertext = XChaCha20-Poly1305(dek,       nonce,      value, aad = ns ‖ key ‖ "payload" ‖ v1)
record     = "BDPENV1" ‖ kek_id(8) ‖ wrap_nonce(24) ‖ wrap(48) ‖ nonce(24) ‖ ciphertext
```

The AAD binds each record to its namespace and key, so a ciphertext
copied to another key fails to open (design A4). `kek_id` lets a reader
tell "another deployment's key" from "tampered" and is the hook for a
future rotation that re-wraps DEKs only.

### Where

`EnvelopeKvStore<S: KvStore>` wraps a namespace: keys pass through, values
are sealed on `put` and opened on `get` / `list_all`. It is applied to
the three consent namespaces (`consent_records`, `pending_index`,
`provider_ref_index`) at the composition point in each binary, so the
consent store is one generic type whichever backend is behind it. A value
without the magic is treated as **legacy plaintext**: read as is, logged
once, and re-sealed the next time the record is written. After a
migration window operators set `accept_plaintext = false` and unsealed
records become read errors. With `enabled = false` records are written in
plaintext and a sealed record is a read error, so the flag cannot be used
to silently downgrade a sealed store. Whether the envelope is on is not
disclosed in the runtime manifest: it protects the operator's own store
against the database and its backups, not the consumer, so a verifier has
no claim on it (unlike `sealing_key_is_zero`, which is disclosed because
it changes what the enclave key proves).

```hocon
tee {
  store_envelope {
    enabled = true             # seal consent_records under the enclave-derived KEK
    accept_plaintext = true    # read pre-envelope records; set false after migration
  }
}
```

### What this does and does not buy

- The database, its backups and anyone with SQL access see ciphertext
  only; the operator's host with the enclave *running* still holds the KEK
  in guest memory (SNP) or process memory (local). This is the design's
  intended boundary for the identity/data key, short of threshold shares.
- Losing the deployment's enclave secret (a re-genesis with no cache and no
  peers) makes every consent unreadable: users re-consent. The design
  accepts this (OQ-G4: re-fetchable state).
- Index namespaces (`pending_index`, `provider_ref_index`) still carry
  plaintext identifiers as keys; §6.4 blinding is separate work.

## Stages

Two stacked pull requests on RFC-0009's stack (PR #82).

### Stage 1 — SRS provenance — *implemented*

- `bdp-sync-commitment-verkle`: `KzgSrs::from_monomial` (derived Lagrange
  basis), Ethereum-ceremony JSON parser, canonical bytes and `srs_digest`,
  process-wide `install_srs` replacing the compiled-in default (kept for
  `embedded-dev` and tests), blst backend fed from the installed SRS.
- `commitment.srs { source, format, sha256 }` with fetch (file / HTTP(S))
  and pin check at startup in every binary; `srs_digest` in the runtime
  manifest (schema 3) and on the wire.
- Validator: `SourcePolicy` gains `forbid_dev_srs` and an optional accepted
  digest set; proof verification helpers. CLI: `--srs`, digest check,
  per-change proof verification.
- `TransactionSyncCommitment` proves against the batch roots: the inner
  pages are held back and, on the last page, pre-mutation proofs are taken
  against the previous tree, all mutations applied, post-mutation proofs
  taken against the final tree. Before this, only the last change's proof
  opened `commitment_root` (the others were against intermediate states
  that are not on the wire), which the first end-to-end verification
  exposed.
- **Milestone**: the crate's dev SRS rebuilt from its own monomial powers is
  bit-identical; a 256-point head of the real ceremony file parses, is
  built on the standard generators (`g1_monomial[0] = G₁`, `g2 = G₂`),
  satisfies `e(τ·G₁, G₂) = e(G₁, τ·G₂)` and commits/proves/verifies; a
  wrong pin fails startup; the CLI verifies a mock stream's proofs with the
  dev SRS and rejects them under `--require-production`.

### Stage 2 — Token store envelope — *implemented*

- `EnclaveOperations::derive_key`; `EnvelopeKvStore` in `bdp-store` with
  the format above; `tee.store_envelope` config; wiring for
  `consent_records` in all four binaries; legacy-plaintext migration path.
- **Milestone**: the KV contract tests pass through the envelope; a record
  moved to another key or namespace, a flipped byte, or another
  deployment's KEK fails to open with distinct errors; plaintext records
  are read and re-sealed on write, and refused once `accept_plaintext` is
  off; a database dump of a mock run contains no token bytes.
