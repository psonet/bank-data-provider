# RFC-0008: TEE Attestation Plane — Staged Implementation

- **Status**: In Progress (staged; see "Stages" for per-stage status)
- **Created**: 2026-09-02
- **Depends on**: RFC-0003 (Verkle tree commitment), RFC-0004 (TEE attestation)
- **Implements**: `docs/tee-state-integrity-design.md` §2.2, §4.0–4.5, §9.3,
  §10.1, and remediation items P0-3, P0-4, P1-7, P1-7b of §12.9

## Problem Statement

RFC-0004 shipped a software-only stand-in for TEE attestation. The design
audit in `docs/tee-state-integrity-design.md` §12 found that, as built:

1. The enclave signing identity derives from a plaintext `sealing_key`
   whose shipped default is all zeros, accepted without complaint and
   partially logged at startup (P0-3, OQ-K6).
2. `report_data` is an ad-hoc `SHA-256(root) ‖ pk` generated once per sync,
   and nothing binds *which data source* the attested code ran against
   (A13, OQ-A2, §4.5).
3. The per-change Ed25519 signature covers only the change and its proofs,
   so a signed change replays into another consent, account or session and
   still verifies. `prev_commitment_root`, `next_cursor`,
   `transaction_count` and `sync_timestamp` are signed by nothing (P0-4,
   OQ-S2).
4. There is no hardware profile behind `TeePlatform::AmdSevSnp`, no policy
   engine, and the only verifier accepts a self-signed COSE document
   (OQ-A1, OQ-A3).
5. Nothing certifies the enclave key under an operator identity, so
   re-genesis is invisible (A7, §2.2).

This RFC turns the design's attestation plane into code in five stacked
stages. Each stage is independently buildable and testable and lands as its
own pull request; the stack is reviewed and merged together.

## Out of Scope

Deliberately **not** part of this RFC (tracked by the design document as
later work): DKG / threshold OPRF / epoch KEKs (§5), AEAD envelopes over
the KV store (§6), the L2 settlement contract and registry (§7.3, §10.3
on-chain side), cursor reconciliation against L2 (§7.6), the Verkle SRS
and stem-collision fixes (OQ-S5), and RA-TLS (§4.4). The `BatchSeal`
settlement signature (`tag 0x12`) is *defined* here so the domain
separation is fixed, but nothing produces it yet.

## Design Summary

### Domain separation

Every byte string the enclave signs or binds carries a fixed prefix and a
one-byte tag, so a verifier can never mistake one artefact for another:

```text
DST = "bdp-enclave-v1"                       (14 ASCII bytes)

IDENTITY        tag 0x01   report_data = SHA-512(DST ‖ 0x01 ‖ enclave_pk ‖ rm_digest)
SYNC_CHANGE     tag 0x11   sig = Ed25519(DST ‖ 0x11 ‖ ctx ‖ change_payload)
SETTLEMENT      tag 0x12   sig = Ed25519(DST ‖ 0x12 ‖ handle_hash ‖ amount ‖ currency ‖ wwd)   [reserved]
SYNC_COMMITMENT tag 0x13   sig = Ed25519(DST ‖ 0x13 ‖ ctx ‖ commitment_payload)

ctx            = SHA-256(consent_id) ‖ SHA-256(account_id)           (64 bytes)
change_payload = the RFC-0004 layout: change_type ‖ id_hash ‖ content_hash
                 ‖ u32le(len) ‖ prev_proof ‖ u32le(len) ‖ curr_proof
commitment_payload
               = u32le(len) ‖ prev_commitment_root ‖ u32le(len) ‖ commitment_root
                 ‖ u32le(len) ‖ next_cursor ‖ u64le(transaction_count)
                 ‖ i64le(sync_timestamp_unix_secs) ‖ rm_digest
```

`rm_digest = SHA-256(canonical(RM))` where `RM` is the runtime manifest of
design §4.5 (Stage 3 defines `canonical`). Until Stage 3 the enclave is
handed a digest by the binary; Stage 3 makes it the real manifest digest.

### One hardware report per boot

The enclave takes exactly one attestation report, at construction, with
the IDENTITY `report_data`. Every later artefact (per-change signatures,
the commitment signature, later the settlement signature) is a signature
under the boot-attested `enclave_pk`; the prover no longer requests a
report per sync. `SyncCommitment.attestation` therefore carries the same
report for every sync of a boot, and clients may cache its verification
per `(enclave_pk, rm_digest)`.

### Abstract attestation contract

`AttestationReport` grows the platform-neutral fields of design §4.0:
`platform_tcb` (named components), `policy_bits` (debug / migration / SMT
flags) and `cert_chain` (DER, leaf first). Each hardware profile maps its
native format onto them; the Local profile fills them with fixed values
and an empty chain. Verifiers dispatch on `platform`, then check the
common contract (measurement in policy, policy bits, TCB floors,
`report_data` binding) identically for every profile.

### Where verification lives

`bdp-sync-validator` remains the single verifier library (Rust + C FFI)
and gains, stage by stage: the identity binding check, the
domain-separated signature checks, manifest recomputation and source
policy, the SNP profile, and attester certification. The CLI is the
reference consumer and must verify everything the library can.

## Stages

Each stage is one branch and one pull request, stacked on the previous
(the first on `feat/add-fingerprinting`, PR #74). "Milestone" is what a
reviewer can run to see the stage working.

### Stage 1 — Enclave identity hygiene (P0-3, OQ-K6, OQ-A3 version drift) — *implemented*

- One shared `TeeConfig` in `bdp-tee-boot` replaces the four
  per-provider copies; it parses to a `SealingKey` newtype with redacted
  `Debug`.
- An all-zero sealing key is **rejected at startup** unless
  `tee.allow_insecure_sealing_key = true` is set explicitly. The mock
  provider's embedded defaults set it; every real provider's defaults do
  not, so an unconfigured plaid/yapily/teller deployment refuses to boot.
- `LocalEnclave::new` refuses a zero key; `LocalEnclave::new_insecure`
  exists for development and tests and is the only way to get the
  world-known identity.
- Servers stop logging the sealing-key prefix and log the derived
  `enclave_public_key` instead.
- The Local measurement is derived from the crate version constant, so it
  can no longer drift from what the validator recomputes.
- **Milestone**: `cargo test --workspace` green; new `TeeConfig` /
  `LocalEnclave` tests prove zero-key rejection and the explicit override;
  no `sealing_key` bytes appear in any log line.

### Stage 2 — Abstract contract, IDENTITY report per boot, bound signatures (§4.0, §4.2, P0-4) — *implemented*

- `AttestationReport` gains `platform_tcb`, `policy_bits`, `cert_chain`.
- `EnclaveOperations` becomes: `identity_report()` (the boot report),
  `sign_tagged(tag, body)` (domain-separated), `public_key()`,
  `enclave_type()`. `generate_attestation(report_data)` is removed.
- `LocalEnclave::new(key, manifest)` (the whole `RuntimeManifest`; its digest is derived inside) takes the boot report at
  construction with `report_data = SHA-512(DST ‖ 0x01 ‖ pk ‖ rm_digest)`.
- The prover signs each change under `SYNC_CHANGE` with `ctx` and, on
  `Finished`, signs the commitment under `SYNC_COMMITMENT`.
- Wire (`attestation.proto`, `transaction_service.proto`): additive
  `repeated bytes cert_chain` on `AttestationReport` and
  `SyncCommitment.commitment_signature`; **semantic change** to
  `TransactionChange.signature`. `AttestationReport.measurement` and
  `.report_data` are removed from the wire (verifiers read them from the
  verified document) — see "Wire Compatibility".
- `bdp-sync-validator`: `verify_identity_binding`,
  `verify_change_signature` (v2, takes `consent_id`/`account_id`),
  `verify_commitment_signature`; the Local verifier no longer takes a
  commitment root.
- **Milestone**: CLI `transaction list` against `mock-server` reports all
  three checks verified; a test proves a change signed for consent A fails
  under consent B, and that tampering `next_cursor` or `transaction_count`
  fails the commitment signature.

### Stage 3 — Attested runtime manifest (§4.5, §9.3, P1-7b, A13) — *implemented*

- `RuntimeManifest` in `bdp-sync-prover` with the exact field set of
  design §4.5 and a canonical, versioned, length-prefixed byte encoding;
  `rm_digest = SHA-256(canonical(RM))`. Later RFCs appended fields under
  new schema versions: `peer_measurements` (2, RFC-0009), `srs_digest`
  (3, RFC-0010), `jurisdiction` and `upstream_pins` (5, RFC-0016).
  Schema 6 drops `fs_committee`, added in 4 and reserved zero since
  RFC-0015: nothing reads it and no deployment carries it.
- Each provider binary assembles its manifest at boot from its resolved
  config (provider, build profile, effective base URL, provider
  environment, bank identifier scheme, credential id, zero-key flag) and
  hands the manifest to the enclave, which derives `rm_digest`.
- Wire: `SyncCommitment.runtime_manifest` (cleartext, no secrets); the
  digest is not sent separately, verifiers recompute it.
- `bdp-sync-validator`: recompute `rm_digest` from the disclosed manifest,
  check it matches the bound digest, and evaluate a `SourcePolicy`
  (provider ≠ mock, release build, base URL in an allow-list, production
  environment, non-zero sealing key). The Yapily limitation (no non-secret
  prod/sandbox tell) is carried as a documented `credential_id`
  commitment only.
- **Milestone**: CLI prints the manifest and a policy verdict;
  `mock-server` output is *provably* `provider = mock` and the CLI's
  `--require-production` flag rejects it while accepting a release
  provider build.

### Stage 4 — AMD SEV-SNP profile and verifier policy engine (§4.1–4.3, OQ-A1) — *implemented*

- New crate `bdp-tee-snp`: obtains the IDENTITY report from
  `/dev/sev-guest` (via the `sev` crate) at boot, with the extended
  report's VCEK/ASK/ARK chain, and maps it onto the abstract contract.
  `tee.platform = local | snp` selects the profile at startup.
- `bdp-sync-validator` gains an `AttestationPolicy` (accepted
  measurements per enclave type, TCB floors, required policy bits) and an
  SNP verifier: parse, verify the report signature against the VCEK,
  chain VCEK → ASK → ARK to an injectable root (AMD's built-in roots in
  production, a test root in tests), check policy bits and TCB floors,
  measurement in policy, `report_data` binding.
- **Milestone**: verifier tests against fixture reports for every §4.3
  check (debug bit set, TCB below floor, unknown measurement, wrong
  `report_data`, bad chain) each fail with a distinct error; the Local
  profile runs through the same policy engine so the CLI's `--policy`
  file works today.

### Stage 5 — Attester certification of the enclave key (§2.2, A7, OQ-M3) — *implemented*

- `DeploymentRegistration { enclave_pk, measurement_set, platform_tcb,
  rm_digest, attester_pk, signature }` signed by the SRA's **attester
  key**: the organisation's long-lived secp256k1 wallet key, whose
  Ethereum address is its identity in L2's `AttestersRegistry`.
  - `attester_address = keccak256(uncompressed attester_pk without its
    0x04 prefix, 64 bytes)[12..32]` — the standard Ethereum derivation,
    so the address that certifies a deployment here is the same address
    L2 registers.
  - `attester_pk` travels as the **33-byte compressed** point, for
    verifiers with no key recovery; `signature` is a **65-byte
    recoverable ECDSA** signature, `r(32) ‖ s(32) ‖ v(1)` with
    `v ∈ {27, 28}` and `s` normalised low, over
    `keccak256("bdp-enclave-v1" ‖ 0x21 ‖ payload)`.
  - **No EIP-191 prefix.** The domain tag `0x21` already separates this
    artefact from everything else the key signs, and L2 verifies it the
    same way this repository does: hash the canonical bytes with
    Keccak-256 and `ecrecover` the signer.
  - The Ed25519 *consensus* key L2 also lists per attester is that
    attester node's own L2 identity; nothing in this repository uses it.
    The enclave key remains Ed25519.
  - RFC-0015 settles the key's role: it is the organisation's credential,
    for registering enclaves and for L2. The BDP does not hold it: its
    requests to the deduplication committee are signed by its enclave,
    which the committee accepts only under a key L2's `EnclaveRegistry`
    records for the attester (RFC-0015 Stage 4). It makes no enclave; the
    enclave key does.
- CLI subcommands `attester keygen` and `attester sign` produce the
  registration (`keygen` prints the compressed public key and the EIP-55
  checksummed address). `attester sign` takes the identity request the enclave
  wrote at boot (`tee.identity_request_file`: platform, enclave key,
  manifest digest, the attestation document and its chain), **verifies the
  document** (SEV-SNP: chain to AMD's roots, identity binding, debug and
  migration off, optionally the CRL; local: the self-signed document, and
  only with `--allow-local`) and signs the measurement and TCB it read out
  of it — never values typed on the command line. `tee.deployment_registration_file`
  loads the result at boot and the enclave refuses to start if it does not
  certify its own `enclave_pk` and `rm_digest`.
- Wire: `SyncCommitment.deployment_registration`, carrying only what the
  commitment does not already state (measurement set, TCB, attester key,
  signature); the certified enclave key and manifest digest are the
  commitment's own.
- `bdp-sync-validator` checks the registration signature — it must verify
  under the disclosed compressed key **and** recover to that key's address,
  so the two can never disagree about who signed — and that it covers the
  presented `enclave_pk`, measurement and `rm_digest`, and returns the
  attester address. Whether that attester is registered is
  not a verifier-side list: an infrastructure runs one attester and the
  L2 `AttestersRegistry` is the only registry of them, consulted by the
  transaction processor.
- **Milestone**: the CLI accepts a correctly certified mock deployment and
  rejects one whose enclave key was rotated without re-signing.

### Follow-ups the stack leaves open

- **Runtime registration for per-boot keys.** The SEV-SNP profile
  generates a fresh enclave key every boot, so a registration written to
  disk before boot cannot certify it. The `RegistrationSlot` the prover
  discloses from is shared and installable after boot; what is missing is
  the management endpoint pair (`GET /tee/identity` to export the identity
  request, `PUT /tee/registration` to install the attester's answer) and
  the operator tooling around it. Until then SNP deployments run
  unregistered and the Local profile is the one that can be registered
  from `tee.deployment_registration_file`.
- **Attester membership.** The design's home for the attester set is the
  L2 registry (§10.3), which is outside this RFC; verifiers here do not
  carry a list of their own.
- **SNP on hardware.** The device path (`/dev/sev-guest`) is compiled on
  Linux but has not been exercised on an SEV-SNP guest; the first boot
  should be done against the CLI with `--accept-measurement` set to the
  published measurement.

## Wire Compatibility

Stages 2, 3 and 5 change the wire. New fields are additive; the semantic
change to `TransactionChange.signature` is breaking for any consumer that
verifies it, which is why the stack lands together and why the proto
comments name this RFC. Consumers that only read transaction content are
unaffected.

**No derivable value travels twice.** The `SyncCommitment` carries each
fact once and verifiers re-derive the rest:

| Removed from the wire (field number reserved) | Where a verifier gets it |
|---|---|
| `AttestationReport.measurement`, `.report_data`, `.platform_tcb`, `.policy_bits` | parsed out of the verified `report` (SNP: the native report; Local: `pcrs[0]` and `user_data` of the signed document) |
| `SyncCommitment.rm_digest` | `SHA-256(canonical(runtime_manifest))` |
| `DeploymentRegistration.enclave_public_key`, `.rm_digest` | the commitment's `enclave_public_key` and the recomputed manifest digest; a registration for another key or manifest therefore fails its signature check |

`DeploymentRegistration.attester_public_key` is 33 bytes and `.signature`
is 65: both field numbers keep their meaning, so nothing is renumbered, but
a consumer that pinned 32 and 64 bytes must be updated with this stack. The
attester address is nowhere on the wire — a verifier derives it from the
key it was handed and from the signature it recovers, and the two must
agree.

The rule behind it: a copy the prover wrote is not evidence until the
verifier has re-derived it, and carrying both invites trusting the wrong
one. The in-process `AttestationReport` and `RegistrationPayload` types
keep the full field set; only the transport drops the duplicates.

## Security Notes

- Rejecting the zero key at startup is fail-closed by default; the
  override is a named, greppable config key, not an environment variable.
- The IDENTITY report binds `rm_digest` so the manifest cannot be swapped
  after boot; the manifest is disclosed so the binding is checkable.
- `ctx` uses hashes of `consent_id`/`account_id` so the signed bytes never
  carry identifiers in the clear, matching REQ-DP2.
- The commitment signature closes the "signed by nothing" gap for
  `prev_commitment_root`, `next_cursor`, `transaction_count` and
  `sync_timestamp`; the cursor progression is therefore bound at the
  session level, and per-change proofs bind each change to the session
  root.

## Addendum 2026-09-22 — Frozen manifest prefix, manifest bytes in the identity request, on-chain registration

The L2 `EnclaveRegistry` contract exists and consumes the artefacts of
Stages 3 and 5 directly. This addendum fixes the three things it relies on
that the stages above did not state.

### The first five manifest fields are frozen

Every canonical `RuntimeManifest` encoding, under **every** present and
subsequent `schema_version`, begins with this prefix, in this order and
this encoding:

```text
offset 0   u16le(schema_version)                         (field 1)
offset 2   u32le(len) ‖ provider                         (field 2)
           u32le(len) ‖ build_profile                    (field 3)  "release" | "devmode"
           u32le(len) ‖ effective_base_url               (field 4)
           u32le(len) ‖ provider_environment             (field 5)
           … schema-specific fields …
```

The contract reads exactly this prefix out of the manifest a registration
submits (`_checkManifest`): it checks `SHA-256(manifest) == rm_digest`,
requires `schema_version` between its minimum (6) and `maxSchema`, and
holds the four strings against the provider's policy — `providerId =
keccak256(provider)`, `baseUrlHash = keccak256(effective_base_url)`,
optionally `keccak256(provider_environment)`, and `build_profile ==
"release"` when the policy requires a release build. It never parses past
field 5, so raising `maxSchema` admits a new schema without a contract
change, and a schema that moved or re-encoded any of these fields would
either be refused or misread. A schema bump may therefore add, remove or
re-encode fields from field 6 on only.

`bdp-sync-prover` pins the byte offsets of the five fields for
`MANIFEST_SCHEMA_VERSION` in `manifest::tests::test_first_five_fields_keep_their_offsets`.

### The identity request carries the manifest bytes

`IdentityRequest` (`tee.identity_request_file`) gains `runtime_manifest`:
the canonical manifest bytes as hex, the same bytes `rm_digest` is the
SHA-256 of. The enclave writes it at boot. `IdentityRequest::from_json`
accepts documents with or without the field (an enclave that predates it
writes none) and refuses one whose manifest does not hash to its
`rm_digest` (`IdentityRequestError::ManifestDigestMismatch`).

The value is what the registration transaction submits, not evidence: no
verifier trusts it. `bdp-sync-validator` keeps re-deriving `rm_digest` from
the manifest fields on the wire, the signer keeps verifying that the
attestation document binds `rm_digest`, and the contract recomputes the
SHA-256 itself.

### On-chain registration

Registering a deployment is one transaction from the attester's wallet key
to the `EnclaveRegistry` proxy:

```text
register(bytes registration, bytes report, bytes vcek, uint8 product, bytes manifest)
```

- `registration` — the `DeploymentRegistration` bytes (`payload ‖ 65-byte
  signature`, `cli attester sign` output, at most 2048 bytes). The contract
  recovers the attester from the signature (`keccak256(DST ‖ 0x21 ‖
  payload)`, `ecrecover`), requires the sender to be that attester and the
  attester to be active in the `AttestersRegistry`, and reads
  `enclave_pk`, `rm_digest` and the certified measurements out of the
  payload.
- `report` — the 1184-byte SEV-SNP `ATTESTATION_REPORT` from the identity
  request; `vcek` — its DER certificate (the leaf of `cert_chain`), at most
  4096 bytes; `product` — the AMD product line the chip is from (1 Milan,
  2 Genoa, 3 Turin), which the CLI reads from the VCEK's issuer
  (`CN=SEV-<product>`) unless told otherwise. The contract verifies the
  report natively, requires `REPORT_DATA` to be the identity binding of
  `enclave_pk ‖ rm_digest`, debug and migration off, VMPL 0, a
  non-revoked chip, a reported TCB at or above the product line's floor,
  and a measurement that is both allow-listed and certified by the
  registration. Only the SEV-SNP profile can be registered; a
  local-profile document is self-signed and the contract has no way to
  verify it.
- `manifest` — the identity request's `runtime_manifest` bytes, checked as
  described above.

The lifecycle verbs take the same report, VCEK and product without the
registration: `addMeasurement(bytes32 enclavePk, …)` certifies a new
allow-listed measurement for a live record (a rolling upgrade),
`reattest(bytes32 enclavePk, …)` raises the recorded TCB and records the
chip under a measurement the record already carries, `retire(bytes32
enclavePk)` starts the retiring grace. `revoke` is governance's, not the
attester's.

**Transaction shape.** The L2 is feeless and its senders hold no balance,
so the transaction is EIP-1559 (type `0x02`) with `maxFeePerGas = 0`,
`maxPriorityFeePerGas = 0`, `value = 0`, an empty access list, and an
explicit gas limit (8,000,000): a transaction carrying any non-zero fee is
accepted by the pool and never built into a block, and `eth_estimateGas`
is one more call that can refuse. The chain id comes from `eth_chainId`,
the nonce from `eth_getTransactionCount(attester, "pending")`, the
signature is the attester key's recoverable secp256k1 ECDSA over
`keccak256(0x02 ‖ rlp(unsigned fields))` with `y_parity` the signature's
recovery bit, and the raw transaction is sent with `eth_sendRawTransaction`,
followed by `eth_getTransactionReceipt` polling. A revert surfaces as the
`IEnclaveRegistry` error name: from the `data` of a JSON-RPC error when the
pool rejects the transaction, or from an `eth_call` replay of the mined
transaction at its block when the receipt says `status 0x0`.

`cli attester register`, `reattest`, `add-measurement` and `retire` build,
sign and send these transactions; `--dry-run` prints the calldata and the
unsigned fields without sending. `register` and the two re-attestation
verbs run the same verification as `attester sign` before they submit —
chain to AMD's roots, report signature, identity binding, debug and
migration off, the CRL when passed — and `register` additionally requires
the registration to certify the identity request's key, measurement and
`rm_digest` and to be signed by the key that sends. What the CLI does not
check locally is the contract's: attester membership, the measurement
allow-list, the TCB floor, chip revocation and the provider policy.

The file-based flow of Stage 5 (`tee.deployment_registration_file`) is
unchanged: it is the enclave-side copy of the same registration bytes,
what the enclave discloses in every `SyncCommitment`. The "attester
membership" open point above is answered by the contract: `register`
requires an active attester, and a consumer that needs membership asks
`isActive` / `isActiveFor`.
