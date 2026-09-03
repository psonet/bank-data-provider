# Review of the TEE stack — PRs #75 to #104

- **Date**: 2026-09-03
- **Scope**: the thirty stacked pull requests on `feat/add-fingerprinting` (PR #74), RFC-0008 through RFC-0016, top branch `docs/rfc-0016-trust-conditions` (PR #104).
- **Method**: one reviewer per RFC group read the group's full diff against the RFC it implements and the project rules (`ai-rules/principles/*`, `.ai-project/*`), by reading only (no builds); every finding cites code at the group's range head or the working tree at the top of the stack, and says whether a later stage fixed it. The lead re-read the code behind every BLOCKER and several MAJORs; the outcome is recorded under "Lead verification".
- **Severity**: BLOCKER (fix before merge: security or correctness with real impact) · MAJOR (should fix before merge) · MINOR (fix soon) · NIT (style, naming, docs).

## Summary

| Group | PRs | BLOCKER | MAJOR | MINOR | NIT | Verdict |
|---|---|---|---|---|---|---|
| RFC-0008 Attestation plane | #75–#79 | 0 | 3 | 7 | 5 | Libraries sound; CLI exit status and two fail-open defaults |
| RFC-0009 Stable identity | #80–#82 | 1 | 4 | 7 | 3 | Crypto sound; DoS in evidence decoder, boot-order and sealing-policy gaps |
| RFC-0010 SRS and envelope | #83–#84 | 0 | 2 | 9 | 5 | Sound; production policy does not pin the SRS by default |
| RFC-0011 Stem tree | #85–#86 | 1 | 2 | 5 | 3 | **Absence proofs are forgeable** |
| RFC-0012 Continuity | #87–#90 | 0 | 2 | 9 | 3 | CAS correct; lease never renewed, heartbeat over-quarantines |
| RFC-0013 Hardware/verifier | #91–#94 | 0 | 4 | 6 | 4 | KDS chain never verified in the prover |
| RFC-0014 Erasure/rotation | #95–#97 | 0 | 4 | 8 | 3 | Crypto sound; retirement not one-way, leftover records wedge scans |
| RFC-0015 Batch seal | #98–#100 | 0 | 3 | 6 | 3 | Payload sound; handle does not authenticate `worldwide_day`, seal keyed per ctx not per epoch |
| RFC-0016 Trust conditions | #101–#104 | 1 | 5 | 7 | 2 | **Release fragment can self-authorize its signer** |
| **Total** | 30 PRs | **3** | **29** | **64** | **31** | |

A second, independent review of the same stack was cross-checked; its confirmed additions (including that **no PR in the chain has ever run CI**, because `pr.yml` triggers only on PRs into `main`) are in the last section, with revised totals.

### The three blockers

1. **RFC-0011 — absence proofs are forgeable.** `verify_key` walks `proof.internals` as the prover supplies them and only checks each parent opens to the next commitment. A leaf's extension commitment `E = Commit([1, stem, scalar(C_v), 0, …])` can be appended as one more "internal" node; it opens to zero at every index ≥ 3, so `Terminal::Empty` verifies for a key that is present. RFC-0011 stage 2 (omission detection through `ADDED` absence proofs) rests on exactly this. Fix by domain-separating extension commitments (add a nothing-up-my-sleeve point, or open slot 0 of every chain node and require ≠ 1) and add structurally forged-proof tests.
2. **RFC-0016 — a release fragment can name its own release signer.** `merge_all` unions `release_signers` across all documents, including the fragments the rule exists to distrust. A substituted `attestation-registry-<v>.json` that lists an attacker key and is signed by it passes. The signer set must come only from the verifier's own policy documents (separate trusted policy from fragments in the API and the CLI).
3. **RFC-0009 — evidence decoder pre-allocates from wire-controlled counts.** `Vec::with_capacity(n)` with `n` a `u32` off the wire for `cert_chain` and `peer_measurements`, inside the rustls verifier callback, pre-handshake, on the key-distribution port. `n = 0xFFFF_FFFF` aborts the process. Cap by remaining bytes (the later `upstream_pins` field is already capped).

### Cross-cutting themes

- **Fail-open verifier defaults.** `AttestationPolicy::production` with an empty measurement set skips the measurement rule (0008); `SourcePolicy::production` accepts any non-dev SRS (0010) and any pinned upstream when the provider has no accepted-pin list (0016); the validator returns `Ok(Absent)` for an `ADDED` change with no absence proof and only the CLI under `--require-production` rejects it (0011); `local_attestation_keys` is enforced only by the CLI (0016); the CLI's exit status ignores signature failures (0008). Each is a place where a library consumer that follows the docs gets less than the docs promise.
- **Trust roots taken from untrusted input.** `merge` unions attesters, SRS digests, pins, local keys and signers from every `--registry` file with equal authority (0013, 0016); the peer path degrades to genesis when peers are unreachable (0009); `unseal` derives under the flags the blob claims (0009).
- **Prover-side checks that the RFC promises but the code omits.** The KDS-fetched chain is never verified to AMD's roots before boot (0013); the SNP manifest is stamped with the local profile's `sealing_key_is_zero` (0008); the TCB floors the peer policy promises are empty (0009); RA-TLS peers never check revocation (0016).
- **Operational robustness.** No renewal of the sync lease across pages (0012); ten failed heartbeats quarantine the fleet during a store outage (0012); re-wrap sweeps race across instances and rarely mark clean (0014); leftover records under a retired epoch wedge every full scan including the janitor (0014); un-retiring an epoch is accepted (0014); the eraser loads whole namespaces per delete (0014).
- **Startup validation (AR-2) gaps.** `kds` config, `sync_lease_secs = 0`, `heartbeat_secs = 0`, `store_envelope.epoch = 0`, `retention` zeros, committee group keys, `peer_measurements` length, `jurisdiction` format are all accepted at boot and fail later.
- **Persistent formats without version tags (AR-5).** `SyncHead`, `Beat`, `EpochLedgerState`; RA-TLS `EVIDENCE_VERSION` unchanged while the body grew.
- **Secret hygiene.** Seeds written world-readable by `attester keygen` and `release keygen`; no zeroization of sealing key, attester seed, enclave seed copies, JOIN buffers.
- **Duplicated code across the four binaries.** Attester-seed loading, `RetentionConfig`, `pin_upstream`, CA-file reading (twice per binary); three hand-written manifest encoders (prover, RA-TLS evidence, validator).
- **Docs that describe the intent rather than the code.** Sealing plan §2/§5/§6/§7 still describe the ephemeral submission key; "verifiers require absence proofs"; "peers check TCB floors"; "attesters and pins still merge from unsigned files" documented as a feature.

### Lead verification

- RFC-0011 BLOCKER — **confirmed** by reading `crates/bdp-sync-commitment-verkle/src/tree.rs` `verify_key` (working tree lines 614–690): chain nodes are not checked to be internal nodes; `E` opens to zero at indices ≥ 3.
- RFC-0016 BLOCKER — **confirmed**: `merge_all` (`crates/bdp-sync-validator/src/registry.rs`) collects `release_signer_keys()` from every input document before applying the signer rule.
- RFC-0009 BLOCKER — **confirmed**: `crates/bdp-ra-tls/src/evidence.rs:110` and `:135` pre-allocate from the wire count; only `:146` (`upstream_pins`) is capped.
- RFC-0009 MAJOR "unseal trusts the blob's flags" — **confirmed**: `crates/bdp-sync-prover-snp/src/seal.rs` `unseal` reads `flags` from the blob and derives under them.
- RFC-0008 MAJOR "CLI exit status fail-open" — **confirmed at the top of the stack**: per-change failures only change the icon, `Commitment sig: FAILED` does not set the failure flag, and the verification block is `if let Some(pk) = enclave_public_key { … }` with no `else`.
- RFC-0008 MAJOR "SNP manifest stamped `sealing_key_is_zero = true`" — **confirmed still open**: only `bdp-sync-prover-local` overwrites the field from the key; the SNP profile never touches it.
- RFC-0015 BLOCKER "certified total covers only the last page" — **downgraded to MINOR**. The fingerprinter wraps the commitment stage, which since the RFC-0010 three-pass fix returns no changes on `HasMore` and every change of the sync on `Finished`; the prover's `signed_changes` at `Finished` therefore covers the whole sync. It is an implicit dependency on the commitment stage's buffering, worth a comment and a two-page test, not a bug today.

---

## RFC-0008 — PRs #75–#79

**Scope reviewed:** 10 commits, 61 files, +8,665 / −1,236 — `bdp-sync-prover`, `bdp-sync-prover-local`, new `bdp-sync-prover-snp`, `bdp-sync-validator`, protos + `bdp-grpc` mapping, `cli`, four provider binaries, RFC/ops docs.

**Overall:** Every stage the RFC describes is implemented: shared `TeeConfig` with zero-key refusal, one IDENTITY report per boot with `SHA-512(DST‖0x01‖pk‖rm_digest)`, session-bound SYNC_CHANGE/SYNC_COMMITMENT signatures, canonical versioned manifest with a source policy, a real SEV-SNP chain verifier (tested against a genuine Milan report), attester registration. Byte contracts are pinned on both sides with cross-crate tests and the "no derivable value travels twice" rule is applied consistently. The weak spot is the CLI reference consumer, whose exit status does not reflect signature failures, and two fail-open defaults.

### Findings

- **[MAJOR] CLI exit status is fail-open on signature failures and on a missing enclave key** — `cli/src/main.rs:1901-2024` (working tree) (PR #76, #79)
  Per-change signature failures only flip a ✗ icon, a failed `verify_commitment_signature` only prints `FAILED`, and the whole verification block is `if let Some(pk) = enclave_public_key { … }` with no `else`, so a stream with no `enclave_public_key`, or forged change/commitment signatures, exits 0 even under `--require-production`. `docs/tee-operations.md` promises "exit code 1 on any rejection". Fix: set the failure flag on any signature failure and when `--require-production` sees no commitment or enclave key. Status: open (lead-verified).

- **[MAJOR] `--require-production` with no accepted measurement accepts any SNP measurement** — `crates/bdp-sync-validator/src/policy.rs` (`accepted_measurements.is_empty()` short-circuit) (PR #78)
  `AttestationPolicy::production(vec![], floor)` skips the measurement rule and prints "verified ✓" for any code in any SNP guest; §4.3's "measurement in policy" is silently dropped. Fix: `production()` refuses (or `evaluate` fails) on an empty set; the CLI requires at least one measurement under `--require-production`. Status: partially addressed — RFC-0013's registry feeds measurements, but `production()` itself still accepts an empty set.

- **[MAJOR] SNP deployments get `sealing_key_is_zero = true` in the manifest and fail the production source policy** — `implementations/bdp-*/src/bin/*-server.rs` (manifest literal), `crates/bdp-sync-prover-snp/src/lib.rs` (never sets the field), `crates/bdp-sync-prover-local/src/lib.rs:291` (only the local profile overwrites it) (PR #78)
  Binaries set `sealing_key_is_zero: config.tee.sealing_key_is_zero()`, which is `true` for the shipped default key that every `default.conf` says the SNP profile ignores. A doc-following SNP deployment is rejected with `ZeroSealingKey`. Fix: stamp `false` in `SnpEnclave::with_signing_key`, or reject `sealing_key`/`allow_insecure_sealing_key` when `platform = snp`. Status: open (lead-verified).

- **[MINOR] Registration signatures use non-strict `verify`; enclave signatures use `verify_strict`** — `crates/bdp-sync-validator/src/registration.rs:183`, `crates/bdp-sync-prover/src/registration.rs:226` vs `signature.rs:185` (PR #79). Use `verify_strict` in both. Status: open.

- **[MINOR] Dead module `bdp_sync_prover::verification`** — `crates/bdp-sync-prover/src/verification.rs`, `lib.rs` exports (PR #76). `EnclaveVerifier`, `EnclaveVerifierRegistry`, `EnclaveVerificationPolicy`, `AcceptedMeasurement` have no users; the RFC says verification lives in `bdp-sync-validator`. Delete or move. Status: open.

- **[MINOR] `attester keygen` writes the seed with default permissions** — `cli/src/main.rs` (`std::fs::write`) (PR #79). Use `OpenOptions` with `mode(0o600)` and `create_new`. Status: open.

- **[MINOR] Local profile bypasses the policy engine** — `cli/src/main.rs` local branch (PR #78). The CLI hand-checks `accepted_measurements.contains(...)` instead of `policy.evaluate(...)`; `--tcb-floor` is ignored for Local and `PolicyFlags::LOCAL_DEVELOPMENT` is never evaluated; the RFC's "`--policy` file" does not exist. Build `ReportFacts` from the local summary and call `evaluate`; update the RFC. Status: open.

- **[MINOR] SNP verifier does not cross-check VCEK extensions or certificate validity** — `crates/bdp-sync-validator/src/snp.rs` `verify_snp_report` (PR #78). No comparison of the VCEK's hwID/TCB extensions with `report.chip_id`/`reported_tcb`, no `not_before/not_after`. Belt-and-braces per AMD's guidance. Status: partially addressed — RFC-0016 adds chip-id revocation, not the extension cross-check.

- **[MINOR] `RegistrationPayload::from_bytes` pre-allocates from an untrusted count** — `crates/bdp-sync-prover/src/registration.rs:165-171` (PR #79). Cap `n` or push without pre-allocation. Status: open.

- **[MINOR] gRPC domain→proto mapping for the new fields has no tests** — `crates/bdp-grpc/src/transaction_service.rs` (PR #77, #79). `cert_chain`, `runtime_manifest`, `deployment_registration` are mapped by hand with zero tests; a field mix-up breaks every verifier while library tests stay green. Add a round-trip test. Status: open.

- **[NIT] `verify_registration` re-checks facts the caller just injected** — `crates/bdp-sync-validator/src/registration.rs:186-194`; `EnclaveKeyMismatch`/`ManifestMismatch` are unreachable in the wire path. Drop the parameters or the fields. Status: open.
- **[NIT] RFC text drift** — `docs/rfc/0008-tee-attestation-plane.md`: `LocalEnclave::new(key, rm_digest)` vs the manifest being passed; `tee.deployment_registration` vs `deployment_registration_file`. Status: open.
- **[NIT] REQ-DS1 contradicts the RFC** — `.ai-project/determinism-serialization.md:20` says wall-clock time is never in a signing payload; SYNC_COMMITMENT signs `sync_timestamp`. Carve out the exception. Status: open.
- **[NIT] Redundant trait surface** — `enclave_type()` duplicates `identity_report().enclave_type`; `sign_tagged` is test-only. Status: open.
- **[NIT] No zeroization of secret material** — `SealingKey: Copy`, `AttesterKey::seed`. Status: open.

Nothing found in: protobuf evolution (removals reserved, additions appended), domain separation and canonical encodings, secrets in logs, startup fail-fast.

### Test coverage notes
- Well covered: byte layouts pinned on both sides with cross-crate equality tests; change-signature session binding; every commitment field tampered individually; `TeeConfig` zero-key handling and redaction; `LocalEnclave` binding; SNP verifier against a generated PKI and a genuine Milan report with distinct errors; registration sign/verify/rotation; `SnpEnclave` boot mapping.
- Missing: `bdp-grpc` mapping tests; any CLI verification-flow test; `cert_chain_from_table`/`normalise_der`; a test pinning `SourcePolicy::production()` URLs to the binaries' constants; `AttestationPolicy::production` with an empty set; the SNP `sealing_key_is_zero` path; `RegistrationVerificationError::InvalidAttesterKey`.

### Conformance to the RFC
- Stages 1, 2, 3 and 5 meet their milestones. Stage 4 meets the library milestone; the Local profile does not run through the policy engine in the CLI, the empty measurement set is accepted, the SNP manifest is mis-stamped. Wire-compatibility section implemented as written. Drift: `new(key, rm_digest)` wording, config key name, the surviving `verification.rs` module contrary to "validator remains the single verifier library", and `platform = snp` + `deployment_registration_file` failing boot with a bare `EnclaveKeyMismatch`.

---

## RFC-0009 — PRs #80–#82

**Scope reviewed:** 7 commits, 44 files, +3,988 / −291 — new crate `bdp-ra-tls`, `bdp-sync-prover-snp/{seal,cluster}.rs`, manifest schema 2, proto field 9, `cli tee measure`, ops docs.

**Overall:** The three stages are implemented as described and the cryptographic core is sound: the sealing construction, the RA-TLS binding (`0x14`, raw SPKI → SHA-256, rm_digest), mutual client-cert auth and the transplant test check out. The problems are at the edges: an unauthenticated peer can abort the serving process through the evidence decoder, the peer path degrades to genesis and overwrites the cache on a transient outage, the sealed cache trusts flags from the blob, and admission is bound to image and config only, not to the operator.

### Findings

- **[BLOCKER] Evidence decoder pre-allocates from attacker-controlled counts** — `crates/bdp-ra-tls/src/evidence.rs:110, 135` (working tree) (PR #81)
  `Vec::with_capacity(n)` with `n` read straight off the wire (u32) for `cert_chain` and `peer_measurements`, inside the rustls verifier callback, pre-handshake, on the key-distribution port and on any joiner connecting to a hostile member. `n = 0xFFFF_FFFF` aborts the process. Drop the pre-allocation or cap by remaining bytes. Status: partially addressed — only the later `upstream_pins` field is capped (`:146`, `.min(64)`). Lead-verified.

- **[MAJOR] Unreachable peers silently become a genesis and overwrite the cache** — `crates/bdp-sync-prover-snp/src/cluster.rs:117-149` (PR #82)
  Every `fetch_seed` failure is `warn!`ed and boot falls through to `SigningKey::generate`, then seals the new seed. A transient outage during a restart forks the deployment identity permanently; the next boot restores the fork and never asks peers again. One attempt per peer, no retry (AR-4). Fail fast when `peers` is non-empty and none answers (or retry with backoff and require an explicit `allow_genesis`); never seal a genesis seed when peers were configured. Status: open.

- **[MAJOR] `unseal` trusts the flags byte from the blob** — `crates/bdp-sync-prover-snp/src/seal.rs` `unseal` (PR #80)
  Configured `SealFlags` are used only when sealing; `unseal` derives under whatever the blob claims. Whoever can write the cache file and derive the policy-only key can forge a `flags = 0x00` blob a `seal_with_measurement = true` guest accepts, starting it on an attacker-known `enclave_sk`. Reject blobs whose flags differ from the configured ones. Status: open (lead-verified).

- **[MAJOR] Policy-only sealing is not bound to the operator's guest at all** — `crates/bdp-sync-prover-snp/src/seal.rs:110-123`, RFC "Sealed identity cache" (PR #80)
  With `GuestFieldSelect = {guest_policy}` only, `SNP_GET_DERIVED_KEY` yields the same key for every SNP guest on that chip with the same policy byte; the AAD is public. A co-resident CVM handed the blob decrypts `enclave_sk`. Mix in `FAMILY_ID`/`IMAGE_ID` from the operator-signed ID block (the `sev` crate exposes them). Status: open.

- **[MAJOR] Admission is by measurement + manifest only; nothing ties a joiner to the operator** — `crates/bdp-sync-prover-snp/src/cluster.rs:176-195`, `crates/bdp-ra-tls/src/verify.rs` (PR #82)
  The manifest holds no secret. Anyone who launches the approved image with the same config on any SNP host and reaches `peer_listen_address` obtains `enclave_sk`. Enforce `ID_KEY_DIGEST`/`AUTHOR_KEY_DIGEST` in `AttestationPolicy`, or a provisioned join secret; at minimum record the residual in the RFC. Status: open.

- **[MINOR] Peer policy applies no TCB floors, contradicting the RFC and ops doc** — `cluster.rs` (`AttestationPolicy::production(allowed, Default::default())`) (PR #82). Add a `tcb_floor` config or drop the claim. Status: open.
- **[MINOR] Key-distribution listener has no per-connection timeout or concurrency bound** — `crates/bdp-ra-tls/src/join.rs` `run`/`serve_one` (PR #82). Unbounded tasks, `read_exact` forever, full chain verification for unauthenticated clients, busy-loop on `accept` errors. Add timeout, semaphore, sleep on error. Status: open.
- **[MINOR] `peer_measurements` not validated to 48 bytes at startup** — `crates/bdp-sync-prover-snp/src/lib.rs:182-195` (PR #82). Status: open.
- **[MINOR] Enforced and disclosed allow-lists are two copies kept equal by convention** — `cluster.rs:184` vs each binary's `manifest.peer_measurements`. Derive `allowed` from the manifest. Status: open.
- **[MINOR] Seed copies are never zeroized** — `cluster.rs`, `lib.rs` (`SnpEnclave::seed()`), `join.rs` response buffer. Wrap in `Zeroizing`. Status: open.
- **[MINOR] Duplicate boot path and stale docs** — `SnpEnclave::boot` has no production caller after `boot_cluster`; module docs and `with_signing_key` comment describe the old path. Status: open.
- **[MINOR] Three hand-written encoders of the runtime manifest** — `evidence.rs`, `verify.rs`, plus prover and validator canonical forms; every new field touches four places (later stages did). Carry `canonical_bytes()` as the evidence payload. Status: open.
- **[NIT] Import-keeping dead statement** — `verify.rs` (`let _ = Encode::to_der(&cert.tbs_certificate)`). Status: open.
- **[NIT] Wasted second hardware report** — TLS identity issued whenever clustered, even on a warm-cache pure joiner. Issue lazily. Status: open.
- **[NIT] Hand-rolled hex decoder; `cli tee measure` fixes `GuestFeatures::default()`** — use `hex::decode`; add `--guest-features`. Status: open.

### Test coverage notes
- Solid: seal round-trip/tamper/other-chip/other-binary/AAD; evidence round-trip with rejections; Local and SNP loopback handshakes; evidence-transplant binding; cluster join / unlisted joiner / other-manifest joiner / cache-wins.
- Missing: malformed evidence with hostile counts; "peers configured, all down, no cache"; forged policy-only blob against a measurement-sealing guest; registration verification after cache restore; bad JOIN request; 48-byte validation; TCB floors in the peer policy; joiner-refuses-member for SNP.

### Conformance to the RFC
- Stage 1 matches the formula and boot order; "different measurement flag falls back" holds only via AEAD failure. Stage 2 matches OID, tag, binding, verifier order, mutual auth; TCB floors not applied. Stage 3 matches JOIN exchange and boot order; configured-but-failing peers falling to genesis is unspecified by the RFC; the operator-unbound admission residual is not named.

---

## RFC-0010 — PRs #83–#84

**Scope reviewed:** 3 commits, 60 files — pinned-source SRS loading and `srs_digest` in manifest schema 3 with validator/CLI proof verification (#83), three-pass batch proving (#83 fix-up), the XChaCha20-Poly1305 consent-store envelope with enclave-derived KEK (#84).

**Overall:** Solid and matching the RFC's format and derivation text byte for byte; the envelope is cryptographically sound (fresh DEK and 24-byte random nonces per write, AAD binds namespace/key/purpose/version, fail-closed decode, redacted Debug). The SRS side is correct as far as it goes; the three-pass fix is what makes verification meaningful. The gaps are policy and config validation.

### Findings

- **[MAJOR] `SourcePolicy::production()` accepts a self-generated SRS** — `crates/bdp-sync-validator/src/manifest.rs` (`forbid_dev_srs` only rejects the known dev digest; `accepted_srs_digests` empty by default) (PR #83)
  A prover that generates its own SRS with a trapdoor it knows passes the production policy and its forged proofs verify. The CLI is safe only because it also fails when `disclosed != loaded` under `--require-production`; library/FFI consumers are not. Pin the ceremony digest in `production()` or make the accepted set mandatory. Status: partially addressed — the registry fills `accepted_srs_digests`; the bare `production()` default is open.

- **[MAJOR] `srs { source, sha256 }` without `format` silently runs the dev SRS** — `crates/bdp-sync-commitment-verkle/src/srs_source.rs:44-45,165-168` (PR #83)
  `SrsFormat` defaults to `EmbeddedDev` and `load_srs` returns the dev SRS before looking at `source`/`sha256`. Error when `format == EmbeddedDev` and `source` or `sha256` is set (AR-2). Status: open.

- **[MINOR] `bdp-srs-bin` Lagrange half never checked against the monomial half; `is_consistent` checks only τ¹** — `kzg.rs:330-335`, `srs_source.rs:124`. Re-derive and compare, or drop the format (nothing produces it). Status: open.
- **[MINOR] Whole sync buffered in memory; client receives nothing until the last page** — `crates/bdp-sync-commitment/src/commitment.rs` `pending`. Necessary for the two-root contract; document the memory profile. Status: open (design trade-off).
- **[MINOR] SRS fetch has no timeout or retry, accepts `http://`** — `srs_source.rs:141-153`. Status: open.
- **[MINOR] SRS `source` URL logged and embedded in errors verbatim** — pre-signed S3 URLs carry credentials (DH-2/DH-6). Log scheme+host+path; redact in `Debug`. Status: open.
- **[MINOR] All-zero sealing key makes the envelope decorative and nothing says so** — `bdp-sync-prover-local/src/lib.rs`, mock log line. Extend the zero-key warning and §6.2; consider refusing envelope + zero key outside mock. Status: open.
- **[MINOR] Migration depends on incidental rewrites** — Status: fixed later in RFC-0014's `rewrap_all` (seals plaintext records).
- **[MINOR] `list_all` fails the whole listing on one undecryptable record** — `envelope.rs` (working tree `:594-611`). One tampered row is a namespace-wide outage. Status: open (see also RFC-0014).
- **[MINOR] RA-TLS evidence extended without bumping `EVIDENCE_VERSION`** — `crates/bdp-ra-tls/src/evidence.rs` (AR-5). Status: open.
- **[MINOR] Doc/code drift on `prev_proof` verification** — RFC and CLI text say `prev_proof` is verified against `prev_commitment_root` "where present"; the verifier checks it only for `ADDED`. Say so. Status: open.
- **[NIT] Weak negative test for a corrupted ceremony file** (`is_err() || !is_consistent()`). Split. Status: open.
- **[NIT] Fixture provenance not reproducible** — `data/ethereum_kzg_4096_head.json`: add the `jq` one-liner and the canonical digest. Status: open.
- **[NIT] CLI masks a malformed `srs_digest` as zeros** — `unwrap_or([0u8; 32])`. Report the length error. Status: open.
- **[NIT] `kek_id` is unauthenticated** — flipping it yields `WrongKek` instead of `Tampered`; diagnostics only. Status: open.
- **[NIT] Implicit ordering dependency on `install_srs_from_spec`** — `AlreadyInstalled`/`Inconsistent` untested. Status: open.

### Test coverage notes
- Good: envelope layout and every failure mode, KV contract suite through the envelope, ciphertext-only-at-rest, legacy read/reseal/refuse; ceremony head parse + pairing + round-trip; pin match/mismatch; validator proof cases; manifest schema 3; multi-page proving against both roots.
- Gaps: `install` error paths; `derive_key_from_seed` label separation and determinism; manifest `srs_digest == installed_srs_digest()` after startup; tampered `bdp-srs-bin`; the HTTP fetch path; CLI `srs_spec` validation; source-with-embedded-dev format.

### Conformance to the RFC
- Envelope, AAD, `kek_id`, KEK derivation, keyring semantics: exactly as specified in all four binaries. SRS loading, canonical bytes, manifest schema 3, process-wide install, CLI flags: conformant.
- Drift: RFC lists `s3://` as a source but only `file://`, bare paths and `http(s)://` are handled; "prev_proof where present" overstates the check; the "switch SRS unnoticed" goal is closed only when verifiers pin a digest.

---

## RFC-0011 — PRs #85–#86

**Scope reviewed:** `crates/bdp-sync-commitment-verkle/src/{tree.rs,lib.rs}` (stem tree, proofs, state v2 + v1 migration), `bdp-sync-commitment` (`SyncCommitment::get`, `prove_batch` guard), `bdp-sync-validator/src/proof.rs`, the CLI absence gate, RFC-0011/0003 and design updates. The verkle crate and `proof.rs` are byte-identical between the range head and the working tree.

**Overall:** The tree rewrite is clean and delivers the collision fix: push-down, `propagate_up` and the `Leaf`/`OtherStem`/`Empty` terminals are correct for honest provers; state v2 with the magic prefix is sound; migration works. However `verify_key` has a soundness hole: a prover can present a leaf's `E` (or `C_v`) as one more internal node and open one of its zero slots as an `Empty` terminal, forging an absence proof for almost any present key. The test suite exercises only honestly-produced proofs.

### Findings

- **[BLOCKER] Absence proofs are forgeable: a leaf's `E` (or `C_v`) verifies as an internal node** — `crates/bdp-sync-commitment-verkle/src/tree.rs:614-690` (working tree; `verify_key`) (PR #85)
  The verifier walks `proof.internals` as supplied and only checks `parent[key[i]] = scalar(next)`. For a key present in a leaf at depth `d`, append the honest `E` as `N_{d+1}`: `N_d[key[d]] = scalar(E)` is true, and `E`'s vector is `[1, stem_fe, scalar(C_v), 0, …]`, so `E[key[d+1]]` opens to `0` for `key[d+1] ≥ 3`; `Terminal::Empty` with `value = None` passes. For `key[d+1] == 2` continue into `C_v` and open an empty value slot. Presence cannot be forged the same way, so the hole is absence-only — exactly what stage 2 relies on for `ADDED` changes. Fix: (a) `E = Commit([1, stem_fe, scalar(C_v)]) + H` with `H` a nothing-up-my-sleeve G1 point, the verifier opening `E − H`; or (b) open slot 0 of every internal node on the path and require `≠ 1`. Add the forged-structure test. Status: open (lead-verified).

- **[MAJOR] Validator fails open on a missing `ADDED` absence proof; only the CLI under `--require-production` rejects** — `crates/bdp-sync-validator/src/proof.rs:164-166` (PR #86)
  `verify_change_proof` returns `Ok(PreviousProof::Absent)` when `prev_proof` is empty regardless of change type; no other consumer turns that into a failure. Return an error for `ADDED`, or gate on the disclosed protocol version; at minimum rename `Absent` to `NotProvided`. Status: open.

- **[MAJOR] No adversarial proof tests** — `tree.rs` tests, `proof.rs` tests (PR #85/#86)
  Every failing assertion is "correct proof, wrong claim". Nothing mutates a `Proof`: no appended/dropped internals, swapped `ext`/`values`, substituted `OtherStem` stem, re-tagged terminal, truncated/trailing bytes, `d > MAX_DEPTH`. One test pushing `E` onto `internals` would have caught the blocker. Status: open.

- **[MINOR] Depth bound off by one: 31 internal nodes accepted** — `tree.rs:208, 621`. Internals below the root number at most 30. Status: open.
- **[MINOR] `Proof::read` accepts trailing bytes** — non-canonical encodings; reject unread input. Status: open.
- **[MINOR] `from_state` (v2) trusts the blob structurally; the commitment-state namespace is not under the envelope** — `lib.rs:388-410`. Check path-prefix-of-stem, lengths, `live_count`, `ext == Commit([1, stem, scalar(C_v)])`. Status: open.
- **[MINOR] Legacy migration changes the root with only a `warn!`** — nothing on the wire or in metrics marks the break in root chaining; the migration test uses a hand-built v1 shape rather than a captured blob. Status: open.
- **[MINOR] Guard semantics changed untested: removed→modified key is now dropped** — `crates/bdp-sync-commitment/src/commitment.rs` (`get(...).is_none()`); RFC text and log message say "never held". Status: open.
- **[NIT] Stale KZG module docs describe the four-level tree** — `kzg.rs:143-144,158,938`. Status: open.
- **[NIT] Compatibility API surface dead outside tests/benches; `pub` fields let callers break invariants** — `tree.rs`. Trim or `pub(crate)`. Status: open.
- **[NIT] RFC figures drift** — "5 000 random keys" vs 2 000; proof size formula holds only for `Leaf`; `Some(0)` treated as absence undocumented. Status: open.

### Test coverage notes
- Covered: prefix-collision survival, multi-level push-down, all three absence terminals, membership/absence cross-rejections, removal → zero slot, 2 000 random keys, proof and state round trips, v1→v2 migration, initial-sync `ADDED` absence proof in the guard.
- Missing: any structurally forged proof; `Proof::read` error paths; garbage state deserialization; empty-tree `prove_key`; deepest tree (`internals.len() == 30`); removed→modified through the guard; multi-page `ADDED` absence against a non-empty previous root; `ADDED` whose `prev_proof` opens to a value being rejected.

### Conformance to the RFC
- Layout, `E`, `stem_fe`, push-down, wire format, state v2, migration, `get`, `prove` never failing, every `ADDED` carrying a `prev_proof`: as written.
- The implicit soundness claim does not hold (blocker). Stage 2's "verifiers require absence proofs" overstates the code; RFC-0003's updated row is the accurate description.

---

## RFC-0012 — PRs #87–#90

**Scope reviewed:** KV CAS (in-memory, PostgreSQL, envelope), `sync_heads` lease/sequence in the commitment stage, `SyncCommitment.sequence` on the wire and in the signature, instance heartbeat/quarantine, CLI `--after`, docs PR #90.

**Overall:** The CAS layer is correct on both backends (upsert / `UPDATE … WHERE version = $n` sound under READ COMMITTED, TTL rows consistently absent, idempotent tested migration). The lease/advance protocol has no TOCTOU. The weaknesses are operational: the lease is never renewed across pages, the heartbeat turns a store outage into a sticky fleet-wide quarantine the RFC never asked for, and quarantine is invisible to the health service.

### Findings

- **[MAJOR] Lease never renewed across pages — a sync longer than `sync_lease_secs` can be taken over and then fails after streaming everything** — `crates/bdp-sync-commitment/src/commitment.rs:486` (HasMore passes `head` through), `store/bdp-store/src/sync_head.rs:69` (`expires_at` set once) (PR #88)
  A multi-page initial sync that exceeds 120 s is eligible for takeover; with a competing client the original's `advance` conflicts and the delivered stream ends in `UNAVAILABLE`; a persistent competitor livelocks. `sync_state_store.store` also runs before `advance`, leaving an orphaned state. Add a `renew` on every `HasMore` page or document the sizing rule. Status: open.

- **[MAJOR] Ten failed heartbeat writes quarantine the instance permanently — a ~150 s store outage takes down every instance** — `store/bdp-store/src/heartbeat.rs:161-171` (PR #89)
  The RFC specifies quarantine on a CAS conflict; quarantining on `KvError` is a different decision and unnecessary (the next CAS either succeeds or conflicts). Sticky flag; fleet-wide on a managed-Postgres failover. Keep retrying on `Err` with backoff; never quarantine on unreachability. Status: open; `docs/tee-operations.md:880` documents the current behaviour.

- **[MINOR] Quarantine is not surfaced to the gRPC health service** — all four binaries use `HealthRegistry::with_provider_services()`; a quarantined instance reports SERVING. Status: open.
- **[MINOR] Rollback-with-record-retained is logged as a clone** — `heartbeat.rs:123-135`; branch on `cur.version < expected`. Status: open.
- **[MINOR] `instances` namespace grows one orphan record per boot, forever** — no TTL, no delete on shutdown. Status: open.
- **[MINOR] `TransactionGrpcApi::new` defaults to a never-set `Quarantine` — forgetting `.with_quarantine` is fail-open** — `crates/bdp-grpc/src/transaction_service.rs:86-94`. Make it a parameter. Status: open.
- **[MINOR] `SyncHead` and `Beat` are unversioned bincode** — AR-5 / REQ-S1. Status: open.
- **[MINOR] Version numbers restart at 1 after delete or TTL expiry — ABA hazard not in the trait contract** — `store/bdp-kv-store/src/lib.rs`. Document or keep a monotone counter. Status: open.
- **[MINOR] `sync_lease_secs = 0` and `heartbeat_secs = 0` accepted without comment** — AR-2; zero disables serialization. Status: open.
- **[MINOR] Breaking change to the signed payload and the C ABI not called out** — `identity.rs`, `signature.rs` (`bdp_verify_commitment_signature` gains `sequence`). Add a wire-compatibility note; consider an FFI version constant. Status: open.
- **[MINOR] Missing tests for the three new gRPC mappings and for a PostgreSQL race** — `crates/bdp-grpc/src/error.rs`, `store/bdp-kv-store-sql/tests`. Status: open.
- **[NIT] Dead code** — `SyncHead::is_leased_by_other`, `CasOutcome::stored`. Status: open.
- **[NIT] `unix_now()` duplicated; `beat` returns `RecordLost` when already quarantined.** Status: open.
- **[NIT] Doc/code drift** — RFC says `tee.sync_lease_secs` (it is `commitment.`); key written as `instance:<hex>` not `instances/<id>`; ops guide implies `--require-production` is needed for `--after` to gate; `retry_after_secs` is text, not `RetryInfo`. Status: open.

### Test coverage notes
- Good: contract tests on all three store paths; PG migration; concurrent-sync refusal, expired-lease takeover, release-on-failure, `StateRegressed`; heartbeat clone/lost/sticky.
- Gaps: two-writer race on PostgreSQL; `SyncHeadStoreKv` on PostgreSQL; multi-page lease across pages; `acquire` retry path; `Heartbeat::run` failure counter; rollback-to-older-version; gRPC status mapping; `parse_after`.

### Conformance to the RFC
- Stage 1 fully implemented (versions reset across delete is stronger in the RFC text). Stage 2 implemented with correct error mapping and wire; the "held for the duration of the sync" lease is a fixed window; `SyncHead.cursor`/`commitment_root` never read (a `warn!` on fork would help). Stage 3 implemented for clone and lost record; store-unreachable quarantine is an addition; in-flight streams complete after the flag flips (acceptable, worth a sentence).

---

## RFC-0013 — PRs #91–#94

**Scope reviewed:** `bdp-sync-prover-snp::kds` and `SnpConfig.kds` (#91), `bdp-sync-validator::registry` and CLI `--registry` (#92), `cli tee measure --json`, `scripts/measure-release.sh`, `deploy/snp/reference-guest.json`, the release `measurements` job (#93), docs (#94).

**Overall:** Cleanly scoped with sensible defaults. The main gap is that the RFC's central stage-1 claim — a wrong or hostile KDS answer is a startup failure — is not implemented: the prover never verifies the fetched chain to AMD's roots; only its length is checked. Stage 3's reference-profile pin is advisory and the workflow measures whatever `ovmf` apt ships, so published measurements drift silently. None of these were fixed later; RFC-0016 partially mitigates the registry-merge concern.

### Findings

- **[MAJOR] Fetched KDS chain is never verified before the enclave starts** — `crates/bdp-sync-prover-snp/src/kds.rs:307-326`, `lib.rs:340-356` (PR #91)
  `KdsReportSource::identity_report` returns the fetched chain; `abstract_report` checks only `cert_chain.len()`. No chain-to-ARK check exists in the prover outside `#[cfg(test)]`; the RFC and module doc promise one. A stale-TCB VCEK, a certificate for another chip or parsable garbage boots a prover every verifier then rejects — a runtime outage instead of a fail-fast boot error. Verify with `verify_snp_report(..., SnpRoots::amd())` and map failure to `SnpError::Kds`. Status: open.

- **[MAJOR] KDS client has no retry/backoff** — `kds.rs:223-262` (PR #91). AMD's KDS rate-limits (429/503); one attempt per URL turns a transient failure into a boot failure (AR-4). Status: open.

- **[MAJOR] Reference OVMF pin is advisory and the runner/package are floating** — `scripts/measure-release.sh:39-42`, `.github/workflows/release.yml` (`ubuntu-latest`, unpinned `apt-get install ovmf`), `deploy/snp/reference-guest.json` (PR #93)
  A SHA mismatch only warns; every Ubuntu `ovmf` update changes the published measurements without touching the profile. Pin the runner and package version; make the mismatch fatal. Status: open.

- **[MAJOR] Registry merge lets any fragment add trusted attesters and SRS digests** — `crates/bdp-sync-validator/src/registry.rs` `merge`, `cli/src/main.rs` `load_registries` (PR #92)
  Every file merges with equal authority; a tampered release fragment adding `attesters`/`srs_digests`/`measurements` yields a policy that accepts a rogue prover, and the CLI summary prints counts only. Status: partially addressed — RFC-0016 gates measurements and binaries on signatures; attesters and SRS digests still union from any file (see RFC-0016 findings).

- **[MINOR] `tee.snp.kds.base_url` accepts plain HTTP; no `https_only`** — DH-5. Status: open.
- **[MINOR] `KdsConfig` not validated at startup** — `timeout_secs = 0`, bad product, garbage URL detected only on the first table-less boot (AR-2). Status: open.
- **[MINOR] Published reference measurement covers firmware only; docs say firmware+kernel+initrd+cmdline** — `reference-guest.json` has `kernel/initrd/cmdline: null`. State the profile is firmware-only or ship a kernel. Status: open.
- **[MINOR] `measure-release.sh` swallows CLI diagnostics and hangs on an empty profile** — `2>/dev/null`; empty `fragments` makes `jq -s` read stdin. Status: open.
- **[MINOR] KDS test does not test what its name says** — `test_vcek_for_another_chip_fails_verification` flips a byte and passes on either outcome. Status: open.
- **[MINOR] Comment misstates why the fetch runs on a thread; a runtime worker is blocked during boot; a fresh client per GET.** Status: open.
- **[NIT] `IncompleteChain` message always reports "0 of 3".** Status: open.
- **[NIT] Hex normalisation inconsistent** — `trim_start_matches("0x")` strips repeats, misses `0X`; dedup not prefix-insensitive; `platform` not validated against length. Status: open.
- **[NIT] Doc/code drift** — "section 2.3" should be 2.4; asset named `attestation-registry-v1.4.0.json` in docs vs `-1.4.0.json` in the workflow; README checklist numbering (now 4, 6, 7, 5); literal `AMD\'s` in a Cargo comment; registry summary silent when only floors/SRS digests present. Status: open.
- **[NIT] Workflow hygiene** — actions tag-pinned not SHA-pinned; `rust-cache` with `save-if: false` never populated. Status: open.

### Test coverage notes
- Stage 1: URL construction, PEM splitting, product inference, short-circuit, error cases. Missing: timeout, HTTPS-only, 429/503, a genuinely different chip, and any test that the prover rejects a bad chain.
- Stage 2: good parse/validate/merge/derive coverage. Missing: CLI-level registry+flag combination; a second file cannot lower floors or flip `require_production`; `binaries` dedup; per-platform length.
- Stage 3: no round-trip of `cli tee measure --json` through `VerifierRegistry::from_json`; no shellcheck; no fixture check of the jq assembly.

### Conformance to the RFC
- Stage 1: config, URL scheme, product table, fetch: match; the "same verification as a provisioned chain" promise is not met. Stage 2: conforms (`binaries` missing from the RFC's schema example). Stage 3: structurally conforms; pin not enforced, asset name differs, docs overstate coverage.

---

## RFC-0014 — PRs #95–#97

**Scope reviewed:** epoch KEKs, `rewrap`/`rewrap_all`, `KvEpochLedger`, `EnvelopeRuntime::activate`, config, `KvConsentEraser`, the retention janitor, four-binary wiring, RFC/ops docs. Nothing in this range was modified by later stages.

**Overall:** The cryptography is sound: re-wrap only re-encrypts the DEK under a fresh nonce, payload bytes are carried verbatim, key material is redacted, and re-tagging a record's `kek_id` fails AEAD. The weak parts are operational: retirement is not one-way despite the ledger recording it, records left under a retired epoch poison every full scan of the consent namespace including the janitor, the re-wrap sweep will rarely be marked complete with several instances, and the eraser loads whole namespaces per deleted consent.

### Findings

- **[MAJOR] Un-retiring an epoch is silently accepted; the ledger's `retired_epochs` is recorded but never enforced** — `store/bdp-store/src/envelope.rs:892-897, 1020-1034` (PR #95)
  `reconcile` merges the config's retired list into the ledger, but `activate` builds `EpochKeys` from `plan.retired` only and the binaries derive keys for every non-retired epoch. Remove `1` from `retired_epochs` and the next boot derives KEK_1 again with no error. The RFC, ops guide and ledger doc all say retired keys are never derived. Refuse in `reconcile` when `open` contains an epoch in `before.retired_epochs`; build `EpochKeys.retired` from `after.retired_epochs`. Status: open.

- **[MAJOR] Records left under a retired epoch break every full scan of `consent_records`, including the janitor** — `envelope.rs:634-641`, `store/bdp-store/src/consent.rs:202-213`, `crates/bdp-core/src/consent.rs:296` (PR #95/#96)
  `EnvelopeKvStore::list_all` propagates `KeyRetired` with `?`; `sweep_retention` and `find_by` then fail forever; `rewrap_all` leaves such records and `clean` ignores them; the ops guide recommends retiring an unswept epoch as bulk erasure — the path that wedges the store. Have the sweep delete (or reads skip, with a counter) retired-epoch records. Status: open.

- **[MAJOR] Re-wrap sweep runs on every instance concurrently; any CAS conflict marks it "not clean"** — `envelope.rs:735-742, 1039-1074` (PR #95)
  Racing instances produce `Conflict`s that prevent `mark_rewrapped`, so `rewrapped_through` rarely advances and the sweep re-runs every boot. A conflict whose current value is already under the current epoch is success; count it. Optionally serialize behind a lease. Status: open.

- **[MAJOR] `KvConsentEraser` loads whole namespaces into memory per deleted consent; the janitor makes this routine** — `store/bdp-store/src/eraser.rs:30-39`, `crates/bdp-core/src/consent.rs:296-317` (PR #96)
  `erase_prefix` calls `list_all()` on `snapshots` and `sync_state` three times per consent. Add `list_keys`/`scan_prefix` to `KvStore`, or scan once per sweep. Status: open.

- **[MINOR] `store_kek_label(0)` aliases epoch 1; `epoch = 0` and `retired_epochs` not validated** — `envelope.rs:62-70`, `bdp-sync-prover-local/src/config.rs:189-197`. AR-2. Status: open.
- **[MINOR] Ledger `reconcile` CAS conflict aborts startup with no retry** — N instances booting together on a fresh store. Status: open.
- **[MINOR] `EpochLedgerState` is a persistent record with no version tag and no MAC** — REQ-S1; a store-writer can lower `current_epoch` (availability only). Status: open.
- **[MINOR] Janitor first sweep races the key install; every instance sweeps, so deletes collide** — spawned before `activate`; `ConsentNotFound` logged as failure. Status: open.
- **[MINOR] `terminal_days = 0` / `pending_hours = 0` delete on the first sweep; no validation** — and `RetentionConfig` is copy-pasted into four `config.rs` files. Status: open.
- **[MINOR] Teller `config.example.conf` omits the `consent.retention` block** — REQ-CFG2. Status: open.
- **[MINOR] Project rules not updated** — `.ai-project/idempotency-providers.md` namespace table lacks `store_meta`; REQ-RL2 still says consents have no TTL. Status: open.
- **[MINOR] Re-wrap does not protect against an old KEK plus an old backup; the RFC should say so** — the payload ciphertext and DEK are unchanged by re-wrap. Status: open.
- **[NIT] `kek_id` header not covered by the wrap AAD** — tampering can masquerade as retirement; note for `BDPENV2`. Status: open.
- **[NIT] `rewrap_all` reads every value twice.** Status: open.
- **[NIT] Eraser duplicates key-format knowledge** — `{consent}:` prefix hard-coded; no test against the real adapters. Status: open.

### Test coverage notes
- Present: seal/open/rewrap layout and tamper; rotation opens old records and sweeps plaintext ones; retired-epoch error; ledger rollback / retire-current / foreign-key refusal; runtime activation; eraser prefix precision and idempotency; janitor selection.
- Missing: the RFC milestone "a record updated during the sweep is left to its own write" (no `Conflict` test); resume after crash mid-sweep; two runtimes sweeping concurrently; un-retiring an epoch; `list_all`/`sweep_retention` with a retired-epoch record; `reconcile` CAS conflict; exact horizon boundaries and `Expired`/`Error` states; end-to-end `delete_consent` through real adapters; janitor `failed` and `ConsentNotFound` paths.

### Conformance to the RFC
- Labels, `kek_id`, keyring semantics, version-conditioned in-place re-wrap, plaintext sealing, rollback refusal, refusal to retire the current epoch: match. Drift: retired epochs are re-derivable; "left for its own write" untested; ledger completion unreliable with several instances; the sweep re-runs only while `rewrapped_through < epoch` (better than the text). Stage 2 ordering and janitor scope match. Docs consistent except the two rules-file statements and the Teller example.

---

## RFC-0015 — PRs #98–#100

**Scope reviewed:** 43 files — `BatchSeal` proto realignment, `SettlementPayload`/tag 0x12, prover `SealSource`, `seal.rs` (BLS handle verification, `CommitteeKeys::pin`, `CommitteeSealSource`, `NotServedYet`, stand-in), `ClaimedRecord`, committee/attester config and server wiring, validator `verify_settlement_signature` and registry `fs_group_keys`, CLI seal verification, RFC/plan/ops guide §9.

**Overall:** The cryptographic core is sound: `SettlementPayload` is unambiguous and byte-pinned in both crates; BLS verification uses arkworks compressed deserialization (on-curve and subgroup checks), rejects identity points, and the pairing orientation is correct for G1 signatures with G2 keys and the RFC 9380 SSWU map. Wire evolution is clean. The design conforms to the fixed trust model. Open issues: the handle format lets the enclave certify a `worldwide_day` nobody signed, and the seal is keyed per `ctx` although the committee pool is per `(ctx, fs_epoch)`.

### Findings

- **[MAJOR] The enclave certifies a `worldwide_day` that nobody signed and it did not echo-check** — `crates/bdp-sync-prover/src/seal.rs:89-101, 325-344` (PR #99)
  `handle_message` covers `attester ‖ ctx ‖ lp(seal_id)` only; `worldwide_day` (and `fs_epoch`) arrive outside the threshold signature. `seal_one` copies `handle.worldwide_day` into `SealInput` and the prover signs it as "the settlement day the enclave certified". `fs_epoch` is implicitly bound (wrong epoch → wrong key), `worldwide_day` is not. The sealing plan says `ProposeSeal'` carries it; `SealRequest` does not (drift). Include it in `handle_message`, or send it in `SealRequest` and echo-check. Status: open.

- **[MAJOR] One seal per `ctx` regardless of committee epoch** — `seal.rs:378-400` `tally_claimed` (PR #99)
  The FS pool is per `(ctx, fs_epoch)`; the proto comment on `SyncCommitment.seals` says seals are repeated because records may fall into more than one epoch. A sync straddling an epoch boundary proposes one count over two pools. Either the claim response returns the epoch per record and the tally key becomes `(ctx, epoch)`, or the RFC states a straddling batch is not sealed. Status: open.

- **[MAJOR] Unchecked u64 arithmetic in the certified total** — `seal.rs:395-397` (PR #99)
  `units + units + atto_sum / ATTO` with plain `+`; `Money` fields are `pub` and not re-validated. Use `checked_add`, refuse to seal on overflow, reject `atto >= 1e18` per record. Status: open.

- **[MINOR] Tally relies on the commitment stage's buffering** — `crates/bdp-sync-prover/src/prover.rs:227-231` (PR #98)
  The prover tallies `signed_changes` at `Finished`, which covers the whole sync only because the commitment stage (wrapped by the fingerprinter) emits nothing on `HasMore` and everything on `Finished`. Nothing in the prover states or tests the dependency. Add a comment and a two-page test asserting the tally. Status: open (reported as a blocker; lead-downgraded, see "Lead verification").

- **[MINOR] Committee failures are fail-closed but silent and unrecoverable** — `seal.rs:356-367`, `prover.rs:55-83`. Every `SealError` is a `warn!`; a handle failing verification after the FS marked the ctx `SEALED` leaves an unsettleable batch with no metric or wire signal; the RFC's "the commitment says so" for unsealed mixed-currency batches is not implemented. Status: open.
- **[MINOR] Attester seed handling in the four server binaries** — hex text and seed not zeroized; the loaded key is dropped after the address assertion so the "credential" is not held (`NotServedYet` keeps only the address, contrary to its doc); no permission check; 40 lines copy-pasted four times. Status: open.
- **[MINOR] Committee keys not validated at startup; deserialization tolerates trailing bytes** — `bdp-fingerprint/src/config.rs:163-176`, `seal.rs:136-139, 177-188`. Validate `len == 96` and G2 decoding in `CommitteeKeys::new`; `len == 48` for signatures. Status: open.
- **[MINOR] Sealing plan still describes the ephemeral submission key it says it removed** — `docs/blind-batch-sealing-plan.md:60, 276-286, 312, 380` (§2, §5, §6.3, §7). Status: open.
- **[MINOR] `AttesterKey` doc contradicts the trust model** — `crates/bdp-sync-prover/src/registration.rs:317-318` ("never in an enclave"). Status: open.
- **[NIT] Dead type to keep an import alive** — `seal.rs:489-491` (`type BaseField = Fq`). Status: open.
- **[NIT] Misplaced proto comment** — the "submitter carries `commitment_root` and `sequence`" paragraph sits above `fs_epoch`, belongs to `settle_sig`. Status: open.
- **[NIT] Odd wiring when no committee is configured** — a `CommitteeSealSource` over empty keys is still installed; CLI `unwrap_or([0u8; 32])` on malformed `context`/`fs_committee` hides the reason. Status: open.

### Test coverage notes
- Good: byte-exact layout tests in both crates plus cross-crate equality; validator tamper matrix over every payload field; `verify_handle` negatives (wrong key, tampered ctx, wrong DST, short key); seal-source tests; end-to-end round trip with the local enclave and stand-in committee; `pin()` sensitivity.
- Gaps: multi-page sync; tampered signature byte / off-curve / wrong-subgroup / identity signature; tampered `attester` or `seal_id` in the handle; overflow and `atto >= 1e18`; `ClaimedRecord for FingerprintedChange`; CLI seal path and `require_production && unverifiable`; zero-`fs_committee` rejection under the production policy.

### Conformance to the RFC
- Wire, `settle_sig` layout, verifier-supplied `fs_group_key`/`rm_digest`, trust model: conform.
- Deviations: `worldwide_day` not authenticated by the handle; one seal per ctx vs the epoch-bound certificate the wire promises; "the commitment says so" not implemented; "holds the attester credential" vs holding the address; sealing plan §2/§5/§6/§7 not revised.

---

## RFC-0016 — PRs #101–#104

**Scope reviewed:** 51 files, +2,669 / −116 — manifest schema 5 and upstream pinning (#101), devlab-signed release fragments (#102), CRL/chip/local-key revocation (#103), docs (#104), read against the RFC and the five stated conditions.

**Overall:** Stages 1 and 3 are largely sound: the canonical encoding is pinned and cross-checked, `tls_certs_only` really replaces the platform store on both reqwest backends with hostname verification untouched, and the CRL path fails closed on a forged list. Stage 2 has a trust-root flaw: `merge_all` takes the accepted signer set from every input document, so an attacker-controlled fragment authorizes itself, and unsigned fragments still merge trust-expanding lists. Condition 3 is therefore not met as implemented, and the "provider absent = any pin" default weakens condition 1. Several fail-open edges in revocation need closing.

### Findings

- **[BLOCKER] A fragment can name its own release signer and self-authorize** — `crates/bdp-sync-validator/src/registry.rs` `merge_all` (accepted signers unioned from all documents) (PR #102)
  A substituted `attestation-registry-<v>.json` adds `"release_signers": [{public_key: K_attacker}]`, is signed with K_attacker, and its measurements count; `merge()` then carries the key into the merged registry. The test covers only unsigned/foreign fragments that do not list a signer. Fix: the signer set must come only from the verifier's own policy documents — `merge_all(policy, fragments)` or a CLI distinction `--registry` (trusted) vs `--release-fragment` (must be signed); ignore `release_signers` in any document subject to the rule. Add the test. Status: open (lead-verified).

- **[MAJOR] Unsigned/foreign-signed fragments still merge trust-expanding fields** — `registry.rs` `merge_all`/`merge`, signature scope `release_signing_message` (PR #102)
  Only `measurements`/`binaries` are cleared from a rejected document; `attesters`, `srs_digests`, `upstream_pins`, `fs_group_keys`, `local_attestation_keys`, `release_signers` still union, and none are covered by the signature, so even a devlab-signed fragment can be edited in transit to add an attacker attester, CA pin or local key. Docs bless this. Either sign every field except labels, or drop everything but the monotone-tightening fields from an unaccepted document. Status: open.

- **[MAJOR] First matching CRL wins; a stale list shadows a fresh one** — `crates/bdp-sync-validator/src/crl.rs:116-156`; CLI orders registry CRLs before `--amd-crl` (PR #103)
  An old CRL kept in a policy file makes a newly revoked ASK pass `Checked`. Consult every issuer-matching CRL (revoked if any names the serial) or pick the greatest `thisUpdate`. Status: open.

- **[MAJOR] `accepted_upstream_pins` absent = any pinned set, so an operator's own CA satisfies condition 1** — `crates/bdp-sync-validator/src/manifest.rs`, `deploy/verifier/registry.example.json` (`"upstream_pins": {}`) (PR #101)
  A malicious operator pins to a MITM CA it controls and `--require-production` passes. Under `require_production`, a provider with no accepted-pin list should be a violation or a loud warning; ship the real provider CA digests. Status: open.

- **[MAJOR] RA-TLS peer admission never checks revocation; the enclave key is handed to a possibly revoked chain** — `crates/bdp-sync-prover-snp/src/cluster.rs`, `crates/bdp-ra-tls/src/verify.rs` (PR #103)
  Key distribution is the most consequential place to trust a chain. Add `tee.snp.amd_crl_file` feeding `PeerPolicy`, keep the exemption only when none is configured, record the gap in the RFC. Status: open.

- **[MAJOR] `local_attestation_keys` is enforced only by the CLI, not by the policy engine** — `policy.rs` `evaluate` never reads the field; `verify_local_attestation` takes no policy; RA-TLS Local branch never calls `accepts_local_key` (PR #103)
  Add `local_signing_key` to `ReportFacts` with a `LocalKeyNotTrusted` violation; apply in RA-TLS. Status: open.

- **[MINOR] CA bundle read twice; disclosed digests and client trust store not the same bytes by construction** — all three provider servers. Read once, pass into `run_server`. Status: open.
- **[MINOR] Jurisdiction not validated at startup (AR-2)** — Teller non-empty only; Yapily no `validate`. Status: open.
- **[MINOR] Release publishes unsigned with only a warning; verify step does not pin the expected key** — `.github/workflows/release.yml`. Fail tag builds without the secret; pass `--signer`. Status: open.
- **[MINOR] PSS parameters hard-coded (SHA-384, salt 48)** — `crl.rs`; parse `RSASSA-PSS-params`. Status: open.
- **[MINOR] Stale CRL reported, never enforced** — a CRL years past `nextUpdate` yields `Checked`. Add a policy knob. Status: open.
- **[MINOR] `release keygen` writes the seed world-readable** — same pattern as `attester keygen`. Status: open.
- **[MINOR] `crl_der` keeps only the first PEM block** — a multi-CRL file loses all but one. Status: open.
- **[NIT] PKCS#1 v1.5 acceptance rationale is wrong** — a mirror cannot re-sign with the ARK key; drop the branches or reword (also in the RFC). Status: open.
- **[NIT] `pin_upstream` duplicated three times; `local_attestation_keys` accepts P-256 lengths (33/65); README §7 accurate only once `upstream_pins` is populated.** Status: open.

### Test coverage notes
- Present: canonical layout pinned and cross-checked; every schema-5 field changes the digest; PEM parsing; Teller pinning integration test against a real rustls server; scheme↔jurisdiction and pin rules; release signature round-trip, label editability, tamper detection; `merge_all` order independence; CRL revoked / foreign / forged / absent / PEM-vs-DER; chip-id and `NoRevocationList` rules; registry parsing.
- Gaps: a fragment carrying its own `release_signers` (would fail today); an unsigned fragment adding attesters/pins/local keys; two CRLs from one ARK in either order; stale `nextUpdate`; Plaid and Yapily pinning; `local_attestation_keys` through a verification path; RA-TLS exemption asserted as intentional; `release_signing_message` layout pinned byte for byte; startup validation of `jurisdiction`.

### Conformance to the RFC and to the five conditions
1. Production config, pinned upstream — mechanism correct; weakened by the "absent = any pin" default.
2. Scheme matches jurisdiction — met for verifiers; no startup validation on the enclave side.
3. Signed by devlab — not met as implemented (trust root taken from the judged documents; uncovered fields merge).
4. Chip not revoked — partially met; multiple/stale CRLs and RA-TLS peers are fail-open edges.
5. Chain to vendor or trusted development root — SNP → AMD roots intact; the development-root half is data-only outside the CLI.

Docs PR #104 is accurate to the code as written, including where the code is wrong. Once the merge semantics change, ops guide §5.1/§10, the RFC stage 2 text and README §6–7 need the corresponding edit; the "mirror that re-signs" sentence should go regardless.

---

## Cross-check against the external review ("BDP Attestation Stack Review", 2026-09-03)

A second review of the same stack (design read plus per-stage code review) was received as an HTML report. It reaches the same overall picture and most of the same code findings. What follows is only what it adds, where it differs, and what the lead verified.

### Confirmed additions (not in the sections above)

- **[BLOCKER-level process] No CI has ever run on the stack** — `.github/workflows/pr.yml:5` (`branches: [main]`). None of #75–#104 targets `main`, so no PR in the chain has run in GitHub Actions; only local runs exist. Fix: add `"feat/**", "docs/**"` to the trigger, or rebase the chain onto one integration branch that targets `main`. Verified.
- **[MAJOR, design] The identity seed is also the store root key, and genesis is the fallback** — `crates/bdp-sync-prover-snp/src/lib.rs:590-592` (`derive_key` from `self.seed()`), `cluster.rs` genesis fall-through (our RFC-0009 MAJOR). Combined: an SNP restart with no reachable peer mints a new identity whose store KEK cannot open a single existing consent record, and writes new ones the other node cannot read. RFC-0010 accepts "users re-consent" for seed loss; RFC-0009 makes seed loss reachable from a transient outage. The fix for the fall-through (explicit gate when peers are configured) is the immediate mitigation; deriving the store KEK from a data secret sealed separately from the signing identity is the longer-term one. Verified.
- **[MAJOR, design] The attester key on the BDP host can sign registrations** — the loaded type is `AttesterKey`, whose `sign()` produces a `DeploymentRegistration`; a compromised BDP process (or anything that reads `fingerprint.attester_key_file`) can certify its own enclave key, which is the re-genesis-invisibility problem RFC-0008 stage 5 closes. The product owner chose this custody model deliberately (RFC-0015); the residual should be stated and mitigated: a per-deployment fingerprint-service credential registered under the attester, or a key type that cannot sign registrations. The design document still says the opposite at `docs/tee-state-integrity-design.md:245` ("off enclave, off hot path") and `:684` ("Offline attester key"). Verified.
- **[MAJOR, operational] Two defaults change behaviour for other services** — `tee.store_envelope.enabled` defaults to `true` (`crates/bdp-sync-prover-local/src/config.rs:181-182`) and `consent.retention.enabled` defaults to `true` (`implementations/*/src/config.rs`, `default_retention_enabled`). The external review states that `e2e-tests` reads `store_consent_records.value` directly from PostgreSQL and that `consent-service` keeps its own consent state and would see `NOT_FOUND` after the janitor deletes. The defaults are verified; the effect on the other repositories could not be checked from this one. Recommendation adopted as stated: retention default off until the lifecycle owner is settled; envelope on, with a decrypting reader for `e2e-tests` first.
- **[MINOR] `pending_index` is not erased on delete** — `store/bdp-store/src/consent.rs:195-200` deletes the record only; the `{installation_id}:{institution_id}` index entry is cleaned lazily on the next lookup (`:137-146`). With the janitor deleting pending consents hourly, orphaned index rows accumulate. Add the index delete to `delete`. Verified.
- **[MINOR] `acquire()` reports `SyncInProgress` after two CAS conflicts even when no lease is held** — `store/bdp-store/src/sync_head.rs:89-93`. Two concurrent non-lease writers (release/advance) can push a legitimate acquire into a spurious ABORTED with `retry_after 1`. Verified; low impact.
- **[MINOR] Release fragment hashes only `dist/nondev`; a missing `--dist` yields `binaries: []` silently** — `.github/workflows/release.yml` (`--dist dist/nondev`), `scripts/measure-release.sh:65-72`. Docs say "every release binary". Verified.
- **[MINOR] RFC-0015 claims the submitter "cannot reconstruct" `seal_id`** — `docs/rfc/0015-batch-seal.md:153-155`. `seal_id = SHA-256("bdp-seal-id-v1" ‖ ctx ‖ u64le(sequence))` and both inputs are known to the transaction processor. Derivability is harmless (the seal is bound by signatures, not by secrecy of the id) but the sentence is wrong. Verified.
- **[MINOR] Identity cache file written with the default umask** — `crates/bdp-sync-prover-snp/src/seal.rs:185` (`std::fs::write(&tmp, …)`). Same fix as the seed files: `mode(0o600)`. Verified.
- **[MINOR] The seen-sequence map grows one entry per (consent, account) for the life of the process** — `crates/bdp-sync-commitment/src/commitment.rs:144`. Bounded in practice; note it or evict. Verified.
- **[MINOR] The design document's epoch-retirement note** — retirement is configuration, not attestation; putting the highest retired epoch into the runtime manifest would make a downgrade a manifest change that breaks the registration. Reasonable follow-up to our RFC-0014 finding on un-retirement.
- **[NIT] `install_configured_registration(...).expect(...)` panics at boot** in all four binaries where the rest of the boot path prints and exits. Verified (the binaries also `expect` elsewhere, so this is a consistency point).
- **[NIT] #74 test `a_cursor_cannot_collide_with_an_initial_load` builds its cursor through `from_utf8_lossy`**, so the two inputs differ in length and the assertion passes for the wrong reason — `crates/bdp-sync-fingerprint/src/stage.rs:589-597`. Verified.
- **[NIT] #74 `docs/data-flow-and-classification.md` does not mention the fingerprint service** although raw bank identifier, exact amount and settlement date now leave the process to it by design. Verified (no occurrence of "fingerprint" in the document).
- **Naming**: the word "devlab" appears 49 times across 12 files added by RFC-0016 and nowhere on `main`. The external review suggests "release signing key" or "maintainer key" for a public repository. This is the product owner's vocabulary; recorded as a suggestion, not a defect.
- **Runtime registration for SNP still missing** (RFC-0008 follow-up): an SNP genesis key can only be certified after boot and there is no endpoint to install the registration, so an SNP deployment runs unregistered until the file is provisioned and the instance restarted. Known and documented; the external review is right that RFC-0009 reduces how often it happens rather than closing it.

### Agreement

Both reviews independently found: the hollow `AttestationPolicy::production()` with an empty measurement set (0008); the evidence decoder pre-allocation and the genesis fall-through (0009); the validator's `Ok(Absent)` for `ADDED` without proof and the depth bound off by one (0011); the lease never renewed and the heartbeat over-quarantine (0012); the KDS chain never verified in the boot path, the blocking thread in the async boot task, and the hex-string dedup (0013); retiring an unswept epoch on a warning (0014); the unchecked total arithmetic, the un-zeroized seed and the silent unsealed batches (0015); the stale CRL accepted, the P-256 lengths in `local_attestation_keys`, the CA file read twice, and the un-pinned release signing step (0016); the "production only under CLI flags" theme.

### Disagreement and omissions

- The external review does **not** report the forgeable absence proof (RFC-0011) or the release-fragment self-authorization (RFC-0016). Both are BLOCKERs here and were lead-verified; its RFC-0011 verdict "proofs bind the stem so absence is provable" is wrong as the code stands.
- It classes "attester key custody", "identity seed as data root key", "defaults on", "production enforced by the CLI" and "33 k lines in one day" as design-level blockers. The first four are recorded above as design/operational MAJORs with concrete mitigations; the fifth is a process recommendation (merge in RFC-sized groups behind CI, with #74 → RFC-0008 → RFC-0009 first) that this review endorses given the three code-level BLOCKERs found.
- Its RFC-0016 "info" that upstream CA pinning buys little (proves "talks to a Yapily", adds an outage mode on CA rotation) is a fair design question for the product owner; the mechanism is correct and this review keeps it, but notes the operational cost in the RFC would be honest.
- Its RFC-0009 warning that the TLS identity is "not fresh per handshake as the RFC frames it" over-reads `docs/rfc/0009-stable-enclave-identity.md:87` ("a fresh P-256 TLS key" per boot); one identity per process lifetime is what the RFC describes. Not adopted.
- Its RFC-0015 "blocking" on the attester key custody is recorded here as a design MAJOR, because the custody model was an explicit product decision; the code consequence (the same type can sign registrations, the design document contradicts the RFC) stands.

### Revised totals

Adding the confirmed external items: **3 code BLOCKERs + 1 process BLOCKER (no CI)**, **32 MAJOR** (29 + the two design MAJORs and the defaults MAJOR), **70 MINOR**, **34 NIT**.

---

## Resolution (2026-09-03)

Six fix PRs stacked on #104, one per theme; each names the findings it closes. Everything not listed stays open in the deferred list of the review or as a follow-up on its RFC.

| PR | Theme | Closes |
|---|---|---|
| #105 F1 | Crypto blockers | RFC-0011 BLOCKER (extension offset `H`, state v3, forged-proof tests, depth bound); RFC-0016 BLOCKER (`merge_all(policy, fragments)`, `--release-fragment`; unsigned fragments merge nothing but signed measurements and binaries); RFC-0009 BLOCKER (no pre-allocation from wire counts). |
| #106 F2 | Verifier fails closed | RFC-0008 MAJORs (empty production policy refuses; CLI exit code on any signature/proof/commitment failure; Local profile through `evaluate`); RFC-0010 MAJOR (`NoAcceptedSrs`); RFC-0011 MAJOR (`MissingPreviousProof` in the library); RFC-0016 MAJORs (`NoAcceptedUpstreamPins`, `local_attestation_keys` in `evaluate` and RA-TLS, every matching CRL consulted, `RevocationListStale`, multi-block PEM); registration `verify_strict`. |
| #107 F3 | Prover boot checks | RFC-0013 MAJORs (KDS chain verified to AMD roots before boot, retry/backoff, https-only, config validation); RFC-0009 MAJORs (genesis gate `allow_genesis`, `unseal` flag check, ID-block bound sealing, join listener bounds, 48-byte measurements, peer TCB floors and CRLs); RFC-0008 MAJOR (SNP manifest `sealing_key_is_zero = false`). The operator-unbound admission residual is recorded in RFC-0009. |
| #108 F4 | Continuity and rotation | RFC-0012 MAJORs (lease renewal, heartbeat retries instead of quarantining on errors, rollback vs clone, health service); RFC-0014 MAJORs (one-way retirement, retired leftovers skipped and deleted, cooperative sweeps, `list_keys_with_prefix`); `pending_index` erased on delete; retention off by default with validated horizons; `sync_lease_secs = 0` refused; project rules and namespace table. |
| #109 F5 | Seal | RFC-0015 MAJORs (handle covers `fs_epoch` and `worldwide_day`; exact-or-none totals; committee keys validated; seal outcomes metered); decision 3: registrations signed from a verified identity request (`tee.identity_request_file`, `cli attester sign --identity-request`, `--allow-local`); attester seed wiped; the sealing plan's stale ephemeral-key passages, the design document's key table and status row, the `AttesterKey` doc, the proto comment. |
| #110 F6 | Hygiene and docs | Seeds and the identity cache written `0600`; format tags on `SyncHead`, `Beat`, the epoch ledger; RA-TLS `EVIDENCE_VERSION` 2; dead `verification` module, `is_leased_by_other`, `CasOutcome::stored`, the `Encode` keep-alive removed; Teller and Yapily validate `jurisdiction` at startup; `pr.yml` runs for stacked branches; the release refuses to publish unsigned, pins the signer and the runner, hashes every binary, and the measurement script fails on OVMF drift or an empty profile; "devlab" → "release signing key"; RFC-0008/0010/0011/0012/0013 drift and REQ-DS1 corrected. |

Still open after the fix stack (by choice or scope): the VCEK extension cross-check (0008); the identity seed doubling as the store root key, beyond the genesis gate (0009/0010, design §5); the per-deployment fingerprint-service credential (0015); `SnpEnclave::boot` and the three manifest encoders (refactors); the memory profile of buffered syncs (0010); zeroization of the sealing key and enclave seed copies beyond what was done; the external repositories' readers of `consent_records` (0014, `e2e-tests`); SHA-pinning of GitHub actions.
