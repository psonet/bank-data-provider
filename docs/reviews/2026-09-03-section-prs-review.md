# Section PR review: #111–#118 (2026-09-03)

Second review of the TEE stack after consolidation into eight section PRs.
Each PR was read by one reviewer at its own range (`stack/N-1..stack/N`) and
re-checked against the top of the stack (`stack/8-review-fixes`), so "status at
top" already accounts for the F1–F6 fixes in #118. The lead verified every
MAJOR by reading the code; the notes are in "Lead verification" below.

Lenses requested: simplicity, testability, security, documentation gaps.
Tags are `[SEVERITY][LENS]`. Severities: BLOCKER (must not merge), MAJOR (fix
before the stack lands or record as an accepted residual), MINOR, NIT.

Companion to `2026-09-03-tee-stack-review.md` (the first review and its
resolution table). Findings that review already listed and that are still open
are repeated only as one-liners under "Previously reported, still open".

## Summary

No blocker. Twenty MAJOR findings across the eight PRs; none is a signature
or proof forgery, all are edges around the trust boundary, untested fixes, or
docs that still describe the pre-fix behaviour.

| PR | Section | MAJOR | MINOR | NIT | Headline |
|----|---------|------:|------:|----:|----------|
| #111 | tee: attestation plane, identity (RFC-0008/0009) | 0 | 6 | 2 | disclosed `peer_measurements` is not the enforced admission list |
| #112 | commitment: SRS, envelope, stem tree (RFC-0010/0011) | 1 (+1 downgraded) | 7 | 3 | ceremony SRS never runs prove/verify; SRS generators unchecked |
| #113 | store: continuity, leases, quarantine (RFC-0012) | 2 | 6 | 4 | `--after` fails open when the stream carries no commitment |
| #114 | tee: KDS fallback, registry, measurements (RFC-0013) | 2 | 7 | 3 | host-provisioned chain never verified at boot; VLEK/MASK_CHIP_ID hosts unsupported |
| #115 | store: rotation, erasure, retention (RFC-0014) | 4 | 6 | 1 | recovered consents swept; rolling-restart sweep race; ledger brick on never-open epoch |
| #116 | seal: batch seal, attester model (RFC-0015) | 2 | 6 | 2 | committee pin unverifiable by any verifier; proto still promises secret `seal_id` |
| #117 | tee: trust conditions (RFC-0016) | 2 | 7 | 2 | `MASK_CHIP_ID` bypasses `revoked_chip_ids`; release signing key custody |
| #118 | review fixes F1–F6 | 4 | 8 | 3 | unsigned fragments accepted under `require_production`; F4 shipped untested |

## Lead verification

Every MAJOR was checked against the working tree at `stack/8-review-fixes`.

- **#112 "same key on two pages" (reported MAJOR) → MINOR.** `diff_page` does emit `Added` twice for a key absent from the previous snapshot. But identical content on both pages yields the same `content_hash`, both `curr_proof`s open the same final value and both absence proofs hold, so an honest overlapping page verifies. The defect only bites when the record's content differs between pages (edited mid-sync). Still worth a dedupe (last write wins) plus a test.
- **#112 ceremony SRS never exercised: confirmed.** `KzgCurveConfig::srs()` is a process-global `OnceLock`; the only ceremony test checks `is_consistent` and a round trip.
- **#113 `--after` fail-open: confirmed.** The continuity check sits inside `if !commitment_root.is_empty()` in `cli/src/main.rs`; a clean stream end without a `SyncCommitment` exits 0.
- **#114 provisioned chain unverified: confirmed.** `KdsReportSource::identity_report` returns early when the table already holds three certificates; only the fetch branch calls `verify_snp_report`, and `abstract_report` checks length only.
- **#115 recovered consents swept: confirmed.** `retention_reason` measures pending age from `created_at`; `set_awaiting_authorization` touches only `updated_at`.
- **#115 ledger brick: confirmed by line order.** `reconcile` writes the merged `retired_epochs` (envelope.rs ~967) before `activate` rejects a never-open epoch (~1084).
- **#115 rolling-restart race: confirmed by design reading.** `activate` runs once per boot and `sweeping` is `rewrapped_through < current_epoch`, so a later retirement never triggers a sweep.
- **#116 committee pin opaque: confirmed.** The registry carries `fs_group_keys` only (no committee id, no `handle_dst`); the production policy tests `fs_committee != [0; 32]` and nothing else.
- **#117 `MASK_CHIP_ID` bypass: confirmed.** The `sev` crate (`firmware/host/types/snp.rs:651`) documents that CHIP_ID is all zeros when the host sets the bit; `snp.rs` copies `report.chip_id` verbatim, has no all-zero check and parses no VCEK `hwID` extension.
- **#118 unsigned fragments under `require_production`: confirmed.** `merge_all` sets `unsigned_fragments_accepted = accepted.is_empty()` and still merges the fragments' measurements; `load_registries` only prints a warning; nothing requires `release_signers` to be non-empty under `require_production`.
- **#118 F4 untested: confirmed.** No test names `renew`, `list_keys_with_prefix`, `prefix_upper_bound`, `StoreRolledBack` or `with_quarantine`; the envelope test list is unchanged from the range head.

---

## #111 — feat(tee): attestation plane and stable enclave identity (RFC-0008, RFC-0009)

**Scope:** new `bdp-ra-tls`, `bdp-sync-prover-snp`; prover identity, manifest, registration; validator attestation, manifest, policy, registration, snp; protos and gRPC mapping; CLI `attester`/`tee` and verification flags; four provider binaries; RFC-0008/0009 and the ops guide.

**Verdict:** mergeable with the #118 fixes already on the stack. The crypto and byte contracts are sound on both sides. What remains is the accuracy of what the manifest claims about peer admission, a signed-but-never-checked registration field, and lenient paths the tests do not pin.

### New findings

- **[MINOR][security] Disclosed `peer_measurements` is not the enforced admission policy, in either direction** — `crates/bdp-sync-prover-snp/src/cluster.rs` (`peer_policy`), `crates/bdp-sync-prover/src/manifest.rs`, the four server binaries. `peer_policy` silently adds the instance's own measurement to the enforced list, so an SNP member with a listener and an empty `peer_measurements` hands the key to any same-measurement guest while its manifest says "distributes no key". Every Local binary copies `tee.snp.peer_measurements` into its manifest although Local never enforces it. Fix: derive the disclosed list from the enforced one, add a `distributes_key` flag, stamp an empty list for Local.
- **[MINOR][simplicity] Registration `platform_tcb` is signed, carried on the wire, and checked by nobody** — `crates/bdp-sync-validator/src/registration.rs`, `crates/bdp-sync-prover/src/registration.rs` (`certifies` ignores it). Either verify report TCB ≥ registered TCB or drop it with a `REGISTRATION_VERSION` bump.
- **[MINOR][simplicity] Every RA-TLS connection verifies the peer certificate twice** — `crates/bdp-ra-tls/src/tls.rs` (`check` discards `PeerIdentity`), `join.rs` re-runs the full chain verification via `peer_identity()` for a log line. Doubles the per-connection cost the #118 semaphore bounds. Keep the identity from `check`.
- **[MINOR][testability] CLI reports a malformed registration as "none (unregistered deployment)"** — `cli/src/main.rs` maps a wrong-length attester key to `None` and exits 0 without `--trusted-attester`. Let `verify_registration` return `InvalidAttesterKey`.
- **[MINOR][testability] `SourcePolicy::permissive()` still rejects unknown `build_profile`, undocumented and untested** — `crates/bdp-sync-validator/src/manifest.rs`. Gate on `require_release_build` or document the vocabulary check.
- **[MINOR][docs] `TeeConfig` accepts the other profile's keys silently (AR-2)** — `crates/bdp-sync-prover-local/src/lib.rs` `build_enclave`: `platform = local` with `snp { peers }` boots without a peer path or warning; `platform = snp` with a real `sealing_key` is ignored silently. Warn or refuse.
- **[NIT][docs] Proto and RFC say fields 7 and 8 were "removed from the wire"** — they never shipped; say "reserved, never shipped".
- **[NIT][simplicity] Three private `push_u32`/`push_len_prefixed` copies in the validator** — `domain.rs`, `manifest.rs`, `registration.rs`. One `pub(crate)` pair.

### Previously reported, still open
- `RegistrationPayload::from_bytes` pre-allocates from an untrusted count (`crates/bdp-sync-prover/src/registration.rs`); #118 fixed only `evidence.rs`.
- gRPC domain→proto mapping for the new fields has no tests (`transaction_service.rs` has no test module).
- Enforced and disclosed allow-lists are two copies kept equal by convention.
- Prover still calls raw `sign(&message)`; `sign_tagged` is test-only.
- Deferred by the resolution table, unchanged: VCEK extension cross-check, duplicate `SnpEnclave::boot` path, three manifest encoders, no zeroization.

### Simplicity notes
- Make `sign_tagged(tag, body)` the trait's only signing entry point so domain separation is structural.
- `RegistrationSlot` (`Arc<RwLock<Option<_>>>`) serves a `PUT /tee/registration` endpoint that does not exist; a plain `Option` until it does.
- `AttestedBatchCommitment.rm_digest` duplicates `runtime_manifest.digest()`; `AttestationReport` carries four fields every consumer re-derives.
- `summarise`/`SnpReportSummary` (validator) and `abstract_report`/`tcb_components` (prover-snp) are the same SNP→neutral mapping written twice.
- `SnpAttester::evidence` re-checks `report_data` that `abstract_report` already checks.

### Documentation gaps
- What `RuntimeManifest.peer_measurements` means to a verifier (own measurement implicitly admitted; listener presence undisclosed; Local lists inert).
- Fork recovery: two members that both generated an identity stay forked on every restart; the ops guide says "stagger" but never says how to heal.
- Registration `platform_tcb`: what it records and that nothing checks it.
- The "cache verification per `(enclave_pk, rm_digest)`" advice has no bound; with CRLs a cache must not outlive `next_update`.
- Stream replay to the same consent/account: RFC-0008 should say a verifier must compare `prev_commitment_root` with its last root (`--after`).
- Yapily: `--require-production` cannot tell a sandbox credential from a production one; the ops verifier section only says the key is a commitment.
- Rustdoc: `TeeConfig::parse_sealing_key` (panics, mock-only), `SnpConfig::cluster()` (SNP-only), `PeerPolicy::permissive()` fetching AMD roots for Local development.

---

## #112 — feat(commitment): pinned SRS, consent store envelope, Verkle stem tree (RFC-0010, RFC-0011)

**Scope:** SRS loading/pinning/install, manifest schema 3, validator `proof.rs` and CLI `--srs*`, the XChaCha20-Poly1305 store envelope, the stem tree and the three-pass commitment stage.

**Verdict:** the cryptographic core is sound after #118 (offset `H`, depth bound, `MissingPreviousProof`) and the envelope format is exactly the RFC. The edges: the three-pass proving assumes each key appears once per sync, the production SRS is never exercised through prove/verify because of the process-global `OnceLock`, and a few fail-open defaults on the verifier and SRS-install side.

### New findings

- **[MAJOR][testability] The ceremony SRS never runs commit/prove/verify; the global `OnceLock` makes that impossible in-process** — `crates/bdp-sync-commitment-verkle/src/srs_source.rs`, `kzg.rs`. RFC-0010's milestone says the ceremony head "commits/proves/verifies"; the only test checks `is_consistent`, digest ≠ dev and a round trip. Once any test touches the tree the dev SRS is pinned for the binary, so neither the tree nor the `H` offset ever runs under the real setup. Short term: a separate integration test binary that installs the head and proves/verifies. Longer term: pass the SRS through `VectorCommitment` rather than a static.
- **[MINOR][testability] (downgraded from MAJOR, see lead notes) One key on two pages yields two `Added` changes; nothing dedupes or tests it** — `crates/bdp-sync-commitment/src/commitment.rs`, `crates/bdp-sync-adapter/src/snapshot.rs` (`diff_page` ignores `seen_ids`). Verifies when the content is identical; fails `CurrentProofInvalid` when the record changed between pages. Collapse `pending` by key (last write wins) and add a test with differing content.
- **[MINOR][security] Nothing checks the SRS base points are the standard generators; `H`'s nothing-up-my-sleeve property assumes they are** — `kzg.rs` (`from_monomial`, `install_bls12_381_srs`). An SRS with `g1_monomial[0] = s·G₁` for known `s` passes `is_consistent` and makes `H` a known polynomial commitment. Only the digest pin prevents it. Require `g1_monomial[0] == G1::generator()` and `g2_gen == G2::generator()` at install.
- **[MINOR][security] Verifier-side lazy dev-SRS install: `check_srs_digest` passes a dev-SRS prover when the consumer never installed anything** — `kzg.rs`, `crates/bdp-sync-validator/src/proof.rs`. Track "explicitly installed" and fail when it is false.
- **[MINOR][security] blst backend skips the G1 subgroup check; the backends disagree on which proof bytes are valid** — `blst_backend.rs` (`blst_p1_uncompress` is on-curve only). Not a forgery (pairing kills the cofactor part) but malleable. Add `blst_p1_affine_in_g1`.
- **[MINOR][security] `store_envelope.enabled` is not disclosed in the runtime manifest** — a prover writing tokens in plaintext is indistinguishable from one sealing them. Add the flag at the next schema bump or record the choice in RFC-0010.
- **[MINOR][docs] The canonical SRS digest is never given in full; its dependency on this crate's Lagrange derivation is unstated** — `docs/tee-operations.md`, RFC-0013. A fix in `lagrange_coefficients` would silently rotate the SRS.
- **[MINOR][simplicity] Sealed consent-store wiring duplicated eight times; the AAD namespace is typed separately from the backend namespace** — all four binaries, twice each. A `ConsentStoreKv::sealed(...)` helper or a `KvStore::name()` accessor.
- **[NIT][simplicity] `--srs-sha256` / `--srs-format` silently ignored without `--srs`** — `cli/src/main.rs` `srs_spec`. AR-2 says refuse.
- **[NIT][simplicity] `warmup_srs` is dead and a footgun** — `crates/bdp-sync-commitment-verkle/src/lib.rs`; called before `install_srs_from_spec` it pins the dev SRS. Delete.
- **[NIT][testability] `test_srs_digest_check` documents a nonexistent ordering dependency; `InvalidRoot { what: "prev_commitment_root" }` is unreached by any test** — `proof.rs`.

### Previously reported, still open
- `s3://` documented as a source while `fetch_source_bytes` handles only `file://`, bare paths and `http(s)://`.
- `source` URL logged and embedded in `SrsError::Source` verbatim; `SrsSpec` derives `Debug`.
- `format` defaults to `embedded-dev` and `load_srs` returns the dev SRS before looking at `source`/`sha256`.
- `is_consistent` checks τ¹ only; `bdp-srs-bin` Lagrange half unchecked.
- Whole sync buffered in `pending`; the memory profile and "no data until the last page" are undocumented.
- `list_all` fails the namespace on one undecryptable record (only `KeyRetired` is tolerated).
- `from_state` v2 trusts the blob; `Proof::read` accepts trailing bytes.
- `install_srs_from_spec` / `AlreadyInstalled` / HTTP fetch untested.

### Simplicity notes
- `parse_srs(bytes, EmbeddedDev)` ignores its input; make `EmbeddedDev` unrepresentable in `parse_srs`.
- The DEK indirection is justified only by RFC-0014's `rewrap`; say so in the RFC instead of "a hook".
- `CommitmentBatchInfo` exposes `tree`, `pending`, `prev_commitment_root` as `pub`.
- `KzgSrs` fields are `pub`, so any caller can build an inconsistent SRS.
- `verify_change_proof` returns `Result<PreviousProof, _>` and the CLI counts every `Ok` as verified, folding `Unverifiable`/`NotProvided` into the ✓ count.

### Documentation gaps
- `fetch_source_bytes`/`load_srs`: no timeout, no retry, no size cap; `install_srs_from_spec` runs once per process.
- `check_srs_digest` installs the dev SRS as a side effect.
- `EnvelopeKvStore`: `delete` is a pass-through; lookup keys stay plaintext; `EnvelopeConfig::default()` enables the envelope.
- RFC-0010 and ops: the SRS pin is the only control against an operator-chosen base; `store_envelope` is invisible to verifiers.
- RFC-0011: the one-key-per-sync assumption of the three-pass design.

---

## #113 — feat(store): state continuity — CAS, sync leases, sequence, quarantine (RFC-0012)

**Scope:** `KvStore::{get_versioned, put_if_version}` on in-memory, PostgreSQL and envelope; `SyncHeadStoreKv` lease and sequence; `sequence` in the signed payload and C ABI; instance `Heartbeat` and `Quarantine`; gRPC mappings; CLI `--after`; RFC, README, ops guide §8.

**Verdict:** the CAS layer and acquire/advance protocol are correct on both backends and the SQL surface is closed. Missed: the consumer-side `--after` gate fails open without a commitment, the #118 fixes landed without a test, and lease liveness trusts each writer's wall clock with no documented recovery.

### New findings

- **[MAJOR][security] `--after` is silently satisfied when the stream ends without a `SyncCommitment`** — `cli/src/main.rs` (continuity check inside `if !commitment_root.is_empty()`). A clean end without the commitment message skips the block and exits 0. Fix: set `source_policy_failed` when `after_head.is_some() && commitment_root.is_empty()`, and arguably under `--require-production` regardless.
- **[MAJOR][testability] The #118 fixes have no tests** — `store/bdp-store/src/sync_head.rs` (`renew`), `heartbeat.rs` (`StoreRolledBack`, `run` backoff), `commitment_guard.rs` (no multi-page test). Fix: a `renew` unit test (extend, conflict after takeover), a guard test with `HasMore` pages asserting the lease outlives `LEASE`, a `StoreRolledBack` test, a `run` test with a failing store asserting no quarantine.
- **[MINOR][security] Lease expiry trusts the writer's clock; a far-future `expires_at` locks an account fleet-wide with no documented recovery** — `sync_head.rs` `acquire`. Treat `expires_at > now + lease_secs` as expired; add "delete the `sync_heads` row" to §8.1.
- **[MINOR][security] Quarantine gates `ListTransactions` only; a quarantined clone still mutates consent state** — `crates/bdp-grpc/src/consent_service.rs` (initialize/revoke/recover/extend/delete carry no `is_quarantined()` check). One-line gate, or name the residual in §8.4.
- **[MINOR][docs] Ops log table still lists "store unreachable 10 times" as a quarantine cause** — `docs/tee-operations.md` ~1290; contradicted by §8.4 and the #118 heartbeat.
- **[MINOR][docs] §8 does not state its three preconditions** — a consistent guest+store snapshot is invisible to both mechanisms; clocks must agree within `sync_lease_secs`; after a deliberate restore every instance must restart or its `seen` map refuses the account forever.
- **[MINOR][simplicity] Heartbeat/head-store wiring copied eight times** — the four binaries, in-memory and SQL branches. `bdp_store::spawn_heartbeat` plus `SyncHeadStoreKv::open`.
- **[MINOR][simplicity] Test-only public API on production types** — `heartbeat.rs` (`with_id`, `expected_version`, `clone_with_store`), `commitment.rs` (`inner_ref`).
- **[NIT][testability] TTL-expiry CAS tests are wall-clock flaky** — in-memory 20 ms/40 ms, PostgreSQL 1 s/1.5 s. Injectable clock.
- **[NIT][simplicity] In-memory `put_if_version` never evicts expired entries** while `put` runs `retain`.
- **[NIT][security] `parse_after` accepts an empty or wrong-length root** — `"7:"` parses; check 48 bytes at parse time.
- **[NIT][simplicity] Heartbeat retry backoff has no jitter (AR-4)** — `heartbeat.rs`; fleet-wide synchronized retries.

### Previously reported, still open
- `TransactionGrpcApi::new` defaults to a never-set `Quarantine` (fail-open builder).
- gRPC mapping tests for `SyncInProgress` / `Quarantined` / `StateRegressed` absent.
- PostgreSQL two-writer race and `SyncHeadStoreKv` on PostgreSQL untested.
- `acquire` returns a spurious `SyncInProgress { retry_after_secs: 1 }` after two non-lease conflicts.
- `instances` namespace grows one orphan per boot; `seen` map grows per (consent, account).
- In-flight syncs still `advance` after the quarantine flips; `sync_state_store.store` runs before `advance`, orphaning a state on takeover.
- `retry_after_secs` is message text, not `RetryInfo`; `SyncHead.cursor`/`commitment_root` never read; signed-payload / C ABI break without an FFI version constant; `unix_now()` duplicated; `beat` reports `RecordLost` when already quarantined.

### Simplicity notes
- `EnvelopeKvStore::{get_versioned, put_if_version}` have no production caller; the decode-on-conflict path is untested against a plaintext row with `accept_plaintext` off.
- `acquire`'s `filter(|l| l.holder != holder)` is dead: holders are fresh per acquisition.
- `HeadHandle.head` carries the pre-sync head with `lease` forced to `None`; a flat `HeadHandle` makes the invariant structural.
- `SyncHead.updated_at` and `Beat.at` are informational only.

### Documentation gaps
- `put_if_version` rustdoc: `Conflict.current` may be read non-atomically (SQL does a second `SELECT`); versions restart after delete/expiry (the ABA note is still absent).
- `SyncHeadStore::acquire` rustdoc: whose clock `now` is.
- `docs/data-flow-and-classification.md` §5.5: the `sync_heads` key links accounts to consents in plaintext.
- RFC/§8.1: a stream abandoned by the client also holds the lease until `sync_lease_secs`; with renewal a slow reader holds its account for the whole stream.

---

## #114 — feat(tee): KDS fallback, verifier registry, published measurements (RFC-0013)

**Scope:** `bdp-sync-prover-snp::kds` and `tee.snp.kds`; `bdp-sync-validator::registry` and CLI `--registry`; `cli tee measure --json`, `scripts/measure-release.sh`, `deploy/snp/reference-guest.json`, `deploy/verifier/registry.example.json`, the release `measurements` job; RFC-0013 and ops guide 2.3/2.4/5.1.

**Verdict:** well-shaped, and #118 closed the headline gaps. What remains is at the edges of the KDS path: the fix made the fetched chain better-verified than a provisioned one, the fallback cannot work on the VLEK/masked-chip hosts the ops guide names as covered, and the HTTP client is unbounded and redirect-permissive.

### New findings

- **[MAJOR][security] Boot verifies a KDS-fetched chain but never a host-provisioned one** — `crates/bdp-sync-prover-snp/src/kds.rs` (`identity_report` returns early on a complete table), `lib.rs` (`abstract_report` checks length only). A host that provisions a stale-TCB VCEK, another chip's certificate or a chain to a non-AMD root boots a prover every verifier rejects. RFC-0013's parity claim is inverted. Fix: verify whatever chain `identity_report` returns; drop the early return.
- **[MAJOR][docs] The fallback cannot serve VLEK-signed reports or masked chip ids, and the ops guide names AWS as covered** — `kds.rs` (`KdsRequest::from_report` reads neither `key_info.signing_key()` nor an all-zero `chip_id`). Both fail closed but with misleading errors. Fix: detect both before fetching and fail with a named reason; add the `/vlek/` path or state VLEK hosts out of scope in RFC-0013 and ops.
- **[MINOR][security] KDS response bodies are read without a size bound** — `kds.rs` `response.bytes()`. Cap `Content-Length` and read through `.take(64 KiB)`.
- **[MINOR][security] `https` is enforced on the configured URL only; the client follows scheme-downgrading redirects** — `kds.rs` builder never sets `https_only` or a redirect policy. `.https_only(!allow_insecure_base_url)` and `Policy::none()`.
- **[MINOR][docs] KDS TLS trust comes from the guest's platform CA store; nothing tells the operator** — reqwest 0.13 `rustls` uses the platform verifier; a scratch guest without `ca-certificates` fails with an opaque error. Document or build with `webpki-roots`.
- **[MINOR][simplicity] The CLI re-implements the registry's policy derivation instead of calling it** — `cli/src/main.rs` `attestation_policy()` and the source-policy block redo `VerifierRegistry::{attestation_policy, source_policy}`. Fold `--require-production` into a copy of the registry and call the library.
- **[MINOR][testability] Retry backoff and `Retry-After` handling are untested and not unit-testable** — `kds.rs` loop inside a closure on a scoped thread. Extract `fn backoff(attempt, retry_after) -> Duration`; assert `retries = 11` is refused.
- **[MINOR][docs] The reference profile does not declare VMSA guest features, and the measurement CLI cannot set them** — `GuestFeatures::default()` (SNPActive only); any other `SEV_FEATURES` yields a different launch digest. Add `guest_features` to the profile, label, `tee measure` and the script.
- **[MINOR][docs] `reference-guest.json` still says the workflow "warns" on OVMF drift; no package version recorded** — drift is fatal since #118; Ubuntu drops superseded builds so reproducibility is time-limited. Record `package_version` and the source URL.
- **[NIT][docs] RFC product table omits the Bergamo/Siena model range the code maps** — RFC-0013 vs `kds.rs`.
- **[NIT][simplicity] `auto` is matched case-insensitively at fetch time and exactly at validate time** — `kds.rs`.
- **[NIT][simplicity] Oversized public surface and dead test scaffolding** — `KdsClient`, `KdsRequest`, `Product`, `split_pem_bundle` exported; `hex()` re-implements `hex::encode`; `TableLess.calls` never asserted.

### Previously reported, still open
- Ops 5.1 refers release fragments to "section 2.3" (should be 2.4).
- `ovmf` apt package version unpinned; the SHA pin now fails closed on a routine Ubuntu update (by design, undocumented).
- `test_vcek_for_another_chip_fails_verification` flips a DER byte rather than serving another chip's VCEK.
- No round-trip test of `cli tee measure --json` through `VerifierRegistry::from_json`; no shellcheck or fixture test of `measure-release.sh`.
- Fresh `reqwest` client per GET; blocked runtime worker during boot.
- Hex normalisation (`0x` handling, string-compare dedup) in `registry.rs`; `platform` not checked against length.
- Actions tag-pinned; `rust-cache` with `save-if: false` never populated.
- `IncompleteChain` always reports "0 of 3".

### Simplicity notes
- `VerifierRegistry::merge` repeats the `eq_ignore_ascii_case` dedup loop eight times; one `push_unique_hex` helper would also fix the `0x` inconsistency.
- `KdsClient::get` nests client construction, retry loop and thread in one closure; `get_once` is the right split, lift the backoff out too.
- `registry.example.json` spells out every empty list; a shorter template with only the fields an operator must fill.

### Documentation gaps
- VLEK / `MASK_CHIP_ID` hosts and the CA-bundle requirement are operator-facing; the Known-gaps bullet should say what the fallback cannot do.
- RFC-0013 Stage 1 should state whether a provisioned chain is verified at boot.
- Guest features / `SEV_FEATURES` absent from profile, labels, RFC and ops.
- Rustdoc: `KdsClient::new`, `KdsReportSource::with_roots`, `Product::kds_name` do not say what happens on failure; `MergedRegistries.stripped` does not say the fragment's measurements still count.
- The ops appendix lists `retries` but not `allow_insecure_base_url` as a key.

---

## #115 — feat(store): epoch key rotation, cascading erasure, retention (RFC-0014)

**Scope:** epoch KEKs, `rewrap`/`rewrap_all`, `KvEpochLedger`/`EnvelopeRuntime::activate`, `KvConsentEraser`, `delete_consent` cascade, retention janitor, four-binary wiring, RFC-0014 and ops guide §6.

**Verdict:** the cryptography and the #118 fixes hold, but the operational layer has three real problems the first review missed: the janitor deletes consents mid-recovery, a rolling restart lets old-epoch writes land after the ledger declares the sweep complete, and the one-way retirement can wedge a ledger permanently. The #118 changes here shipped with zero new tests.

### New findings

- **[MAJOR][security] The pending-hours rule deletes recovered consents mid-authorization** — `crates/bdp-core/src/consent.rs` `retention_reason` measures `AwaitingAuthorization` from `created_at`; `recover_consent` re-enters that state via `set_awaiting_authorization`, which touches only `updated_at`. A 90-day-old consent being re-authorized is swept and erased. Measure from `updated_at` or `authorization_url_expires_at`; add a "recovered then swept" test. Janitor default-off narrows exposure, not the bug.
- **[MAJOR][security] A rolling restart races the re-wrap sweep; retirement then silently erases live records that no sweep ever cleans** — `store/bdp-store/src/envelope.rs` `activate` runs once at boot; siblings still on epoch 1 keep sealing under it after the first epoch-2 instance marks the sweep complete. After retirement those records are `KeyRetired`, and `sweeping` (`rewrapped_through < current_epoch`) is false, so the #118 leftover deletion never runs: `get` fails forever, sync state is orphaned. Fix: sweep whenever the retired set grew; ops guide must say "may be retired" only holds once every instance reports the new epoch.
- **[MAJOR][security] Retiring an epoch that was never open bricks the ledger (introduced by #118)** — `envelope.rs` `reconcile` writes the merged `retired_epochs` before `activate` rejects the never-open epoch; the next boot is refused both ways (keep it: "never open"; remove it: "cannot be reopened"). Trigger: a fresh deployment started with `epoch = 2, retired_epochs = [1]`. Validate before the write or treat a never-open retired epoch as a no-op.
- **[MAJOR][testability] Every #118 behaviour change in this area is untested** — envelope test list unchanged from range head; bdp-core test count unchanged. Unverified: one-way refusal, `list_all` skipping `KeyRetired`, sweep deleting retired records, `Conflict { current: Some(v) }` under the current epoch, `Conflict { current: None }`, `epoch == 0` refused, `RetentionPolicy::validate`, `ConsentNotFound` tolerated in the sweep, pending-index removal in `ConsentStoreKv::delete`.
- **[MINOR][security] `RetentionPolicy::validate` runs inside the janitor, not at startup (AR-2)** — an invalid horizon logs `error!` and silently disables retention. Call `validate()` in each binary's startup path and exit.
- **[MINOR][security] `rewrap_all` treats a concurrently deleted record as a conflict and deletes retired records without CAS** — `Conflict { current: None }` marks the sweep "not clean" forever; the retired branch calls `inner.delete` unconditionally.
- **[MINOR][security] Epoch-level erasure does not cascade** — retired `consent_records` are deleted but `sync_heads` (no TTL) and snapshots/tree states are orphaned. Call the eraser per deleted key or document the leftover.
- **[MINOR][security] `KvConsentEraser` ignores the RFC-0012 per-account lease** — `delete_consent` can erase under a sync in flight; the tree state and snapshots written afterwards live until the 21-day TTL. Check the lease before erasing.
- **[MINOR][simplicity] The janitor decrypts every consent record, tokens included, every sweep to read three fields** — `ConsentStore::list_all`. Add a projection or document the cost.
- **[MINOR][docs] A retired record reads as INTERNAL, not NOT_FOUND** — `KeyRetired` → `KvError::Backend` → `DomainError::Internal`. Map to `ConsentNotFound`.
- **[MINOR][testability] `activate` spawns the sweep detached and returns only `sweeping: bool`** — tests poll with `sleep`; no rewrap/retention/erasure counters in `bdp-metrics`. Return the `JoinHandle`; add metrics.
- **[NIT][docs] Undocumented public fields and dead code** — `EpochPlan`, `ErasureReport` fields; `sweep_interval_secs.max(1)` is dead once `validate` requires ≥ 60.

### Previously reported, still open
- `store_kek_label(0)` aliases epoch 1 in the no-ledger branch of `activate`.
- Ledger `reconcile` CAS conflict aborts startup with no retry.
- `EpochLedgerState` has a format tag but no MAC.
- `RetentionConfig` copy-pasted into four `config.rs` files plus `RetentionPolicy`.
- Janitor first sweep races key install (mitigated by the 30–90 s delay, not fixed).
- `kek_id` not covered by the wrap AAD; `rewrap_all` reads every value twice.
- Eraser hard-codes the `{consent}:` key format with no test against the real adapters.
- `list_all` fails the whole listing on one `Tampered` record.
- Re-wrap does not protect against an old KEK plus an old backup; RFC silent.

### Simplicity notes
- The sealed-store wiring (three `EnvelopeKvStore::new`, `EnvelopeRuntime` with three targets and a ledger, `KvConsentEraser` over three namespaces) is duplicated eight times, ~60 lines each. One `bdp_store::consent_envelope(backend, keyring, config)` helper.
- `RetentionPolicy` could be the deserialized type (bdp-core has a `serde` feature); `enabled` the only provider-side field.
- A `BoxFuture<'a, T>` alias for `Rewrapper`, `EpochLedger`, `ConsentStateEraser`.
- `find_by` could be a default method over `list_all`.
- The single-key `EnvelopeKeyring::install`/`with_key`/`EpochKeys::single` API is test-only.

### Documentation gaps
- Ops 6.4: restart ordering; "earlier epochs may be retired" only once every instance runs the new epoch.
- No recovery procedure for a wedged `store_meta` ledger or for a `record sealed under retired epoch N` that is still in use.
- Log table lacks `consent retention janitor not started: invalid policy`, `Retention could not delete consent`, and the "skipped records sealed under a retired epoch" warning.
- §6.5 should warn that recovery re-enters the pending state.
- §6.4/RFC: the sweep only runs while `rewrapped_through < epoch`; epoch-level erasure leaves `sync_heads`/snapshots behind.
- Rustdoc on `EpochPlan`, `ErasureReport`; `activate` does not say the sweep is detached.

---

## #116 — feat(seal): the batch seal and the attester key model (RFC-0015)

**Scope:** `BatchSeal` realignment (proto/RFC), `SettlementPayload` tag 0x12, `seal.rs` (BLS handle verification, `CommitteeKeys::pin`, `CommitteeSealSource`, `NotServedYet`, tally), `ClaimedRecord`, committee/attester config, validator `verify_settlement_signature` and registry `fs_group_keys`, CLI seal block, ops guide §9/§4.2.

**Verdict:** the signed statement is well-formed and byte-pinned in both crates, and #118 closed the handle-coverage, exact-total, key-validation and metering gaps. What remains is contract drift (proto and rustdoc still promise a secret `seal_id`), a manifest committee pin no verifier can check, and seal-source branches no test reaches.

### New findings

- **[MAJOR][docs] The proto and rustdoc still promise a `seal_id` "the submitter cannot reconstruct"; the RFC now says the opposite** — `transaction_service.proto` ~171, `crates/bdp-sync-prover/src/seal.rs` module doc and `seal_id` doc. `seal_id = SHA-256("bdp-seal-id-v1" ‖ ctx ‖ u64le(sequence))` with `sequence` on the wire. An L2/TP implementer reading the proto designs nullifiers on a property that does not hold. Reword to the RFC's wording.
- **[MAJOR][security] The manifest's committee pin is opaque to every verifier; `require_committee` is a non-zero check** — `crates/bdp-sync-validator/src/manifest.rs`, `registry.rs`. The registry carries `fs_group_keys` only, so nothing can recompute `fs_committee = SHA-256(id ‖ dst ‖ epoch‖key…)`. Fix: `fs_committee { id, handle_dst, group_keys }` in the registry, recompute in the validator, add `SourceViolation::UnknownCommittee`; or state in the RFC and §9.2 that the pin is presence-only.
- **[MINOR][testability] The seal source's echo-check and committee-error branches are never exercised** — `seal.rs` `seal_one`; `StandInCommittee` always echoes and never errs, so `HandleInvalid("…another attester, context or attempt")` and `SealError::Committee` are dead in tests.
- **[MINOR][security] Verifier-registry committee keys are hex-checked but not length-checked; the test enshrines a 2-byte key** — `registry.rs` passes `None` to `decode_hex` for `fs_group_keys`. Pass `Some(&[96])`, use 96-byte fixtures.
- **[MINOR][security] `NotServedYet` only `debug_assert`s the attester** — in release a request for another attester is answered `Ok(None)` silently. Drop the field or return `Err(SealError::Committee)`.
- **[MINOR][security] An empty `handle_dst` is accepted into `CommitteeKeys` and pinned** — `crates/bdp-fingerprint/src/config.rs`, `seal.rs`. RFC 9380 forbids an empty DST. Reject empty and non-ASCII at construction.
- **[MINOR][docs] The CLI prints a tick when zero seals verified** — `cli/src/main.rs`: `Seals: 0/2 verified … ✓ (2 without a committee key)`. `unverifiable` should never earn the tick.
- **[MINOR][docs] The design still says cursor advance is seal-gated; the trait cannot express the plan's recovery path** — `docs/tee-state-integrity-design.md` §7.6 vs best-effort sealing in `prover.rs`; `CommitteeSealer` has only `seal`, so a crash between FS `SEALED` marking and head advance leaves the batch unsealable. Update §7.6 or add the fetch to the interface.
- **[NIT][simplicity] `ClaimedRecord::claimed` defaults to `None`; a forgotten impl silently seals nothing; the 4-tuple hides field names** — `signing.rs`. Make it required; return a `ClaimedAmount` struct.
- **[NIT][simplicity] `prover.rs` and `seal.rs` depend on each other; `SealAttempt` has no derives.**

### Previously reported, still open
- One seal per `ctx` regardless of committee epoch (RFC documents the limitation; code unchanged).
- Tally relies on the commitment stage's buffering; no prover test asserts the tally from real `FingerprintedChange`s.
- Attester-seed handling copy-pasted in four binaries (now wiped, still duplicated; the loaded key is dropped after the address assertion).
- `NotServedYet` doc says it holds the credential; it holds the address.
- CLI `unwrap_or` on malformed `context`/`certified_total` reports a bad seal as `settle_sig FAILED`.
- Handle negatives missing off-curve / wrong-subgroup / identity signature cases.

### Simplicity notes
- Five near-identical seal shapes: `SealInput`, `BatchSeal`, `SettlementPayload`, `SettlementFields`, `DisclosedSeal`. `SealInput` → `BatchSeal` is a field-for-field copy; `DisclosedSeal` could be a `BatchSeal`.
- `SealAttempt.ctx` duplicates `ClaimedBatch.ctx` and `SealInput.context`.
- `hash_to_g1` rebuilds `MapToCurveBasedHasher` per call; a `OnceLock` per DST.
- `CommitteeConfig::group_key_bytes` and the validator's `decode_hex` are the third and fourth hand-rolled hex decoders.

### Documentation gaps
- Modified records and the certified total: `claimed()` adds the full amount of a `Modified` record; RFC-0015 never states what a modification contributes.
- `SealRequest` vs the plan's `ProposeSeal'` (`f_fold`, `worldwide_day`, attester signature absent); say which supersedes which.
- Epoch retirement: how to retire a compromised committee key; any key in `group_keys` is accepted for any `fs_epoch`; removing one changes the pin and forces re-registration.
- `CommitteeSealer::seal` has no deadline; it runs under the RFC-0012 lease.
- Rustdoc "who supplies this / who trusts it" on `SealSource`, `SealInput`, `CommitteeSealer::seal`, `ClaimedBatch`; `handle_dst` must equal the committee's DST byte-for-byte.

---

## #117 — feat(tee): verifier trust conditions — jurisdiction and pins, signed releases, revocation (RFC-0016)

**Scope:** manifest schema 5 (`jurisdiction`, `upstream_pins`) across the three encoders and the proto; `tls_certs_only` pinning in the Teller/Plaid/Yapily clients; `cli release keygen|sign|verify` and the workflow signing step; `crl.rs`, `revoked_chip_ids`, `local_attestation_keys`; RFC-0016 and ops guide §10.

**Verdict:** with #118 the structural problems of stage 2 are gone and the fail-open edges in revocation are closed. What remains is one genuine bypass of condition 4 (`MASK_CHIP_ID`), a release-key custody gap that makes condition 3 only as strong as any collaborator's push rights, policy-table rigidity, a few untested negatives, and guidance that is circular or missing.

### New findings

- **[MAJOR][security] `revoked_chip_ids` is bypassed by a host that sets `MASK_CHIP_ID`** — `crates/bdp-sync-validator/src/snp.rs` copies `report.chip_id` verbatim; `policy.rs` compares it to the list. Firmware zeroes CHIP_ID when the host sets the bit, and the host is exactly the party being revoked. `snp.rs` never reads the VCEK `hwID` extension (OID 1.3.6.1.4.1.3704.1.4), which cannot be masked. Fix: under `require_production` or whenever `revoked_chip_ids` is non-empty, reject an all-zero CHIP_ID with `ChipIdMasked`; take the chip id from the VCEK `hwID` and cross-check with the report. Add the zero-chip-id negative test.
- **[MAJOR][security] Release signing key is a plain repository secret in a `contents: write` workflow with no environment gate** — `.github/workflows/release.yml`. Anyone with push rights can obtain a signature over measurements of their choosing (push a `v*` tag or `workflow_dispatch`) or exfiltrate the seed from a throwaway workflow. Fix: GitHub `environment: release` with required reviewers and a tag rule, protected `v*` tags, `permissions: contents: read` on the `measurements` job, and a documented custody model.
- **[MINOR][security] A signed release can never be withdrawn** — `registry.rs` `release_signing_message` covers only `measurements` and `binaries`: no release id, no `not_after`. Include a version string and validity end, and/or a `revoked_measurements` list in the policy registry.
- **[MINOR][security] CRL critical extensions are ignored (delta CRL, IDP)** — `crl.rs` never looks at `crl_extensions`; RFC 5280 §5.2 says reject. A partitioned CRL would yield `Checked` for a serial it does not cover.
- **[MINOR][security] A release fragment handed in as `--registry` is trusted in full, and nothing flags it** — `cli/src/main.rs` `load_registries`; `registry.rs` clears `signatures` silently. Refuse or warn loudly on a `--registry` file carrying `signatures`; say so in §5.1.
- **[MINOR][simplicity] The jurisdiction → scheme table is a code constant with no registry override, and it is incomplete** — `manifest.rs` `production_jurisdiction_schemes` lists 19 European codes; Yapily serves CZ, HU, RO, GR, HR, SK, SI, BG, LU, MT, CY, CH, IS, LI; Teller accepts any two uppercase letters at startup. A deployment can boot cleanly and be unverifiable by design. Keep the constant as the default and let the registry extend it.
- **[MINOR][testability] Pinning test does not show that pinning keeps hostname verification** — `implementations/bdp-teller/tests/upstream_pinning.rs`. Issue a leaf for `localhost` under the pinned CA and assert `Transport`.
- **[MINOR][simplicity] `verify_snp_attestation` (no-CRL wrapper) is dead public API** — `snp.rs`; under production it can only return `NoRevocationList`. Delete.
- **[MINOR][docs] Ops guide §10 gives circular pin guidance and no CA-rotation or key-rotation procedure** — "read them from a trusted deployment's manifest" takes condition 1's input from the party being verified; `registry.example.json` ships `"upstream_pins": {}` which now rejects every production stream; nothing warns that a public CA rotating its chain makes every pinned deployment fail closed at once.
- **[NIT][testability] CLI silently drops a malformed `upstream_pins` entry and reports a digest mismatch instead** — `cli/src/main.rs` `filter_map(... .ok())`.
- **[NIT][simplicity] Release seed material is not wiped after use** — `cli/src/main.rs` `load_signing_key` leaves the hex `String` and `[u8; 32]` in memory.

### Previously reported, still open
- PSS parameters hard-coded to SHA-384/salt 48 rather than parsed from `RSASSA-PSS-params`.
- PKCS#1 v1.5 acceptance branches and the "mirror that re-signs" rationale.
- `pin_upstream` copied three times; CA bundle read twice per server.
- Three hand-written manifest encoders (explicitly deferred).
- Plaid and Yapily pinning have no integration test.

### Simplicity notes
- `RevocationFacts::Revoked { which: String, serial: String }` and `CrlError::UnsupportedAlgorithm(String)` are stringly-typed.
- `release verify` re-verifies signatures `VerifierRegistry::load` already verified.
- `MergedRegistries` carries four outputs that exist only so the CLI can print; a `Vec<MergeNote>`.
- `upstream_pins_from_pem` (prover) and `crl_ders` (validator) are two hand-rolled PEM splitters next to `rustls-pemfile`.

### Documentation gaps
- `check_revocation` rustdoc should say the chain must already be verified to a trusted root.
- RFC-0016 "Chip revocation" and §10 need the `MASK_CHIP_ID` caveat until fixed.
- No statement of the release key's custody model.
- Schema 5 is a hard break; verifiers on this stack reject every schema-4 deployment, so upgrade order (verifiers last) needs a sentence.
- `registry.example.json` needs placeholder-shaped `upstream_pins` per provider.

---

## #118 — fix: stack review fixes F1–F6

**Scope:** Verkle extension offset `H` and state v3, `merge_all(policy, fragments)`, fail-closed verifier policies, KDS/boot validation, lease renewal and rotation semantics, seal handle v2 and verified identity requests, hygiene (0600, format tags, CI).

**Verdict:** the crypto and trust-boundary fixes (F1, F2, most of F3/F5) are correct and well-tested: the forged-proof regression, fragment self-authorization, KDS chain refusal, genesis gate, flag-checked unseal, handle v2 and overflow tally all have negative tests. F4 is the weak theme: lease `renew`, `list_keys_with_prefix`, `StoreRolledBack`, un-retire refusal, retired-record deletion and consent index cleanup ship with no test that would fail without them. One fail-open path remains in the CLI, and the ops guide still documents the old `attester sign` flags and the old heartbeat quarantine rule.

### New findings

- **[MAJOR][security] Unsigned release fragments merge under `require_production` with only a stderr warning** — `cli/src/main.rs` `load_registries`, `crates/bdp-sync-validator/src/registry.rs` `merge_all`. When the policy registry lists no `release_signers`, every `--release-fragment`'s measurements count. Under `require_production` this satisfies `require_accepted_measurements` with a substituted file's measurements, the F1 BLOCKER scenario one config omission away. Fix: exit 2 when `require_production && unsigned_fragments_accepted && !fragment_paths.is_empty()`, or make `merge_all` return an error.
- **[MAJOR][testability] `SyncHeadStore::renew` and the per-page renewal have no test** — `store/bdp-store/src/sync_head.rs`, `crates/bdp-sync-commitment/src/commitment.rs`. Add acquire → renew → `expires_at` moved; take over → renew fails; a two-page batch with a lease shorter than the page gap.
- **[MAJOR][testability] `list_keys_with_prefix` / `prefix_upper_bound` have no contract test on any backend** — `store/bdp-kv-store/src/lib.rs`, `bdp-kv-store-sql`, `bdp-kv-store-inmemory`. The SQL range query and the all-`0xFF` prefix path are the erasure primitive now. Add `test_list_keys_with_prefix` (exact prefix, `ab` vs `abc`, expired rows excluded, `[0xFF]` prefix) to the contract module and a unit test for `prefix_upper_bound`.
- **[MAJOR][docs] Ops guide still shows the removed `attester sign --enclave-pk/--rm-digest/--measurement` invocation and the "three hex values" flow** — `docs/tee-operations.md` ~89 and ~314; §4.2 is updated but the measurement how-to is not. Rewrite to `--identity-request … --also-measurement "$M"`.
- **[MINOR][security] Host-provisioned certificate tables are not verified at boot, only KDS-fetched ones** — same defect as #114 MAJOR 1, listed here because #118 introduced the asymmetry.
- **[MINOR][security] Seed "wiping" is a plain dead store the optimiser may elide, duplicated four times** — the four server binaries: `seed.fill(0)` and `String::replace_range` are not volatile. Use `zeroize` (already pulled by ed25519-dalek) or add `AttesterKey::from_seed_file(path)` in `bdp-sync-prover` that reads, decodes, builds and zeroizes in one place.
- **[MINOR][testability] `HealthRegistry::with_quarantine`, `StoreRolledBack`, heartbeat retry-without-quarantine, un-retire refusal, retired-record deletion, consent `delete` index cleanup — all untested** — `crates/bdp-grpc/src/health_service.rs` has no test module; `test_retired_epoch_records_are_erased` does not assert the row is gone; the conflict-as-success branch and the reopen refusal have no case.
- **[MINOR][security] `RetentionPolicy::validate` is not a startup failure** — same as #115 MINOR; the four binaries should call `validate()` next to `lease_from_secs`, which does panic.
- **[MINOR][simplicity] Yapily's jurisdiction check is an inline `assert!` in the binary, after the manifest is built, duplicating Teller's `is_jurisdiction`** — `implementations/bdp-yapily/src/bin/yapily-server.rs`. Move into `YapilyConfig::validate`; share the predicate.
- **[MINOR][docs] Ops guide still says the store being "unreachable 10 times" quarantines** — `docs/tee-operations.md` ~1290; add `StoreRolledBack` as its own log line.
- **[MINOR][docs] Stale CRL on the prover now blocks joins, undocumented** — `crates/bdp-sync-prover-snp/src/cluster.rs` uses `AttestationPolicy::production`, which sets `reject_stale_revocation_list`; with `amd_crl_file` set, a list past `nextUpdate` refuses every joiner. The config comment says only "optional".
- **[MINOR][docs] Misplaced rustdoc: `install_configured_registration`'s doc comment now documents `write_identity_request`** — `crates/bdp-sync-prover-local/src/lib.rs`.
- **[NIT][simplicity] `release_fragment` threaded through the match tuple only to be discarded** — `cli/src/main.rs` `let _ = release_fragment;`.
- **[NIT][security] `versioned::deserialize` falls back to untagged bincode for any non-matching prefix, forever** — `store/bdp-store/src/lib.rs`. Practically safe; add a metric on fallback reads or a retirement note, and a test that a legacy blob starting with the magic bytes is handled deterministically.
- **[NIT][simplicity] `SnpConfig::validate` parses `amd_crl_file` twice; `crl_ders` accepts any `-----BEGIN` block type and an empty body** — `crates/bdp-sync-prover-snp/src/lib.rs`, `crates/bdp-sync-validator/src/crl.rs`. A non-CRL file passes startup validation and fails at the first join (AR-2). Parse with `CertificateList::from_der` in `peer_crls`.

### Fixes without a test that would fail without them
- F4 lease renewal (`renew`, the `HasMore` renewal call).
- F4 `list_keys_with_prefix` / `prefix_upper_bound` on any backend.
- F4 heartbeat `StoreRolledBack`; `run` retries on `Err` instead of quarantining.
- F4 `HealthRegistry::with_quarantine` (NOT_SERVING on the transaction service only).
- F4 `rewrap_all` deletes retired records / conflict-as-success; `list_all` skips retired records.
- F4 un-retire refusal in `reconcile`; `after.retired_epochs` drives `retired_ids`.
- F4 consent `delete` pending-index cleanup (only update is tested).
- F4 `RetentionPolicy::validate`, `store_envelope.epoch == 0`, `lease_from_secs(0)`.
- F3 `Proof::read` / `verify_key` depth bound (no proof with 31 internals).
- F2 RA-TLS `local_signing_key` and `crls` in `verify_peer_certificate` (`handshake.rs` never sets them; the policy engine tests cover the rules, the RA-TLS wiring does not).
- F5 `cli attester sign --identity-request` (no CLI test module; JSON round-trip and `--allow-local` gate unverified).
- F1 v2→v3 migration: `v2_state_is_rebuilt_under_the_offset` feeds a v3 body under the v2 magic; corrupt the stored root in the v2 body and assert the rebuilt root is still correct.
- F6 `write_secret_file` (0600, `create_new`).

### Simplicity notes
- Committee-keys block, attester-seed loading/wiping, `write_identity_request` logging and `with_optional_seal_source` wiring are copy-pasted across four server binaries (~40 lines each); a `bdp-sync-prover-local::startup` helper would remove the drift this PR already shows.
- `AttestationPolicy` has six independent `require_*`/`reject_*` booleans and `SourcePolicy` two more; a `Strictness` enum or builder would keep the matrix coherent.
- `KdsClient::get` spawns a thread and sleeps in the retry loop; the `Transient/Permanent` enum plus `Retry-After` parsing is 60 lines for one endpoint.
- `join_rounds.max(1)` in `boot_cluster` is redundant with `validate()`.
- `crl_der` is a thin wrapper kept only for one test.

### Documentation gaps
- `docs/tee-operations.md` old `attester sign` flags and "three hex values"; "store unreachable 10 times" row; `StoreRolledBack` missing.
- Stale-CRL-blocks-joins behaviour of `tee.snp.amd_crl_file`.
- `DeviceSealer` now mixes `FAMILY_ID`/`IMAGE_ID`: every existing sealed cache fails to open after this upgrade; nothing says "all caches invalidate on this release; rolling restart or `allow_genesis` once".
- The v2→v3 Verkle migration changes every account's root; the ops `--after SEQ:ROOT` section does not warn that the first post-upgrade sync reports "does NOT follow" for every account.
- `attester sign` for SNP uses a permissive policy (debug/migration off only); the ops guide 4.2 does not say what is deliberately not checked.
- `cli attester keygen`/`release keygen` now refuse to overwrite (`create_new`); undocumented.

---

## Cross-PR themes

1. **Fixes shipped without tests.** #118's F4 (continuity/rotation) has no test that would fail without it, and #113/#115 each list the same gap from their side. The one-way retirement and the ledger brick (#115 MAJOR 3) is a regression that a single "fresh deployment with `retired_epochs = [1]`" test would have caught.
2. **One config omission from fail-open.** Unsigned fragments under `require_production` (#118), `--after` without a commitment (#113), a `--registry` file that is really a fragment (#117), `RetentionPolicy::validate` inside the janitor (#115/#118), the lazy dev-SRS install (#112). Each is "works unless the operator forgot X"; the production policy should refuse the omission rather than warn.
3. **Disclosed is not enforced.** `peer_measurements` (#111), the committee pin (#116), `store_envelope.enabled` (#112), `platform_tcb` (#111): the manifest and registration carry values a verifier either cannot check or that the prover does not enforce. Either verify them or say in the RFC that they are informational.
4. **Host-controlled inputs to verifier checks.** `MASK_CHIP_ID` (#117), a host-provisioned chain (#114), `SEV_FEATURES` in the launch digest (#114), the writer's clock in lease expiry (#113). The revocation bypass is the one that defeats a stated trust condition.
5. **Four-binary copy-paste.** Envelope wiring, heartbeat/head-store wiring, attester seed handling, committee keys, identity request writing, retention config: each is duplicated four to eight times, and #118 already shows drift (Yapily's jurisdiction check vs Teller's). One `bdp-sync-prover-local` or `bdp-store` startup helper per concern.
6. **Docs drift behind #118.** `attester sign` flags, the heartbeat quarantine row, the `seal_id` "cannot reconstruct" promise in the proto, `reference-guest.json`'s "warns" comment, RFC-0013's parity claim. Every one is a place where the fix changed behaviour and the text that operators or implementers read did not follow.

## Suggested follow-up grouping

Not started; proposed as the next fix stack on top of `stack/8-review-fixes`.

- **F7 fail-closed edges (security):** unsigned fragments under `require_production`; `--after` without commitment; refuse `--registry` with `signatures`; `MASK_CHIP_ID` → `ChipIdMasked` plus VCEK `hwID`; verify provisioned chains at boot; KDS body cap, `https_only`, no redirects; `RetentionPolicy::validate` at startup; SRS generator check; SRS "explicitly installed" flag.
- **F8 rotation/retention correctness (store):** pending age from `updated_at`; sweep whenever the retired set grew; never-open retired epoch validated before the ledger write; `Conflict { current: None }` as success; `KeyRetired` → NOT_FOUND; eraser checks the lease.
- **F9 tests for F4 and the untested negatives:** the "Fixes without a test" list in #118, the seal-source branches (#116), the depth bound, the pinning hostname case, the zero-chip-id case.
- **F10 committee pin and proto contract (seal):** `fs_committee { id, handle_dst, group_keys }` in the registry with `UnknownCommittee`; proto/rustdoc `seal_id` wording; DST validation; 96-byte key check.
- **F11 docs and release process:** ops guide corrections listed above; release environment gate and custody model; VLEK/MASK_CHIP_ID and CA-bundle notes; cache invalidation and v3 root change in the upgrade section.
- **F12 simplification (optional, larger):** startup helpers for the four binaries; CLI calling the registry's policy derivation; single signing entry point; SRS through `VectorCommitment` instead of a static.
