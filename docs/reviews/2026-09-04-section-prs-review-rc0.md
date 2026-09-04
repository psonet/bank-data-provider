# Section PR review, round 3: #111–#118 at `v3.0.0-rc.0` (2026-09-04)

Re-review of the eight section PRs after the F7–F11 fixes and the F9 tests
were landed in the PRs themselves and merged forward. Reviewed at `d858f5a`
(top of `stack/8-review-fixes`, briefly tagged `v2.3.0-rc.0`); the release
candidate was retagged `v3.0.0-rc.0` = `fcb88eb`, which adds only the
OVMF path fix (`/usr/share/ovmf/OVMF.amdsev.fd`) the first release run
failed on. Eight reviewers, one per PR,
read the PR's range and re-checked every claim at the top of the stack;
the lead verified every MAJOR by reading the code. Each reviewer also
audited the hand-resolved forward merges for damage.

Lenses: simplicity, testability, security, documentation gaps. Tags are
`[SEVERITY][LENS]`, SEVERITY in BLOCKER / MAJOR / MINOR / NIT.

Companion files: `2026-09-03-tee-stack-review.md` (round 1) and
`2026-09-03-section-prs-review.md` (round 2, whose findings this round
marks RESOLVED or OPEN).

## Summary

No blocker. Of round 2's twenty MAJORs, all twenty are resolved. Round 3
finds seven MAJORs, five of them introduced by the round-2 fixes or by the
docs written for them, and one confirmed test that cannot fail. Everything
else is MINOR or NIT. The forward merges are clean in code; the damage is
confined to a handful of stale doc paragraphs.

| PR | Section | MAJOR | MINOR | NIT | Headline |
|----|---------|------:|------:|----:|----------|
| #111 | tee: attestation plane, identity | 0 | 0 | 3 | nothing regressed; six round-2 MINORs still open (none were in scope) |
| #112 | commitment: SRS, envelope, stem tree | 0 | 5 | 3 | fixes correct and complete; blst subgroup check and `ffi` exports never compiled in CI |
| #113 | store: continuity, leases | 2 | 4 | 3 | the new far-future lease rule has zero skew tolerance (a reader whose clock is behind steals fresh leases); §8.1 "delete the row" recovery trips the regression guard |
| #114 | tee: KDS fallback, registry | 0 | 4 | 2 | fixes and merge sound; VLEK wording in three docs is wrong (a VLEK table verifies and boots; verifiers refuse it later) |
| #115 | store: rotation, erasure, retention | 3 | 6 | 2 | never-open heuristic wedges a pre-ledger store; a retired consent cannot be deleted through the service; "the next sweep deletes it" is false |
| #116 | seal: batch seal, attester model | 0 | 5 | 2 | pin cross-check agrees byte for byte; handle-message spec in module doc and plan is the v1 form |
| #117 | tee: trust conditions | 0 | 4 | 4 | both MAJORs closed for real; VLEK rationale in docs contradicts the `sev` crate |
| #118 | review fixes, merges | 2 | 5 | 3 | heartbeat retry test passes on the pre-fix code; stale "retirement erases what the sweep missed" paragraph survived the merge |

## Lead verification

- #114 MAJOR "VLEK host with provisioned table can no longer boot": NOT confirmed. verify_snp_report checks roots.trusts(ark) (AMD ARK is shared by VLEK chains), sev Chain::verify() accepts an ASVK intermediate, certificate_hw_id returns Ok(None) without the extension. A VLEK deployment boots; production verifiers then refuse it (SigningKeyNotSupported). Residue: docs say "which this stack does not verify" (ops Known gaps) and lib.rs rustdoc "VLEK accepted" — MINOR docs.
- #113 MAJOR "far-future rule has zero skew tolerance": CONFIRMED by reading sync_head.rs acquire: expires_at = holder_now + L; test expires_at > reader_now + L ⇔ holder_now > reader_now. My fix (d46b75b) is defective; needs tolerance (e.g. now + 2·lease_secs) and boundary tests.
- #113 MAJOR "§8.1 delete-the-row recovery trips StateRegressed": CONFIRMED (current() → genesis; acquire_head compares sequence 0 < seen).
- #112 MINOR "coalesce turns Removed→Added / Modified→Added into an unverifiable Added": the sequences cannot occur from the adapter — diff_page yields Added only for keys absent from the previous snapshot (so a later page yields Added again, never Modified-then-Added), and Removed changes are appended after all pages. Keep as NIT (defensive mapping to Modified is cheap).
- #115 MAJOR 1 "never-open heuristic wedges a pre-ledger store": CONFIRMED by reading activate (envelope.rs ~1178): `after.kek_ids` has no entry for an epoch sealed before the ledger existed, so it is retired without deriving; its records become WrongKek (INTERNAL, list_all fails), not KeyRetired.
- #115 MAJOR 2 "retired consent undeletable": CONFIRMED (bdp-core consent.rs delete_consent: get_by_id → None → ConsentNotFound before the eraser runs; consequence of get→None from 42734f0).
- #115 MAJOR 3 "next sweep deletes it is false": CONFIRMED (sweeping = rewrapped_through < current || retire_after_sweep non-empty || retired set changed; none holds on the boot after a recorded retirement).
- #118 MAJOR "heartbeat retry test inert": CONFIRMED (test injects 4 failures; the stack/7 loop quarantined at failures >= 10, so it passed before the fix).
- #118 MAJOR docs "retiring an epoch whose sweep never completed is allowed…" still in ops 6.4 (~line 895) below the re-wrap-then-retire rule: CONFIRMED.

---

## #111 — feat(tee): attestation plane and stable enclave identity (RFC-0008, RFC-0009)

**Scope:** range `origin/feat/add-fingerprinting..origin/stack/1-tee-attestation-identity` (20 commits, 75 files); status checked in the working tree at `stack/8-review-fixes`. Ran `cargo test -p bdp-sync-prover-snp` (28 passed, incl. the three `cluster::tests` boot-order tests and four `seal::tests`).

**Verdict:** Still mergeable. Nothing #111 introduced was broken by the later fixes; the peer path, seal, RA-TLS binding and registration verification read correctly and the RFC-0009 text was updated to match the F3 behaviour (`allow_genesis`, ID-block sealing, flag equality on unseal). Of the eight previous findings, one is resolved by a later fix, one is resolved at the doc level, and six are unchanged — all MINOR/NIT, none was in the F7–F11 plan. One small merge artefact in the ops guide.

### Previous findings

- **Disclosed `peer_measurements` ≠ enforced admission list** — OPEN (code), partially addressed (docs). `crates/bdp-sync-prover-snp/src/cluster.rs:214-218` still appends the instance's own measurement silently; every binary still stamps `tee.snp.peer_measurements` into the manifest regardless of platform (`implementations/bdp-mock/src/bin/mock-server.rs:254-258`, plaid:277, teller:284, yapily:289) while `crates/bdp-sync-prover-local/src/lib.rs:188-199` never enforces it for Local. Docs now say "own measurement always allowed" (`docs/tee-operations.md:368-370`, `docs/rfc/0009-stable-enclave-identity.md:152`), but the rustdoc/proto still promise the false converse "empty when the instance distributes no key" (`crates/bdp-sync-prover/src/manifest.rs:137-139`, `crates/bdp-sync-prover-snp/src/lib.rs:153-155`, `attestation.proto:78`). Minimum fix: correct those three sentences to "own measurement always admitted; whether a listener runs is not disclosed".
- **Registration `platform_tcb` signed but checked by nobody** — OPEN. `crates/bdp-sync-prover/src/registration.rs:236-262` (`certifies`) and `crates/bdp-sync-validator/src/registration.rs:168-192` (`verify_registration`) compare key, measurement, `rm_digest` only. Not documented as informational anywhere (`docs/tee-operations.md:431`, `605-611` list it among the signed fields without saying it is unchecked).
- **Every RA-TLS connection verifies the peer certificate twice** — OPEN. `crates/bdp-ra-tls/src/tls.rs:49-63` (`check` drops the `PeerIdentity`), `tls.rs:178-184` (`peer_identity` re-runs `verify_peer_certificate`), called from `join.rs:76` and `join.rs:208`.
- **CLI reports a malformed registration as "none (unregistered deployment)"** — OPEN, partially mitigated. `cli/src/main.rs:1883-1885` still maps a wrong-length `attester_public_key` to `None` via `try_into().ok()?`, reaching `cli/src/main.rs:2527`. Since F2 that branch fails the policy under `--require-production` or `--trusted-attester` (`main.rs:2528-2530`), so the exit-0 case is now only the fully permissive run. `InvalidAttesterKey` exists at `crates/bdp-sync-validator/src/registration.rs:147,178` and is never reached from the CLI.
- **`SourcePolicy::permissive()` still rejects unknown `build_profile`** — OPEN. `crates/bdp-sync-validator/src/manifest.rs:448-456` pushes `UnknownBuildProfile` unconditionally; `permissive()` at `:374` has no switch for it and no test names the case (`test_permissive_policy_accepts_mock` at `:915` only).
- **`TeeConfig` accepts the other profile's keys silently (AR-2)** — OPEN. `crates/bdp-sync-prover-local/src/lib.rs:192-198` dispatches on `platform` and never inspects the unused section; no `TeeConfig::validate` exists (`config.rs` has only `sealing_key()`/`sealing_key_is_zero()`).
- **Proto/RFC "removed from the wire" wording (NIT)** — OPEN. `attestation.proto:119,167-169` ("Removed by RFC-0008"), `docs/rfc/0008-tee-attestation-plane.md:141,255`.
- **Three private `push_u32`/`push_len_prefixed` copies (NIT)** — RESOLVED (partly). `domain.rs:61` is now `pub(crate)` and used by `manifest.rs:26` and `registration.rs:30`; two private `push_u32` remain (`manifest.rs:28`, `registration.rs:214`). Accept.

Previously reported, still open (one-liners, all confirmed): `RegistrationPayload::from_bytes` pre-allocates from the untrusted count (`crates/bdp-sync-prover/src/registration.rs:167,172`; only operator files reach it — the wire path in the CLI builds `DisclosedRegistration` from proto fields — so low risk); `transaction_service.rs` has no test module; enforced/disclosed lists are two copies; prover calls raw `sign()` (`prover.rs:202,236,303`), `sign_tagged` unused in production; `RegistrationSlot` still `Arc<RwLock<Option<_>>>` (`registration.rs:413-415`); `AttestedBatchCommitment.rm_digest` still carried (`attestation.rs:186`).

### New findings

- **[NIT][testability] `hex_decode` panics on non-ASCII config input** — `crates/bdp-sync-prover-snp/src/lib.rs:695-704`. `&t[i..i + 2]` slices a `&str` by byte index; a multi-byte character with an even total length (e.g. `"€a"`) panics on a char boundary instead of returning `None`. Startup-only, operator input, so a panic rather than the `SnpError::Config` the caller expects. Use `hex::decode` (workspace dependency) or iterate `as_bytes()`.
- **[NIT][docs] Manifest schema references drift** — `docs/tee-operations.md:159` says `peer_measurements` is "part of the runtime manifest (schema 2)"; the manifest is schema 5 (`crates/bdp-sync-prover/src/manifest.rs:52`). RFC-0008 now explains the schema history (`0008:…` "Later RFCs appended fields under new schema versions"), so the ops guide should say "since schema 2" or drop the number.
- **[NIT][docs] RFC-0009 config sample is incomplete** — `docs/rfc/0009-stable-enclave-identity.md:144-155` lists five keys; the prose two paragraphs later relies on `allow_genesis`, `peer_tcb_floors`, `amd_crl_file` (`:166-177`) which the sample omits. The ops guide block at `docs/tee-operations.md:1627-1650` is complete; reference it or copy it.

No new MAJOR. The parts a MAJOR would have to live in were read end to end: TLS handshake signatures are verified with ring's algorithms (`tls.rs:80-96,118-134`), the evidence binding is `SHA-512(DST‖0x14‖tls_pk‖rm_digest)` checked against the verified report (`verify.rs:108,161-163`), `required_rm_digest` is enforced both ways (`verify.rs:177-183`, `cluster.rs:231`), the seed is released only after the handshake enforced the policy (`join.rs:204-208`), unseal refuses foreign flags (`seal.rs:257-262`), and a peer-provided seed is re-bound by a fresh IDENTITY report before use (`cluster.rs:173`).

### Merge-forward damage

- `docs/tee-operations.md:632` — the F6 `ffi` doc commit (`f5b7403`, forward-merged from stack/1) fused two paragraphs into one 230-char line and doubled a word: "…the release signing key key signed (section 10), not from a file someone handed you. The library is `bdp-sync-validator`; the C FFI (built with …". Re-wrap and delete the duplicate "key".
- Nothing else found: no duplicated paragraphs or headings in RFC-0008/0009, the ops guide, the design doc, README or `.ai-project/data-privacy-security.md` (checked by line/heading dedupe); no duplicated test names; each binary calls `build_enclave`/`install_configured_registration` exactly once; the RFC-0008/0009 edits made after stack/1 (F3 `allow_genesis`, ID-block sealing, `attester sign` verifying the document) match the code at `cluster.rs:153-161`, `seal.rs:113-124`, `cli/src/main.rs:951-1052`.

### Documentation gaps

- **Resolved since last review:** the verification-cache bound ("for as long as the CRL consulted in step 2 is current", `docs/tee-operations.md:628-630`); replay/continuity for verifiers (`docs/tee-operations.md:619-626`, step 7); fork recovery is now mostly moot with `allow_genesis = false` by default (`docs/rfc/0009:166-168`, `docs/tee-operations.md:137-140`), and the rotation/scale-in table at `docs/tee-operations.md:407-408` says how to re-genesis.
- **Still open:** `platform_tcb` in the registration — what it records and that nothing checks it; the manifest/proto rustdoc claim about an empty `peer_measurements` list (see first previous finding); Yapily sandbox-vs-production credential under `--require-production` (no change in `docs/tee-operations.md`); rustdoc for `TeeConfig::parse_sealing_key` now says it panics (`config.rs:300-304`) but not that it is mock-only; `PeerPolicy::permissive()` (`verify.rs:37-38`) still fetches AMD roots without saying so.

---

## #112 — feat(commitment): pinned SRS, consent store envelope, Verkle stem tree (RFC-0010, RFC-0011)

**Scope:** the four 2026-09-04 fix commits (`97ee2bb` generators + explicit install, `4445fc6` coalesce, `fc32240` docs, `c6399d9` fmt) on top of the stage 1/2 work; `ffi` feature and the pr.yml trigger arrived via merges from stack/1 (`792733b`, `9e3edb5`), not as #112 commits. Status checked at `d858f5a` (= `origin/stack/8-review-fixes`). CI: green at the #112 head (run 33823861087) and at #118's last completed push (33826657624); no cargo run needed.

**Verdict:** The fixes are correct and complete for what they set out to do. The explicit-install gate missed no caller: the only proof verifiers are the CLI (installs at `cli/src/main.rs:1523`, reached by both subcommands via `srs_spec` at :1452/:1482) and the C ABI (documented); the four server binaries install at startup and feed the returned digest into the manifest, so the prover side never depends on the lazy default. The ceremony SRS now actually drives prove/verify and pins the digest. Residual gaps are all MINOR: the coalesce table has one wrong row, two of the fixes (blst subgroup, `ffi` exports) are never compiled in CI, and the FFI has no real-SRS input path in practice.

### Previous findings
- **Ceremony SRS never runs commit/prove/verify [MAJOR]** — RESOLVED, `97ee2bb`. `crates/bdp-sync-commitment-verkle/tests/ceremony_srs.rs:40-80` installs the ceremony head first in its own binary, asserts digest `2139…` (:24-25), then membership/absence/wrong-value/stale-root. Runs under `cargo test --workspace` (`.github/actions/rust-test/action.yml:28`). Caveat: arkworks backend only (see new finding on `blst`).
- **One key on two pages → two `Added`** — RESOLVED, `4445fc6`. `coalesce_changes` `crates/bdp-sync-commitment/src/commitment.rs:265-299`, applied at :316; end-to-end test `tests/commitment_guard.rs` `test_a_key_reported_on_two_pages_is_proved_once_with_the_last_content` (differing content, checks `curr_proof` opens the root). One row of the table is wrong — see new findings.
- **SRS base points unchecked** — RESOLVED. `kzg.rs:391-397` `has_standard_generators` in `is_consistent`; enforced at install (:534); `test_setup_on_a_scaled_base_point_is_rejected` (:1787) covers both G₁ and G₂ scaling.
- **Verifier-side lazy dev-SRS** — RESOLVED. `BLS12_381_SRS_EXPLICIT` / `explicit_srs_digest` `kzg.rs:580-586`; `proof.rs:129-141` (`SrsNotInstalled` from both `check_srs_digest` and `verify_change_proof` :171); `validator/src/lib.rs:119` gates `verify`. `check_srs_digest` no longer installs anything.
- **blst skips G1 subgroup check** — RESOLVED in code (`blst_backend.rs:69`, `:173` for G2) but neither compiled nor tested in CI (new finding).
- **`store_envelope.enabled` not disclosed** — RESOLVED as a documented decision: RFC-0010 `:158-165`, `envelope.rs:305-310`.
- **Canonical SRS digest never given in full / Lagrange dependency unstated** — RESOLVED. `docs/tee-operations.md:1075-1086` + the pinning test.
- **Sealed consent-store wiring ×8** — OPEN. No commit in the range touches `implementations/*/src/bin/*` wiring.
- **`--srs-sha256`/`--srs-format` without `--srs`** — RESOLVED, `cli/src/main.rs:647-655` (exit 2).
- **`warmup_srs` dead** — RESOLVED; removed from `lib.rs` and `blst_backend.rs`, no callers at HEAD.
- **`test_srs_digest_check` ordering / `InvalidRoot{prev_commitment_root}` unreached** — half. Ordering RESOLVED (`proof.rs:373` `ensure_dev_srs`). `InvalidRoot { what: "prev_commitment_root" }` (`proof.rs:198`) still has no test — OPEN (NIT).

Previously reported, still open:
- `s3://` documented — RESOLVED (RFC-0010 `:66` "https:// URL (S3 through its https endpoint)", ops `:1060-1064`).
- Source URL logged / `SrsSpec` derives `Debug` — OPEN (`srs_source.rs:51`, `:227` `source = %spec.source` at info, `:142`/`:183` in `SrsError::Source`). Now sharper, see new findings.
- `format` defaults to `embedded-dev`; `load_srs` returns dev before looking at `source`/`sha256` — OPEN by design, now documented (`srs_source.rs:172-177`).
- `is_consistent` checks τ¹ only; `bdp-srs-bin` Lagrange half unchecked — OPEN (`kzg.rs:401-406`; `from_canonical_bytes` :375 → `try_deserialize_srs` :692, no cross-check). Covered by the pin on the config path; on the FFI path the caller must pin.
- Whole sync buffered in `pending`, memory undocumented — OPEN (RFC-0010 `:205` says "held back" only).
- `list_all` fails the namespace on one undecryptable record — OPEN (`store/bdp-store/src/envelope.rs:670-671`, only `KeyRetired` tolerated).
- `from_state` trusts the blob; `Proof::read` accepts trailing bytes — OPEN (`verkle/src/lib.rs:342` reads from a `Cursor` and never checks the remainder; `tree.rs:233-268`).
- `install_srs_from_spec` / `AlreadyInstalled` / HTTP untested — partly. `AlreadyInstalled` now tested (`kzg.rs:1819-1830`, `ceremony_srs.rs:50-54`); `install_srs_from_spec` itself and the HTTP branch still have no test (`srs_source.rs` tests `:258-296` cover parse and file-load only).
- Simplicity notes: `parse_srs(_, EmbeddedDev)` ignores input (`srs_source.rs:126-128`) OPEN; `CommitmentBatchInfo` pub fields (`commitment.rs:80-86`) OPEN; `KzgSrs` pub fields (`kzg.rs:319-325`) OPEN; CLI counts every `Ok` as verified (`main.rs:2106`) OPEN but now acceptable since ADDED-without-absence is an `Err`.
- Doc gaps: fetch timeout/size — RESOLVED (`srs_source.rs:135-139`); `check_srs_digest` side effect — RESOLVED (gone); `EnvelopeKvStore` delete/keys/default — RESOLVED (`envelope.rs:305-310`, `:333-337`); RFC-0010 pin-as-only-control — RESOLVED (`:76-82`); RFC-0011 one-key assumption — RESOLVED (`:101-109`).

### New findings
- **[NIT][testability] (reported MINOR; downgraded, see lead verification) `coalesce_changes` maps `Removed→Added` / `Modified→Added` to an `Added`** — `crates/bdp-sync-commitment/src/commitment.rs:282-288`. The `(_, later)` arm keeps `Added` when the earlier report was `Removed`/`Modified`; pass 1 (`:316-346`) then takes a *membership* proof for it, while the validator checks an ADDED `prev_proof` as an *absence* proof (`validator/src/proof.rs:195-205`) → `PreviousProofInvalid`. A provider that deletes and re-creates a record within one sync produces an honest change that fails. Pre-existing in stage 1, but the table is the place to fix it: map `(Some(Removed|Modified), Added(tx))` → `Modified(tx)` and add the case to `coalesce_added_then_modified…`.
- **[MINOR][testability] The blst subgroup fix is never compiled or exercised in CI** — `blst_backend.rs:69,173`. No workspace member enables `blst` by default (only `bdp-mock`'s optional feature) and CI runs `cargo test --workspace` only, so `ceremony_srs.rs` and the subgroup rejection never run under the production-intended backend, and no test feeds an on-curve/off-subgroup point to either backend. Add `cargo test -p bdp-sync-commitment-verkle --features blst` to `rust-test` and one vector test asserting both backends reject the same bytes.
- **[MINOR][testability] `ffi` exports are compiled nowhere** — `validator/src/lib.rs:137-178`, `signature.rs:341,412`. Everything C-facing is `#[cfg(feature = "ffi")]`, and neither `rust-test`, `build-binaries` nor `release.yml:152` enables it, so `bdp_install_srs`/`bdp_verify_*` can rot silently. Add `cargo check -p bdp-sync-validator --features ffi` to the lint job.
- **[MINOR][docs] The FFI has no practical path to a real SRS** — `validator/src/lib.rs:143-164`, `README.md:95-100`. `bdp_install_srs` accepts only `bdp-srs-bin` bytes, and nothing in the repo produces them from the ceremony file (`generate-srs` writes only the dev SRS to fixed paths; the CLI has no export). A C consumer can in practice only call `bdp_install_dev_srs`. Either accept the ceremony JSON in the C ABI, add a `cli srs export`, or document the Rust one-liner (`parse_ethereum_kzg_json(..)?.canonical_bytes()`) in the README.
- **[MINOR][security] Presigned/tokenised SRS URLs reach logs and error strings** — `srs_source.rs:227` (`source = %spec.source`, info), `:142`/`:183` (`SrsError::Source { location }`), `SrsSpec: Debug` (`:51`). The docs now recommend S3 "through its https endpoint", where a presigned URL carries the signature in the query string. Log scheme+host+path only and strip the query in the error (DH-2).
- **[NIT][simplicity] `install_embedded_dev_srs` deserialises the dev SRS on every call** — `kzg.rs:554`. `OnceLock::set(embedded_dev_srs())` evaluates the parse even when the slot is filled. `bls12_381_srs()` already install-or-returns, so `if bls12_381_srs().digest() == dev { EXPLICIT.store(true); Ok(dev) } else { Err(AlreadyInstalled) }` is the whole function.
- **[NIT][simplicity] `verify` / `bdp_verify_proof` fold "no SRS installed" into `false`/`0`** — `validator/src/lib.rs:119`, `:178`. A consumer that forgot the install sees the same result as a forged proof. Return a distinct code (e.g. `-1`) from the C ABI, or at least say so in the header comment (README does; the rustdoc on `verify` does not).
- **[NIT][simplicity] `coalesce_changes` warns on every overlapping page** — `commitment.rs:292-297`. A provider whose pagination always overlaps will emit this every sync; `info!` plus a metric counter fits better.

### Merge-forward damage
- None found. Each fix symbol has exactly one definition at HEAD (`install_embedded_dev_srs` `kzg.rs:552`, `explicit_srs_digest` `:580`, `coalesce_changes` `commitment.rs:265`, still called at `:316`); the dedupe test is present in `commitment_guard.rs`; `README.md` carries `bdp_install_srs`; the ops guide SRS section (`:1060-1105`) reads consistently. Post-PR diffs to `kzg.rs`, `proof.rs`, RFC-0011 are #118's `H` offset, `MissingPreviousProof` and v3 migration — consistent with, not contradicting, the fix text.

### Documentation gaps
- Registry examples still use placeholder `61c0…` (`docs/tee-operations.md:657`, `docs/rfc/0013-…:118`, `validator/src/registry.rs:12,995`) while §7.1 (`:1081-1086`) tells operators the value to pin is `2139…`. Use the real digest in the example or label the placeholder.
- RFC-0010 milestone (`:212-214`) still describes the ceremony check as the pairing identity only; add "on the standard generators" to match `:76-82`.
- `verify`'s rustdoc (`validator/src/lib.rs:~100-118`) should state the `SrsNotInstalled → false` folding, as the README does.
- The `bdp-srs-bin` producer (or its absence) is undocumented anywhere the format is named (RFC-0010 `:68`, ops `:1683`, CLI help).

---

## #113 — feat(store): state continuity — CAS, sync leases, sequence, quarantine (RFC-0012)

**Scope:** range `origin/stack/2..origin/stack/3` (5 commits; one fix commit `d46b75b` on 2026-09-04), re-checked at `stack/8-review-fixes` (`v2.3.0-rc.0`). Files read: `store/bdp-store/src/{sync_head,heartbeat}.rs`, `crates/bdp-sync-commitment/src/{commitment,store}.rs`, `tests/commitment_guard.rs`, `crates/bdp-grpc/src/{health_service,transaction_service,error}.rs`, `cli/src/main.rs`, `store/bdp-kv-store*/`, ops guide §8, RFC-0012, data-flow doc. No cargo run: every claim below is by reading the code path.

**Verdict:** Both previous MAJORs are resolved and the F4 tests now pin the behaviour they were missing. The far-future-lease fix, however, is unsound as written: `expires_at > now + lease_secs` is exactly `holder_now > reader_now`, so any instance whose clock is even one second *behind* the holder's steals a freshly acquired or freshly renewed lease (and renewal happens on every page). CAS keeps the head safe, but the lease stops meaning anything under ordinary NTP jitter, and the documented recovery for a stuck lease ("delete the row, it resumes at the same sequence") is wrong and trips the 8.3 regression guard. One new MAJOR (code), one MAJOR (docs), rest MINOR/NIT.

### Previous findings

New findings (first review):
- **`--after` fails open without a `SyncCommitment` (MAJOR)** — RESOLVED, `d46b75b`. `cli/src/main.rs:2155-2170` adds the `else` branch that sets `source_policy_failed` when `after_head.is_some() || require_production` and the root is empty; `:2651-2654` exits 1 on it. Every exit path checked: `Some(Err)` exits 1 at `:1942`, `None => break` reaches the check, `require_production` is the OR-ed value from `:1503`. Untested (see new findings).
- **#118 fixes have no tests (MAJOR)** — RESOLVED on `stack/8` (`d858f5a` merge of `tmp/stack8-tests`). `sync_head.rs:293-334` (`test_renew_moves_expiry_forward_and_bumps_version` asserts `expires_at == 190` and version bump; `test_renew_after_takeover_fails_and_does_not_touch_head` asserts the conflict and that the record is byte-identical), `heartbeat.rs:303-324` (`StoreRolledBack` via delete+put → version 1 < expected 3), `heartbeat.rs:381-410` (`FlakyStore` fails 4× then succeeds; asserts failures exhausted **and** not quarantined, so both "return on Err" and "quarantine on Err" regressions would fail), `commitment_guard.rs:854-916` (lease 3 s, page 4 s, gap 1 s; without renewal `other.load_changes` would acquire — pins the fix), `health_service.rs:318-362`. All five actually pin the behaviour.
- **Far-future lease locks an account fleet-wide (MINOR)** — RESOLVED in the sense requested (`sync_head.rs:69`, ops 8.1 `docs/tee-operations.md:1153-1159`), but the rule introduced is itself defective — see new findings.
- **Quarantine gates `ListTransactions` only (MINOR)** — OPEN. `grep is_quarantined crates/bdp-grpc/src/consent_service.rs` is empty; only `transaction_service.rs:222`. §8.4 (`tee-operations.md:1216-1222`) does not name the residual.
- **Ops log table "unreachable 10 times" (MINOR)** — RESOLVED. `tee-operations.md:1716` now says the heartbeat retries and quarantines nothing; `:1715` is the `StoreRolledBack` row.
- **§8 preconditions unstated (MINOR)** — RESOLVED by new §8.5 (`tee-operations.md:1229-1244`), but its "Clocks" bullet states a bound the code no longer honours (new finding).
- **Heartbeat/head-store wiring ×8 (MINOR)** — OPEN. `Heartbeat::new` and `SyncHeadStoreKv::new` twice each in all four binaries (`teller-server.rs:571,610,647,699`; same shape in plaid/yapily/mock).
- **Test-only public API (MINOR)** — OPEN. `heartbeat.rs:66,82,87` (`with_id`, `expected_version`, `clone_with_store`); `inner_ref` used at `commitment_guard.rs:920`.
- **TTL-expiry CAS tests wall-clock (NIT)** — OPEN. `bdp-kv-store-inmemory/src/lib.rs:239` (40 ms), `postgres_integration.rs:378` (1500 ms).
- **In-memory `put_if_version` never evicts (NIT)** — OPEN. `bdp-kv-store-inmemory/src/lib.rs:146-166` has no `retain`; `put` at `:104` does.
- **`parse_after` accepts wrong-length root (NIT)** — RESOLVED, `cli/src/main.rs:634-640`.
- **Heartbeat backoff has no jitter (NIT)** — OPEN, `heartbeat.rs:198`.

Previously reported, still open (all still OPEN at top of stack):
- `TransactionGrpcApi::new` defaults `Quarantine::new()` — `transaction_service.rs:86`.
- gRPC mapping tests for `SyncInProgress`/`Quarantined`/`StateRegressed` — none in `error.rs` test module (`:290-375`).
- PostgreSQL two-writer race and `SyncHeadStoreKv` on PostgreSQL — `postgres_integration.rs` has no sync-head test (only `test_pg_cas_expired_rows`).
- Spurious `SyncInProgress { retry_after_secs: 1 }` after two conflicts — `sync_head.rs:118-122`.
- `instances` namespace has no TTL (`teller-server.rs:109`), `seen` map unbounded (`commitment.rs:156`).
- `sync_state_store.store` before `advance` — `commitment.rs:566-590`; in-flight syncs still advance after quarantine flips.
- `unix_now()` now ×3 (`commitment.rs:191`, `heartbeat.rs:210`, `eraser.rs:16`); `beat` returns `RecordLost` when already quarantined (`heartbeat.rs:112-114`); `SyncHead.cursor`/`commitment_root` never read (only `.head.sequence` is, `commitment.rs:223-239,579`); `RetryInfo`/FFI version constant unchanged.

Simplicity notes:
- Envelope `get_versioned`/`put_if_version` no production caller — RESOLVED by #115 (`envelope.rs:800,905,927`).
- `filter(|l| l.holder != holder)` dead — OPEN `sync_head.rs:63`. `HeadHandle.head.lease = None` invariant — OPEN `:107-108`. `updated_at`/`Beat.at` informational — OPEN.

Documentation gaps:
- `put_if_version` ABA/non-atomic conflict rustdoc — RESOLVED `bdp-kv-store/src/lib.rs:81-86`.
- `acquire` "whose clock" — RESOLVED `bdp-sync-commitment/src/store.rs:118-123`.
- data-flow §5.5 plaintext key — RESOLVED `data-flow-and-classification.md:439-443`.
- Abandoned stream holds the lease — RESOLVED RFC-0012 `:88-99`, ops 8.1 `:1145-1151`.

### New findings

- **[MAJOR][security] The far-future rule has zero skew tolerance and turns "clock behind" into lease theft** — `store/bdp-store/src/sync_head.rs:69`. A live lease is written as `expires_at = holder_now + lease_secs` (`:97`, and again on every page by `renew`, `:162`). The reader's test `expires_at > reader_now + lease_secs` therefore reduces to `holder_now > reader_now`: any instance whose clock is ≥1 s behind the holder's sees every freshly acquired or freshly renewed lease as "stale" and takes it over. The old defect (clock ahead by X locks an account for X) is replaced by one in the other direction (clock behind by X steals every lease of every account within X s of each grant, re-opened per page). CAS on `advance`/`renew` still prevents two commitments, so the victim fails with `TemporarilyUnavailable` at its next page and the provider is hit twice — availability and duplicate work, not integrity, hence MAJOR not BLOCKER. Under SNP the host controls guest time (§8.5 says so), so this is also the abuse case: a slow clock is enough to pre-empt any sync. Fix: compare against `now + lease_secs + tolerance` (a fixed allowance, e.g. another `lease_secs`, or a `commitment.max_clock_skew_secs`), and make the rustdoc/ops text state the real bound.
- **[MAJOR][docs] The stuck-lease recovery in §8.1 is wrong and trips the 8.3 guard** — `docs/tee-operations.md:1156-1159` ("delete its `sync_heads` row … the next sync re-creates it at the same `sequence`"). Deleting the row makes `current()` return `SyncHead::genesis()` (`sync_head.rs:44`), so the next sync restarts at sequence 1, and `acquire_head` (`commitment.rs:221-241`) compares `0 < seen` on every instance that had advanced that account and refuses with `StateRegressed` (`FAILED_PRECONDITION`) until those instances restart. An operator following the text gets a refused account and a fork at sequence 1. Fix the text: either "rewrite the row with `lease = null`" (keeps sequence/root; needs a small CLI or SQL recipe since the value is bincode) or "delete the row **and restart every instance** (8.3); the account restarts at sequence 1".
- **[MINOR][security] The rule assumes every instance shares `lease_secs`; nothing enforces it and the rollout procedure is undocumented** — `sync_head.rs:64-65` (comment), `docs/tee-operations.md` (no procedure). An instance with a *smaller* `commitment.sync_lease_secs` than its peers treats each of their fresh leases as far-future and steals them, so lowering the setting by rolling restart breaks exclusion for the whole rollout; raising it is safe. State in §8.5 or the config comment that a decrease requires a stop-all/start-all, or size the tolerance so a one-step change cannot cross it.
- **[MINOR][testability] The far-future test does not touch the boundary** — `sync_head.rs:277-290` uses a 24-hour skew and a same-clock live lease. Add: `expires_at == now + lease_secs` honoured; `now + lease_secs + 1` (after the fix, `+ tolerance + 1`) stolen; a 1-second-behind reader still refused. As written, the MAJOR above would pass this test.
- **[MINOR][testability] The `--after` fix and `parse_after` have no test and cannot be unit-tested** — `cli/src/main.rs:620-641` (`process::exit` inside a parser) and `:2155-2170` (branch inside a ~1,250-line function; the only test module is `write_secret_file_tests`, `:2891`). Make `parse_after` return `Result<(u64,[u8;48]),String>` and lift the end-of-stream verdict into a pure `continuity_verdict(after, commitment_seq, prev_root, require_production) -> Result<(), String>` so the four cases (no commitment ± after ± production; follows; does not follow) are table-tested.
- **[MINOR][docs] §8.5 "Clocks" states the bound as `sync_lease_secs`; the code's bound is now zero in one direction** — `docs/tee-operations.md:1239-1242`, `store.rs:120-121`, RFC-0012 `:97-99`. Rewrite once the tolerance exists ("clocks may differ by up to `tolerance`; beyond that leases are stolen or held too long, never both").
- **[NIT][simplicity] `acquire`'s three-way `if far_future … else if live … ; if !far_future` and unsaturated log arithmetic** — `sync_head.rs:69-92`. A `match (far_future, lease.expires_at > now)` reads directly; `lease.expires_at - now` / `now - lease.expires_at` (`:74,:89`) overflow in debug on a garbage `expires_at` (i64::MIN), the "bad write" the comment itself names — use `saturating_sub`.
- **[NIT][docs] The gRPC quarantine message omits the rolled-back-store cause** — `transaction_service.rs:224-226` ("instance id written by another instance or its record gone"); the `Quarantine` type carries no reason, so the operator has to go to the logs. Either carry the `BeatOutcome` in the quarantine or word the message generically.
- **[NIT][testability] The renewal guard test burns 5 s of wall clock** — `commitment_guard.rs:860-862`. Forced by `unix_now()` reading `SystemTime`; an injectable clock on `TransactionSyncCommitment` (same fix the TTL-flakiness NIT wants) would let it run under `start_paused`.

### Merge-forward damage

- `store/bdp-store/src/sync_head.rs`: stack/3→HEAD diff is only the AR-5 tag helpers, `renew`, and two tests; the fix's far-future block (`:64-92`) and test (`:277-290`) are intact. No duplication.
- `crates/bdp-sync-commitment/tests/commitment_guard.rs`: +124/−0 — nothing lost.
- `cli/src/main.rs`: the `else` branch and the 48-byte check each occur exactly once.
- `docs/tee-operations.md` §8.1: the fix's paragraph and #118's "renewed on every page" merged into one consistent paragraph (`:1145-1159`); §8.3 has one unwrapped 125-column line at `:1195` (hand-merge formatting only). The "10 times" row is gone (only the old review file mentions it).
- `docs/rfc/0012-state-continuity.md:88-99`: the fix's "a stream the client abandons" clause was subsumed by #118's "a takeover can only follow a crash or an abandoned stream" — semantics preserved; "treated as stale" appears once.
- `crates/bdp-sync-commitment/src/store.rs`: `is_leased_by_other` removed on stack/8 (no callers; fine), `renew` doc added, `acquire` doc from the fix intact.

Nothing beyond the one formatting line.

### Documentation gaps

- §8.1 stuck-lease recovery is incorrect (MAJOR above).
- §8.5 / `store.rs` / RFC-0012 clock bound does not match the code (MINOR above).
- No procedure for changing `commitment.sync_lease_secs` across a fleet (MINOR above).
- §8.4 still does not say that a quarantined instance keeps mutating consent state (initialize/revoke/extend/delete).
- §8.2 does not say the continuity check uses only the **last** `SyncCommitment` of a stream (a multi-page stream's earlier commitments are not chained by the CLI).

---

## #114 — feat(tee): KDS fallback, verifier registry, published measurements (RFC-0013)

**Scope:** `crates/bdp-sync-prover-snp/src/{kds.rs,lib.rs}`, `cli/src/main.rs` (`handle_tee`, `attestation_policy`), `scripts/measure-release.sh`, `deploy/snp/reference-guest.json`, `.github/workflows/release.yml` (`measurements`), RFC-0013, ops 2.3/2.4/Known gaps/appendix. Range `origin/stack/3..origin/stack/4` (fix commit `13c7ce3`, 2026-09-04) plus the working tree at `stack/8-review-fixes`.

**Verdict:** The fix commit closes the client-hardening and VLEK/masked-chip findings cleanly, and the hand-merge with #118's retry/validate work is sound — one `allow_insecure_base_url` field, the body cap applied on every attempt inside `get_once`, all 13 `kds::` tests pass at the top of the stack. The one thing the merge produced that nobody documented: because `identity_report` now verifies a host-provisioned chain against `SnpRoots::amd()` (ARK/ASK only), a VLEK host with a fully provisioned table can no longer boot at all, while lib.rs rustdoc, RFC-0013 Non-Goals and the ops Known-gaps bullet all still say the VLEK table is "accepted"/"not verified". The remaining items are the untested body cap, the half-filled `package_version`, and the carried-over minors (CLI policy duplication, fresh client per GET, `0x` dedup, the "section 2.3" reference).

### Previous findings

- **[MAJOR] Provisioned chain never verified at boot** — RESOLVED on stack/8 (#118). `kds.rs:488-518`: both branches feed `verify_snp_report(&raw.report, &chain, &self.roots)`; failure is `SnpError::UnverifiedChain` naming `host-provisioned`/`fetched`. Test `test_provisioned_chain_that_does_not_verify_is_refused_at_boot` (`kds.rs:841-874`) covers a flipped VCEK and a foreign-PKI chain. RFC-0013:93-97 and Stage 1 bullet (175-187) updated.
- **[MAJOR] VLEK / masked chip id not detected; ops names AWS as covered** — RESOLVED in `13c7ce3`. `KdsRequest::from_report` (`kds.rs:201-223`) refuses `key_info.signing_key() == 1` and all-zero `chip_id` by name (sev 8.0.0 `KeyInfo.signing_key` is bits 4:2, matching the `4u32` fixture in `mutated_report`); test `kds.rs:768-775`. RFC-0013:51-57 Non-Goals, ops Known gaps `docs/tee-operations.md:1560-1573`. But see the new MAJOR below: the docs' claim about the provisioned VLEK table is now wrong.
- **[MINOR] Body read unbounded** — RESOLVED (`13c7ce3`, re-homed into `get_once` at `kds.rs:374-391`): `Content-Length` pre-check, `.take(MAX_KDS_BODY + 1)`, over-cap is `Permanent`. Not tested (see new findings).
- **[MINOR] https only on the configured URL; redirects followed** — RESOLVED. `kds.rs:329-333` `.https_only(!insecure)` and `Policy::none()`; `KdsConfig::validate` (`kds.rs:100-118`) rejects plain http unless `allow_insecure_base_url`; tests `test_plain_http_is_refused_unless_allowed`, `test_config_validation_fails_fast`. Validate is reached from `SnpConfig::validate` (`lib.rs:261`) via `config.cluster()` in `from_device` (`lib.rs:647`).
- **[MINOR] KDS TLS trust from platform store undocumented** — RESOLVED (docs). RFC-0013:102-104, ops Known gaps `:1570-1573` (names `ca-certificates` and the `error sending request` symptom). Still `rustls` + platform verifier (`Cargo.toml:35`), no `webpki-roots`; documented choice.
- **[MINOR] CLI re-implements the registry's policy derivation** — OPEN. `cli/src/main.rs:680-716` still rebuilds measurements/floors/revocations/local keys from registry getters instead of calling `VerifierRegistry::attestation_policy`.
- **[MINOR] Backoff / Retry-After untested, not unit-testable** — PARTIALLY RESOLVED. `get_once` split exists (`kds.rs:362-411`); `test_transient_kds_failures_are_retried` (`kds.rs:720-747`) exercises 503 + `Retry-After: 0`; `retries > 10` is refused (`kds.rs:130-132`). Backoff arithmetic is still inline in the closure (`kds.rs:342-346`) and the `retries = 11` rejection has no test (`test_config_validation_fails_fast` never sets it).
- **[MINOR] Guest features absent from profile, label, CLI, script** — RESOLVED (`13c7ce3`). `--guest-features` (`cli/src/main.rs:193-194`, parsed `774-793`, used `807`, printed `830`, in the default label `869`); profile `guest_features: "0x1"` (`reference-guest.json:15-16`); script reads and passes it and labels it (`measure-release.sh:47,59-60`); RFC-0013:143-148; ops 2.3 `:359-361` and 2.4 `:381-385`. Workflow needs no change (it hands the profile to the script).
- **[MINOR] Profile says workflow "warns"; no package version** — HALF OPEN. `package_version` and `source` fields added (`reference-guest.json:8-10`) but `package_version` is `null` and nothing fills it; the top `$comment` at `:5` still says "warns when the SHA-256 differs" while the script errors (`measure-release.sh:40-44`).
- **[NIT] RFC product table omits Bergamo/Siena** — RESOLVED. RFC-0013:86; `Product::infer` doc `kds.rs:165-169`.
- **[NIT] `auto` case-insensitive at fetch, exact at validate** — OPEN. `kds.rs:119` (`!= "auto"`) vs `kds.rs:224` (`eq_ignore_ascii_case`). `AUTO` now fails startup with "not auto, Milan, Genoa or Turin" — fails closed, misleading message.
- **[NIT] Public surface / dead test scaffolding** — OPEN. `lib.rs:53` still re-exports `KdsClient, KdsRequest, Product`; `hex()` at `kds.rs:521`; `TableLess.calls` incremented (`kds.rs:640`) and never asserted; `MAX_KDS_BODY` added to the public surface.
- Carried-over "previously reported": ops 5.1 → "section 2.3" — OPEN (`docs/tee-operations.md:729-730`, should be 2.4). `ovmf` apt unpinned — OPEN (`release.yml:147`). `test_vcek_for_another_chip_fails_verification` flips a DER byte — OPEN (`kds.rs:912-914`). No `tee measure --json` → `from_json` round-trip, no shellcheck — OPEN (no `cli/tests`, no shellcheck step). Fresh reqwest client per GET, scoped-thread join blocks the caller — OPEN (`kds.rs:324-358`, two clients per `fetch_chain`). `0x` / string-compare dedup — OPEN (`registry.rs:807-890`, eight `eq_ignore_ascii_case` sites; `0x` stripped only in `registry.rs:391`). `save-if: "false"` never populated — OPEN (`release.yml:139-142`). `IncompleteChain` always "0 of 3" — OPEN (`kds.rs:494-497` prints `raw.cert_chain.len()`, always 0 because `DeviceReportSource` discards the partial table at `lib.rs:364-370`).

### New findings

- **[MINOR][docs] (reported MAJOR; downgraded, see lead verification) VLEK wording in three documents is wrong** — `kds.rs:490-515`, `crates/bdp-sync-validator/src/snp.rs:64,197-200`. The merged `identity_report` verifies a host-provisioned chain against `SnpRoots::amd()`, which holds ARK/ASK only, so a VLEK → ASVK chain fails `UntrustedRoot` and the boot dies with `UnverifiedChain("the host-provisioned chain does not verify … untrusted root")` — a message that never says "VLEK". Yet `lib.rs:378-379` still documents `cert_chain_from_table` as "A VLEK is accepted in place of a VCEK", RFC-0013:51-54 says a VLEK report "needs the host-provisioned VLEK table", and ops Known gaps `:1566-1568` says "the host must provision the VLEK table, which this stack does not verify". This is consistent with RFC-0016's VCEK-only decision but the #114 text was never reconciled. Fix: in `identity_report`, check `signing_key()` before verification and fail with a named `SnpError` ("VLEK-signed report: this stack supports the VCEK only"); then rewrite the three passages to say VLEK hosts (AWS) cannot run this stack, provisioned table or not.
- **[MINOR][testability] The 64 KiB cap has no test** — `kds.rs:374-391`. `MAX_KDS_BODY` appears only in production code; neither the `Content-Length` branch nor the `take()` overflow is exercised, and the `Permanent` (no-retry) classification of an oversize answer is exactly the kind of thing the merge could have flipped. Add a `serve_kds` variant returning 65 KiB (with and without `Content-Length`) and assert `SnpError::Kds` containing "limit" with one request observed.
- **[MINOR][simplicity] Every `send()` error is `Transient`, including the scheme refusal** — `kds.rs:363-366`. With `https_only`, an `http://` URL is a reqwest builder error, yet it is retried `retries` times with backoff; `test_plain_http_is_refused_unless_allowed` spends its seconds in that loop (the kds test run took 13.6 s). `validate()` shields production, but the client should not retry what cannot change: map `e.is_builder()` to `Permanent`.
- **[MINOR][docs] `package_version` is a placeholder nobody fills** — `reference-guest.json:8`, `release.yml:148`. The workflow prints `dpkg-query` to the job log only; the profile pins the SHA but records no build, so ops 2.4 (`:383-385`: "the profile also records the `ovmf` package build") and the field's own `$comment` are not true. Either fill the value now (the runner's current `ovmf` build with that SHA) and have the script compare it, or drop the field until it is.
- **[NIT][simplicity] Dead error branch and no SNPActive check on `--guest-features`** — `cli/src/main.rs:787-793`. `GuestFeatures::decode` over 8 LE bytes cannot fail (sev `decoder.rs:35`), so the `unwrap_or_else` message is unreachable. Meanwhile `0x0` (SNPActive clear) is accepted and yields a digest no SNP guest can produce; refuse or warn when bit 0 is clear.
- **[NIT][docs] Label formatting of the features differs between script and CLI** — `measure-release.sh:59` interpolates the profile string verbatim while the CLI default label uses `{features:#x}` (`main.rs:869`). A profile written as `"1"` or `"0x01"` labels the same digest differently; normalise in the script (`printf '0x%x'`).

### Merge-forward damage

- `kds.rs`: none found. One `allow_insecure_base_url` field (`:57`) and one `Default` init (`:88`); the cap lives only in `get_once` (`:374-391`), which the retry loop calls on every attempt, so cap and retries compose correctly; `use std::io::Read` (`:18`) is used; `GetError` enum and `use GetError::{…}` (`:441-445`) intact. `validate()` (`:119`) and `from_report` (`:224`) match the product with different case rules (cosmetic, fails closed). `cargo test -p bdp-sync-prover-snp kds::` — 13 passed.
- `lib.rs`: `self.kds.validate()` wired (`:261`); `UnverifiedChain` variant documented (`:111-115`); `from_device` wraps `DeviceReportSource` in `KdsReportSource` (`:650`). Rustdoc at `:378-379` is stale (VLEK, see MAJOR).
- `cli/src/main.rs`: `--guest-features` threaded end to end; no duplicate arg or match arm.
- Profile / script / workflow / RFC / ops: consistent on `guest_features = 0x1`; ops appendix lists `retries` and `allow_insecure_base_url` (`:1648-1652`).

### Documentation gaps

- VLEK reconciliation (MAJOR above): `lib.rs:378-379`, RFC-0013:51-54, ops `:1566-1568`.
- `docs/tee-operations.md:729-730` "section 2.3" → 2.4 (carried over).
- `reference-guest.json:5` still says the workflow "warns" on OVMF drift; `package_version` unfilled while ops 2.4 claims it is recorded.
- Rustdoc: `KdsClient::new` (`kds.rs:311`) undocumented; `KdsReportSource::with_roots` (`:477`) does not say the roots gate both provisioned and fetched chains; `MergedRegistries.stripped` (`registry.rs:133-137`) now implies but does not state that the fragment's measurements still count.
- No test or doc states the worst-case boot delay of the fallback (2 GETs × (retries+1) × up to 15 s backoff + 10 s timeout ≈ 3 min with defaults); worth one sentence in the appendix next to `retries`.

---

## #115 — feat(store): epoch key rotation, cascading erasure, retention (RFC-0014)

**Scope:** range `stack/4..stack/5` (4 commits; fix commit `42734f0` on 2026-09-04) plus the #118 changes to the same area (`2d919fc` re-wrap-then-retire, `d2e8af8` validate at startup, `44f80b7` pending-index test, `79a0872` ops guide), checked at the top of the stack (`d858f5a` = `origin/stack/8-review-fixes`). Files: `store/bdp-store/src/{envelope,eraser,consent}.rs`, `crates/bdp-core/src/consent.rs`, the four `*-server.rs`, RFC-0014, ops §6.

**Verdict:** All four MAJORs from the first review are addressed and now tested, and re-wrap-then-retire is the right shape: the retiring boot keeps the epoch open, sweeps, and records the retirement only when clean, so a rolling-restart straggler is no longer erased. Two new MAJORs come out of the fixes themselves: the "never open here" heuristic mis-classifies a pre-RFC-0014 store and wedges its data behind the one-way rule, and `get → None` makes a retired consent undeletable through the service, so the ops guide's own recovery step returns NOT_FOUND and the consent's `sync_heads` (no TTL) are orphaned forever. The docs also still promise "the next sweep deletes it", which no boot after the retirement performs.

### Previous findings

- **Pending-hours rule deletes recovered consents** — RESOLVED, `42734f0`. `crates/bdp-core/src/consent.rs:297-303` measures from `updated_at`; test `test_retention_sweep_deletes_only_what_is_past_the_horizon` adds the 90-day-old `recovered-pending` case (`:2961-2992`).
- **Rolling restart races the sweep; retirement silently erases live records** — RESOLVED by design, `2d919fc`. `envelope.rs:1191-1202` derives the retiring epoch's key and keeps it open; `:1263-1281` records the retirement only after a clean sweep; test `test_retiring_an_epoch_rewraps_the_records_still_under_it` (`:2006`). Residual caveat below (new finding 1).
- **Retiring a never-open epoch bricks the ledger** — RESOLVED for the fresh-deployment case, `2d919fc`. `envelope.rs:1178-1190` records it as a no-op; test `test_fresh_deployment_with_a_never_open_retired_epoch_boots` (`:1960`). The heuristic misfires on a pre-ledger store (new finding 2).
- **Every #118 change untested** — MOSTLY RESOLVED. `test_retired_epoch_records_are_erased` (`:1664`, `list_all` skip + row deleted), `test_rewrap_all_counts_a_record_that_moved_under_it_as_done` (`:1788`, `Conflict{Some}` under current, `Conflict{None}`), `test_the_sweep_does_not_delete_a_retired_record_that_moved` (`:1826`), one-way refusal (`:1993-2000`), `RetentionPolicy::validate` (bdp-core `:2985`), pending-index removal in `delete` (`44f80b7`, store `consent.rs:526-604`). Still untested: `epoch == 0` (`envelope.rs:1150`), deriver `None` (`:1205-1212`), "derives a different key" on retire (`:1193-1198`), `ConsentNotFound` tolerated by the sweep (bdp-core `:328-330`).
- **`RetentionPolicy::validate` inside the janitor** — RESOLVED, `d2e8af8`. `mock-server.rs:145-147` (`.expect`), identical in the other three binaries; janitor keeps the backstop (`:346-349`).
- **`rewrap_all` `Conflict{None}` / unconditional retired delete** — RESOLVED, `2d919fc`. `envelope.rs:814` and `:775-786` (re-read before delete).
- **Epoch-level erasure does not cascade** — OPEN, and worse: see new finding 3.
- **Eraser ignores the RFC-0012 lease** — RESOLVED, `42734f0`. `eraser.rs:46-70`, called at `:96`; test `:172`. Ordering caveat in new finding 5.
- **Janitor decrypts every record** — OPEN (`consent.rs:318` `list_all`).
- **Retired record reads INTERNAL** — RESOLVED, `42734f0`. `envelope.rs:636-644` returns `None` → `ConsentNotFound`; ops 6.4:942-944 updated.
- **`activate` spawns detached, no metrics** — OPEN (`envelope.rs:1246`; `Activation::sweeping` `:1093`).
- **Undocumented fields / dead code** — PARTIAL. `EpochPlan` documented (`:1052-1068`), `.max(1)` removed; `ErasureReport` fields still bare (bdp-core `:113-119`).
- "Previously reported, still open" one-liners — all still OPEN: `store_kek_label(0)` aliases epoch 1 (`:62-64`) and the no-ledger branch (`:1132-1149`) sits before the `== 0` check (`:1150`); reconcile CAS conflict aborts boot (`:932-935`; ops table now says "restart"); ledger has no MAC (`:850-861`); `RetentionConfig` ×4; janitor first-sweep race (mitigated `:366-372`); `kek_id` outside the wrap AAD (`:181-190`), double read per record (`:753-755`); eraser key format untested against adapters (`eraser.rs:95`); `list_all` fails on one `Tampered` (`:671`); old-KEK-plus-old-backup — RFC-0014 still has no "backup" text.

### New findings

- **[MAJOR][security] The "never open here" heuristic wedges a pre-RFC-0014 store behind the one-way rule** — `envelope.rs:1178-1190`. "Never open" is inferred from `after.kek_ids`, which is empty for a store sealed under epoch 1 by RFC-0010 code (no ledger). First RFC-0014 boot configured `epoch = 2, retired_epochs = [1]` (skipping the documented rotate-confirm-retire order): epoch 1 is `retire_now`, no key id is recorded, so its records are `WrongKek` (`:442-445`), not `KeyRetired`: `get` returns INTERNAL (`:645`), every `list_all` fails (`:671`, janitor and `find_by` dead), the sweep counts them `unreadable` (`:789-793`) so `rewrapped_through` never advances and it re-runs every boot; and `epoch 1` can never be reopened (`:961-966`). Ops table row 2 ("its records are erased and will not come back") is wrong here — they are neither erased nor readable. Fix: drop the heuristic; with a deriver present always derive the retiring epoch's key, record its `kek_id`, and go through re-wrap-then-retire (a truly never-open epoch sweeps nothing and is recorded the same way); refuse retirement on a fresh ledger without a deriver. Test: seal under `kek(1)` with no ledger, then `activate(plan(2, &[2], &[1]))`.
- **[MAJOR][security] A retired consent cannot be deleted through the service; the ops-guide remedy returns NOT_FOUND and `sync_heads` are orphaned forever** — `crates/bdp-core/src/consent.rs:665-669` (`delete_consent` → `get_by_id` → `None` → `ConsentNotFound`), `envelope.rs:670` (janitor never sees it). The eraser therefore never runs for a retired consent; `sync_heads` has no TTL (`mock-server.rs:85-95`), and ops 6.4:948-949 tells the operator to run `DeleteConsent`, which fails. Fix: in `delete_consent`, run the eraser on `ConsentNotFound` too (erasing a nonexistent consent is a no-op, `eraser.rs:88-102`), or expose an explicit erase-state path; have the sweep's retired-delete branch (`:775-778`) call the eraser per key; correct the ops paragraph.
- **[MAJOR][docs] "The next sweep deletes it" is false — no boot after the retirement sweeps** — `envelope.rs:1238-1242`. The boot after a recorded retirement sees `rewrapped_through == current`, `retire_after_sweep` empty and an unchanged retired set, so `sweeping = false`; a straggler's post-sweep writes (the documented residual) stay as rows until the next epoch bump, warning on every read (`:637-642`) and every scan (`:675-679`). Contradicts ops 6.4:880-882, 887-888, 921-925, 946-947 and RFC-0014:94-95. Fix: add an `erased_through` (or `retired_swept`) field to the ledger and sweep while it lags `retired_epochs`, or make the retiring task run one more pass after recording the retirement and document the remaining window honestly.
- **[MINOR][security] Deriver failure converts re-wrap-then-retire into erase-in-place** — `envelope.rs:1205-1212`; binaries map any `derive_key` error to `None` (`mock-server.rs:297-305`, `.ok()` at `:302`) while open epochs `expect` (`:283-289`). A transient enclave failure on the retiring boot records the retirement without the sweep. Fail closed: `Err` (defer) when the deriver fails; make deliberate whole-epoch erasure (G8) an explicit setting. Related contradiction: with a deriver always present, the G8 path at ops 6.4:894-896 / RFC:101-104 does not exist — one `unreadable` (tampered) row defers the retirement forever with no operator procedure.
- **[MINOR][security] `delete_consent` deletes at the provider before the lease check refuses** — `consent.rs:692` (`provider.delete`) precedes `:697` (`erase_consent` → `SyncInProgress`). A refused erasure has already removed the provider item; every retry repeats the provider call (Plaid tolerates `ITEM_NOT_FOUND`, `plaid/src/integration.rs:433-441`; the others unverified). Check the lease before the provider call (split the trait into check/erase, or run the eraser first — it is idempotent).
- **[MINOR][simplicity] Lease check re-introduces the full-namespace scan** — `eraser.rs:52` `sync_heads.list_all()` deserialises every head in the deployment; the module doc (`:5-7`) says prefix scans exist precisely so no namespace is loaded for a deletion. Use `list_keys_with_prefix` + `get`. Also TOCTOU: a sync acquiring between the check and `erase_prefix(sync_heads)` (`:100`) loses its head under it — the exact case the check targets; document as best-effort or use a versioned delete.
- **[MINOR][simplicity] `get → None` but `get_versioned`/`put_if_version` still error** — `envelope.rs:629-649` vs `:689-717`. The commit message justifies the asymmetry "for the re-wrap sweep", but `rewrap_all` reads through `self.inner` (`:753-755`), never the enveloped `get_versioned`. Pick one behaviour; the CAS conflict path (`:711`) would surface `KeyRetired` as a backend error to a CAS caller.
- **[MINOR][docs] Spurious warning on the fresh-deployment path** — `envelope.rs:973-980`. Retiring a never-open epoch on a fresh ledger (`rewrapped_through == 0 < 1`) logs "records still under it are now unreadable" for an epoch that holds nothing. Move the warning into `activate`, where the never-open / no-deriver distinction is known.
- **[MINOR][testability] Untested edges at the top of the stack** — `epoch == 0` (`:1150`), deriver `None` (`:1205`), "different key than recorded" on retire (`:1193`), sweep tolerating `ConsentNotFound` (bdp-core `:328`), and no test that a retired record yields `ConsentNotFound` at the `ConsentStoreKv`/service level (the only coverage is the raw KV `None` at `:1683`).
- **[NIT][docs] Per-read warning on a retired key** — `envelope.rs:637-642`; a client polling `GetConsent` on a retired id floods logs with the key. Debug, or once per key.
- **[NIT][docs] Activation line hides ledger-only retirements** — `:1224-1229` filters by `kek_id`, so a fresh deployment logs `retired_epochs=[]` while the ledger says `[1]`; ops 6.4 tells the operator to read that line.

### Merge-forward damage

- None found in code. `git diff stack/5..stack/8` on `eraser.rs`, store `consent.rs`, bdp-core `consent.rs` shows only the intended additions; the four binaries carry identical deriver wiring (`mock:297`, `plaid:322`, `teller:329`, `yapily:334`), identical `validate()`, and `store_meta` in all four. Pre-existing drift, not from the merge: yapily alone puts a TTL on `pending_index`/`provider_ref_index` (`yapily-server.rs:96-97`, present on `stack/5`).
- Docs: ops §6.7:1001-1003 still says "Note the known leak: deleting a consent does not delete its snapshots and tree state; they age out by TTL (design OQ-K5)" — contradicts §6.5:972-975 ("`DeleteConsent` always cascades"). A pre-RFC-0014 sentence survived the hand-merge.

### Documentation gaps

- Ops 6.4:869-877 ("retirement is deferred") vs :894-896 ("retiring an epoch whose sweep never completed is allowed … G8") — contradictory; the second holds only on the no-deriver path the binaries never take. RFC-0014:85-97 vs :101-104 same pair.
- Ops 6.4:880-882, 887-888, 921-925, 946-947 and RFC:94-95: "the next sweep deletes" — see MAJOR 3.
- Ops 6.4:942-951: "reads as absent … delete it (`DeleteConsent`, which cascades)" — see MAJOR 2; also say that neither `DeleteConsent` nor the janitor cascades for such a record today, and that its `sync_heads` row must be removed by hand (§8.1 already gives the key format).
- Ops 6.4 wedged-ledger table row 2 needs the pre-ledger caveat (MAJOR 1) until the heuristic is removed.
- Ops 6.5:977-980 answers (c) — `ABORTED … retry in Ns`, janitor retries next sweep — and §8.1:1143-1146 says the lease is renewed per page; add one line in 6.5 that a long sync keeps `DeleteConsent` failing for its whole duration (bounded by the sync, then `sync_lease_secs`), and that only a consent revoked/expired mid-sync can be in that state, since a sync starts only on an `Authorized` consent.
- Log table (:1704) lists the `list_all` skip but not the `get` warning `record sealed under a retired epoch: reading it as absent`.
- Ops 6.4 / RFC: still nothing on epoch-level erasure leaving `sync_heads`/snapshots behind (previous gap, still open), and RFC-0014 is still silent on an old KEK plus an old backup.

---

## #116 — feat(seal): the batch seal and the attester key model (RFC-0015)

**Scope:** Range `origin/stack/5-store-erasure-key-rotation..origin/stack/6-seal-batch-seal` (12 commits, six of them the 2026-09-04 fixes: `330f679`, `fd582d7`, `525c324`, `46ab78a`, `69e811c`, `59f8018`), checked against the working tree at `stack/8-review-fixes` (`v2.3.0-rc.0`). Files read in full or in their seal/committee regions: `crates/bdp-sync-prover/src/{seal,prover,identity,signing,registration}.rs`, `crates/bdp-sync-validator/src/{registry,manifest,signature}.rs`, `cli/src/main.rs` (manifest block, seal block, disclosed-seal construction), the four `*-server.rs` committee blocks, `crates/bdp-fingerprint/src/{config,client}.rs`, `crates/bdp-sync-fingerprint/src/{stage,claim}.rs`, `deploy/verifier/registry.example.json`, proto, RFC-0015, ops §5.1/§9, design §7.6, sealing plan. One cargo run: `cargo test -p bdp-sync-validator committee` — 6 passed, including `test_committee_pin_matches_the_prover`.

**Verdict:** Both MAJORs and all six MINORs from the first review are resolved in this PR, and the pin cross-check between `CommitteeEntry::pin` and `CommitteeKeys::pin` agrees byte for byte (same domain, u32le length prefix, u32le epoch, `BTreeMap<u32>` ascending order, `handle_dst` absent ≡ present-and-equal-to-default because both sides hash the resolved bytes). The hand-merged regions are intact. What is left is second-order: the handle-message spec in the module doc and the sealing plan is now wrong (v1 without epoch/day, a #118 side-effect), the validator accepts a committee key it cannot use, `merge` drops the "two entries, two pins" retirement recipe the ops guide prescribes, and the CLI seal summary has no test.

### Previous findings

- **[MAJOR] proto/rustdoc promise a secret `seal_id`** — RESOLVED, `fd582d7`. `transaction_service.proto:171-178` ("NOT a secret and nothing may be built on its unpredictability"); `seal.rs:7-10`, `seal.rs:88-94`; RFC-0015 "Where the numbers come from".
- **[MAJOR] committee pin opaque; `require_committee` a non-zero check** — RESOLVED, `525c324`. `registry.rs:160-214` `CommitteeEntry { id, handle_dst, group_keys }` + `pin()`; `manifest.rs:221` `SourceViolation::UnknownCommittee`, `manifest.rs:500-510` check, `manifest.rs:335` `accepted_committees` (empty under bare `production()`, `manifest.rs:436`); `registry.rs:785-790` `committee_group_key` filters on the pinned committee; `registry.rs:980` fills the policy; CLI `main.rs:2258-2276`, `2547-2550`. Cross-check test `registry.rs:1153-1208` covers absent DST and a custom DST; passes.
- **[MINOR] echo-check and committee-error branches untested** — RESOLVED, `330f679`. `seal.rs:938-958` (`SealsAnotherRequest` with `Swap::{Attester,Ctx,SealId}` → `HandleInvalid`), `seal.rs:960-976` (`RefusingCommittee` → `Committee`, outcome `committee_error`).
- **[MINOR] committee keys hex-checked, not length-checked; 2-byte fixture** — RESOLVED, `525c324`. `registry.rs:67` `GROUP_KEY_LEN = 96`, `registry.rs:200`, `:211`; `registry.rs:1120-1150` rejects non-96 and uses 96-byte fixtures.
- **[MINOR] `NotServedYet` only `debug_assert`s the attester** — RESOLVED, `330f679`. `seal.rs:357-361` returns `Err(SealError::Committee)`; test `seal.rs:918-935`.
- **[MINOR] empty `handle_dst` accepted and pinned** — RESOLVED, `330f679`. `seal.rs:261-270` (empty / non-ASCII), `config.rs:192-210`, `registry.rs:763-770`; tests `seal.rs:897-915`, `config.rs:576-607`.
- **[MINOR] CLI tick when zero verified** — RESOLVED, `46ab78a`. `main.rs:2594-2600` (`✗` > `?` > `✓`), `:2609` production rejects `unverifiable > 0`. No test (see new findings).
- **[MINOR] design §7.6 says cursor advance is seal-gated; trait has no recovery path** — STILL OPEN. `docs/tee-state-integrity-design.md:320` still reads "the enclave advances the cursor only after verifying the FS seal"; `CommitteeSealer` (`seal.rs:326-332`) still has only `seal`. The trait's Implementation Contract now documents the lease deadline, not the recovery.
- **[NIT] `ClaimedRecord::claimed` defaults to `None`; 4-tuple** — STILL OPEN. `signing.rs:72-79`, `seal.rs:520-522`.
- **[NIT] `prover.rs` ↔ `seal.rs` mutual dependency; `SealAttempt` no derives** — STILL OPEN. `seal.rs:45` imports from `prover`, `prover.rs:97` names `crate::seal::SealAttempt`; `seal.rs:495` has no derives.

Previously reported, still open list:
- One seal per `ctx` regardless of epoch — OPEN, now documented as a follow-up in RFC-0015 ("Returning the epoch per record… is the follow-up").
- No prover test tallies from real `FingerprintedChange`s — OPEN. `FingerprintedChange::claimed` (`stage.rs:77-96`) has its single caller at `prover.rs:275` and no test; `signature.rs:752` and the seal tests feed `tally_claimed` tuples directly. (Verified the verdict path is sound: a `Duplicate` becomes `NotFingerprinted::ClaimedElsewhere` via `claim.rs:112-122`, so `is_err()` excludes it from the total.)
- Attester seed handling copy-pasted, loaded key dropped — OPEN. `mock-server.rs:218-229`, byte-identical in the other three binaries (diffed); `key` is dropped after the address assertion. Note the RFC now says the proposal will be "signed with the attester credential the BDP already loads" — nothing holds it after boot.
- `NotServedYet` doc says credential, holds address — RESOLVED (`seal.rs:334-336`).
- CLI `unwrap_or` on malformed `context`/`certified_total` reports `settle_sig FAILED` — OPEN, `main.rs:1851-1861`.
- Handle negatives off-curve / identity — RESOLVED in #118 (`seal.rs:978-1048`: identity, x=1 off-curve, truncated, flipped). Wrong-subgroup case relies on arkworks `deserialize_compressed` validation and has no explicit test.

### New findings

- **[MINOR][docs] The handle-message spec in the module doc and the sealing plan is the v1 form; the code signs v2 with epoch and day** — `seal.rs:21-26` (`"bdp-fs-handle-v1" ‖ attester ‖ ctx ‖ lp(seal_id)`) vs `seal.rs:48` (`bdp-fs-handle-v2`) and `seal.rs:121-125` (`‖ u32le(fs_epoch) ‖ u64le(worldwide_day)`); `docs/blind-batch-sealing-plan.md:163-164` ("The handle contains exactly these three fields"). Introduced by #118 `a81a346`, but this doc is what the external committee implements against, and RFC-0015 now disagrees with both. Update the module doc and plan §5 to the RFC's form.
- **[MINOR][security] The validator accepts a committee key it can never use; the shipped template is one** — `registry.rs:200`, `:211` check hex and length only; `deploy/verifier/registry.example.json:32` ships 96 zero bytes and `registry.rs:1224-1233` asserts it "parses" with one pin. The prover refuses such a key at boot (`seal.rs:256-259`), so the entry's pin can never match a stream, and a mistyped real key surfaces as `settle_sig FAILED ✗` — indistinguishable from a forged seal — rather than `InvalidCommittee` at load. `ark-bls12-381` is already a dependency (`Cargo.toml:28`); add `ark-serialize` and decode in `committee_pins()`, mirroring the prover's AR-2 rationale.
- **[MINOR][correctness] `merge` dedups committees by `id`, which drops the retirement recipe §9.3 prescribes** — `registry.rs:848-853` keeps the first entry per `id`; ops §9.3 (`tee-operations.md:1352-1356`) tells a verifier of historical streams to keep "the old committee entry alongside the new one — two entries, two pins". That works only inside one file; a base policy plus an updated policy file for the same committee silently loses the new key set, and the stream is rejected with `UnknownCommittee`. Dedup by value (the pin), as every other list in `merge` does, or state in §9.3 that both entries must be in one document.
- **[MINOR][testability] The CLI seal summary and its production gate have no test** — `main.rs:2590-2611`; there is no `cli/tests/` and no unit test names the mark. This is exactly the "fixes shipped without tests" theme of the first review. Lift `(verified, unverifiable, total) -> (mark, reject)` into a function with a unit test over the four cases.
- **[MINOR][simplicity] `committee_group_key(None, _)` is a fail-open path no caller reaches** — `registry.rs:785-790` falls back to the first committee with a key when `pinned` is `None`; the CLI always passes `Some` (`main.rs:2200` makes `rm_digest` conditional on the manifest, `:2549` derives `pinned` from it). Take `&[u8; 32]` and let a library consumer decide explicitly, rather than exporting an "any committee" search documented as tolerated "only by a permissive verifier".
- **[NIT][docs] Configuration errors in `CommitteeKeys::new` use seal-time variants** — `seal.rs:251-259` return `HandleInvalid` for an empty set or a bad key, while the DST checks return `Committee` (`:261-270`); both are boot-time refusals that `outcome()` (`seal.rs:502-512`) would label `handle_invalid`/`committee_error` although they cannot occur at seal time. A `SealError::Config` (or returning `String`) would make the panic text in the binaries honest.
- **[NIT][docs] "schema 4"** — ops §9.1 (`tee-operations.md:1285`) says `fs_committee` is "schema 4"; the manifest is schema 5 since RFC-0016 (`bdp-sync-prover/src/manifest.rs:30-31`). Say "since schema 4".

### Merge-forward damage

None found.
- `seal.rs`/`prover.rs`: `SealInput`/`SealSource` live in `prover.rs` at both the PR head and the top (`git show origin/stack/6:…prover.rs:56,89`; working tree `prover.rs:56,89`); `seal.rs:45` imports them; no duplicate definition. The #118 changes (`SealAttempt`, `invalid`, `handle_message` epoch/day, `decode_group_key`) merged cleanly; `settlement_signing_message` (`identity.rs:259`, `to_bytes`) and `build_settlement_signing_message` (`signature.rs:180-194`) still agree field for field under `TAG_SETTLEMENT`.
- `registry.rs`: the only committee-related line added above the PR is `|| !self.fs_committees.is_empty()` in `carries_policy_fields` (`:615`), which is correct (a fragment must not carry committees). `manifest.rs`: test-helper refactor only; the check at `:500-510` is the PR's.
- `cli/src/main.rs`: the seal block (`:2533-2612`) uses `commitment_root`/`commitment_sequence` from the enclosing commitment and the pinned committee; the manifest committee line (`:2261-2276`) survived the #117 additions.
- Four binaries: the committee/attester block and the `with_optional_seal_source` wiring are byte-identical across mock/plaid/teller/yapily (diffed).
- `registry.example.json` gained #117 fields around an unchanged `fs_committees` entry; ops §9 is unchanged through the merge, §5.1's row matches the code.

### Documentation gaps

- `prover_seals_total{outcome}` is named in RFC-0015 but absent from the ops guide's metrics/log tables (`tee-operations.md:1700-1715` lists the log lines only).
- The RFC says the seal proposal will be signed "with the attester credential the BDP already loads"; the binaries load it only to check the address and drop it (`mock-server.rs:221-228`). Either keep the key (then the four-binary duplication becomes a `bdp-sync-prover` helper) or say the credential is re-read when proposals are sent.
- `hash_to_g1` and `verify_handle` rustdoc do not say that `deserialize_compressed` performs the on-curve and subgroup checks that make the identity check at `seal.rs:171` sufficient; a future swap to `deserialize_compressed_unchecked` would silently remove the subgroup check.
- §9.3 should state that a committee entry is matched by pin, so an operator editing `group_keys` on the verifier side without a matching change in the deployment locks every stream out — the sentence "Publishing the new key set is part of the rotation" covers the deployment side only.

---

## #117 — feat(tee): verifier trust conditions — jurisdiction and pins, signed releases, revocation (RFC-0016)

**Scope:** second re-review at the top of the stack (`stack/8-review-fixes`, `v2.3.0-rc.0`). Range `origin/stack/6..origin/stack/7` (11 commits, 7 of them 2026-09-04 fixes) plus the stack/8 follow-ups that touch this PR's surface (`bb75081`, `28a59c1`, `fde4198`). Verified by reading the code paths and one run of `cargo test -p bdp-sync-validator --lib -- snp:: policy:: crl::` (38 passed).

**Verdict:** both MAJORs are closed for real: the chip id now comes from the VCEK `hwID` after chain verification, the Milan fixture proves AMD's raw encoding (`extn_value` is 64 bytes and equals the report's `CHIP_ID`, checked byte-for-byte outside the test), and the release seed is confined to an environment-gated `contents: read` job. The policy matrix is fail-closed everywhere it should be; what remains is a stated rationale for the VLEK rule that the `sev` crate contradicts, an untested error branch in the hwID parser, and a few docs edges. No blocker; nothing here should hold the stack.

### Previous findings

- MASK_CHIP_ID bypasses `revoked_chip_ids` (MAJOR) — **RESOLVED** in `a211c24`. `snp.rs:203-208` verifies the chain before `certificate_hw_id(vek)`; `policy.rs:361-370` revokes on the certificate id; `snp.rs:503-544` and `policy.rs:652-693` cover masked+list and masked+production. Fixture: `snp.rs:864` asserts `cert_chip_id == Some(chip_id)` on the genuine Milan report.
- Release key custody (MAJOR) — **RESOLVED** in `bb75081` (stack/8). `release.yml:26-27` workflow `contents: read`; `sign-fragment` at `:189-236` runs under `environment: release` with `contents: read`; `github-release` at `:242-245` is the only `contents: write` and holds no secret. `main.yml:92` dispatches with `--ref "${tag}"`, so an environment tag rule on `v*` also gates the dispatched path.
- A signed release can never be withdrawn (MINOR) — **RESOLVED** in `28a59c1` by verifier-side withdrawal: `registry.rs:236-242`, `:686`, `:695-710`; ops §10 "Withdrawing a release". The signing message still carries no version, which is the accepted design.
- CRL critical extensions ignored (MINOR) — **RESOLVED** in `3357fed`: `crl.rs:266-284`, test `:398-415` with `test_pki.rs:95-107`.
- `--registry` fragment trusted in full (MINOR) — **RESOLVED** in `28a59c1`: `cli/src/main.rs:463-470` exits 2, `registry.rs:716-718` `is_fragment`.
- Jurisdiction table is a code constant with no registry override (MINOR) — **STILL OPEN**. `crates/bdp-sync-validator/src/manifest.rs:342-371` is the only source; no `jurisdiction_schemes` field in `registry.rs`.
- Pinning test does not show hostname verification (MINOR) — **RESOLVED** in `2891ee0`: `implementations/bdp-teller/tests/upstream_pinning.rs:128-141`.
- `verify_snp_attestation` dead wrapper (MINOR) — **RESOLVED** in `d044f9f`.
- Ops §10 circular pin guidance, no CA/key rotation (MINOR) — **RESOLVED** in `168fb7b` + `bb75081`: `docs/tee-operations.md:1470-1499` (independent client, successor CA, fleet-wide rotation), `:1443-1466` (key rotation and compromise order).
- CLI drops malformed `upstream_pins` (NIT) — **RESOLVED** in `0d078df`: `cli/src/main.rs:878-892` names the index and exits 2.
- Release seed not wiped (NIT) — **RESOLVED** in `0d078df`: `cli/src/main.rs:536-540` zeroizes both the hex and the seed.
- Previously reported, still open: PSS params hard-coded (`crl.rs:304`) — **OPEN**; PKCS#1 v1.5 branches (`crl.rs:309-320`) — **OPEN**; `pin_upstream` three copies (`teller/client.rs:176`, `plaid/client.rs:436`, `yapily/client.rs:278`) — **OPEN**; three manifest encoders — **OPEN** (deferred); Plaid/Yapily pinning tests — **OPEN** (no `tests/` dir in either crate).
- Simplicity notes (stringly `Revoked`, `release verify` re-verifying at `cli:596`, `MergedRegistries` four outputs at `registry.rs:686-692`, two PEM splitters with `pem_crl_ders` at `crl.rs:105`) — all **OPEN**, all cosmetic.
- Documentation gaps: `check_revocation` rustdoc — **RESOLVED** (`crl.rs:152-155`); RFC-0016 masked caveat — **RESOLVED** (`0016:106-119`); custody model — **RESOLVED** (ops `:1404-1441`); schema-5 hard break — **RESOLVED** (ops `:1376-1381`); example pins — **RESOLVED** (`registry.example.json` `upstream_pins`).

### New findings

- **[MINOR][docs] The VLEK rationale is wrong: the ASVK chains to the same ARK this verifier already trusts** — `crates/bdp-sync-validator/src/snp.rs:9-12`, `policy.rs:49-50`, `docs/rfc/0016-verifier-trust-conditions.md:121-122`, `docs/tee-operations.md:1541-1542`. All four say a VLEK "roots in AMD's ASVK, which this verifier does not hold". The `sev` crate's `ca::Chain` (`sev-8.0.0/src/certs/snp/ca/mod.rs:20-45`) "assumes the structure of ASK/ARK or ASVK/ARK" and verifies ARK→ASVK exactly as ARK→ASK, so a genuine `[VLEK, ASVK, ARK]` chain passes `verify_snp_report` against `SnpRoots::amd()`; under permissive it is accepted outright (as `snp.rs:644-653` intends). The real reason production refuses it is the missing `hwID`, which `ChipIdUnknown` already reports; `SigningKeyNotSupported` is a second, explicit rule, fine to keep, but say why: "no chip identity, and ASVK-issued keys are not per-chip", not "root not held".
- **[MINOR][testability] `certificate_hw_id` error branches and duplicate-extension handling are untested** — `snp.rs:239-255`. `test_pki::HwIdExtension` (`test_pki.rs:258-298`) can only emit 64 bytes, so neither "neither 64 raw bytes nor an OCTET STRING" (`:242-246`) nor "N bytes, expected 64" (`:249-254`) has a test, and `exts.iter().find` (`:232`) silently takes the first of two `hwID` extensions. Security impact is nil (the certificate is ASK-signed before it is parsed, `:203-208`), but the task asked for both encodings, wrong lengths and duplicates; add a `chain_with_hw_id_bytes(&[u8], raw)` helper and three negative cases.
- **[MINOR][docs] `ChipIdMasked` misstates its reason when the certificate binds the chip** — `policy.rs:117-119`, `:187-190`, `:246-250`. The variant says "no chip revocation list can bind this report", but `policy.rs:361-370` and the test at `:681-692` show the list does bind through `cert_chip_id`. With a VCEK, `cert_chip_id` is always present, so under production every `MASK_CHIP_ID` host is refused for a reason the message denies. Either accept masked-but-certified (revoke on the certificate id, which is what RFC-0016 says the identity is) or keep the strict rule and reword: "the host hid its chip id in the report; refused under `require_identified_chip`".
- **[MINOR][docs] Peer CRLs are read once at boot; "refresh it on AMD's cadence" needs a restart** — `crates/bdp-sync-prover-snp/src/lib.rs:233-241`, `cluster.rs:233`; `docs/tee-operations.md:1639-1643`. `PeerPolicy.crls` is fixed at `cluster()` time, and the production peer policy sets `reject_stale_revocation_list`, so once `nextUpdate` passes every joiner is refused until every member is restarted with a fresh file. Say so, or reload the file per handshake.
- **[NIT][security] `github-release` publishes with only a warning when `RELEASE_SIGNING_PUBLIC_KEY` is unset** — `.github/workflows/release.yml:229-233`, `:262-267`. The checklist (`docs/tee-operations.md:1430-1433`) promises "a wrong seed fails the run"; that holds only when the variable exists. Cross-PR theme 2: make the missing pin an error in both jobs.
- **[NIT][simplicity] `summarise_snp_report` is exported with no caller** — `snp.rs:296-300`, re-exported at `lib.rs:79`. Same class as the wrapper deleted in `d044f9f`; under production its `cert_chip_id: None` yields `ChipIdUnknown`, so it is a trap for the next consumer. Delete or make it `#[cfg(test)]`.
- **[NIT][simplicity] hwID length heuristic is ambiguous for a 62-byte OCTET STRING** — `snp.rs:239-248`. A DER `OCTET STRING` of 62 bytes is exactly 64 bytes long and is read as a raw id beginning `04 3e`. Unreachable with AMD-signed certificates (and the report/cert mismatch would catch it unless masked); worth one comment line.
- **[NIT][docs] Duplicated paragraph in `check_revocation` rustdoc** — `crl.rs:149-150` and `:157-158` say the same "Returns `NotChecked` when no CRL names this ARK" twice.

### Merge-forward damage

- none found. `verify.rs` hand-merge is correct: `ChipEvidence` carries `chip_id`/`cert_chip_id`/`signing_key` (`:130-134`), `local_key` and `revocation` from stack/8 flow into `ReportFacts` (`:164-176`), `check_revocation` runs after `verify_snp_report` (`:114-124`), and the stray `Encode::to_der` line is gone. `snp.rs` differs from stack/7 by 9 lines (`local_signing_key: None`, `SystemTime::now()`). `policy.rs` test `facts()` (`:480-495`) carries every field. `registry.rs:608-620` `carries_policy_fields` includes `revoked_chip_ids`, `amd_crls`, `local_attestation_keys`, `upstream_pins`, `release_signers`. CLI Local facts (`main.rs:2371-2385`) pass `chip_id: None, cert_chip_id: None, signing_key: None`. Ops §10 and RFC-0016 read consistently with `main.rs:2444-2473` output.

### Documentation gaps

- RFC-0016 `:131-133` still says peers "hold no CRL, so the peer policy does not require the check"; `amd_crl_file` (ops `:1639`) now makes the check required whenever a file is set (`cluster.rs:228`).
- The `sign-fragment` job comment (`release.yml:181-187`) and ops `:1404-1416` should note the reviewer is approving execution of a CLI built from the pushed tag with the seed in its environment; the environment gate is the whole defence, so name it as such.
- Ops `:1639-1643`: a CRL for another product line (Milan list, Genoa peer) also refuses every joiner (`NotChecked` + `require_revocation_check`); one clause.
- `policy.rs:246-250` rationale for `require_identified_chip` ("a list a host escapes by setting `MASK_CHIP_ID` is not a revocation list") no longer describes the code, since the list is matched against the certificate.

---

## #118 — fix: stack review fixes F1–F6 (+ F7–F11, F9 tests, forward merges; `v2.3.0-rc.0`)

**Scope:** 21 commits since 2026-09-04 on `origin/stack/7-tee-verifier-trust-conditions..origin/stack/8-review-fixes`: fail-closed registry merge (`UnsignedFragmentsUnderProduction`, `is_fragment`, `revoked_measurements`), retention validation at startup, verified host-provisioned chains, CRL-only parsing, re-wrap-then-retire, zeroizing seed loader, Yapily `validate()`, release workflow split, ops-guide corrections, twelve F9 test commits, and the hand-merged forward of stack/1–7.

**Verdict:** Every MAJOR from the first review is closed with code and a negative test, and the four bypass questions on the new fail-closed rules all come out safe (details below). Two things should be fixed before this becomes `v2.3.0`: the heartbeat retry-without-quarantine test cannot fail (it injects 4 failures against an old threshold of 10), and the ops guide and RFC-0014 still carry the pre-fix "retiring erases whatever the sweep missed" paragraph a few lines below the new re-wrap-then-retire rule. The forward merge itself is clean: no conflict markers, no duplicated definitions, no test asserting old behaviour.

### Previous findings

- Unsigned fragments merge under `require_production` (MAJOR) — RESOLVED — `crates/bdp-sync-validator/src/registry.rs:654-658` returns `UnsignedFragmentsUnderProduction`; `cli/src/main.rs:474-490` folds `--require-production` into the policy vector and exits 2; test `registry.rs:1455`.
- `renew` / per-page renewal untested (MAJOR) — RESOLVED — `store/bdp-store/src/sync_head.rs:293,312`; `crates/bdp-sync-commitment/tests/commitment_guard.rs:854` (lease 3s, page 4s + gap 1s; asserts `SyncInProgress` for a concurrent sync and page-two advance — fails without the `HasMore` renew at `commitment.rs:535`).
- `list_keys_with_prefix` / `prefix_upper_bound` untested (MAJOR) — RESOLVED — `store/bdp-kv-store/src/lib.rs:131-146` (four unit tests incl. all-`0xFF`), contract `:238-285`; in-memory `bdp-kv-store-inmemory/src/lib.rs:258`; SQL `postgres_integration.rs:87` (feature `test-integration`, so the `None`-upper-bound SQL branch only runs in the DB job).
- Ops guide shows removed `attester sign` flags / "three hex values" (MAJOR) — RESOLVED — `docs/tee-operations.md:349-351,466-470` use `--identity-request … --also-measurement`; residual stale mention at `:313` (see merge damage).
- Host-provisioned chains unverified (MINOR) — RESOLVED — `crates/bdp-sync-prover-snp/src/kds.rs:488-517` verifies both origins; test `:840-873`.
- Seed wiping is a dead store, duplicated four times (MINOR) — RESOLVED — `crates/bdp-sync-prover/src/registration.rs:350-378` `from_seed_file` zeroizes `text`, `decoded`, `seed`; four binaries call it (`mock-server.rs:221` etc.); test `registration.rs:582`.
- `with_quarantine`, `StoreRolledBack`, retry, un-retire, retired deletion, consent delete index untested (MINOR) — RESOLVED except the retry case — `crates/bdp-grpc/src/health_service.rs:272-418` (8 tests); `heartbeat.rs:303`; `envelope.rs:1664,1788,1826,1960`; `consent.rs:525,573`. Retry test is inert (new MAJOR below).
- `RetentionPolicy::validate` not a startup failure (MINOR) — RESOLVED — `mock-server.rs:146`, `plaid-server.rs:152`, `yapily-server.rs:158`, `teller-server.rs:160`; test `crates/bdp-core/src/consent.rs` `test_retention_policy_validate_refuses_deleting_horizons`.
- Yapily jurisdiction `assert!` in the binary (MINOR) — RESOLVED — `implementations/bdp-yapily/src/config.rs:542-553`, `yapily-server.rs:508`. Predicate still copy-pasted (`teller/config.rs:771` = `yapily/config.rs:536`).
- Ops guide "unreachable 10 times" (MINOR) — RESOLVED — `docs/tee-operations.md:1715-1716` (`StoreRolledBack` row, retry row).
- Stale CRL blocks joins undocumented (MINOR) — RESOLVED in ops appendix `:1639-1643`; the rustdoc on `amd_crl_file` (`bdp-sync-prover-snp/src/lib.rs:182-185`) still says only "Absent: not checked".
- Misplaced rustdoc on `install_configured_registration` (MINOR) — RESOLVED — `bdp-sync-prover-local/src/lib.rs:118-143`.
- `let _ = release_fragment` (NIT) — RESOLVED — gone; both call sites consume it (`main.rs:1454,1484`).
- `versioned::deserialize` fallback (NIT) — test added (`store/bdp-store/src/lib.rs`, `legacy_blob_colliding_with_the_magic_bytes_is_read_as_tagged_and_rejected`); no metric/retirement note — acceptable.
- `SnpConfig::validate` double parse; `crl_ders` accepts any block (NIT) — RESOLVED — `crl.rs:87-101` (CRL label only, `CertificateList::from_der` on every entry, empty refused); `snp/lib.rs:226-228` validate = `cluster().map(drop)`. `crl_der` wrapper (`crl.rs:139`) and `join_rounds.max(1)` (`cluster.rs:132,159`) still present.

Fixes without a test that would fail without them:
- F4 renew / `HasMore` renewal — RESOLVED (above).
- F4 `list_keys_with_prefix` / `prefix_upper_bound` — RESOLVED.
- F4 heartbeat `StoreRolledBack` — RESOLVED `heartbeat.rs:303-323`. `run` retries on `Err` — test present but STILL OPEN in substance (MAJOR below).
- F4 `HealthRegistry::with_quarantine` — RESOLVED `health_service.rs:272-418`.
- F4 `rewrap_all` deletes retired / conflict-as-success / `list_all` skips — RESOLVED `envelope.rs:1664,1788,1826`.
- F4 un-retire refusal; `after.retired_epochs` drives `retired_ids` — RESOLVED `envelope.rs:1960-2004`, code `:1224-1229`.
- F4 consent `delete` index cleanup — RESOLVED `consent.rs:525,573`.
- F4 `RetentionPolicy::validate` — RESOLVED; `store_envelope.epoch == 0` (`envelope.rs:1150-1153`) and `lease_from_secs(0)` (`commitment.rs:48-52`) — STILL OPEN, no test.
- F3 depth bound — RESOLVED `tree.rs` `proof_with_max_depth_internals_is_rejected`, `proof_at_max_depth_minus_one_still_parses`.
- F2 RA-TLS `local_signing_key` / `crls` — RESOLVED `crates/bdp-ra-tls/tests/handshake.rs:165,201` (wired at `verify.rs:116-119,174`).
- F5 `cli attester sign --identity-request` — PARTIAL: JSON round trip `attestation.rs:288-314`; the `--allow-local` gate (`main.rs:959-963`) and the CLI path itself still have no test.
- F1 corrupted v2 migration — RESOLVED `verkle/src/lib.rs` `v2_migration_ignores_a_corrupted_stored_root_and_extension_commitments`.
- F6 `write_secret_file` — RESOLVED `main.rs:2897,2923`.

### New findings

- **[MAJOR][testability] Heartbeat retry test passes on the pre-fix code** — `store/bdp-store/src/heartbeat.rs:380-411`. `FlakyStore` injects 4 failures; the stack/7 loop (`heartbeat.rs:164` on that branch) quarantined at `failures >= 10`, so the old code also ends not quarantined and the assertion never discriminates. Inject 10+ failures (or assert the beat count keeps climbing across ≥10 consecutive errors) so the test actually pins "never quarantines on `Err`".
- **[MINOR][security] `--accept-measurement` re-admits a `revoked_measurements` entry** — `cli/src/main.rs:687-691`. `merge_all` strips revoked measurements from the registry and `VerifierRegistry::attestation_policy` (`registry.rs:949-955`) filters again, but the CLI has its own `attestation_policy` that appends the flag after the registry set with no revoked check; ops guide `:704-712` and RFC-0016 `:87-89` say the policy "never accepts" one. Filter the flag values against `registry.revoked_measurement_bytes()` (or build on `registry.attestation_policy()` and extend it — the F12 dedup).
- **[MINOR][robustness] Simultaneous first boot on a fresh ledger fails one instance** — `store/bdp-store/src/envelope.rs:925-935`, `:1156-1158`; all four binaries `expect` the result (`mock-server.rs:308-316`). `reconcile` is one read + one CAS with no retry; two replicas started together on an empty `store_meta` both write with `version: None`, the loser gets "changed concurrently; retry" and the process panics. Retry `reconcile` a bounded number of times on `Conflict`. (Answer to the atomicity question: otherwise fine — the retirement write is CAS'd, the second instance's retirement reconcile is either a no-op or a logged conflict retried at the next boot, and only reads use the still-open old epoch.)
- **[MINOR][correctness] Any `unreadable`/`conflicts` in any namespace defers a retirement indefinitely** — `envelope.rs:1250-1256,1284-1292`. A single record under an unknown key id (pre-ledger, another deployment's) keeps `retire_after_sweep` epochs open on every boot with only a warning and no override. Scope `clean` to records under the retiring epochs, or add the recovery to §6.4.
- **[MINOR][security] Release workflow publishes with a warning when the pinned public key variable is absent** — `.github/workflows/release.yml` `sign-fragment` and `github-release` steps. Seed custody is right: only `sign-fragment` (environment `release`, `contents: read`) reads `RELEASE_SIGNING_SEED`, `github-release` has `contents: write` and no secret, and a missing seed exits 1 so nothing unsigned reaches a release. But with `vars.RELEASE_SIGNING_PUBLIC_KEY` unset both jobs fall back to `release verify` without `--signer`, so a wrong seed would be published. Make the unset variable an error; it is not a secret.
- **[MINOR][testability] KDS body cap has no test** — `crates/bdp-sync-prover-snp/src/kds.rs:362-410` (`MAX_KDS_BODY`, content-length pre-check plus `take(cap+1)`); none of the tests at `:552-938` serves an oversized body.
- **[NIT][simplicity] `is_jurisdiction` duplicated** — `implementations/bdp-teller/src/config.rs:771`, `implementations/bdp-yapily/src/config.rs:536`.
- **[NIT][simplicity] Leftovers from the first review** — `crl_der` (`crl.rs:139`, only two test callers), `join_rounds.max(1)` (`cluster.rs:132,159`).
- **[NIT][docs] `with_optional_seal_source` carries `with_seal_source`'s rustdoc, which starts mid-sentence** — `crates/bdp-sync-prover/src/prover.rs:137-149`; `with_seal_source` has none.

Bypass checks (all safe): a policy without `require_production` plus the flag — the CLI pushes a synthetic `{require_production: true}` document (`main.rs:474-480`) so `merge_all` sees it; several policy files — `merge` ORs the bit (`registry.rs:802`); a fragment carrying `require_production: true` — never merged into the policy (`:680-684`), so it can neither arm nor relax the rule (tested `:1490-1498`); `revoked_measurements` survive ordering and normalisation — `drop_revoked_measurements` runs after all merges and compares decoded bytes (`decode_hex` trims and strips `0x`, hex is case-insensitive; tested with `0x` + upper-case at `:1503-1540`). `identity_report` cannot skip verification: a table of exactly three certificates is verified as "host-provisioned", anything else is discarded and re-fetched, then verified (`kds.rs:490-517`).

### Merge-forward damage

- **[MAJOR][docs]** `docs/tee-operations.md:895-897` — "Retiring an epoch whose sweep never completed is allowed and logged as a warning, because that is how a whole epoch's records are erased on purpose (design G8)" sits thirty lines below the new rule at `:857-865` (retirement recorded only when the sweep is clean, otherwise deferred). The code (`envelope.rs:1176-1210`) records-with-warning only when no key can be derived or there is no sweep target. An operator following this paragraph believes retirement is the erase primitive; drop it or restate it as the no-key exception.
- **[MINOR][docs]** `docs/rfc/0014-erasure-and-key-rotation.md:98-101` — same stale sentence ("warns when the retired epoch's sweep never completed (records will be lost, which is the point only if it was meant)") after the re-wrap-then-retire paragraph at `:83-96`.
- **[MINOR][docs]** `docs/rfc/0013-hardware-and-verifier-readiness.md:126` — "RFC-0015 added `fs_group_keys`"; the field is `fs_committees` (`deploy/verifier/registry.example.json:31`).
- **[MINOR][docs]** `docs/tee-operations.md:313` — "the registration's `--measurement`": `attester sign` has only `--also-measurement` (`main.rs:214-237`).
- **[MINOR][docs]** `deploy/snp/reference-guest.json:5` — still says the workflow "warns" on OVMF drift; `scripts/measure-release.sh:40-45` exits 3 without `--allow-ovmf-drift` (prior-review item, still open).
- **[NIT][docs]** `docs/tee-operations.md:729-731` — "section 2.3" should be 2.4 (`:377`).
- **[NIT][docs]** `implementations/{bdp-mock,bdp-plaid,bdp-teller,bdp-yapily}/config.example.conf` (teller `:114-119`) — heartbeat comment still says a failed write "QUARANTINES itself" without distinguishing unreachable (retried) from conflict.
- Code: none found. No conflict markers; `SealInput`/`SealAttempt` defined once; `allow_insecure_base_url` declared, defaulted and validated once; one retry loop in `KdsClient::get` calling one `get_once`; one `load_registries`/`attestation_policy`; four binaries identical modulo provider name; no `fs_group_keys`, `warmup_srs`, "three hex values", `--enclave-pk`, bare `verify_snp_attestation` in `crates/`, `cli/`, `store/`, `implementations/`.

### Documentation gaps

- Stream ending without a `SyncCommitment` now fails under `--after` or `--require-production` (`main.rs:2159-2170`) — not stated in `docs/tee-operations.md:207-209,1161-1178` or RFC-0012 `:116`.
- Host-provisioned chain refusal (`UnverifiedChain`, "host-provisioned chain does not verify") appears in RFC-0013 `:93,175` but not in the ops guide (§1.3 `:148-150` still says only KDS-fetched chains are verified; no log-table row).
- Release custody (§10 `:1401-1430`, RFC-0016 `:80-83`): say that an absent `RELEASE_SIGNING_PUBLIC_KEY` degrades to self-consistency verification (or fix the workflow so it does not).
- `--accept-measurement` is not filtered by `revoked_measurements` (`:704-712`) — fix the CLI or the sentence.
- Wedged-ledger table `:924-931` lacks `cannot retire epoch N: not below the current epoch` (`envelope.rs:1173`) and `retiring an epoch needs the epoch ledger` (`:1134`); the log table `:1690-1717` lacks `retiring an epoch without its key: records still sealed under it are erased where they lie` (`:1206`).
- `amd_crl_file` rustdoc (`bdp-sync-prover-snp/src/lib.rs:182-185`) should carry the "past `nextUpdate` refuses every joiner" caveat the ops appendix now has.
- An unreadable record in any namespace deferring retirement forever (finding above) has no recovery entry in §6.4.

## Cross-PR themes

1. **Round-2 fixes that need a second pass.** The far-future lease rule
   (#113), `EnvelopeKvStore::get` returning `None` for retired records
   (#115: makes the consent undeletable through the service) and the
   never-open retirement heuristic (#115) each fixed the reported case and
   opened a neighbouring one. All three are small to correct.
2. **Docs that describe the code before its fix.** Ops guide 6.4 ("retiring
   an epoch whose sweep never completed is allowed"), 6.7 ("known leak"),
   8.1 ("delete the row"), the v1 handle message in the seal module doc
   and sealing plan, the VLEK sentences in three places, `fs_group_keys`
   in RFC-0013, `--measurement` at ops 313, `reference-guest.json`
   "warns". None contradicts code that was merged wrongly; they are
   paragraphs nobody rewrote.
3. **Tests that cannot fail.** The heartbeat retry test (4 failures against
   an old threshold of 10), the far-future lease test (24-hour skew,
   never the boundary), the CLI seal summary (no test), the KDS body cap
   (no test). Where a reviewer could confirm the other new tests by
   reverting the fix, they hold.
4. **Fail-open corners in the new fail-closed rules.** `--accept-measurement`
   re-admits a revoked measurement; an unset `RELEASE_SIGNING_PUBLIC_KEY`
   degrades publication to self-consistency; the validator accepts a
   committee key that is not a G2 point; `committee_group_key(None, _)`
   searches every committee.
5. **CI coverage of optional features.** Nothing compiles `blst` or `ffi`,
   so two of the round-2 fixes (subgroup checks, install entry points)
   are unexercised in CI.

## Suggested follow-up grouping

Not started.

- **F13 lease clock skew (stack/3):** compare against
  `now + lease_secs + tolerance` (a fixed allowance or
  `commitment.max_clock_skew_secs`), boundary tests (exact horizon
  honoured, horizon + 1 stolen, reader one second behind still refused),
  document the rollout rule for lowering `sync_lease_secs`, rewrite §8.1
  recovery (clear the lease in place, or delete the row and restart every
  instance) and §8.5 "Clocks".
- **F14 retirement and erasure (stack/5, stack/8):** drop the never-open
  heuristic (with a deriver, always derive the retiring epoch, record its
  `kek_id`, sweep, retire; refuse on a fresh ledger without a deriver);
  fail closed when the deriver errors; record `erased_through` so the
  boot after a retirement sweeps once more, or state the residual window
  honestly; `delete_consent` runs the eraser on a retired or missing
  record and the sweep's retired-delete branch erases per key; eraser
  uses `list_keys_with_prefix` and runs before the provider delete;
  bounded retry of `reconcile` on `Conflict`; rewrite ops 6.4 (drop the
  G8 paragraph, add the two boot refusals and the no-key log line), 6.7
  (the "known leak" sentence) and RFC-0014.
- **F15 tests (stack/8, stack/4, stack/6, stack/7):** heartbeat retry
  test with 10+ failures; KDS oversized body (with and without
  `Content-Length`); CLI seal-summary marks as a pure function with a
  table test; `certificate_hw_id` wrong-length, wrong-type and duplicate
  extension; `cargo test -p bdp-sync-commitment-verkle --features blst`
  and `cargo check -p bdp-sync-validator --features ffi` in CI;
  `epoch == 0`, `lease_from_secs(0)`, deriver `None` cases.
- **F16 fail-closed corners (stack/8, stack/6):** filter
  `--accept-measurement` against `revoked_measurements`; unset
  `RELEASE_SIGNING_PUBLIC_KEY` is an error in both release jobs; validator
  decodes committee keys as G2 points at load; `merge` dedups committees
  by pin; `committee_group_key` takes the pin.
- **F17 docs:** VLEK wording (`bdp-sync-prover-snp/src/lib.rs`
  `cert_chain_from_table`, RFC-0013 Non-Goals, ops Known gaps, RFC-0016
  and `snp.rs`/`policy.rs` rationale: "no per-chip identity", not "root
  not held"); handle message v2 in `seal.rs` module doc and
  `blind-batch-sealing-plan.md`; `fs_group_keys` → `fs_committees` in
  RFC-0013; ops 313 `--measurement`; `reference-guest.json` "warns" and
  `package_version`; ops 729 "section 2.3"; ops 632 fused line and
  doubled "key"; schema numbers ("schema 2"/"schema 4" → "since");
  `peer_measurements` "empty when the instance distributes no key" in
  manifest.rs, prover-snp lib.rs and the proto; `ChipIdMasked` message;
  `check_revocation` duplicated sentence; §8.2 last-commitment rule;
  `--after`/`--require-production` refusal on a commitment-less stream in
  ops and RFC-0012; `amd_crl_file` rustdoc staleness caveat; peer CRLs
  read once at boot; `prover_seals_total` in the ops metrics table.
