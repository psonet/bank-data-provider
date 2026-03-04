# Issue Summary: Add Plaid Provider (Path B -- Native Sync)

**Task:** feat-add-plaid-provider
**Type:** Feature
**Branch:** feat/add-plaid-provider
**Date:** 2026-03-01

---

## Overview

Implemented `bdp-plaid` as a **Path B (Native Sync) provider** per
RFC-0002. Plaid's `/transactions/sync` endpoint returns pre-computed
Added/Modified/Removed changes, so `PlaidIntegration` implements
`TransactionSyncIntegration` directly, bypassing `TransactionSyncAdapter`
and `SnapshotStore`. The implementation includes full consent lifecycle
(Plaid Link flow), account retrieval, cursor-based transaction sync with
HMAC tamper detection, an HTTP callback server for public token exchange,
ES256 JWT-verified webhook support (Phase 6), HOCON configuration, and
a complete server binary wiring the pipeline.

## Solution

The Plaid provider follows the established Path B architecture: the
integration layer produces `TransactionChange` items natively from the
Plaid API, which feed directly into the commitment and prover stages.
This eliminates the snapshot diffing stage and its associated storage,
saving approximately 25% disk usage compared to Path A providers.

### Architecture

<!-- Mermaid only. No custom colors, style, classDef, or theme directives. -->

```mermaid
graph TD
    A[PlaidIntegration<br/>TransactionSyncIntegration] --> B[TransactionSyncCommitment<br/>KZG proofs over Verkle tree]
    B --> C[TransactionSyncProver<br/>Ed25519 signing + TEE attestation]
    C --> D[TransactionSyncOrchestrator<br/>consent resolution, pagination, streaming]
```

### Key Design Decisions

| Decision | Choice | Rationale |
|---|---|---|
| Pipeline path | Path B (native sync) | Plaid `/transactions/sync` returns changes directly; snapshot diffing is redundant |
| Cursor format | Compact binary (base58): scope hash + Plaid cursor + HMAC-SHA256 | Mirrors Yapily pattern; prevents cursor tampering; validates consent/account scope via hash |
| Consent flow | Plaid Link via per-consent HTTP callback (`/callback/{consent_id}`) | Each consent gets a unique callback URL for safe concurrency; exchanges public token on redirect |
| BIC resolution | Institution mapping table | Maps Plaid `institution_id` to BIC codes; updates on mismatch; revokes and errors on unmapped institution |
| Config structure | Full HOCON matching Yapily pattern | Consistent operator experience across providers |
| Webhook support | ES256 JWT-verified (Phase 6) | 5 webhook types dispatched; JWK cache with 24h TTL; conditionally enabled |

## Affected Files

| File | Change | Description |
|---|---|---|
| `implementations/bdp-plaid/Cargo.toml` | Modify | Add 12 workspace dependencies for pipeline crates + `p256` for webhook JWT |
| `implementations/bdp-plaid/src/lib.rs` | Modify | Re-export modules including webhook, pipeline architecture doc comment |
| `implementations/bdp-plaid/src/client.rs` | Modify | Full Plaid API client with 8 endpoint methods (incl. `webhook_verification_key_get`) |
| `implementations/bdp-plaid/src/config.rs` | Create | HOCON config with 12+ keys, environment enum, sealing key parsing |
| `implementations/bdp-plaid/src/integration.rs` | Create | `PlaidIntegration` implementing 4 traits, transaction mapping, error handling |
| `implementations/bdp-plaid/src/cursor.rs` | Create | Compact binary cursor (base58, scope hash, HMAC) with scope validation |
| `implementations/bdp-plaid/src/consent_callback_handler.rs` | Create | Per-consent HTTP callback server (`/callback/{consent_id}`) with BIC validation and unmapped institution revocation |
| `implementations/bdp-plaid/src/webhook.rs` | Create | Webhook handler: ES256 JWT verification, JWK cache, 5 webhook types, HTTP routing |
| `implementations/bdp-plaid/src/bin/plaid-server.rs` | Modify | Complete server binary with gRPC + HTTP pipeline wiring + conditional webhook endpoint |
| `implementations/bdp-plaid/resources/default.conf` | Create | Embedded HOCON defaults (relocated from `src/`) |
| `implementations/bdp-plaid/config.example.conf` | Create | Documented operator config example |
| `implementations/bdp-plaid/src/default.conf` | Delete | Relocated to `resources/` |
| `README.md` | Modify | Update crate table with Plaid description |
| `docs/data-flow-and-classification.md` | Modify | Add Plaid data fields, Path B clarifications |
| `docs/new-provider-guide.md` | Modify | Add Path B checklist, Mermaid diagrams for both paths |
| `crates/bdp-integration/src/consent.rs` | Modify | Add `ConsentRecordStatus::ReauthenticationRequired` variant |
| `crates/bdp-integration/src/error.rs` | Modify | Add `DomainError::ReauthenticationRequired` variant |
| `crates/bdp-core/src/consent.rs` | Modify | Handle new status in `record_status_to_domain` and `recover_consent` |
| `crates/bdp-grpc/src/error.rs` | Modify | Map `DomainError::ReauthenticationRequired` to `ReauthorizationRequired` proto |
| `Cargo.lock` | Modify | Dependency resolution updates |

## Security

8 threats identified in the security assessment. Primary concerns are
credential storage, callback authentication, and cursor integrity. No
blocking findings -- all are consistent with or improve upon the existing
provider security baseline.

| Threat | Severity | Status |
|---|---|---|
| Plaid access_token stored in plaintext at rest | High impact / Low likelihood | Accepted (consistent with baseline; follow-up RFC recommended) |
| Unauthenticated consent callback endpoint | Medium | Mitigated (per-consent URL with UUID, AwaitingAuthorization check, single-use tokens) |
| Cursor tampering via binary encoding | Medium | Mitigated (HMAC-SHA256 with 16-byte truncated tag over base58 binary) |
| API secret leakage via logging | High impact | Mitigated (custom Debug impls redact secrets) |
| Webhook signature bypass | High | Mitigated (ES256-only enforcement, JWK from Plaid API, 300s timestamp window, body SHA-256) |
| SSRF via configurable base_url | Medium | Accepted (enum prevents arbitrary URLs) |
| DoS via rate limit exhaustion | Medium | Mitigated (exponential backoff: 1s/2s/4s, max 3 retries, `PlaidError::RateLimited` on exhaustion) |
| Information leakage in error messages | Low | Mitigated (PlaidError mapped to sanitized DomainError) |

## DevOps

Purely additive change. New `plaid-server` binary with its own HOCON
configuration. No existing binaries or wire formats modified. Rollback
is trivial (stop the new binary, remove RocksDB directory).

- **Dependencies**: 12 workspace crates added; `b58` for compact cursor encoding
- **Namespaces**: 3 KV namespaces (`consent_records`, `pending_index`, `sync_state`); no `snapshots` (Path B)
- **Ports**: 8080 (gRPC), 8081 (HTTP callback) -- defaults same as other providers; operators must reconfigure if co-locating
- **Storage**: ~25% less disk than Path A providers (no snapshot column family)
- **Memory**: ~40-80 MB estimated

## Legal

No blocking issues. All new dependencies are MIT or Apache-2.0,
compatible with GPL-3.0-only. `p256` crate added for webhook ES256
verification (same RustCrypto family as existing `p384`).
Export posture unchanged. PSD2 SCA delegated to Plaid Link flow.

Key findings:
- GDPR/CCPA erasure gap: ConsentRecord persists after `item/remove` (warning -- needs TTL or post-revoke deletion)
- `link_token` should be cleared after public token exchange (data minimization -- implemented)
- ~~Webhook verification mechanism discrepancy~~ — resolved: ES256 JWT per RFC (source of truth)
- EU deployments require Plaid EU developer agreement

## Test Coverage

| Module | Tests | Coverage notes |
|---|---|---|
| `cursor.rs` | 7 tests | Encode/decode roundtrip, compactness, tamper detection, scope validation, format errors |
| `integration.rs` | 15 tests | Transaction mapping, batch info (scope hash), error mapping, institution mapping, debug redaction, currency fallback |
| `consent_callback_handler.rs` | 7 tests | Happy path, BIC mismatch, unmapped institution (revoke + error), no pending consent, abandoned session, data minimization, account population |
| `client.rs` | 22 tests | Wiremock tests for all 8 API methods (incl. `webhook_verification_key_get`), error handling, retry/backoff |
| `config.rs` | 19 tests | Environment URLs, defaults, sealing key parsing, HTTPS validation, debug redaction |
| `webhook.rs` | 18 tests | JWT verification (7), JWK cache (4), webhook dispatch (7) |
| `bdp-integration/error.rs` | 4 tests | `ReauthenticationRequired` display/debug, `From<anyhow>`, all-variants exhaustive |
| `bdp-integration/consent.rs` | 4 tests | `ReauthenticationRequired` equality, distinctness, clone, all-statuses pairwise |
| `bdp-core/consent.rs` | 9 tests | `record_status_to_domain` mapping, `record_to_consent_info`, `recover_consent` status validation |

**Total: 90 tests in bdp-plaid.**

## Review Result

**Verdict:** PASS (Attempt 7)

Seven review attempts were performed across two phases:

**Phase 1 (core implementation, Attempts 1-4):**
- **Attempt 1:** FAIL — 3 blocking, 5 warnings.
- **Attempt 2:** FAIL — formatting violations only.
- **Attempt 3:** PASS — 63 checks passed, design conformance verified.
- **Attempt 4:** PASS — 71 checks passed (re-run after design conformance added to pipeline).

**Phase 2 (webhook + pipeline improvements, Attempts 5-7):**
- **Attempt 5:** CONDITIONAL PASS — webhook code correct but not yet committed.
- **Attempt 6:** FAIL — 3 blocking: stale README.md, missing tests for `ReauthenticationRequired` in bdp-integration, missing tests for new bdp-core consent branches.
- **Attempt 7:** PASS — all v6 issues resolved, 336 tests passing.

Key fixes across all attempts:
1. ~~Clippy warnings~~ ✅
2. ~~client.rs test coverage~~ ✅ (22 wiremock tests)
3. ~~HTTP 429 backoff~~ ✅ (`post_with_retry()`)
4. ~~config.rs tests~~ ✅ (19 tests)
5. ~~HTTPS validation~~ ✅ (`PlaidConfig::validate()`)
6. ~~RFC-0002 update~~ ✅
7. ~~ITEM_LOGIN_REQUIRED mapping~~ ✅ (`ReauthenticationRequired` variants)
8. ~~Webhook implementation~~ ✅ (ES256 JWT, 18 tests)
9. ~~Stale README.md~~ ✅ (updated for Path B + webhooks)
10. ~~Missing core crate tests~~ ✅ (17 tests in bdp-integration + bdp-core)

## Open Items

| Item | Priority | Status |
|---|---|---|
| ~~Fix clippy warnings in bdp-plaid~~ | Must | ✅ Resolved |
| ~~Add wiremock tests for PlaidClient methods~~ | Must | ✅ 22 tests added |
| ~~Implement exponential backoff for HTTP 429~~ | Must | ✅ `post_with_retry()` added |
| ~~Add config.rs unit tests~~ | Should | ✅ 19 tests added |
| ~~Add HTTPS validation for callback_url/webhook_url~~ | Should | ✅ `PlaidConfig::validate()` |
| ~~Update RFC-0002 with Plaid implementation checklist~~ | Should | ✅ Items 10-14 added |
| ~~Align ITEM_LOGIN_REQUIRED mapping with RFC~~ | Should | ✅ `ReauthenticationRequired` variants |
| ~~Implement webhook support (Phase 6)~~ | Must | ✅ ES256 JWT verification, 5 webhook types, JwkKeyCache |
| ~~Add tests for core crate changes~~ | Must | ✅ 17 tests in bdp-integration + bdp-core |
| Post-revoke ConsentRecord deletion/TTL | Could | Deferred — GDPR erasure compliance |
| ~~Optimize process_callback full-table scan~~ | ~~Could~~ | ~~Deferred~~ — resolved: per-consent callback URL eliminates `find_by` scan |
| Webhook-triggered background sync | Could | Deferred — SYNC_UPDATES_AVAILABLE currently logs only |

## References

- Solution RFC: `.work/feat-add-plaid-provider/design/solution-rfc.md`
- Security Assessment: `.work/feat-add-plaid-provider/design/security-assessment.md`
- Deployment Analysis: `.work/feat-add-plaid-provider/design/deployment.md`
- Legal Assessment: `.work/feat-add-plaid-provider/design/legal-assessment.md`
- Metrics Recommendations: `.work/feat-add-plaid-provider/design/metrics.md`
- Implementation Plan: `.work/feat-add-plaid-provider/planning/implementation-plan.md`
- Review Report (v1): `.work/feat-add-plaid-provider/review/review-report.md`
- Review Report (v2): `.work/feat-add-plaid-provider/review/review-report-v2.md`
- Review Report (v3): `.work/feat-add-plaid-provider/review/review-report-v3.md`
- Review Report (v4): `.work/feat-add-plaid-provider/review/review-report-v4.md`
- Review Report (v5): `.work/feat-add-plaid-provider/review/review-report-v5.md`
- Review Report (v6): `.work/feat-add-plaid-provider/review/review-report-v6.md`
- Review Report (v7): `.work/feat-add-plaid-provider/review/review-report-v7.md`
- Research Findings: `.work/feat-add-plaid-provider/research/findings.md`
