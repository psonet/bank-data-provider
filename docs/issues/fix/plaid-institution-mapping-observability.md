# Issue Summary: Plaid institution_id error observability

**Task:** fix-plaid-institution-mapping
**Type:** fix
**Branch:** feat/add-plaid-provider
**Date:** 2026-03-02

---

## Overview

When Plaid rejects an institution_id during consent initialization, the error
message did not include which institution_id was rejected or which BIC resolved
to it, making debugging difficult. This fix enriches the error message with
institution_id and BIC context, adds startup logging of configured institution
mappings, and improves the config example documentation.

## Solution

The fix is localized to the `bdp-plaid` crate with three targeted changes
that improve operator observability without changing any behavior or data flow.

### Architecture

```mermaid
graph LR
    A[Config: institution_mapping] -->|startup| B[plaid-server logs BIC→inst_id]
    A -->|resolve| C[initialize: get_institution_id]
    C -->|Plaid API rejects| D[Error enriched with inst_id + BIC]
    D --> E[gRPC WARN log shows full context]
```

### Key Design Decisions

| Decision | Choice | Rationale |
|---|---|---|
| Where to enrich error | Inline closure at call site in `initialize()` | `plaid_to_domain` is a generic converter without access to `institution_id`/`bank_id`; enrichment belongs where context exists |
| What to log at startup | Raw `config.institution_mapping` HashMap | `InstitutionMapping` fields are private; the raw HashMap is available after clone |
| Config ID values unchanged | Left example IDs (`ins_3`, `ins_9`) as-is | Cannot verify correct sandbox IDs from static analysis; added comment directing operators to Plaid API |

## Affected Files

| File | Change | Description |
|---|---|---|
| `implementations/bdp-plaid/src/integration.rs` | Modify | Error enrichment closure in `initialize()` + regression test |
| `implementations/bdp-plaid/src/bin/plaid-server.rs` | Modify | Startup logging of institution mapping entries |
| `implementations/bdp-plaid/config.example.conf` | Modify | Added comments about environment-specific institution IDs |

## Security

No security concerns. Institution IDs and BIC codes are not sensitive
credentials. The `PlaidConfig::Debug` impl already includes
`institution_mapping` without redaction (confirmed in `config.rs:322`).

| Threat | Severity | Status |
|---|---|---|
| Information disclosure via error messages | N/A | institution_id and BIC are non-sensitive public identifiers |
| Sensitive data in startup logs | N/A | Only BIC codes and Plaid institution IDs are logged |

## DevOps

No deployment impact. No new dependencies, no configuration schema changes.
Existing config files continue to work unchanged.

## Legal

No licensing or compliance changes. No new dependencies added.

## Test Coverage

| Module | Tests | Coverage notes |
|---|---|---|
| `bdp-plaid::integration` | 1 new test | `test_initialize_invalid_institution_error_includes_context` — verifies error message contains institution_id, BIC, and Plaid error code when `create_link_token` fails with INVALID_INSTITUTION |

Total bdp-plaid tests: 90 passed, 0 failed.

## Review Result

**Verdict:** PASS

All 34 checklist items passed. No blocking issues. Two informational
observations (pre-existing unused import, cosmetic leading spaces in log
message).

Full report: `.work/fix-plaid-institution-mapping/review/review-report.md`

## Open Items

| Item | Priority | Notes |
|---|---|---|
| Verify sandbox institution IDs against live Plaid API | Could | The example IDs (`ins_3`, `ins_9`) are unverified; operators should use `/institutions/search` to confirm valid IDs for their environment |
| Add test for `institution_id=None` path | Could | The None path is implicitly covered by existing tests that don't configure institution_mapping, but an explicit test could strengthen coverage |

## References

- Research Findings: `.work/fix-plaid-institution-mapping/research/findings.md`
- Implementation Plan: `.work/fix-plaid-institution-mapping/planning/implementation-plan.md`
- Review Report: `.work/fix-plaid-institution-mapping/review/review-report.md`
