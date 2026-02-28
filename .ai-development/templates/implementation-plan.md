# Implementation Plan

**Task:** {{task_id}}
**Date:** {{date}}
**Agent:** Planner

---

## Summary

_One paragraph: how the solution will be implemented, broken into
phases._

## Phases

### Phase 1: {{name}}

**Description:** _What this phase accomplishes._
**Depends on:** _None / Phase N_

| Agent | Assignment | Files in scope |
|---|---|---|
| Coder (A) | _What to implement_ | `path/to/file1.rs`, `path/to/file2.rs` |
| QA | _What tests to write_ | `path/to/test_file.rs` |

### Phase 2: {{name}}

**Description:** _What this phase accomplishes._
**Depends on:** Phase 1

| Agent | Assignment | Files in scope |
|---|---|---|
| Coder (B) | _What to implement_ | `path/to/file3.rs` |
| QA | _What tests to write_ | `path/to/test_file2.rs` |

_Repeat as needed._

## Parallel Execution Analysis

| Phase A | Phase B | File overlap | Execution |
|---|---|---|---|
| Phase 1 | Phase 2 | None | **Parallel** |
| Phase 2 | Phase 3 | `shared.rs` | **Sequential** |

## Agent Assignments

| Agent | Phases | Model | Notes |
|---|---|---|---|
| Coder A | 1, 3 | Opus | _Scope_ |
| Coder B | 2 | Opus | _Scope_ |
| QA | 1, 2, 3 | Sonnet | _Writes tests per phase_ |
| Tech Writer | after all phases | Sonnet | _Updates docs_ |

## TDD Loop Plan

```
For each phase:
  1. QA writes tests (expect failures)
  2. Coder implements code
  3. QA runs tests
  4. If fail → Coder fixes → goto 3
  5. If pass → phase complete
```

## DevOps Action Items (from deployment.md)

- [ ] _Item 1 — assigned to: Coder A / Phase 1_
- [ ] _Item 2 — assigned to: Coder B / Phase 2_

## Security Action Items (from security-assessment.md)

- [ ] _Item 1 — assigned to: Coder A / Phase 1_
- [ ] _Item 2 — assigned to: Coder B / Phase 2_

## Review Strategy

_After all phases complete:_

1. Tech Writer updates documentation.
2. Reviewer runs full review.
3. If FAIL and attempt < {{max_attempts}}: re-assign issues to
   appropriate agents.
4. If FAIL and attempt >= {{max_attempts}}: escalate to Team Lead.

## Estimated Effort

| Phase | Agents | Estimated complexity |
|---|---|---|
| Phase 1 | Coder A + QA | Low / Medium / High |
| Phase 2 | Coder B + QA | Low / Medium / High |
| Docs | Tech Writer | Low / Medium / High |
| Review | Reviewer | Low |
