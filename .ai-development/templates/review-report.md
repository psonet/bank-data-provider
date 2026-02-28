# Review Report

**Task:** {{task_id}}
**Date:** {{date}}
**Agent:** Reviewer
**Attempt:** {{attempt_number}} / {{max_attempts}}

---

## Verdict: PASS / FAIL

## Checklist

### Code Quality

| Check | Status | Notes |
|---|---|---|
| Follows coding standards (naming, imports, organization) | Pass/Fail | _Details_ |
| No `unwrap()` in library code | Pass/Fail | _Details_ |
| Doc comments on all new public items | Pass/Fail | _Details_ |
| RPITIT for async traits (no `#[async_trait]`) | Pass/Fail | _Details_ |
| Error handling uses `DomainError` / `thiserror` | Pass/Fail | _Details_ |
| No per-session mutable state in `&self` | Pass/Fail | _Details_ |

### Build Verification

| Check | Status | Output |
|---|---|---|
| `cargo fmt --all -- --check` | Pass/Fail | _Output if failed_ |
| `cargo clippy --workspace` | Pass/Fail | _Warnings if any_ |
| `cargo check --workspace` | Pass/Fail | _Errors if any_ |
| `cargo test --workspace` | Pass/Fail | _Failures if any_ |

### Test Coverage

#### Coverage Audit Cross-Check

_For each new/modified source file, verify test coverage exists.
Flag any module with 0% coverage as Blocking._

| File | Has `#[cfg(test)]`? | New public symbols | Tests found | Status |
|---|---|---|---|---|
| `path/to/file.rs` | Yes/No | _N symbols_ | _N tests_ | Pass/Fail |

_For each new handler/callback/trait impl, verify dedicated tests exist:_

| Symbol | Kind | Test(s) found | Status |
|---|---|---|---|
| `Handler::process_callback` | handler | `test_callback_...` | Pass/Fail |
| `impl TraitName for Type` | trait impl | `test_trait_...` | Pass/Fail |

#### Standard Test Quality

| Check | Status | Notes |
|---|---|---|
| All new public functions have tests | Pass/Fail | _Missing tests_ |
| No new module has 0% test coverage | Pass/Fail | _Untested modules_ |
| No new handler/callback untested | Pass/Fail | _Untested handlers_ |
| QA coverage audit entries match actual tests | Pass/Fail | _Missing planned tests_ |
| Error paths tested | Pass/Fail | _Missing error tests_ |
| Edge cases covered | Pass/Fail | _Missing edge cases_ |
| Test naming follows `test_` convention | Pass/Fail | _Details_ |

### Scope Verification

| Check | Status | Notes |
|---|---|---|
| Implementation matches solution RFC | Pass/Fail | _Deviations_ |
| No scope creep (unrelated changes) | Pass/Fail | _Details_ |
| All RFC-listed files were modified | Pass/Fail | _Missing files_ |
| No files modified outside RFC scope | Pass/Fail | _Extra files_ |

### Documentation

| Check | Status | Notes |
|---|---|---|
| Affected RFCs updated | Pass/Fail | _Details_ |
| Config examples updated | Pass/Fail | _Details_ |
| README updated (if needed) | Pass/Fail | _Details_ |
| Module-level `//!` doc comments present | Pass/Fail | _Details_ |

### Security (from Security assessment)

| Requirement | Implemented | Notes |
|---|---|---|
| _Requirement from security-assessment.md_ | Yes/No | _Details_ |

### DevOps (from DevOps assessment)

| Action item | Implemented | Notes |
|---|---|---|
| _Action from deployment.md_ | Yes/No | _Details_ |

## Issues Found

### Issue 1: {{title}}

**Severity:** Blocking / Warning / Info
**File:** `path/to/file.rs:NN`
**Description:** _What is wrong._
**Fix:** _What needs to change._
**Assigned to:** Coder / QA / Tech Writer

### Issue 2: {{title}}

_Repeat as needed._

## Summary

| Category | Pass | Fail | Total |
|---|---|---|---|
| Code quality | _N_ | _N_ | _N_ |
| Build verification | _N_ | _N_ | _N_ |
| Test coverage | _N_ | _N_ | _N_ |
| Scope verification | _N_ | _N_ | _N_ |
| Documentation | _N_ | _N_ | _N_ |
| Security requirements | _N_ | _N_ | _N_ |
| DevOps requirements | _N_ | _N_ | _N_ |
| **Total** | **N** | **N** | **N** |

## Decision

_If FAIL:_
- Issues to fix: {{count}}
- Blocking issues: {{count}}
- Recommended action: Re-assign to Planner / Escalate to Team Lead
