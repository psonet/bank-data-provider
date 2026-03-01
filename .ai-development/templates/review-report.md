# Review Report

**Task:** {{task_id}}
**Date:** {{date}}
**Agent:** Reviewer
**Attempt:** {{attempt_number}} / {{max_attempts}}

---

## Verdict: PASS / FAIL

## Design Document Reading (MANDATORY PREREQUISITE)

_All design documents MUST be read in full BEFORE any verification
checks are performed. Check off each document as it is read. If a
document does not exist, note "N/A" and explain._

| Document | Read? | Notes |
|---|---|---|
| `solution-rfc.md` | Yes/No/N/A | _Source of truth for the design_ |
| `security-assessment.md` | Yes/No/N/A | _Threat model and security requirements_ |
| `deployment.md` | Yes/No/N/A | _DevOps requirements and config impact_ |
| `legal-assessment.md` | Yes/No/N/A | _Compliance and licensing requirements_ |
| `test-requirements.md` | Yes/No/N/A | _QA requirements and coverage expectations_ |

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

**Severity rule: ALL missing-test failures in this section are Blocking.**

#### Coverage Audit Cross-Check

_For each new/modified source file, verify test coverage exists.
Any module with 0% coverage is a **Blocking** issue assigned to QA._

| File | Has `#[cfg(test)]`? | New public symbols | Tests found | Status |
|---|---|---|---|---|
| `path/to/file.rs` | Yes/No | _N symbols_ | _N tests_ | Pass/Fail |

_For each new handler/callback/trait impl, verify dedicated tests exist.
Any untested handler or impl is a **Blocking** issue assigned to QA._

| Symbol | Kind | Test(s) found | Status |
|---|---|---|---|
| `Handler::process_callback` | handler | `test_callback_...` | Pass/Fail |
| `impl TraitName for Type` | trait impl | `test_trait_...` | Pass/Fail |

#### Standard Test Quality

| Check | Status | Severity if Fail | Notes |
|---|---|---|---|
| All new public functions have tests | Pass/Fail | **Blocking** | _Missing tests_ |
| No new module has 0% test coverage | Pass/Fail | **Blocking** | _Untested modules_ |
| No new handler/callback untested | Pass/Fail | **Blocking** | _Untested handlers_ |
| QA coverage audit entries match actual tests | Pass/Fail | **Blocking** | _Missing planned tests_ |
| Error paths tested | Pass/Fail | **Blocking** | _Missing error tests_ |
| Edge cases covered | Pass/Fail | **Blocking** | _Missing edge cases_ |
| Test naming follows `test_` convention | Pass/Fail | Warning | _Details_ |

### Design Conformance (MANDATORY)

_Compare each section of the solution RFC against the implementation.
Any deviation is a Blocking issue unless the RFC itself is contradictory._

| RFC Section | Check | Status | Details |
|---|---|---|---|
| _Section 3.x (Types)_ | Types/enums match RFC definitions | Pass/Fail | _Expected vs actual_ |
| _Section 3.x (Methods)_ | Method signatures match RFC | Pass/Fail | _Expected vs actual_ |
| _Section 3.x (Mappings)_ | Status/error mappings match RFC tables | Pass/Fail | _Expected vs actual_ |
| _Section 3.x (Pipeline)_ | Pipeline composition matches RFC diagram | Pass/Fail | _Expected vs actual_ |
| _Section 3.x (Config)_ | Config fields match RFC | Pass/Fail | _Expected vs actual_ |
| _Section 3.x (Data flow)_ | Data flow matches RFC diagram | Pass/Fail | _Expected vs actual_ |

_Design Deviation issues (if any):_

| RFC Section | Expected (from RFC) | Actual (in code) | Severity |
|---|---|---|---|
| _Section ref_ | _What the RFC says_ | _What the code does_ | Blocking (Design Deviation) / Blocking (Design Conflict) |

### Scope Verification

| Check | Status | Notes |
|---|---|---|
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
| **Design conformance** | _N_ | _N_ | _N_ |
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
