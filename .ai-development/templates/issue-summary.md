# Issue Summary: {{title}}

**Task:** {{task_id}}
**Type:** {{type}}
**Branch:** {{branch}}
**Date:** {{date}}

---

## Overview

_One paragraph summarizing what was built/fixed/changed and why._

## Solution

_Key architectural decisions and approach taken. Reference the
solution RFC for full details._

### Architecture

<!-- Mermaid only. No custom colors, style, classDef, or theme directives. -->

```mermaid
graph TD
    A[Component A] --> B[Component B]
```

### Key Design Decisions

| Decision | Choice | Rationale |
|---|---|---|
| _What was decided_ | _What was chosen_ | _Why_ |

## Affected Files

| File | Change | Description |
|---|---|---|
| `path/to/file.rs` | Create/Modify | _What changed_ |

## Security

_Summary of security assessment findings and mitigations implemented._

| Threat | Severity | Status |
|---|---|---|
| _Threat description_ | Low/Med/High | Mitigated / Accepted / Deferred |

## DevOps

_Deployment impact, new dependencies, configuration changes._

## Legal

_Licensing, compliance, data classification notes._

## Test Coverage

| Module | Tests | Coverage notes |
|---|---|---|
| `module_name` | _N tests_ | _What's tested_ |

## Review Result

**Verdict:** PASS / FAIL

_Summary of review findings. Link to full review report._

## Open Items

_Anything deferred, known limitations, or follow-up work._

| Item | Priority | Notes |
|---|---|---|
| _Description_ | Must/Should/Could | _Details_ |

## References

- Solution RFC: `.work/{{task_id}}/design/solution-rfc.md`
- Security Assessment: `.work/{{task_id}}/design/security-assessment.md`
- Deployment Analysis: `.work/{{task_id}}/design/deployment.md`
- Review Report: `.work/{{task_id}}/review/review-report.md`
