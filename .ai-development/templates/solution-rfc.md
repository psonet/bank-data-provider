# Solution RFC: {{title}}

**Task:** {{task_id}}
**Date:** {{date}}
**Agent:** Solution Architect
**Status:** Draft

---

## Problem Statement

_What needs to change and why. Reference the original task._

## Current Architecture

_How the relevant parts of the system work today. Reference findings
from the Researcher._

<!-- Mermaid only. No custom colors, style, classDef, or theme directives. -->

```mermaid
graph TD
    A[Current Component A] --> B[Current Component B]
```

## Proposed Solution

### Overview

_High-level description of the approach._

### Architecture Diagram

<!-- Mermaid only. No custom colors, style, classDef, or theme directives. -->

```mermaid
graph TD
    A[Component A] --> B[New Component B]
    B --> C[Component C]
```

### Data Flow

<!-- Mermaid only. No custom colors, style, classDef, or theme directives. -->

```mermaid
sequenceDiagram
    participant A as Component A
    participant B as Component B
    A->>B: request
    B-->>A: response
```

### API Design

_New or modified traits, functions, types._

```rust
// New trait / modified API signature
pub trait NewTrait {
    fn new_method(&self, ...) -> impl Future<Output = Result<..., DomainError>> + Send;
}
```

### Service Design

_How components interact, ownership, lifecycle._

### Affected Files

| File | Change type | Description |
|---|---|---|
| `crate/src/file.rs` | Modify | _What changes_ |
| `crate/src/new_file.rs` | Create | _What it contains_ |

### Configuration Changes

| Config key | File(s) | Value | Description |
|---|---|---|---|
| `section.new_key` | `resources/default.conf` | `default` | _Purpose_ |

## Alternatives Considered

### Alternative 1: {{name}}

**Approach:** _Description._

**Pros:**
- _..._

**Cons:**
- _..._

**Rejected because:** _Reason._

### Alternative 2: {{name}}

_Repeat as needed._

## Recommendation

_Which approach is recommended and why._

## Implementation Plan

_Ordered steps. Each step should be independently testable where
possible._

1. _Step 1: description_
2. _Step 2: description_
3. _..._

## Risk Assessment

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| _Description_ | Low/Med/High | Low/Med/High | _How to mitigate_ |

## RFC Compliance

_Does this change require a formal RFC per the project's RFC-first rule?_

- [ ] Introduces a new public trait, store, or pipeline stage
- [ ] Modifies an active RFC
- [ ] Changes binary wire format
- [ ] Alters crate dependency direction
- [ ] Affects cryptographic guarantees

## References

_External sources consulted during design. Remove if none._

<!--
- [Title](https://url) -- what was learned
-->

## Revision History

_Populated by the Solution Architect during the design revision loop.
Remove this section if no revisions were needed._

<!--
### Revision N
- **Trigger**: [Which assessment agent] flagged [issue description]
- **Change**: [What was changed in the RFC]
- **Rationale**: [Why this change resolves the issue]
-->
