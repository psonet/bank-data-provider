# Research Findings

**Task:** {{task_id}}
**Date:** {{date}}
**Agent:** Researcher

---

## Task Summary

> {{original_task_description}}

## Related Crates

| Crate | Relevance |
|-------|-----------|
| `bdp-...` | _Why this crate is related to the task_ |

## Key Types and Traits

| Type / Trait | Crate | File | Description |
|---|---|---|---|
| `ExampleTrait` | `bdp-integration` | `src/example.rs:42` | _What it does, factually_ |

## Dependency Graph (task-relevant subset)

```
crate-a -> crate-b -> crate-c
```

_Only the edges relevant to this task._

## Existing Tests

| Test | File | Covers |
|---|---|---|
| `test_example_behavior` | `crate/src/module.rs:120` | _What behavior this test verifies_ |

## Related RFCs and Documentation

| Document | Path | Relevance |
|---|---|---|
| RFC NNNN: Title | `docs/rfc/NNNN-name.md` | _How it relates_ |

## Configuration

| Config key | File | Current value | Description |
|---|---|---|---|
| `section.key` | `resources/default.conf` | `value` | _What it controls_ |

## Code References

### Reference 1: {{short description}}

**File:** `path/to/file.rs:NN-MM`

```rust
// relevant code snippet
```

**Context:** _Factual description of what this code does and why it is
relevant to the task._

### Reference 2: {{short description}}

_Repeat as needed._

## External Dependencies

| Dependency | Version | Used for |
|---|---|---|
| `crate-name` | `x.y.z` | _What it provides_ |

## Open Questions

- _Factual ambiguities found during research that the Architect should
  be aware of._
