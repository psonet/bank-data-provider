# Test Requirements

**Task:** {{task_id}}
**Date:** {{date}}
**Agent:** QA

---

## Summary

_One paragraph: testing strategy for this solution._

## Coverage Audit

_MANDATORY: Enumerate every new or modified public symbol and assign
at least one planned test. No public entry point may be left untested.
Pay special attention to handlers, trait impl blocks, and callback
processors — these are commonly missed._

| File | Symbol | Kind | Planned test(s) |
|---|---|---|---|
| `path/to/file.rs` | `StructName::method_name` | method | `test_method_name_...` |
| `path/to/file.rs` | `impl TraitName for Type` | trait impl | `test_trait_...` |
| `path/to/handler.rs` | `handle_callback` | handler | `test_callback_...` |

_Every row must have at least one planned test in the "Planned test(s)"
column. If a symbol cannot be tested in isolation, note why and list
the integration test that covers it instead._

## Test Coverage Goals

| Area | Current coverage | Required coverage | Notes |
|---|---|---|---|
| _module/crate_ | _existing tests_ | _target_ | _Gap_ |

## Unit Tests

### Test Group 1: {{component/module}}

| Test name | Scenario | Expected outcome | Priority |
|---|---|---|---|
| `test_{{description}}` | _What is being tested_ | _Expected result_ | Must/Should/Could |

### Test Group 2: {{component/module}}

_Repeat as needed._

## Integration Tests

| Test name | Components involved | Scenario | Expected outcome |
|---|---|---|---|
| `test_{{description}}` | _Crate A + Crate B_ | _End-to-end scenario_ | _Expected result_ |

## Property Tests

| Property | Module | Description |
|---|---|---|
| Determinism | _module_ | _Same input always produces same output_ |
| Sensitivity | _module_ | _Changing field X changes output_ |
| Ordering | _module_ | _Order of inputs does not affect output_ |

## Edge Cases

| Case | Input | Expected behavior |
|---|---|---|
| Empty input | _description_ | _Expected result_ |
| Missing keys | _description_ | _Expected result_ |
| Duplicate entries | _description_ | _Expected result_ |
| Boundary values | _description_ | _Expected result_ |

## Error Path Tests

| Error | Trigger | Expected `DomainError` variant | Recovery |
|---|---|---|---|
| _Description_ | _How to trigger_ | `DomainError::Variant` | _What should happen_ |

## Regression Tests

_For bug fixes: specific test that reproduces the original bug._

| Test name | Bug description | Reproduction steps |
|---|---|---|
| `test_{{description}}` | _What was broken_ | _Input that triggers the bug_ |

## Contract Tests

_If new `KvStore` backends or trait implementations are added:_

- [ ] `test_utils::test_basic_roundtrip`
- [ ] `test_utils::test_delete_missing_is_noop`
- [ ] _Other contract tests_

## Mocking Requirements

| External dependency | Mock approach | Crate |
|---|---|---|
| _API / service_ | `wiremock` / stub / fake | _Where mock lives_ |

## Test Data Fixtures

| Fixture | Purpose | Location |
|---|---|---|
| `make_{{name}}()` | _What test data it creates_ | _File_ |

## Verification Checklist

- [ ] Coverage audit complete: every new public symbol listed with planned test
- [ ] No new module has 0% test coverage (missing `#[cfg(test)]` block)
- [ ] No new trait impl or handler left without tests
- [ ] All new public functions have at least one test
- [ ] Error paths are tested with expected `DomainError` variants
- [ ] Edge cases covered (empty, missing, duplicate)
- [ ] `cargo test --workspace` passes
- [ ] `cargo check --workspace` passes
- [ ] No `unwrap()` in test helpers that could mask failures
