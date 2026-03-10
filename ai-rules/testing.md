---
description: Testing guidelines, test placement, and test patterns
alwaysApply: true
---

# Testing Guidelines

## Test Placement

- **Unit tests**: co-located with source code in `#[cfg(test)] mod tests {}`
  blocks at the bottom of each source file.
- **Integration tests**: in the crate's `tests/` directory when they span
  multiple modules or require external setup.
- **Benchmarks**: in the crate's `benches/` directory using `criterion`.

## Test Naming

- Prefix all test functions with `test_`.
- Use descriptive snake_case names that describe the scenario and
  expected outcome:

```rust
#[test]
fn test_diff_initial_sync_all_added() { ... }

#[tokio::test]
async fn test_content_hash_deterministic() { ... }

#[test]
fn test_load_missing_returns_none() { ... }
```

## Async Tests

- Use `#[tokio::test]` for all async test functions.
- Do not use `#[tokio::test(flavor = "multi_thread")]` unless the test
  specifically requires multi-threaded behavior.

## Test Fixtures

- Define helper functions (`make_tx()`, `make_record()`, `make_store()`,
  `make_report()`) at the top of the `tests` module for constructing
  test data.
- Keep fixtures minimal -- only set fields relevant to the test.
- Use `Default::default()` or builder patterns where possible.

## Contract Tests

The `bdp-kv-store` crate provides reusable contract-compliance tests
via the `test_utils` module (gated by `feature = "test-utils"`). All
`KvStore` backend implementations must pass these tests:

```rust
test_utils::test_basic_roundtrip(&backend.namespace("test")).await;
test_utils::test_delete_missing_is_noop(&backend.namespace("test")).await;
```

When adding a new `KvStore` backend, reuse these contract tests.

## Stub Verifiers

For testing enclave verification dispatch, use the provided stubs:
- `AcceptAllVerifier` -- accepts any attestation
- `RejectAllVerifier` -- rejects all attestations

## Behavior Mocking

Use `mockall::mock!` for pure behavior mocks (canned responses,
call-count verification, per-test conditional behavior). Keep
hand-written implementations for stateful fakes (in-memory stores),
public test utilities (`AcceptAllVerifier`, `RejectAllVerifier`),
and trivial marker structs.

```rust
mockall::mock! {
    MyProvider {}

    impl SomeTrait for MyProvider {
        fn method(&self, arg: &str)
            -> impl Future<Output = Result<Value, DomainError>> + Send;
    }
}
```

See `bdp-core/src/account.rs` for the canonical usage pattern.

## HTTP Mocking

Use `wiremock` for mocking external HTTP APIs (Yapily, Plaid):

```rust
let mock_server = MockServer::start().await;
Mock::given(method("GET"))
    .and(path("/accounts"))
    .respond_with(ResponseTemplate::new(200).set_body_json(&response))
    .mount(&mock_server)
    .await;
```

## Test Isolation

- Use `tempfile::TempDir` for RocksDB test isolation.
- Each test gets its own temporary directory; never share state between
  tests.
- In-memory backends (`InMemoryBackend`) do not need temp directories.

## What to Test

- **Equivalence**: prove that batch and streaming APIs produce identical
  results (e.g., `diff()` vs `diff_page()` + `diff_removed()`).
- **Property checks**: determinism, sensitivity to each field, ordering.
- **Edge cases**: empty inputs, missing keys, duplicate entries.
- **Error paths**: verify correct `DomainError` variants are returned.
