# Vendored fingerprint-service IDL

These `.proto` files are exported verbatim from the fingerprint service's module on
the Buf Schema Registry and are **not** edited here. Keeping them byte-identical to
the registry means a plain `diff -r` is a complete drift check — CI runs exactly
that (`scripts/sync-fingerprint-protos.sh --check` in the PR workflow). BSR labels
are mutable: a re-pointed label turns the drift gate red, and a resync's diff is
the review surface for what actually changed.

| | |
| --- | --- |
| Registry module | `buf.build/psonet/fingerprint-service-next` |
| Pinned label | `PINNED_LABEL` (next to this file) — a release tag of the upstream repo |
| Upstream repo | `fingerprint-service-next` |
| Upstream path | `crates/fp-grpc/proto/net/pso/transaction_fingerprinting/` |

## Files

| Vendored file | Why |
| --- | --- |
| `fingerprint/v2/external_service.proto` | the service this crate is a client of |
| `common/v1/money.proto` | imported by the above |
| `common/v1/currency.proto` | imported by `money.proto` |
| `common/v1/errors.proto` | imported by the above; typed error details packed into the `grpc-status-details-bin` trailer |

Only `fingerprint.v2` is generated. `fingerprint.v1` is the compute-only surface
served for the legacy drop-in path and is not a client of this crate's concern.

## Why vendored at all

volo-build generates from local files, and a build that pulls the IDL from the
network is not hermetic. The registry stays the source of truth; the vendored copy
is a pinned, checked snapshot of it.

## Resyncing

```sh
# 1. bump the label
echo vX.Y.Z > crates/bdp-fingerprint/proto/PINNED_LABEL
# 2. re-export from the registry
scripts/sync-fingerprint-protos.sh
# 3. regenerate + typecheck
cargo check -p bdp-fingerprint
```

Two upstream properties this client depends on, worth re-checking on every resync:

- **`keep_unknown_fields`** is enabled on both sides, so a field this copy predates
  lands in the unknown-field set instead of erroring.
- **Empty means absent.** The IDL uses plain `bytes`, never proto3 `optional`, because
  the pilota codegen drops `optional`. Do not "fix" this when resyncing.
