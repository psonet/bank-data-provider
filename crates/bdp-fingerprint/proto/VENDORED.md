# Vendored fingerprint-service IDL

These `.proto` files are copied verbatim from the fingerprint service and are **not**
edited here. Keeping them byte-identical to upstream means a plain `diff -r` is a
complete drift check.

| | |
| --- | --- |
| Upstream repo | `fingerprint-service-next` |
| Upstream path | `crates/fp-grpc/proto/net/pso/transaction_fingerprinting/` |
| Vendored revision | `v0.21.0` (`6c2c9a3`), the fingerprint service's RFC-0019 settlement-day change: handle message v4 (no day, the pool epoch's key), `fs_epoch` and `worldwide_day` reserved on both seal responses, the per-item `ItemFingerprint.refusal` (`ClaimRefusal`), and `ConsensusClockUnavailableError` (`UNAVAILABLE` from a node that has applied no block since it started). Before it, `v0.20.0-rc.1` (`d9511ad`): claim pages and seals are authenticated by the BDP enclave's Ed25519 key (`page_sig`, `enclave_pk`, `enclave_sig`) instead of the attester key, and `AttesterRejectedError` became `EnclaveRejectedError` beside a new `EnclaveRegistryUnavailableError` |

## Files

| Vendored file | Why |
| --- | --- |
| `fingerprint/v2/external_service.proto` | the service this crate is a client of |
| `common/v1/money.proto` | imported by the above |
| `common/v1/currency.proto` | imported by `money.proto` |
| `common/v1/errors.proto` | imported by the above; typed error details packed into the `grpc-status-details-bin` trailer |

Only `fingerprint.v2` is generated. `fingerprint.v1` is the compute-only surface
served for the legacy drop-in path and is not a client of this crate's concern;
`common/v1/timestamp.proto` is imported by nothing this crate generates.

Every vendored file is pinned by its sha256 in `tests/vendored_idl.rs`, the way
the service pins its own `proto/`: a resync updates the pins in the same commit,
so the API change is reviewable as what it is, and an edit made here by hand
fails the test.

## What the service checks that this IDL cannot say

`ComputeBatchFingerprintRequest.page_sig` and `SealBatchRequest.enclave_sig`
are Ed25519 signatures by the enclave over the layouts in
`bdp_seal_codec::request`, verified under the request's `enclave_pk`. The
service then requires that key to be an active L2 `EnclaveRegistry`
deployment of the request's `attester`, so a deployment that is not
registered there is refused with `PERMISSION_DENIED` (`EnclaveRejectedError`).
A service configured with `authenticate = false` skips both checks. A service
whose view of L2 is unavailable or stale answers `UNAVAILABLE`
(`EnclaveRegistryUnavailableError`) rather than refusing.

## Why vendored

Publishing this IDL to a registry and consuming a generated client is tracked
separately. Until that lands, a vendored copy is the smaller of two costs: the
alternative is a git dependency on the whole service crate, which would pull its
consensus and cryptography stack into this build for four `.proto` files.

## Resyncing

```sh
FS=../path/to/fingerprint-service-next/crates/fp-grpc/proto/net/pso/transaction_fingerprinting
DST=crates/bdp-fingerprint/proto/net/pso/transaction_fingerprinting

diff -r "$FS/fingerprint/v2" "$DST/fingerprint/v2"   # expect no output
diff -r "$FS/common/v1"      "$DST/common/v1"        # expect only v1-only files

# to update: copy the four files above, bump the revision in this table,
# re-pin the hashes in tests/vendored_idl.rs (`shasum -a 256`), then
# `cargo test -p bdp-fingerprint`
```

Two upstream properties this client depends on, worth re-checking on every resync:

- **`keep_unknown_fields`** is enabled on both sides, so a field this copy predates
  lands in the unknown-field set instead of erroring.
- **Empty means absent.** The IDL uses plain `bytes`, never proto3 `optional`, because
  the pilota codegen drops `optional`. Do not "fix" this when resyncing.
