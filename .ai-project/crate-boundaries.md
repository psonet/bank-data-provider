---
description: Crate dependency direction, store namespace isolation, capability-scoped access
alwaysApply: true
---

# Dependency & Isolation

---

### REQ-D1: Inward dependency direction `[COMPILER]`

Dependencies flow inward toward `bdp-integration`. No core or
integration crate may depend on an implementation or store-backend
crate. Provider implementations and store backends are injected via
generics at the binary level.

Cargo resolver v2 enforces this: a `use` of an undeclared dependency
fails compilation.

### REQ-D2: Store namespace isolation `[CONVENTION]`

Each domain store trait (`SnapshotStore`, `SyncCommitmentStore`,
`ConsentStore`) **owns** its key namespace. No code outside the trait's
implementation may construct raw keys into that namespace.

The `KvStore` trait is the low-level primitive; domain stores in
`bdp-store` mediate all access. Direct `KvStore::get`/`put` calls with
hand-crafted keys are forbidden outside `bdp-store` implementations.

### REQ-D3: Capability-scoped store access `[COMPILER]`

No pipeline stage or integration code may depend on `KvStore` directly.
All persistence goes through domain store traits. The `bdp-store` crate
is the only crate that depends on `bdp-kv-store`.

Currently enforced via Cargo dependency declarations: sync and core
crates do not list `bdp-kv-store` in their `[dependencies]`.

---

## Enforcement Summary

| Status | Count | Rules |
|--------|-------|-------|
| `[COMPILER]` | 2 | REQ-D1, REQ-D3 |
| `[CONVENTION]` | 1 | REQ-D2 |
