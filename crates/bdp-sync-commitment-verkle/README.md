# bdp-sync-commitment-verkle

Verkle tree implementation of the `SyncCommitment` and `SyncCommitmentState`
traits from `bdp-sync-commitment`.

Uses KZG polynomial commitments over BLS12-381 with pairing-based proof
verification. The tree has a fixed 4-level structure with 256-ary branching,
supporting ~4.3 billion key-value pairs.

## Architecture

```mermaid
graph TD
    TSC["TransactionSyncCommitment<br/><i>bdp-sync-adapter</i>"]
    TRAIT["SyncCommitment trait<br/><i>bdp-sync-commitment</i>"]
    VERKLE["VerkleSyncCommitment<br/><i>bdp-sync-commitment-verkle</i>"]
    KZG["KZG polynomial commitments<br/><i>BLS12-381</i>"]
    TREE["4-level Verkle tree<br/><i>256-ary branching</i>"]

    TSC --> TRAIT
    TRAIT -.->|"implemented by"| VERKLE
    VERKLE --> KZG
    VERKLE --> TREE

    style VERKLE fill:#e1f5fe,stroke:#0288d1
```

## Primary Type

`VerkleSyncCommitment` — a type alias for the BLS12-381 Verkle tree.
Implements both `SyncCommitment` (with `type Commitment = [u8; 48]`)
and `SyncCommitmentState`.

## Feature Flags

| Feature | Default | Description |
|---------|---------|-------------|
| `bls12_381` | yes | KZG commitments over BLS12-381 (production curve) |
| `bn254` | no | KZG commitments over BN254 (for benchmarking comparisons) |

## Modules

| Module | Purpose |
|--------|---------|
| `kzg` | KZG polynomial commitment scheme (structured reference string, commit, open, verify) |
| `tree` | Verkle tree structure (`VerkleTree<F, VC>`), `BytesElement`, proof types |

## Persistence

Tree state is persisted via `VerkleTreeState` — a serializable snapshot of
the full internal structure (nodes, KZG commitments, sparse vectors).
Deserialization restores the tree directly without recomputing any
commitments. Serialization uses bincode.

### Memory estimates

Each `NodeState` serializes (bincode) as `72 + 40 * nnz` bytes, where `nnz`
is the number of non-zero entries in the node's sparse vector.

With SHA-256-hashed keys, each transaction maps to a unique 31-byte stem,
so each leaf node has `nnz = 1` (~112 bytes).

**Tree shape** (uniformly distributed keys):

| Level | Nodes (N tx) | nnz per node |
|-------|-------------|--------------|
| Root | 1 | min(N, 256) |
| Level 1 | min(N, 256) | N / num_L1_nodes |
| Level 2 | ~N (for N < 65536) | ~1 |
| Leaves | N | 1 |

**Estimated serialized state size per account:**

| Transactions | State size |
|--------------|------------|
| 365 (~1 tx/day, 1 year) | ~110 KB |
| 730 (~2 tx/day, 1 year) | ~220 KB |
| 7,300 (~20 tx/day, 1 year) | ~2 MB |

State is stored per cursor with a configurable retention period.
With 21-day retention at ~1 tx/day (year-end): **~2.3 MB per account**.

## Benchmarks

```bash
# BLS12-381 benchmarks (default)
cargo bench -p bdp-sync-commitment-verkle

# BN254 benchmarks
cargo bench -p bdp-sync-commitment-verkle --features bn254
```

## Dependencies

| Dependency | Purpose |
|------------|---------|
| `bdp-sync-commitment` | Trait definitions (`SyncCommitment`, `CommitmentSupport`) |
| `ark-bls12-381` | BLS12-381 curve implementation |
| `ark-ff`, `ark-ec`, `ark-serialize` | Finite field and elliptic curve arithmetic |
| `sprs` | Sparse matrix representation for polynomial evaluations |
| `sha2` | SHA-256 for key hashing |
| `serde`, `bincode` | State serialization |
