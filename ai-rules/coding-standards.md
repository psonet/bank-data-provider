---
description: Rust coding standards, naming conventions, and required patterns
alwaysApply: true
---

# Coding Standards

## Naming Conventions

| Element | Convention | Example |
|---------|-----------|---------|
| Crate | `bdp-` prefix, lowercase with hyphens | `bdp-sync-adapter` |
| Module | lowercase snake_case | `transaction`, `store` |
| Type / Trait | PascalCase | `TransactionSyncAdapter`, `ConsentIntegration` |
| Function / Method | snake_case | `load_latest`, `try_from_after` |
| Constant | SCREAMING_SNAKE_CASE | `NO_CURSOR`, `CHANNEL_BUFFER` |
| Type parameter | Single uppercase or short PascalCase | `S`, `BI`, `R` |

## Async Traits

Use **RPITIT** (return-position `impl Trait` in traits) for async trait
methods. Never use the `#[async_trait]` macro:

```rust
// CORRECT
pub trait SyncCommitmentStore<S>: Send + Sync {
    fn load(&self, consent_id: &str, account_id: &str, cursor: &str)
        -> impl Future<Output = Result<Option<S>, DomainError>> + Send;
}

// WRONG -- do not use
#[async_trait]
pub trait SyncCommitmentStore<S>: Send + Sync {
    async fn load(&self, ...) -> Result<Option<S>, DomainError>;
}
```

## Error Handling

- Define error enums with `#[derive(thiserror::Error)]`.
- Each variant carries structured context fields (not just strings).
- Domain errors use `DomainError` from `bdp-integration`.
- Convert `anyhow::Error` to `DomainError::Internal` via `From` impl.
- gRPC boundary: map `DomainError` variants to specific gRPC status
  codes via `domain_error_to_status()`.
- KV boundary: `KvError` enum with `kv_to_domain()` converter.
- **Never** use `.unwrap()` in library code. Use `.expect()` only at
  startup boundaries (binary entry points) with a descriptive message.

## Associated Types

Traits use associated types for type-safe pipeline composition:

```rust
pub trait TransactionSyncIntegration {
    type Change;
    type Summary;
    type BatchInfo: BatchInfo;
    // ...
}
```

Each pipeline stage defines its own progressively richer associated
types. Do not collapse or merge them.

## Composition

- Use `Arc<T>` for shared immutable infrastructure references.
- Pipeline stages must hold **no per-session mutable state** in `&self`.
  All mutable state flows through `BatchInfo` / `BatchLoadingState`.
- Use `tokio::sync::mpsc` bounded channels for backpressure.
- Use `tokio::sync::RwLock` only for in-memory store backends.

## Documentation

- Every module must have a `//!` doc comment explaining its purpose.
- All public types, traits, and functions must have `///` doc comments.
- Use `# Type Parameters` sections for generic types.
- Use `# Implementation Contract` sections for trait documentation.
- Cross-reference RFC documents in doc comments where relevant.
- Use `// -- SectionName --` dividers to separate logical groups within
  a file only when there are 3+ distinct sections.

## Diagrams

All diagrams in documentation (RFCs, guides, READMEs) **must** use
Mermaid syntax inside fenced code blocks (` ```mermaid `).

**Rules:**

- **Mermaid only** — never use ASCII art, PlantUML, or image-based
  diagrams. Mermaid renders natively in GitHub and most Markdown viewers.
- **No custom colors or themes** — do not use `style`, `classDef`,
  `fill`, `stroke`, `color`, `linkStyle`, or `%%{init: {theme:...}}%%`
  directives. Let the renderer's default theme handle all styling so
  diagrams look consistent across light/dark mode and different viewers.
- **Supported diagram types**: `graph TD/LR`, `sequenceDiagram`,
  `flowchart TD/LR`, `stateDiagram-v2`, `classDiagram`. Prefer these
  over exotic Mermaid types.
- **Keep diagrams focused** — one concept per diagram. Split complex
  architectures into separate diagrams rather than cramming everything
  into one.
- **Label nodes clearly** — use descriptive labels inside brackets
  (e.g., `A[TransactionSyncAdapter]`), not single letters or
  abbreviations.

**Good:**

```mermaid
graph TD
    A[PlaidIntegration] --> B[TransactionSyncCommitment]
    B --> C[TransactionSyncProver]
    C --> D[TransactionSyncOrchestrator]
```

**Bad — custom colors:**

```
graph TD
    A[PlaidIntegration] --> B[TransactionSyncCommitment]
    style A fill:#f9f,stroke:#333
    classDef highlight fill:#bbf,stroke:#333
```

## Code Organization Within Files

1. Module-level `//!` doc comment
2. Imports (grouped: std, external crates, workspace crates, local modules)
3. Constants
4. Types and trait definitions
5. Implementations
6. `#[cfg(test)] mod tests` at the bottom

## Import Style

- Group imports with blank lines between groups.
- Order: `std` -> external crates -> workspace crates -> local `crate::`/`super::`.
- Prefer explicit imports over glob imports (`use foo::*`).
