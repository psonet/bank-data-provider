---
description: Build commands, commit conventions, and development workflow
alwaysApply: true
---

# Development Workflow

## AI Workflow Protocol

**MANDATORY**: Every AI session that involves code changes MUST follow
these steps in order before writing any code:

1. **Create a branch** following the Branch Naming convention below.
   Determine the correct prefix (`feat/`, `fix/`, `refactor/`, etc.)
   based on the task and create the branch from `main`:
   ```bash
   git checkout -b <prefix>/<kebab-case-description>
   ```
   If running in a worktree, the branch was already created by
   `claude --worktree <prefix>/<description>`.

2. **Regenerate AI rules** by running:
   ```bash
   ai-rules generate
   ```
   This ensures `CLAUDE.md` and all agent rule files are up-to-date
   with the latest source rules in `ai-rules/`.
   Requires the `ai-rules` CLI to be installed (see project README).

3. **Read and follow the generated rules**. After generation, re-read
   any rules relevant to the current task (architecture, coding
   standards, crypto safety, etc.) before making changes.

Do **not** skip or reorder these steps. No code changes may begin
until the branch exists and the rules have been regenerated.

## Build Commands

| Command | Purpose |
|---------|---------|
| `cargo check --workspace` | Type-check all crates (fast feedback) |
| `cargo build --workspace` | Full debug build |
| `cargo test --workspace` | Run all unit and integration tests |
| `cargo clippy --workspace` | Lint all crates |
| `cargo fmt --all -- --check` | Check formatting |
| `cargo fmt --all` | Auto-format all code |

Always run `cargo check --workspace` after modifying code to catch
errors early. Run `cargo test --workspace` before committing.

## Branch Naming

Use semantic branch prefixes matching the conventional commit types:

| Prefix | Usage |
|--------|-------|
| `feat/<description>` | New feature or capability |
| `fix/<description>` | Bug fix |
| `refactor/<description>` | Code restructuring without behavior change |
| `doc/<description>` | Documentation changes |
| `test/<description>` | Adding or updating tests |
| `chore/<description>` | Build config, CI, tooling changes |

Rules:
- Use lowercase kebab-case for the description (e.g., `feat/add-license`).
- Keep branch names concise and descriptive.
- When creating worktrees, always pass a semantic name:
  `claude --worktree feat/my-feature`.

## Commit Conventions

Use **Conventional Commits** format with lowercase type prefix:

| Prefix | Usage |
|--------|-------|
| `feat:` | New feature or capability |
| `fix:` | Bug fix |
| `refactor:` | Code restructuring without behavior change |
| `docs:` | Documentation changes (RFCs, README, doc comments) |
| `test:` | Adding or updating tests |
| `chore:` | Build config, CI, tooling changes |

Rules:
- Imperative mood in the subject line ("add feature", not "added feature").
- Keep subject line concise (under 72 characters).
- Use the body for details when the change is non-trivial.
- Reference RFC numbers when the commit implements an RFC proposal.

## RFC Process

Design documents live in `docs/rfc/` with sequential numbering:
`NNNN-short-name.md`. Each RFC contains:

- **Status**: Draft, Implemented, or Partially Implemented
- **Implementation Status**: checklist of done vs pending items
- **Problem Statement**: what problem this solves
- **Current Architecture**: how the code works today
- **Proposed Solution**: what changes are needed
- **Implementation Order**: step-by-step build plan

### RFC-first rule for big changes

Any change that meets one or more of the following criteria **must** go
through the RFC approval process before implementation begins:

- Introduces a new public trait, store, or pipeline stage.
- Modifies or contradicts a statement in an active (non-archived) RFC.
- Changes the binary wire format (protobuf, cursor encoding, commitment
  serialization).
- Alters the dependency direction between crates.
- Affects cryptographic guarantees (proof structure, signing scheme,
  key derivation).

For such changes: draft or update the relevant RFC first, get approval,
then implement. Do not start coding before the RFC is accepted.

### Change completeness

Every code change must include updates to **all** affected artifacts:

- **Documentation**: update RFCs, README, `data-flow-and-classification.md`,
  `new-provider-guide.md`, and doc comments if the change affects
  statements, diagrams, or examples in those documents.
- **Config files**: update `resources/default.conf` and
  `config.example.conf` for every implementation that is affected by
  the change (fake, yapily, plaid).
- **RFC synchronization**: update the Implementation Status checklist
  and fix any outdated naming or type references in the related RFC.

A change is not complete until all downstream documentation, config
defaults, and config examples are consistent with the new code.

## Configuration Files

Configuration uses HOCON format (`.conf`). Each server implementation has:
- `resources/default.conf` -- embedded defaults (part of the binary)
- `config.example.conf` -- documented example for operators

When adding a new configuration field:
1. Add it to the Rust config struct with `serde` attributes
2. Add the default value to `resources/default.conf`
3. Document it in `config.example.conf` with a comment explaining its purpose
4. If the field applies to multiple implementations, add it to all of them

## Adding a New Provider

Follow `docs/new-provider-guide.md`. Key steps:
1. Create a new crate under `implementations/bdp-{name}/`
2. Implement `ConsentIntegration`, `AccountIntegration`, `TransactionIntegration`
3. Wire the pipeline in `src/bin/{name}-server.rs`
4. Add HOCON config files
5. Register the crate in the workspace `Cargo.toml`
