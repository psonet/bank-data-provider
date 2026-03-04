---
name: review
description: >
  Review the codebase for code quality, test coverage, documentation
  status, and standards compliance. Outputs findings and actionable
  follow-up tasks. Run without arguments for a full workspace review.
disable-model-invocation: true
argument-hint: "[optional: specific files, crate, or area to focus on]"
---

# Standalone Code Review

Review the codebase for quality, compliance, and documentation status.

**Scope:** $ARGUMENTS

If no scope is provided, perform a **full workspace review** covering:
- All crates in the workspace
- All documentation (RFCs, README, guides, doc comments)
- All configuration files
- RFC implementation status checklists

## How to run

1. Read the project standards from `CLAUDE.md` and any relevant rules
   in `ai-rules/`.

2. Spawn the **reviewer** agent via the `Task` tool with these
   instructions:

   > Review the codebase. Scope: $ARGUMENTS (if empty, review the
   > full workspace).
   >
   > **Build verification:**
   > Run `cargo fmt --all -- --check`, `cargo clippy --workspace`,
   > `cargo check --workspace`, `cargo test --workspace`.
   >
   > **Code quality:**
   > Check all source files against project coding standards from
   > `CLAUDE.md`: naming conventions, error handling, async traits
   > (RPITIT), documentation, import ordering, no `.unwrap()` in
   > library code.
   >
   > **Documentation status:**
   > - Check every RFC in `docs/rfc/` — is the Implementation Status
   >   checklist accurate? Are type/function names up to date?
   > - Check doc comments on all public items.
   > - Check module-level `//!` comments exist.
   > - Check `config.example.conf` matches actual config structs.
   >
   > **Test coverage:**
   > - Flag any source file with no `#[cfg(test)] mod tests` block.
   > - Flag any public function/method with no test exercising it.
   > - Flag any `impl` block (especially trait impls) with no test.
   >
   > **Architecture compliance:**
   > - Verify dependency direction (inward toward `bdp-integration`).
   > - Verify no `#[async_trait]` usage (must use RPITIT).
   > - Verify `Arc<T>` composition, no per-session mutable state.
   >
   > End the report with a **Follow-up Tasks** section (see below).

3. After the review, present the findings to the user.

## Follow-up Tasks Output

The reviewer MUST end its report with a `## Follow-up Tasks` section.
Each task is a potential `/develop` invocation:

```markdown
## Follow-up Tasks

| # | Type | Title | Description | Priority |
|---|------|-------|-------------|----------|
| 1 | fix | Fix unwrap in snapshot loading | `SnapshotStoreKv::load` uses `.unwrap()` on line 42 which can panic on corrupt data | high |
| 2 | refactor | Extract cursor encoding to shared module | Cursor encoding logic duplicated in `bdp-sync-adapter` and `bdp-grpc` | medium |
| 3 | test | Add edge case tests for empty batches | `TransactionSyncAdapter::diff` has no test for empty batch input | medium |
| 4 | doc | Update RFC-0003 implementation status | RFC-0003 checklist shows "pending" for items already implemented | low |
```

Rules for follow-up tasks:
- Each task must be **self-contained** — actionable without reading the full review
- Use the task type that matches `/develop` types (feat, fix, refactor, doc, chore, test)
- Include the specific file/location when possible
- Priority: **high** (correctness/security), **medium** (quality/maintainability), **low** (polish/docs)

This is a standalone operation outside the full development pipeline.
