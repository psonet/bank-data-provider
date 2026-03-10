---
description: Pre-merge checklist combining project requirements (REQ) and coding standards (RS)
alwaysApply: true
---

# New Code Checklist

Before merging new code, verify:

## Architecture & Pipeline
- [ ] No new crate depends on an implementation or store-backend crate
      (REQ-D1, REQ-D3)
- [ ] Store access goes through domain store traits, not raw `KvStore`
      (REQ-D2)
- [ ] Pipeline stage ordering is preserved or RFC approved (REQ-P1)

## Determinism & Crypto
- [ ] No `HashMap` serialization in crypto paths (REQ-DS2)
- [ ] No floating point in commitment or signing paths (REQ-DS3)

## State & Recovery
- [ ] Store writes only in `Finished` branch (REQ-F1)
- [ ] New `KvStore` backends pass contract tests (REQ-S3)

## Data Privacy & Security
- [ ] No PII/PFI persisted to any store (REQ-DP1)
- [ ] No PII/PFI or credentials in log output (REQ-DP2, DH-1)
- [ ] No secret material in error `Display`/`Debug` output (DH-3)

## Provider & Config
- [ ] New provider implements required traits and has config files
      (REQ-PR1, REQ-PR4)
- [ ] Provider API errors mapped to `DomainError`, not raw HTTP codes
      (REQ-PR5)
- [ ] New provider APIs use exponential backoff retry (AR-4)
- [ ] New column families with ephemeral data specify a TTL (REQ-RL2)
- [ ] Invalid config causes startup panic, not runtime error (AR-2)
- [ ] `default.conf` and `config.example.conf` updated for config
      changes (REQ-CFG2)

## Wire Format
- [ ] Proto field numbers not reused; removed fields use `reserved`
      (AR-6)
- [ ] Store writes and consent ops are idempotent (AR-3)

## Coding Standards (from `ai-rules/backend/rust/`)
- [ ] No unsafe code (RS-S1)
- [ ] No debug macros in production (RS-L1)
- [ ] Async traits use RPITIT, not `#[async_trait]` (RS-C1)
- [ ] Error types use `thiserror` with structured variants (RS-E1)
- [ ] Config structs with secrets implement redacted `Debug` (RS-D10)
- [ ] All channels are bounded — no `unbounded_channel()` (RS-C4)
- [ ] `clippy --workspace` passes with no new warnings
- [ ] Tests use `wiremock` for HTTP mocks, no real network calls (RS-T3)
- [ ] Pure behavior mocks use `mockall::mock!` (RS-T2)
- [ ] `Cargo.lock` committed after dependency changes (RS-B3)

---

## Enforcement Summary (Project Requirements Only)

| Status | Count | Requirements |
|--------|-------|-------------|
| `[COMPILER]` | 5 | REQ-D1, REQ-D3, REQ-P3, REQ-PR1, REQ-PR2 |
| `[TEST]` | 4 | REQ-P2, REQ-P5, REQ-S3, REQ-DP6 |
| `[CONVENTION]` | 22 | REQ-D2, REQ-P1, REQ-DS1–DS3, REQ-F1–F3, REQ-S2, REQ-I2, REQ-C5, REQ-DP1, REQ-DP2, REQ-DP4, REQ-SEC1, REQ-SEC2, REQ-SEC5, REQ-RL1, REQ-RL2, REQ-ID2–ID4, REQ-PR3–PR6, REQ-CFG1–CFG4, REQ-DEP5 |
| `[NOT ENFORCED]` | 4 | REQ-S1, REQ-S1a, REQ-I5, REQ-O1 |
