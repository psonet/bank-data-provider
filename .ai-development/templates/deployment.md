# Deployment Impact Analysis

**Task:** {{task_id}}
**Date:** {{date}}
**Agent:** DevOps

---

## Summary

_One paragraph: does this change affect deployment? If yes, how._

## Dependency Changes

| Dependency | Action | Version | Crate(s) affected | Notes |
|---|---|---|---|---|
| `crate-name` | Add/Remove/Upgrade | `x.y.z` | `bdp-...` | _Why needed_ |

### Binary Size Impact

_Estimated impact on binary size if new dependencies are added._

## Configuration Changes

### New Configuration Keys

| Key | Default | Required | File(s) | Description |
|---|---|---|---|---|
| `section.key` | `value` | Yes/No | `default.conf`, `config.example.conf` | _Purpose_ |

### Modified Configuration Keys

| Key | Old default | New default | File(s) | Migration |
|---|---|---|---|---|
| `section.key` | `old` | `new` | `default.conf` | _Steps needed_ |

### Removed Configuration Keys

| Key | File(s) | Migration |
|---|---|---|
| `section.key` | `default.conf` | _How operators should adapt_ |

## Resource Requirements

| Resource | Current | After change | Notes |
|---|---|---|---|
| Memory | _baseline_ | _expected_ | _Why it changes_ |
| CPU | _baseline_ | _expected_ | _Why it changes_ |
| Disk | _baseline_ | _expected_ | _Why it changes_ |
| Network | _baseline_ | _expected_ | _Why it changes_ |

## Rollback Plan

_Steps to roll back this change if issues are discovered in production._

1. _Step 1_
2. _Step 2_

## Backward Compatibility

- [ ] Wire format unchanged (protobuf, cursors, commitments)
- [ ] Configuration is backward-compatible (new keys have defaults)
- [ ] No migration required for existing data
- [ ] Existing API consumers unaffected

_If any box is unchecked, describe the migration path._

## Deployment Order

_Does this change require a specific deployment sequence (e.g., deploy
service A before service B)?_

## Action Items for Coder

_Specific config/infra changes the Coder must implement:_

- [ ] Add `key = value` to `implementations/bdp-fake/resources/default.conf`
- [ ] Add `key = value` to `implementations/bdp-yapily/resources/default.conf`
- [ ] Document in `config.example.conf`
- [ ] Update Cargo.toml with new dependency
