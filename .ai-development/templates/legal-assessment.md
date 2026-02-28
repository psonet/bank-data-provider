# Legal Assessment

**Task:** {{task_id}}
**Date:** {{date}}
**Agent:** Legal

---

## Summary

_One paragraph: overall legal/compliance posture of the proposed
solution._

**Compliance risk:** Low / Medium / High

## Data Classification

### New Data Elements

| Data element | Classification | PII | Source | Storage | Justification |
|---|---|---|---|---|---|
| _field/record_ | Public/Internal/Confidential/Restricted | Yes/No | _Origin_ | _Where stored_ | _Why collected_ |

### Modified Data Elements

| Data element | Previous class | New class | Reason |
|---|---|---|---|
| _field/record_ | _old_ | _new_ | _Why reclassified_ |

### Data at Rest

| Store | Data classes present | Encryption | Key management | Retention |
|---|---|---|---|---|
| _KV store / file_ | _Classification_ | _Algorithm_ | _How keys managed_ | _Policy_ |

### Data in Transit

| Channel | Data classes | Protection | Notes |
|---|---|---|---|
| _gRPC / HTTP / IPC_ | _Classification_ | _TLS / mTLS_ | _Cert management_ |

## Regulatory Compliance

### GDPR

| Requirement | Status | Notes |
|---|---|---|
| Lawful basis for processing | Compliant/Non-compliant/N/A | _Details_ |
| Data minimization | Compliant/Non-compliant/N/A | _Details_ |
| Right to erasure | Compliant/Non-compliant/N/A | _Details_ |
| Data portability | Compliant/Non-compliant/N/A | _Details_ |
| Data protection impact assessment | Required/Not required | _Details_ |

### PSD2

| Requirement | Status | Notes |
|---|---|---|
| Strong customer authentication | Compliant/Non-compliant/N/A | _Details_ |
| Consent management | Compliant/Non-compliant/N/A | _Details_ |
| Transaction monitoring | Compliant/Non-compliant/N/A | _Details_ |

### Other Regulations

_Any additional regulations triggered by this change (eIDAS, national
banking regulations, etc.)._

## Licensing

### New Dependencies

| Dependency | License | Compatible with project | Copyleft risk | Notes |
|---|---|---|---|---|
| `crate-name` | MIT/Apache-2.0/GPL/... | Yes/No | None/Low/High | _Details_ |

### License Interactions

_Any problematic license combinations (e.g., GPL dependency in an
Apache-2.0 project)?_

## Crypto Export Controls

### EAR / Wassenaar

| Item | Classification | Controlled | Notes |
|---|---|---|---|
| _Algorithm / key length_ | _ECCN if applicable_ | Yes/No | _Details_ |

### Changes to Crypto Capabilities

_Does this change introduce new cryptographic algorithms, increase key
lengths, or add new encryption functionality that could trigger export
control classification changes?_

## Compliance Action Items

_Specific actions required before or after implementation:_

- [ ] _Action 1_
- [ ] _Action 2_

## Findings

| ID | Severity | Finding | Recommendation |
|---|---|---|---|
| L-1 | Info/Warning/Blocking | _Description_ | _What to do_ |
| L-2 | Info/Warning/Blocking | _Description_ | _What to do_ |

_Blocking findings must be resolved before implementation proceeds._
