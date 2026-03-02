# Security Assessment

**Task:** {{task_id}}
**Date:** {{date}}
**Agent:** Security

---

## Summary

_One paragraph: overall security posture of the proposed solution._

**Risk level:** Low / Medium / High / Critical

## Attack Surface Changes

| Surface | Before | After | Delta |
|---|---|---|---|
| Network endpoints | _count_ | _count_ | _+/-_ |
| Input parsing points | _count_ | _count_ | _+/-_ |
| Credential/key usage | _count_ | _count_ | _+/-_ |
| Data stores | _count_ | _count_ | _+/-_ |

## Threat Analysis

### Threat 1: {{name}}

**Category:** _Injection / Auth bypass / Data leak / DoS / Crypto misuse / ..._
**Attack vector:** _How an attacker would exploit this._
**Likelihood:** Low / Medium / High
**Impact:** Low / Medium / High
**Affected component:** `crate::module`

**Mitigation:**
_Specific code-level mitigation steps._

**Status:** Mitigated in design / Requires implementation / Accepted risk

### Threat 2: {{name}}

_Repeat as needed._

## Cryptographic Review

_Only if crypto-related files are affected._

### Algorithms and Parameters

| Algorithm | Key size | Usage | Compliant |
|---|---|---|---|
| Ed25519 | 256-bit | Change signing | Yes/No |
| BLS12-381 | - | KZG commitments | Yes/No |

### Crypto Safety Checklist

- [ ] No secret material in log output
- [ ] Constant-time comparisons for all secret data
- [ ] Group elements validated before use
- [ ] Proper zeroization of secret keys
- [ ] No `unwrap()` on crypto operations
- [ ] Deterministic signatures where required
- [ ] Key derivation uses approved KDF (HKDF)
- [ ] No hardcoded keys or seeds in source

### Key Management

_How are keys generated, stored, rotated, and destroyed?_

## Input Validation

| Input point | Source | Validation | Notes |
|---|---|---|---|
| _endpoint/function_ | _user/network/config_ | _What checks exist_ | _Gaps if any_ |

## Data Handling

| Data type | Classification | At rest | In transit | Retention |
|---|---|---|---|---|
| _description_ | Public/Internal/Confidential/Secret | Encrypted/Plain | TLS/mTLS | _Policy_ |

## Dependencies

| New dependency | Known vulnerabilities | License | Risk |
|---|---|---|---|
| `crate-name` | _CVE if any_ | MIT/Apache/... | Low/Med/High |

## Security Requirements for Coder

_Specific security measures the Coder must implement:_

- [ ] _Requirement 1_
- [ ] _Requirement 2_

## Recommendations

| Priority | Recommendation | Effort |
|---|---|---|
| Must | _Description_ | Low/Med/High |
| Should | _Description_ | Low/Med/High |
| Could | _Description_ | Low/Med/High |
