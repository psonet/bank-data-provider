---
description: BDP-specific PII/PFI rules, credential storage, TEE sealing keys, attestation binding
alwaysApply: true
---

# Data Privacy & Security

Project-specific data handling and security rules for the BDP system.
Generic principles in `ai-rules/data-handling-principles.md` (DH-1–DH-6).

---

## Data Privacy (PII / PFI)

### REQ-DP1: No PII or PFI at rest `[CONVENTION]`

> Extends DH-1, DH-4

Raw transaction data (merchant names, amounts, dates, BICs) and account
data (names, IBANs, masks) must **never** be persisted to any store, with
one exception: `plaid_sync` (RFC-0020).

What is stored:
- **Snapshots**: `HashMap<String, [u8; 32]>` — transaction ID to
  SHA-256 content hash only. One-way, non-reversible.
- **Commitment tree state**: KZG commitments (BLS12-381 G1 points) and
  SHA-256 leaf values. No raw data.
- **Consent records**: Metadata + provider credentials (tokens). No
  transaction or account data.
- **`plaid_sync`**: the canonical and descriptive fields of the
  transactions an account's Plaid stream reported and the submitter has
  not yet received, sealed under the epoch envelope, bounded by retention
  and erased with the consent. Raw provider payloads are never persisted.

Outside `plaid_sync`, transaction and account data flows in-memory only
during gRPC streaming.

### REQ-DP2: Permitted log fields `[CONVENTION]`

> Extends DH-1

Permitted in logs: `consent_id`, `account_id`, `institution_id`,
`country_code`, `installation_id`, change counts, batch numbers,
cursor identifiers, commitment roots (hex-encoded hashes).

Forbidden: transaction details, account details, auth/consent tokens,
API credentials.

### REQ-DP4: Credential storage in consent_records only `[CONVENTION]`

> Extends DH-4

Provider credentials (OAuth tokens, access tokens) are stored only
in the `consent_records` column family within the `provider_data`
field. Credentials are retrieved per-request via
`ConsentService::get_auth_token()`.

### REQ-DP6: Content hash is one-way `[TEST]`

The `content_hash()` function uses SHA-256 with fixed field order and
length prefixes. The hash covers: `id`, `bic`, `name`, `status`,
`amount` (currency, base, atto), `initiation_date`, `settlement_date`,
`is_consumption`.

Determinism and field sensitivity verified by existing tests.

---

## Security & Secrets

### REQ-SEC1: Sealing key validation at startup `[CONVENTION]`

> Extends AR-2

The TEE sealing key (32-byte hex) must be validated at startup through
the shared `bdp_tee_boot::TeeConfig`. Invalid hex encoding or
incorrect length causes an immediate panic (startup boundary). The
all-zeros key is **refused** at startup unless
`tee.allow_insecure_sealing_key = true` is set explicitly; only the mock
provider ships with that flag on. Key material (including prefixes)
must never be logged — log the derived `enclave_public_key` instead.

### REQ-SEC2: Domain-separated key derivation `[CONVENTION]`

All cryptographic keys derived from the sealing key must use
domain-separated HKDF info strings:
- Ed25519: `"bdp-enclave-ed25519-v1"`
- P-384: `"bdp-enclave-p384-attestation-v1"`

New key derivations must use unique, versioned info strings to prevent
cross-protocol key reuse.

### REQ-SEC5: Attestation report binding `[CONVENTION]`

TEE attestation report data (64 bytes) is the IDENTITY binding of
RFC-0008, taken **once per enclave boot**:

```text
report_data = SHA-512("bdp-enclave-v1" ‖ 0x01 ‖ enclave_pk ‖ rm_digest)
```

It binds the enclave's Ed25519 public key and the runtime-manifest digest
to the measured binary; every later artefact (per-change signatures, the
commitment signature) is a signature under that key. Everything the
enclave signs is framed `"bdp-enclave-v1" ‖ tag ‖ body` with a unique tag
per purpose (`0x11` change, `0x12` settlement, `0x13` commitment), and
change/commitment signatures also cover `SHA-256(consent_id) ‖
SHA-256(account_id)`. Changes to the binding or framing require an RFC.

---

## Enforcement Summary

| Status | Count | Rules |
|--------|-------|-------|
| `[TEST]` | 1 | REQ-DP6 |
| `[CONVENTION]` | 6 | REQ-DP1, REQ-DP2, REQ-DP4, REQ-SEC1, REQ-SEC2, REQ-SEC5 |
