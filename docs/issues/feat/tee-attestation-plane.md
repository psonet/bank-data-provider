# Issue Summary: TEE Attestation Plane (RFC-0008)

**Task:** feat-tee-attestation-plane
**Type:** feat
**Branches:** `feat/tee-01-enclave-identity` → `feat/tee-02-attestation-contract`
→ `feat/tee-03-runtime-manifest` → `feat/tee-04-snp-profile`
→ `feat/tee-05-attester-registration` (stacked on `feat/add-fingerprinting`, PR #74)
**Date:** 2026-09-02
**Status:** Implemented (five stacked PRs, merged together)

---

## Overview

`docs/tee-state-integrity-design.md` audited the shipped RFC-0004 stack
and found the attestation plane to be a software stand-in: a world-known
default sealing key, a per-sync `report_data` that bound nothing about
the data source, per-change signatures replayable across sessions, no
hardware profile, and no operator identity behind the enclave key.
RFC-0008 turned the design's §2.2 and §4.0–4.5 into code in five stages,
each independently buildable with its own verifiable milestone.

## What changed

1. **Enclave identity hygiene.** One shared `TeeConfig`; the all-zero
   sealing key is refused at startup unless explicitly allowed (only the
   mock provider ships with it allowed); no key material is logged.
2. **Abstract attestation contract.** `AttestationReport` carries
   `platform_tcb`, `policy_bits`, `cert_chain`. One IDENTITY report per
   boot with `report_data = SHA-512(DST ‖ 0x01 ‖ enclave_pk ‖ rm_digest)`.
   Every enclave signature is domain-separated (`DST ‖ tag ‖ body`);
   per-change signatures bind `SHA-256(consent_id) ‖ SHA-256(account_id)`;
   a commitment signature covers the `SyncCommitment` fields RFC-0004
   left unsigned.
3. **Attested runtime manifest.** Provider, build profile, effective
   upstream host, environment selector, bank identifier scheme,
   credential identity/commitment and the zero-key flag, canonically
   encoded, digest bound at boot and disclosed in every commitment; a
   `SourcePolicy` tells production from sandbox/mock.
4. **AMD SEV-SNP profile.** `bdp-sync-prover-snp` generates the enclave
   key in the guest and takes one extended report; the validator pins the
   VCEK→ASK→ARK chain to trusted roots, verifies the report signature and
   applies a platform-neutral `AttestationPolicy` (measurements, TCB
   floors, debug/migration bits). `tee.platform = local | snp`.
5. **Attester certification.** `DeploymentRegistration`: the operator's
   attester root signs the enclave key, measurement set, TCB level and
   manifest digest; loaded from `tee.deployment_registration_file`,
   disclosed in every commitment, verified by the validator against a
   trusted attester set. CLI `attester keygen | sign | show`.

## Wire changes

Additive: `AttestationReport.cert_chain`, `RuntimeManifest`,
`DeploymentRegistration`; `SyncCommitment.commitment_signature`,
`.runtime_manifest`, `.deployment_registration`. Removed as derivable
(numbers reserved): `AttestationReport.measurement` / `.report_data`,
`SyncCommitment.rm_digest`, and the registration's copies of the enclave
key and manifest digest. Semantic (breaking for verifiers): the meaning
of `TransactionChange.signature`. All documented in the protos.

## Verification

Each stage's PR lists its milestone. Highlights: cross-session replay of a
signed change fails; tampering any commitment field fails the commitment
signature; the disclosed manifest must hash to the bound digest and the
mock provider is provably `mock`; a complete fake AMD PKI proves every
§4.3 check fails distinctly; a registration for a rotated enclave key or
another manifest is rejected at startup and by the CLI.

## Left open

Runtime registration for per-boot SNP keys (management endpoint pair), a
trusted-attester registry beyond CLI flags, and the first boot on real
SEV-SNP hardware. See RFC-0008 "Follow-ups".

## Follow-up work (same stack)

The design's remaining findings were taken in four further RFCs, each a
set of stacked PRs on this one, all intended to merge together:

| RFC | PRs | Closes |
|---|---|---|
| [RFC-0009 Stable Enclave Identity](../../rfc/0009-stable-enclave-identity.md) | #80–#82 | Per-boot SNP key: sealed identity cache, RA-TLS between instances, key distribution to attested joiners |
| [RFC-0010 SRS Provenance and Store Envelope](../../rfc/0010-srs-provenance-and-store-envelope.md) | #83–#84 | P0-1 forgeable dev SRS (pinned ceremony SRS, `srs_digest` in the manifest, proofs against the batch roots); P0-2 plaintext tokens (consent store envelope) |
| [RFC-0011 Verkle Stem Tree](../../rfc/0011-verkle-stem-tree.md) | #85–#86 | P0-5 stem collisions; P1-8 true non-membership proofs |
| [RFC-0012 State Continuity](../../rfc/0012-state-continuity.md) | #87–#89 | P1-6 CAS and per-consent serialization; §7.5/7.6 cursor monotonicity and quarantine of a cloned or restored instance |
| [RFC-0013 Hardware and Verifier Readiness](../../rfc/0013-hardware-and-verifier-readiness.md) | #91–#93 | SNP certificate-table fallback (KDS); verifier registry document; release-published measurements (P1-7) |
| [RFC-0014 Erasure and Key Rotation](../../rfc/0014-erasure-and-key-rotation.md) | #95–#96 | Epoch keys with re-wrap and retirement (§5.5 / G8, derivation-refusal form); cascading erasure on delete and consent retention (OQ-K5) |
| [RFC-0015 The Batch Seal](../../rfc/0015-batch-seal.md) | #98–#100 | One enclave signature per settled batch (§7.3, tag 0x12); the committee's handle verified in the enclave under the key and tag the fingerprint service delivers with each seal, both disclosed with it; the attester key as the organisation's credential; the sealing plan revised |

Still open after these: the settlement contract and the committee's
two-step seal (external), the threshold key stack (DKG and OPRF-derived
epoch keys), index-key blinding, and the first boot on real SEV-SNP
hardware (design §12.10).
