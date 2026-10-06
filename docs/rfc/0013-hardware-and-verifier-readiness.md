# RFC-0013: Hardware and Verifier Readiness

- **Status**: Implemented (three stacked PRs; see "Stages")
- **Created**: 2026-09-02
- **Depends on**: RFC-0008 (SEV-SNP profile, verifier policy), RFC-0010
  (`srs_digest`), RFC-0012 (`sequence`)
- **Implements**: `docs/tee-state-integrity-design.md` §12.10 "SNP
  certificate table fallback", P1-7 reproducible measurement (§9.1,
  OQ-A4), and "Verifier-side registries (measurements,
  measurements)"

## Problem Statement

Three things stand between the stack as built and a first production
deployment on SEV-SNP hardware:

1. **The certificate table is not always there.** The SNP profile reads
   the VCEK → ASK → ARK chain from the extended report's certificate
   table, which the hypervisor provisions from AMD's Key Distribution
   Service (KDS). Some hosts (AWS, some GCP images, bare metal without
   `snphost` provisioning) provision nothing, and startup fails with
   `incomplete certificate chain`. The chain is public material, keyed by
   the chip id and the TCB the report itself states; the guest can fetch
   it.
2. **A measurement is a number nobody published.** `cli tee measure`
   computes the launch digest of a guest profile, but no release publishes
   the digests a verifier should accept, so `--accept-measurement` values
   come from operators by hand and there is no way to check that a
   measurement corresponds to a release.
3. **Verifier policy lives in command-line flags.** Trusted attesters,
   accepted measurements, TCB floors, accepted SRS digests and the
   production switch are repeated flags on every CLI call, and a library
   consumer assembles the same structures by hand. Nothing distributes a
   verifier's policy as a document that can be reviewed and shared.

## Non-Goals

- Anchoring policy on an L2 or signing it with `SK_policy` (design §9.2):
  the registry file here is the input such a mechanism would sign.
  (RFC-0016 since signs the release fragments with the release signing key;
  anchoring stays open.)
- Reproducing the *container* image bit-for-bit: the SNP launch
  measurement covers the guest firmware and, when the profile names them, the kernel, initrd and command line (the shipped reference profile is firmware-only)
  of the confidential VM, not the container layers inside it. This RFC
  publishes the launch digests of a declared reference guest profile and
  the digests of the release binaries; the confidential-container policy
  that pins the container image is a deployment property.
- A verifier-side KDS fetch: the prover carries the chain on the wire
  (RFC-0008), and a verifier that gets a stream without one should
  reject it, not repair it.
- VLEK-signed reports and masked chip ids. The KDS `/vcek/` endpoint
  serves VCEKs only; a report signed by a VLEK (`KEY_INFO.SIGNING_KEY = 1`,
  the AWS model) can only run from a host-provisioned VLEK table, and a
  report whose `CHIP_ID` is all zeros (`MASK_CHIP_ID` set on the host)
  names no chip the KDS could answer for. Both are refused before any
  fetch, with the reason in the error; this stack does not add the
  `/vlek/` path. A provisioned VLEK table does boot — its chain
  `[VLEK, ASVK, ARK]` verifies under AMD's ARK exactly like a VCEK's —
  but production verifiers refuse VLEK-signed reports (RFC-0016: the key
  is not per-chip and the certificate carries no `hwID`), so a VLEK host
  cannot run a production deployment of this stack.

## Design

### KDS fallback (Stage 1)

```hocon
tee.snp.kds {
  enabled     = true                          # fetch the chain when the host provided none
  base_url    = "https://kdsintf.amd.com"     # AMD's KDS; override for a mirror or a proxy
  product     = "auto"                        # auto | Milan | Genoa | Turin
  timeout_secs = 10
  # cache_dir = "/var/lib/bdp"                 # keep a verified chain between starts;
                                               # default: the directory of identity_cache_path
}
```

The device report source returns the report with whatever chain the
certificate table held. When the chain is incomplete and `kds.enabled`,
the boot fetches the missing material from the KDS the way the hypervisor
would have:

```text
VCEK   GET {base}/vcek/v1/{Product}/{chip_id hex}?blSPL=..&teeSPL=..&snpSPL=..&ucodeSPL=..   (DER)
ASK+ARK GET {base}/vcek/v1/{Product}/cert_chain                                            (PEM, ASK then ARK)
```

`chip_id` and the four SPL values come from the report's `CHIP_ID` and
`REPORTED_TCB`, so the fetched VCEK is exactly the one that signed it.
`Product` is inferred from the report's CPUID family and model (report
version 3: family 0x19 model 0x00–0x0F Milan, 0x10–0x1F and 0xA0–0xAF
Genoa — Bergamo and Siena share Genoa's endpoint; family 0x1A Turin) or,
for older firmware that does not report them, taken from `product`.
Before anything is fetched the report must be VCEK-signed and carry a
non-zero `CHIP_ID` (see Non-Goals). The fetched chain goes through the
same verification as a provisioned one (RFC-0008: ARK pinned to AMD's
roots, VCEK → ASK → ARK, report signature) before the enclave starts, so
a wrong or hostile KDS answer is a startup failure, not a weaker identity.
A host-provisioned table is verified at boot by exactly the same code, on
the same roots: it is host-controlled material too, and a stale-TCB VCEK,
another chip's certificate or a chain to a non-AMD root would otherwise
boot a prover every verifier rejects. Whichever way the chain arrived, a
failure names which one it was (`SnpError::UnverifiedChain`). The fetch
runs on a plain thread outside the async runtime, with a bounded timeout
and bounded retries; the client is `https`-only unless
`allow_insecure_base_url` is set, follows no redirect (AMD's KDS issues
none, and one could move the chip id and TCB onto plaintext), reads at
most 64 KiB per answer, and logs the product and TCB it asked for. TLS
trust for the fetch comes from the guest's platform CA store, so the
image needs a CA bundle (`ca-certificates`) on table-less hosts. A host
that does provision the table never contacts the KDS.

A table-less host asks once per chip and TCB. The VCEK and the bundle are
kept in `cache_dir` — by default the directory of `identity_cache_path` —
once the chain has verified, and a later start reads them and verifies
them exactly as it verifies a fetched chain. Writing only verified
material means a mirror that answers wrongly once does not keep that
answer. Without a cache every process start asks again, and the KDS
throttles identical requests seconds apart, which is what a supervisor
restarting a failed boot produces.

### Verifier registry (Stage 2)

A JSON document a verifier reviews once and passes to every check:

```json
{
  "schema_version": 1,
  "require_production": true,
  "measurements": [ { "measurement": "8c1e…", "label": "bdp v1.4.0 · 2 vCPU · EPYC-Milan · qemu", "platform": "snp" } ],
  "tcb_floors":   { "snp": 21, "microcode": 209 },
  "srs_digests":  [ "61c0…" ]
}
```

`bdp-sync-validator::registry::VerifierRegistry` loads it (`load`,
`from_json`), merges several (`merge`: unions of lists, maxima of floors,
`require_production` if any says so), and derives the existing policy
objects: `attestation_policy()` and `source_policy()`. RFC-0015 adds
nothing here (the committee is disclosed per seal, not configured);
RFC-0016 added
`upstream_pins`, `release_signers` with per-document `signatures`
(merging goes through `merge_all`, which counts measurements only from
signed documents once a signer is listed), `amd_crls`, `revoked_chip_ids`
and `local_attestation_keys`. The CLI takes `--registry <file>` (repeatable);
flags still work and add to what the registry says. A release's published
measurement file (Stage 3) is a registry fragment, so a verifier's policy
for a new release is `--registry my-policy.json --release-fragment
attestation-registry-1.4.0.json` (RFC-0016 split the two: a fragment
contributes measurements and binaries only, and only when signed).

#### What the registry does not carry: the attester set

The design keeps one deployment/attester registry, and it is L2's: an
enclave key is accepted because it is registered under an attester
address that the `AttestersRegistry` contract lists (design §10.1,
"membership is not a roster lookup"). An infrastructure runs one
attester, every attester runs an L2 node, and the contract's ABI is
public, so any online verifier can ask the chain; a list in this file
could never track it. The registry therefore carries no attester field:
`verify_registration` establishes which attester signed a deployment's
registration, the CLI prints that address, and membership is the
transaction processor's check against L2. The other governance lists
later RFCs add (`revoked_chip_ids`, `release_signers`, RFC-0016) are the
verifier's own policy inputs, published by AMD and the release process,
and belong here. The deduplication committee is not among them: RFC-0015
settled that a seal discloses the committee key it was made under, so
there is nothing about the committee for a verifier to configure.

### Published measurements (Stage 3)

`deploy/snp/reference-guest.json` declares the reference confidential VM
profile: the OVMF build (Ubuntu's `ovmf` package, the AmdSev target
`OVMF.amdsev.fd`, with the SHA-256 of the file, the package build that
has it and the archive it can be fetched from once Ubuntu drops the
build), the VMM, the guest's `SEV_FEATURES` (`guest_features`, `0x1` =
SNPActive only; part of the launch digest, so a guest launched with
debug-swap, restricted injection or secure TSC never lands on these
measurements) and the vCPU types and counts a deployment may use.
`cli tee measure --json` emits a registry fragment for one profile entry
(`--guest-features` for the VMSA features). The release workflow runs it for every entry of the
reference profile and attaches `attestation-registry-<version>.json` to
the GitHub release, labelled with the version, vCPU count, CPU type and
VMM, together with the SHA-256 of every release binary. A verifier that
trusts the repository's releases can accept exactly those measurements; an
operator launching the reference profile lands on one of them. Since
RFC-0016 the fragment is signed by the release signing key, so "trusts the
repository's releases" is a key a verifier pins rather than a download it
believes.

`deploy/snp/kata-guest.json` declares a second profile the same way: the
Kata Containers `kata-qemu-snp` guest of one kata-deploy release
(measured direct boot of Kata's `AMDSEV.fd`, confidential kernel and
initrd, the runtime's command line with `nr_cpus={vcpus}`, `-cpu
EPYC-v4` on every host). The profile pins the release tarball and the
three files by path and SHA-256; the workflow extracts exactly those
members and `scripts/measure-release.sh` refuses a file whose digest is
not the pinned one, so a Kata upgrade is a reviewed change to the
profile. Its rows carry the profile name in the label (`kata-qemu-snp
3.25.0`), one per vCPU count. Both profiles are measured into one
fragment (`--reference` per profile).

What this does and does not prove: the launch digest covers the guest
firmware and whatever else the profile names (the reference profile names
nothing else: it pins the firmware and vCPU shape, and the kernel is pinned
by the encrypted image the firmware boots), so it pins *the confidential VM
image*, and the published binary digests pin *what the container runs*;
the link between the two is the confidential-container policy of the
deployment (design §9.1, A10). Both halves are now published per release
instead of computed by hand.

A release page holds one fragment and needs access to the repository, so
the fragments are also mirrored to a public release registry: the
`registry` branch, served by GitHub Pages and committed to by the release
workflow after each release (`scripts/build-release-registry.sh`). It
holds every fragment byte for byte, verified under the release key before
it is copied, and an unsigned `releases.json` that lists the releases and
maps each measurement to the versions that published it; each publish is
a commit a consumer can pin. The index is a directory; the fragment's
signature remains the only thing a verifier trusts (operations §2.4).

## Stages

Three stacked pull requests on RFC-0012's stack (PR #90).

### Stage 1 — KDS fallback — *implemented*

- `bdp-tee-snp::kds`: URL construction, product inference, PEM
  chain splitting, a report-source wrapper that completes an incomplete
  chain and **verifies the chain — provisioned or fetched — to AMD's
  roots before the enclave starts**
  (`verify_snp_report`, the same check every consumer runs); retries with
  backoff on 429 / 5xx / connection errors, honouring `Retry-After`;
  `https://` required unless `allow_insecure_base_url`; `tee.snp.kds`
  validated at startup; the device path uses it.
- **Milestone**: against a local stand-in KDS serving the genuine Milan
  VCEK and AMD's ASK/ARK, a report source that returns no certificate
  table boots an enclave whose chain verifies to AMD's roots; a table
  that is complete never triggers a fetch and is verified where it lies;
  a wrong product, a 404, a VCEK for another chip and a provisioned chain
  that does not verify fail the boot with the reason.

### Stage 2 — Verifier registry — *implemented*

- `bdp-sync-validator::registry`; CLI `--registry`.
- **Milestone**: a registry file yields the same policy objects as the
  equivalent flags; two files merge as specified; a malformed file is
  rejected with the field named; `cli transaction load --registry
  policy.json` behaves as the flags did.

### Stage 3 — Published measurements — *implemented*

- `cli tee measure --json`; `deploy/snp/reference-guest.json` and
  `deploy/snp/kata-guest.json`; the release workflow's `measurements` job
  and release asset; documentation.
- The public release registry: `scripts/build-release-registry.sh`, the
  `release-registry.yml` workflow and the `registry` branch Pages serves.
- **Milestone**: the workflow produces a registry fragment the CLI accepts
  as `--registry`; the fragment lists one measurement per profile entry
  (reference and Kata) and the digest of every release binary; every
  release's fragment is reachable at the public registry together with
  the index.
