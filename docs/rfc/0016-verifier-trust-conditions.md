# RFC-0016: Verifier Trust Conditions

- **Status**: Implemented (three stacked PRs; see "Stages")
- **Created**: 2026-09-03
- **Depends on**: RFC-0008 (manifest, registration), RFC-0013 (verifier
  registry, published measurements), RFC-0015 (committee pin)
- **Implements**: the conditions under which a verifier trusts an enclave
  signature, as the operator states them; design §4.5 (attested runtime
  manifest), §9.1 (signed releases), §10.1 (verification handshake)

## Problem Statement

A verifier of a BDP stream trusts an enclave signature when it can
establish, from the report, the disclosed manifest and its own policy,
that the signer is the code and the configuration it expects. Five
conditions were stated; the stack meets some and not others:

| Condition | Today |
|---|---|
| The provider configuration is production, and the code hardened for production (pinned upstream certificates) | Production is a host name and an environment string; the clients trust the platform root store, and the manifest says nothing about pinning |
| The bank-identifier scheme matches the jurisdiction | The scheme is disclosed; the jurisdiction is not, so nothing can check the pair |
| The binary or image is signed with the release signing key | Measurements and binary digests are published per release (RFC-0013) but signed by nobody |
| The chip is not revoked | The chain is verified and TCB floors enforced; no revocation is consulted |
| The certificate chain leads to the vendor, or to a trusted development root | SNP: AMD's roots. Local: any self-signed document is accepted |

## Design

Nothing here changes the RFC-0008 rule: the enclave discloses, the
verifier decides against its own policy, and a value the prover wrote
counts only once the verifier has re-derived it.

### Runtime manifest schema 5 (Stage 1)

```text
‖ lp(jurisdiction)                                        the deployment's jurisdiction ("US", "GB", "EU", an EU code)
‖ u32le(n) ‖ upstream_pins[n]                             SHA-256 of each CA certificate the upstream client trusts exclusively
```

`jurisdiction` is the provider's configured jurisdiction (Plaid's
`jurisdiction`; `teller.jurisdiction`, `yapily.jurisdiction`, new; `mock`
for the mock). `upstream_pins` are the digests of the CA certificates in
`<provider>.upstream_ca_file`: when the file is configured the HTTP client
trusts **only** those certificates for the upstream (the platform root
store is off), and the manifest says which. An empty list means the
platform store. Because the measurement covers the client code, a binary
that does not enforce pins cannot claim them.

The production source policy gains two rules: the `(jurisdiction, scheme)`
pair must be in the policy's table (US → `aba`; GB, EU and the EU codes →
`dbc` or `bic`; …), and the upstream must be pinned to a CA the verifier
accepts (`upstream_pins` per provider in the verifier registry; the
digests of the providers' public CAs, which the operator maintains).

### Signed releases (Stage 2)

The release workflow signs `attestation-registry-<version>.json` with the
release signing key (Ed25519, `cli release sign`): each entry of
`signatures` is `{signer, signature, label}` with the signature over

```text
lp("bdp-release-registry-v1")
‖ u32le(n) ‖ [ lp(measurement) ‖ lp(platform) ]*     document order
‖ u32le(m) ‖ [ lp(name) ‖ lp(sha256) ]*
```

so labels stay editable and a changed measurement or digest breaks the
signature. A fragment whose signature does not verify is refused at load.
The verifier's own **policy** documents (`--registry`) are the only source
of `release_signers` and of every other trust-expanding list; a release
**fragment** (`--release-fragment`) contributes its measurements and
binaries and nothing else, and only when a listed release signer signed
it (`VerifierRegistry::merge_all(policy, fragments)`, which reports the
fragments it ignored and the policy fields it dropped from them). A
fragment therefore cannot name its own signer, and `cli tee measure
--json` output that nobody signed is a candidate, not a policy. For SEV-SNP this ties the
launch measurement to a signed release; for the local profile it ties the
enclave version string. Under `require_production` a fragment nobody can
check is refused rather than counted: with `--release-fragment` files and
no `release_signers` in the policy, `merge_all` returns
`UnsignedFragmentsUnderProduction` and the CLI exits 2. The seed's custody
model — the `release` environment, the split signing and publishing jobs,
and rotation — is in the operations guide, section 10; the workflow reads
it from the environment (`--key-env`), never writes it to disk.

A published fragment cannot be unsigned, so a withdrawn release is
withdrawn by the verifier: `revoked_measurements` in a policy document
removes those measurements from the merged registry whichever document
carried them and whichever signer signed them, and the derived policy
never accepts one.

### Revocation and trusted roots (Stage 3)

- **Chain revocation.** AMD publishes, per product, a CRL signed by the
  ARK that lists revoked ASK and ARK certificates. The verifier holds it
  (`amd_crls` in the registry, PEM or base64 DER, or `--amd-crl <file>`);
  the CRL whose issuer is the chain's ARK is verified under the ARK's key
  (RSASSA-PSS/SHA-384 as AMD signs; the PKCS#1 v1.5 forms are accepted
  too) and consulted for the ASK and ARK serials (`check_revocation`).
  **Every** CRL naming the ARK is consulted, so a stale list kept next to
  a fresh one cannot shadow it: the chain is revoked if any of them says
  so. A CRL that names the ARK but does not verify is an error, never a
  pass; one by another issuer is ignored. The production policy requires
  the check (`NoRevocationList` otherwise), rejects a list past its
  `nextUpdate` (`RevocationListStale`), and any policy rejects a revoked
  certificate (`CertificateRevoked`). A PEM file may hold several lists.
- **Chip revocation.** `revoked_chip_ids` in the registry lets an
  organisation stop trusting a chip. The identity checked against it is
  the **VCEK's `hwID` extension** (OID `1.3.6.1.4.1.3704.1.4`, the 64
  bytes either raw or wrapped in an `OCTET STRING`), not the report's
  `CHIP_ID`: the host can set `MASK_CHIP_ID`, and the firmware then
  writes zeros into `CHIP_ID` in every report of that platform, so a list
  matched against the report field is escaped by the very party it names.
  Both are in the summary and the CLI output. Where the two disagree the
  report is rejected (`ChipIdMismatch`), and where the chip is not
  identified — the host hid its id in the report (`ChipIdMasked`) or the
  certificate binds none (`ChipIdUnknown`) — the report is rejected under
  `require_identified_chip` (the production policy) or whenever
  `revoked_chip_ids` is non-empty. A masked report whose certificate
  carries an `hwID` is still matched against the list; the refusal is the
  separate rule that a verifier which cares about machines does not
  accept one that hides which it is. A permissive policy with no list keeps
  accepting a masked platform, which is the development setting.
- **VCEK only.** `KEY_INFO.SIGNING_KEY` says which platform key signed a
  report. A VLEK (1) chain verifies here — its ASVK is signed by the same
  AMD ARK the ASK is, and the chain check makes no distinction — but the
  key is issued per provider rather than per chip and its certificate
  carries no `hwID`, so nothing in it says which machine the report came
  from and `revoked_chip_ids` has nothing to match. The production policy
  therefore refuses a VLEK-signed report (`SigningKeyNotSupported`)
  rather than accept a report about a provider as a report about a
  machine. Permissive keeps today's behaviour. Trusting VLEK deployments
  (which needs a provider-level revocation rule) is out of scope for
  RFC-0016.
- **Trusted development roots.** The local-profile document's P-384
  signing key is in the verification summary and in `ReportFacts`
  (`local_signing_key`); `AttestationPolicy::evaluate` rejects a key
  outside `local_attestation_keys` (`LocalKeyNotTrusted`) wherever the
  policy runs — the CLI, RA-TLS peers, any library consumer. Empty means
  any key, the development setting. The chain of a SNP report still has to
  reach AMD's roots; instances verifying each other over RA-TLS check
  revocation whenever `tee.snp.amd_crl_file` is set, and since the peer
  policy is the production one the check is then required — a list past
  its `nextUpdate` refuses every joiner. With no `amd_crl_file` the peer
  path carries no list and does not check.
- **A production policy refuses to run empty.** `AttestationPolicy::
  production` rejects with `NoAcceptedMeasurements` / `NoTcbFloors` when
  its lists are empty, and `SourcePolicy::production` with `NoAcceptedSrs`
  / `NoAcceptedUpstreamPins` when the verifier's registry names no SRS
  digest or no accepted CA for the provider. An empty list used to mean
  "any", which is what a production verifier must never mean; the lists
  come from the registry (`measurements`, `tcb_floors`, `srs_digests`,
  `upstream_pins`).

### What "trust the enclave signature" then means

Measured code from a release-signed release, on hardware whose chain
reaches the vendor and whose chip is not revoked (or a development root
the verifier chose), configured for production against a pinned upstream,
with a scheme that fits its jurisdiction, against the committee it was
registered with. Every input is in the report, in the manifest, or in the
verifier's registry.

## Stages

Three stacked pull requests on RFC-0015's stack (PR #100).

### Stage 1 — Jurisdiction and upstream pinning

- Manifest schema 5; `jurisdiction` and `upstream_ca_file` in the provider
  configurations; the HTTP clients trust only the pinned CAs when
  configured; policy rules and registry `upstream_pins`; CLI.
- **Milestone**: a manifest whose scheme does not fit its jurisdiction is
  rejected; an unpinned upstream is rejected under the production policy
  and a pin the verifier does not list is rejected; a client built with a
  CA file refuses a server whose chain does not reach it and accepts one
  that does; the mock discloses `jurisdiction = mock` and no pins.

### Stage 2 — Signed releases

- `cli release sign`, the release workflow, `release_signers` in the
  verifier registry, the measurement rule.
- **Milestone**: a signed fragment's measurements are accepted and an
  unsigned or foreign-signed fragment's are not, once a signer is listed.

### Stage 3 — Revocation and trusted roots

- `amd_crls`, `revoked_chip_ids`, `local_attestation_keys`; `--amd-crl`;
  validator and CLI; operations guide and design status.
- **Milestone**: a report from a revoked chip id is rejected — including
  one whose `CHIP_ID` the host masked, since the id comes from the VCEK —
  and so is a VLEK-signed report under production; a chain whose ASK is on
  the ARK's CRL is rejected, a forged CRL is refused, and a CRL carrying a
  critical extension this verifier does not implement (delta CRL,
  issuing distribution point; RFC 5280 §5.2) is refused rather than read
  as a pass; the production policy rejects a chain with no CRL to consult;
  a local document under an unlisted key is rejected once keys are
  listed.
