# RFC-0009: Stable Enclave Identity — Sealed Cache, RA-TLS, Key Distribution

- **Status**: Implemented (three stacked PRs, see "Stages")
- **Created**: 2026-09-02
- **Depends on**: RFC-0008 (TEE attestation plane)
- **Implements**: `docs/tee-state-integrity-design.md` §4.4 (RA-TLS), the
  scale-out step of §10.3 ("a new CVM proves the measurement over RA-TLS
  and receives `enclave_sk` from an attested peer"), and the identity
  continuity rules of §2.2

## Problem Statement

The SEV-SNP profile of RFC-0008 generates its Ed25519 enclave key in guest
memory at every boot. That is the right place for the key to live, but it
makes the identity ephemeral: a container restart or VM reboot yields a
new `enclave_public_key`, invalidates the deployment registration, and
forces consumers that pin operators to reject the stream until the new key
is registered. Two instances of one deployment cannot share an identity at
all. The local profile has neither problem only because its key is
derived from an operator-visible `sealing_key`, which is exactly what a
hardware profile must not do.

The design answers this with two mechanisms that RFC-0008 left out: a
mutually attested channel between instances (§4.4) over which the enclave
key is handed to a joining instance (§10.3), so the identity persists as
long as one member is alive. This RFC builds them, plus a per-host sealed
cache so a restart on the same host needs no peer at all.

## Non-Goals

- Threshold signing of the enclave key. Per-change signatures are on the
  hot path; the design keeps `enclave_sk` a single key shared by all
  instances of a deployment (§2.2) and reserves DKG for the data secret
  `s` (§5), which is separate future work.
- The roster / anchor / eviction machinery of §5.3, the L2 registry, and
  cursor reconciliation for snapshot-restored guests (§7.6).
- Encryption of the KV store (§6).

## Design

### Where the key may exist

`enclave_sk` exists in plaintext **only in SEV-SNP guest memory**. At rest
it exists only as ciphertext under a key the platform derives for this
guest; in transit it exists only inside a TLS session both ends of which
have proven, with a hardware report, that they run approved code against
the same runtime manifest.

### Boot order

```text
1. cache   : unseal <identity_cache_path> under SNP_GET_DERIVED_KEY  → enclave_sk
2. peers   : for each configured peer, RA-TLS handshake, JOIN           → enclave_sk
3. genesis : generate enclave_sk; log loudly; operator must register
then       : take the IDENTITY report (RFC-0008), seal enclave_sk to the cache,
             start serving and start the key-distribution listener
```

A step is skipped when it is not configured. Step 3 is the only path that
produces a **new** identity; steps 1 and 2 restore the existing one, so a
restart on the same host, a host replacement, and a rolling upgrade all
keep the registration valid. When peers **are** configured and none of
them answers (several rounds, with backoff, since peers are often still
booting during a rolling restart), the boot **fails** rather than falling
through to genesis: a transient outage must not fork the deployment's
identity, and with the store key derived from the seed (RFC-0010) a
fresh identity could not read a single existing consent. An operator who
means to start a new deployment sets `tee.snp.allow_genesis = true` for
that boot.

### Sealed identity cache (Stage 1)

```text
derived   = SNP_GET_DERIVED_KEY(root = VCEK, fields = guest_policy + family_id + image_id [+ measurement])
cache_key = HKDF-SHA256(derived, info = "bdp-identity-cache-v1")
blob      = "BDPSEAL1" ‖ flags(1) ‖ nonce(24) ‖ XChaCha20-Poly1305(cache_key, nonce, seed(32), aad)
aad       = "BDPSEAL1" ‖ flags ‖ enclave_type_id
```

The derived key is a function of the chip's secrets and of guest
properties chosen by `flags`: the guest policy and the operator's ID
block (`FAMILY_ID`, `IMAGE_ID`, set by the launcher; zeros for a guest
launched without one) are always mixed in, so a guest of another operator
on the same chip does not derive this key even with the same policy byte;
the measurement is mixed in by default (`seal_with_measurement = true`),
so a different binary on the same host cannot unseal the blob, at the
cost of the cache not surviving an upgrade. Operators who prefer the cache
to survive upgrades disable the measurement bit and rely on the guest
policy and ID block; the peer path covers upgrades either way.

The blob names the flags it was sealed under, and they must equal the
flags this guest is configured with: a guest sealing under the
measurement refuses a policy-only blob, whoever produced it, so nobody
who can derive the weaker key can hand this guest a seed.

The blob is a cache, not the authority: if it fails to unseal (new host,
changed measurement, tampering, other `flags`) boot continues with step 2.
It is never written for the local profile.

### RA-TLS (Stage 2)

Every instance issues itself an X.509 certificate for a fresh P-256 TLS
key and binds that key with a hardware report, exactly as the IDENTITY
report binds the enclave key:

```text
report_data = SHA-512(DST ‖ 0x14 ‖ SHA-256(tls_public_key) ‖ rm_digest)     tag RA_TLS = 0x14
```

The certificate carries an **evidence extension** (private OID
`1.3.6.1.4.1.61492.1`) with: platform, enclave type, the native report,
the DER certificate chain, and the runtime manifest in canonical form. A
peer verifies it with the RFC-0008 validator: SNP chain to a trusted root,
report signature, measurement in the allow-list, `DEBUG` and migration off,
TCB floors, then recomputes `report_data` from the certificate's own raw
subject public key and the disclosed manifest. Both sides present such certificates; the
handshake is mutual. The Local profile issues an equivalent certificate
backed by its self-signed COSE document so RA-TLS can be exercised in
development.

A joining instance does not hold `enclave_sk` yet, so its TLS certificate
cannot be signed under the enclave key; binding the TLS key with its own
report is what makes the join possible. This is the one place where a
boot takes a second hardware report.

### Key distribution (Stage 3)

Over an established RA-TLS session the joiner sends `JOIN` and the member
replies with the 32-byte seed. The member releases the seed only if the
peer's verified measurement is in its **peer allow-list** and the peer's
`rm_digest` equals its own: same code, same data source, same
configuration. During a rolling upgrade the allow-list names both
measurements (design §9.2).

The allow-list decides who may obtain the deployment's identity, so it is
**disclosed in the runtime manifest** (`peer_measurements`, canonical form
version 2). A verifier of any `SyncCommitment` therefore sees the
admission policy an instance runs with; an operator cannot quietly admit
an unapproved binary as a peer without changing every manifest digest
downstream.

### Configuration

```hocon
tee {
  platform = "snp"
  snp {
    identity_cache_path   = "/var/lib/bdp/identity.seal"   # optional; Stage 1
    seal_with_measurement = true                            # Stage 1
    peer_listen_address   = "[::]:8443"                     # optional; Stage 3
    peers                 = ["bdp-a:8443", "bdp-b:8443"]    # optional; Stage 3
    peer_measurements     = ["8c1e…", "a04f…"]              # Stage 3; own measurement always allowed
  }
}
```

### Threats and residuals

- **Single-enclave compromise** yields the whole `enclave_sk`, not a share.
  Accepted by the design for the identity key (§2.2): the blast radius is
  one deployment's signing ability, bounded by measurement gating and by
  re-registration under the same attester.
- **A cloned guest** unseals the cache and duplicates the identity. That is
  the A7 residual the design accepts for identity; state duplication is
  what §7.6 cursor reconciliation (open) addresses.
- **Whole-cohort loss** (every instance loses cache and peers at once) is a
  re-genesis: a new key under the same attester, registered as rotation —
  and, with `allow_genesis` off by default, an explicit operator action.
- **Admission is by image and configuration, not by operator.** A peer
  proves a measurement in the allow-list and the same manifest; the
  manifest holds no secret. Anyone who can launch the approved image with
  the same configuration on SEV-SNP hardware and reach
  `peer_listen_address` obtains `enclave_sk`. Peers are held to TCB
  floors (`peer_tcb_floors`) and a revocation list (`amd_crl_file`), both
  required, and to the chip ids in `peer_revoked_chip_ids`;
  binding admission to the operator's ID block (`ID_KEY_DIGEST` /
  `AUTHOR_KEY_DIGEST` in the report) or a provisioned join secret remains
  open until the anchored policy of design §9.2 exists.
- **The allow-list is operator input.** Disclosing it in the manifest turns
  it from a hidden trust decision into a verifiable one; it does not make
  a bad list good, which is what the anchored `SK_policy` (design §9.2) is
  for later.

## Stages

Three stacked pull requests on RFC-0008's stack (PR #79).

### Stage 1 — Sealed identity cache — *implemented*

- `bdp-tee-snp`: a `Sealer` trait over `SNP_GET_DERIVED_KEY` with
  the device implementation on Linux; `IdentityCache` (seal / unseal /
  tamper detection); `SnpEnclave::boot` that restores from the cache or
  generates and seals; `SnpConfig` (`identity_cache_path`,
  `seal_with_measurement`).
- **Milestone**: with a fake sealer, a second boot restores the same
  `enclave_public_key` and a valid registration survives it; a blob sealed
  under another derived key, a tampered blob, or a different measurement
  flag falls back to a fresh key with a logged reason.

### Stage 2 — RA-TLS — *implemented*

- New crate `bdp-ra-tls`: evidence extension encoding; certificate
  issuance for the Local and SNP profiles; rustls client and server
  verifiers that accept only attested peers under a `PeerPolicy` (roots,
  attestation policy, required `rm_digest`); `SigningTag::RaTls = 0x14`.
- **Milestone**: two Local-profile endpoints complete a mutual handshake
  and each learns the other's verified measurement and manifest; a peer
  with a different manifest, a wrong binding, an unlisted measurement, or a
  forged extension is rejected at the handshake. The SNP path is exercised
  with the generated AMD PKI.

### Stage 3 — Key distribution and boot order — *implemented*

- `bdp-ra-tls::join`: the JOIN exchange; `bdp-tee-boot::build_enclave`
  becomes the cache → peers → genesis sequence and returns the
  key-distribution listener for the binary to run; `peer_measurements`
  joins the runtime manifest (schema version 2) and the wire.
- **Milestone**: two SNP enclaves over fake report sources end up with the
  same `enclave_public_key`, the second having received it over RA-TLS; a
  joiner with an unlisted measurement or another manifest gets nothing;
  a verifier sees the allow-list in every `SyncCommitment`.
