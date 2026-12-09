# TEE Operations Guide

How to run, grow, shrink, register and verify a BDP enclave deployment, and
what the store does and does not protect. This guide describes **what the
code does today** (RFC-0008 through RFC-0013). Where the design document
(`tee-state-integrity-design.md`) describes a mechanism that is not built
yet, the section says so explicitly and gives the operational procedure
that applies now.

> Deployment-neutral. Each provider runs as its own binary reading its own
> top-level key from the HOCON config passed with `-c` (`mock`, `yapily`,
> `plaid`, `teller`); the `tee { ... }` section is identical across them.
> The CLI is `cargo run -p cli --` (or the built `cli` binary).

## Status at a glance

| Topic | Built today | Design target still open |
|---|---|---|
| Enclave profiles | `local` (software, sealing-key derived) and `snp` (AMD SEV-SNP, in-guest key, one hardware report per boot) | TDX / Nitro profiles |
| Identity | Ed25519 enclave key, bound with the runtime-manifest digest into the boot report; the SRA's secp256k1 attester key certifies it (`DeploymentRegistration`). On SNP the key survives restarts (sealed cache) and is shared across instances (RA-TLS key distribution); the deployment is recorded on the L2 `EnclaveRegistry` with a lifecycle status (4.3, 4.4) | — |
| Instance-to-instance channel | RA-TLS: mutually attested TLS, each certificate bound by the peer's own hardware report; peers must run the same runtime manifest | Used for anything beyond key distribution (roster ops, OPRF) |
| Instances of one deployment | `local`: instances sharing a sealing key share one identity. `snp`: one enclave key per deployment, kept across restarts in a sealed cache and handed to attested joiners over RA-TLS (RFC-0009) | Roster and eviction by resharing (design §5.3) |
| Registration | Signed offline with the attester key, loaded from a file at boot, disclosed in every `SyncCommitment`; submitted to the L2 `EnclaveRegistry` by `cli attester register` (4.3) | — |
| Verification | `bdp-sync-validator` (Rust + C FFI) and the CLI verify signatures, identity, manifest, SNP chain, registration and, under the disclosed SRS, the RFC-0003 proofs; `bdp-ra-tls` verifies peers | Verifier-side registry of trusted attesters and measurements |
| Commitment SRS and tree | Fetched at startup from a pinned trusted source (`commitment.srs`, RFC-0010); its digest is in the runtime manifest; the production policy rejects the development SRS. Stem tree with true absence proofs (RFC-0011) | — |
| Storage | Every store value sealed per record with XChaCha20-Poly1305 (RFC-0010, RFC-0014): consents and sync heads under the deployment key derived from the enclave secret, snapshots, tree states and held Plaid changes under a random key per UTC day kept in the store and dropped after 60 days (which erases them), heartbeats in plaintext; deleting a consent erases its snapshots, tree states, sync head and held Plaid changes, and a retention janitor, off by default (`consent.retention.enabled`), deletes consents that can no longer produce data; transactions never persisted except the Plaid changes not yet delivered (RFC-0020) | Threshold (OPRF) derivation of the epoch keys, index-key blinding (design §5–6.4) |
| State continuity | One sync per account at a time across the deployment (lease with CAS), a signed per-account commitment sequence, refusal of a store that went backwards, quarantine of a cloned or restored instance (RFC-0012) | Reconciliation against an external finalized state (settlement path) |
| What a verifier trusts | The manifest discloses the deployment's `jurisdiction` and the digests of the CA certificates the upstream client trusts exclusively (`upstream_pins`, schema 5); the production policy pairs the scheme with the jurisdiction and requires a pinned upstream the verifier lists; release fragments are signed by the release signing key and a verifier that lists it counts measurements only from signed fragments; the AMD CRL is verified and consulted (required in production), chip ids can be revoked by the verifier, and local-profile signing keys can be pinned (RFC-0016) | Fetching the CRL from the KDS inside the CLI; roots for TDX / Nitro profiles when they exist |
| Settlement seals | One enclave signature per sync (`BatchSettlement.settle_sig`, tag 0x12) over the context, the manifest digest, the committed state, the total and the sums of the sync's pool seals, refused while any pool could still be sealed by a retry; a seal proposed per claimed pool, signed with the organisation's attester key over the batch's count and fold, and the committee's handle verified in the enclave under the key and tag the fingerprint service delivers with it, both disclosed with the seal (RFC-0015) | The L2 contract |

---

## 1. Starting an enclave

An "enclave" is one provider process whose `tee` section selects a
profile. Startup takes the one IDENTITY report of the boot and refuses to
serve if the configuration would produce a world-known or uncertified
identity.

### 1.1 The `tee` section

```hocon
plaid {                      # or yapily / teller / mock
  tee {
    platform = "local"       # "local" | "snp"
    sealing_key = "4f1c...e9"            # 32 random bytes as 64 hex chars; local only
    allow_insecure_sealing_key = false   # true only for development
    # identity_request_file        = "/var/lib/bdp/identity-request.json"   # what `cli attester sign` verifies and signs
    # deployment_registration_file = "/etc/bdp/registration.hex"
  }
}
```

| Key | Meaning |
|---|---|
| `platform` | `local`: software enclave, keys HKDF-derived from `sealing_key`. `snp`: AMD SEV-SNP guest, key generated in the guest, `sealing_key` ignored. |
| `sealing_key` | Root secret of the local profile. Generate with `openssl rand -hex 32`. The all-zero placeholder in every `default.conf` is **refused at startup** unless the next flag is set. |
| `allow_insecure_sealing_key` | Accept the all-zero key. Only the mock provider ships with this on. A deployment with it set announces a world-known identity, and the runtime manifest tells every verifier so (`sealing_key_is_zero = true`). |
| `identity_request_file` | Where the enclave writes its identity request at boot (JSON with the attestation document); `cli attester sign --identity-request` verifies and signs it (section 4.2). Absent: the request is only logged. |
| `deployment_registration_file` | Hex file from `cli attester sign` (section 4). If present it must certify **this** enclave's key, measurement and manifest, or startup fails. |
| `snp { … }` | SEV-SNP only (RFC-0009). `identity_cache_path` keeps the key across restarts; `peers`, `peer_listen_address`, `peer_measurements` share one key across instances; see section 1.3 and the appendix. |

Unknown keys in the section (and in `snp`) fail startup (`deny_unknown_fields`).

### 1.2 Local profile

```sh
openssl rand -hex 32 > /etc/bdp/sealing.key     # keep out of the image and the repo
plaid-server -vv -c /etc/bdp/plaid.conf          # tee.sealing_key = contents of the file
```

What happens at boot:

1. `TeeConfig` parses and validates the key (hex, 32 bytes, not all zeros).
2. The binary assembles the **runtime manifest**: provider, `release` or
   `devmode` build, effective upstream URL, environment selector, bank
   identifier scheme, credential id, `sealing_key_is_zero`. Secrets never
   enter it (Yapily's `api_key` is bound as a one-way commitment).
3. `LocalEnclave` derives the Ed25519 signing key and the P-384
   attestation key, and signs a COSE_Sign1 document whose `user_data` is
   `SHA-512("bdp-enclave-v1" ‖ 0x01 ‖ enclave_pk ‖ SHA-256(manifest))`.
4. The **identity request** is logged once:

```text
INFO Enclave ready — identity request platform=Local enclave_type=bdp-tee-local@0.1.0
     enclave_public_key=3f9a…  measurement=8c1e…  rm_digest=b02d…  runtime_manifest=RuntimeManifest { … }
```

Set `tee.identity_request_file` and the same boot writes those values,
with the attestation document behind them, to a file; that file is what
the attester signs in section 4. The hex in the log is for eyeballing, not
for typing into a registration.

5. If `deployment_registration_file` is set it is installed (or startup
   fails); otherwise a warning says the deployment is unregistered.

The same sealing key always yields the same `enclave_public_key`, so a
restart keeps the identity and the registration stays valid. Changing the
sealing key **is** a re-genesis: new identity, new registration needed.

### 1.3 SEV-SNP profile

Requirements: a Linux SEV-SNP guest with `/dev/sev-guest` (kernel
`sev-guest` module), the process able to open it, and a hypervisor that
provisions the VCEK certificate table in the extended report (GCP does;
see "Known gaps"). The binary must be the release build (`devmode` off) so
the upstream URL is compiled in.

The published images are `FROM scratch` and drop to UID 65534, which
has two consequences for `/dev/sev-guest`.

**Under a plain container runtime** (Docker, Podman, runc on an SNP guest)
the node exists on the guest and only has to be passed in:

- The image contains no `/dev`; the container runtime populates it. Pass
  the node through explicitly (`--device /dev/sev-guest` for Docker and
  Podman; a `hostPath` volume plus a matching device rule in Kubernetes).
  Without it the binary reports the device as missing even though the
  guest kernel created it.
- The guest kernel creates the node as `0600 root:root`. Either install a
  udev rule on the guest that opens it to the container's UID or group
  (e.g. `KERNEL=="sev-guest", MODE="0660", GROUP="sev"` and `--group-add`
  the matching GID), or run the container as root. The image itself does
  not need to change.

**Under a confidential runtime that gives each pod its own guest** (Kata
`kata-qemu-snp`, Confidential Containers) none of that works, because the
node is inside the pod's VM rather than on the host. Measured on such a
cluster: the container's `/dev` is a fresh tmpfs carrying only the standard
nodes; a `hostPath` names the host's `/dev`, not the guest's; a node created
on a mounted volume is visible but unusable, since volumes are mounted
`nodev` and opening a device there returns `EACCES`; and `privileged: true`
changes none of this. What does work is creating the node in the container's
own `/dev`, which is what the image's entrypoint does when
`/sys/class/misc/sev-guest/dev` is present. That needs **uid 0 and
`CAP_MKNOD` together** -- the capability alone is not enough, a non-root
process receiving no effective capabilities without an ambient set:

```yaml
securityContext:
  runAsUser: 0
  capabilities:
    drop: ["ALL"]
    add: ["MKNOD"]
```

A deployment on the `local` profile needs none of this.

**Container storage may not be persistent there either.** A volume can be
materialised as a tmpfs copy inside the guest, so its initial contents are
readable but writes never reach the host -- observed with `kata-qemu-snp`
and a `local-path` PersistentVolumeClaim, where both mounts appeared as
`tmpfs` and `identity.seal` was gone once the pod was recreated. Where that
is so, `identity_cache_path` survives a restart of the process but not of
the pod, and `peers` is the only thing carrying the deployment identity
across a rollout. Check the mount type before relying on the cache.

The identity cache (`SNP_GET_DERIVED_KEY`) is requested as `MSG_KEY_REQ`
version 1: the mainline `sev-guest` driver carries the version 1 request
layout, and the key is not bound to the launch mitigation vector, so it
survives host firmware and mitigation updates.

```hocon
tee {
  platform = "snp"
  snp {
    identity_cache_path   = "/var/lib/bdp/identity.seal"   # keep the key across restarts
    seal_with_measurement = true
    peer_listen_address   = "[::]:8443"                     # serve the key to joiners
    peers                 = ["bdp-a:8443", "bdp-b:8443"]    # ask these when the cache misses
    peer_measurements     = ["8c1e…"]                       # who may join (own always allowed)
    peer_tcb_floors       { snp = 21, microcode = 209 }     # required with peers or a listener
    amd_crl_file          = "/etc/bdp/amd-milan.crl"        # required with peers or a listener
  }
}
```

What happens at boot (RFC-0009 boot order: cache → peers → genesis):

1. **Cache.** If `identity_cache_path` names a blob this guest can unseal,
   the enclave key is the one from before the restart. The blob is
   encrypted under a key the AMD Secure Processor derives for this guest
   (`SNP_GET_DERIVED_KEY`: chip secrets, guest policy, and by default the
   launch measurement), so another host, another binary, or a tampered
   file cannot open it; any such failure is logged and boot continues.
2. **Peers.** Otherwise, if `peers` are configured, the instance issues
   an RA-TLS certificate bound by its own hardware report and asks each
   member in turn for the deployment's key, over `join_rounds` rounds
   with backoff (peers are often still booting during a rolling restart).
   Both sides must prove a measurement in the allow-list and the **same
   runtime manifest**, the floors in `peer_tcb_floors`, a chain not on
   the revocation list in `amd_crl_file` and a chip not in
   `peer_revoked_chip_ids`. The first two are required whenever `peers` or
   `peer_listen_address` is set; boot refuses the section without them. If no peer
   answers, the boot **fails**: a new identity here would fork the
   deployment and could not read a single existing consent (the store key
   derives from the seed). Set `allow_genesis = true` for the one boot
   that is meant to start a new deployment.
3. **Genesis.** With no peers configured (or `allow_genesis`), a fresh
   Ed25519 key is generated **inside the guest** — a new identity that
   must be registered. The log says so loudly.

Then one `SNP_GET_EXT_REPORT` binds the key and manifest digest
(section 5), the report and the VCEK → ASK → ARK table are kept for the
life of the process, the key is sealed to the cache, and, if
`peer_listen_address` is set, the key-distribution listener starts.

The certificate table is verified before the enclave starts, whether the
host provisioned it or the KDS served it (RFC-0013): the same check a
consumer runs — chain to AMD's roots, report signed by the VCEK. A table
of exactly three certificates is taken as host-provisioned and verified;
anything else is discarded and re-fetched, then verified. A table that
does not verify stops the boot (`the host-provisioned chain does not
verify for this report`) instead of producing a stream every verifier
rejects.

A chain the KDS served is kept once it has verified, beside
`identity_cache_path` unless `tee.snp.kds.cache_dir` names another
directory. A later start reads those files and checks them exactly as it
checks a fetched chain; a file that no longer parses is replaced from the
KDS. Set neither and every start asks the KDS again: a supervisor that
restarts a failed boot inside a pod is then throttled (`429`) within a few
starts, which `kubectl get pods` does not show, because the container never
restarts.

Consequences:

- The identity survives a restart on the same host (cache) and a host
  replacement or upgrade (peers, if at least one member is up). Only a
  whole-cohort loss is a re-genesis.
- `seal_with_measurement = true` means a binary upgrade cannot open the
  old cache on that host; the peer path covers it. Set it to `false` to
  let the cache survive upgrades, bound to the guest policy alone.
- The allow-list `peer_measurements` is part of the runtime manifest
  (since schema 2), so every verifier sees who this instance would hand
  the key to — read it as the list plus the instance's own measurement,
  which is always admitted and never listed; whether a listener runs is
  not disclosed. Changing it changes `rm_digest` and therefore the
  registration.
- A snapshot-restored VM unseals the cache and duplicates the identity;
  the design (§7.6) requires such an instance to reconcile before
  serving. Nothing enforces that yet: do not snapshot live SNP guests.

If `platform = "snp"` is set on a host without the device, startup fails
with `tee.platform = "snp" requires a Linux SEV-SNP guest`.

**Upgrading to this release invalidates every sealed identity cache.**
The sealing key now mixes the guest's `FAMILY_ID` and `IMAGE_ID` in
addition to what it mixed before, so a cache written by an earlier build
cannot be opened by this one on any host: every instance logs the failed
unseal and falls through to the next source. Plan the upgrade so it
falls through to **peers**, not to genesis:

1. Upgrade the instances one at a time, leaving at least one member of
   the old build running and reachable on `peer_listen_address`, with the
   new build's measurement already in the members' `peer_measurements`.
2. Each upgraded instance fails to open its cache, receives the key from
   a peer (`enclave identity received from a deployment member`), and
   seals a fresh cache under the new key.
3. If the whole cohort is down and no peer can serve the key, the only
   way forward is `allow_genesis = true` for one boot — a **new
   deployment identity**: a new registration, and every existing consent
   record unreadable because the store key derives from the seed. Do that
   only for a store you are prepared to lose.

There is no way to open an old cache with this build; `seal_with_measurement
= false` does not help, the change is in the key derivation itself.

### 1.4 First check with the CLI

```sh
cli --addr host:8080 transaction load --consent C --account A \
  --start 2026-09-09 --end 2026-09-10 --worldwide-day 20260909 --settlement-currency EUR
```

The `--- Verification ---` block prints one line per check: per-change
signatures, manifest and source policy (including the `peer admission`
list when the instance distributes its key and the `upstream pins` line,
section 10), commitment signature, attestation (with the measurement read
out of the verified document; on SNP also the `Chip id` and `Revocation`
lines, on the local profile the `Local key` line), registration, enclave
key. The `--- Sync Commitment ---` block above it
shows the roots, the account's commitment `Sequence` (section 8), the SRS
the prover disclosed and, when it is the one the CLI loaded (`--srs`,
section 7), whether every change's proof opens the root (the `PRF`
column) and how many `ADDED` changes proved their key absent before.
Pass `--after <sequence>:<root>` from the previous run to check
`Continuity`, `--registry <file>` (section 5.1) instead of repeating the
policy flags, and `--amd-crl <file>` (section 10) for a SEV-SNP stream.

The exit code is 1 whenever a signature, a proof or the commitment
signature fails to verify, or the stream's `SyncCommitment` lacks the
enclave key, the commitment signature, the manifest or the sync time
needed to verify them, whatever the flags. A stream that ends without a
`SyncCommitment` verifies nothing; it fails under `--after` or
`--require-production` and otherwise exits 0. Add
`--require-production` to also gate on the policies (attestation, source,
registration); against the mock provider that gate fails by design
(`provider is mock`, `all-zero sealing key`, development SRS, no
jurisdiction rule for `mock`, no upstream pinned). A production registry
must carry `measurements`, `tcb_floors`, `srs_digests` and `upstream_pins`
for the provider: the production policies refuse to run on an empty list
rather than accept anything.

---

## 2. Adding a BDP instance to an existing enclave

A deployment grows by **attested join** (RFC-0009, design §10.3): a new
instance proves its measurement and runtime manifest to an existing member
over RA-TLS and receives the deployment's enclave key, so it carries the
same `enclave_public_key` and the existing registration covers it. What is
built is the whole join path (mutually attested TLS, the peer allow-list
disclosed in the manifest, key hand-over, the sealed identity cache for
restarts); what is not is the design's threshold variant, in which each
instance would hold a *share* of a key (roster, DKG, resharing, §5.3).
The local profile shares the key through configuration instead (2.1).

### 2.1 Local profile: one deployment, many instances

Instances of one deployment **share the sealing key**, so they share one
`enclave_public_key`, one measurement and — given identical `tee`,
provider and build configuration — one runtime manifest. One registration
covers all of them.

Procedure:

1. Copy the sealing key to the new host through your secret store (never
   through the config repo or the image).
2. Deploy the **same binary** (same measurement) with a config whose
   manifest-relevant fields match the existing instances: provider,
   build, upstream URL, environment (`teller.environment`,
   `yapily.fix_sandbox_iban_checksums`, `plaid.jurisdiction`), bank
   identifier scheme, credential id. Bind addresses, store settings,
   management port and log level are inert and may differ.
3. Point `deployment_registration_file` at the same registration.
4. Start it and compare the identity request line with an existing
   instance: `enclave_public_key`, `measurement` and `rm_digest` must be
   identical. If `rm_digest` differs, a manifest field differs and the
   registration will have failed to install; fix the config, do not
   re-sign.

All instances must share the KV store (they share consents, snapshots,
commitment state and the sync heads per account). Syncs of one account are
serialized across instances by the lease in `sync_heads` (RFC-0012,
section 8.1): a second instance asked for the same account while another
is syncing it answers `ABORTED` and the client retries, so no routing by
consent is needed for correctness.

### 2.2 SNP profile: join over RA-TLS

Instances of one SNP deployment share **one** enclave key, obtained from a
member over RA-TLS (RFC-0009). To add an instance:

1. Add the new binary's launch measurement to `peer_measurements` on the
   existing members (a rolling restart picks it up; during the roll the
   list names both measurements, design §9.2). Because the allow-list is
   in the manifest, the members' `rm_digest` changes, so re-sign the
   registration (section 4.2) for the new digest.
2. Give the new instance the same manifest-relevant config, the same
   `peer_measurements`, `peers` pointing at existing members, and its own
   `identity_cache_path`.
3. Start it. The log shows `SEV-SNP enclave identity received from a
   deployment member`; its identity request line carries the **same**
   `enclave_public_key` as the members and its own measurement and report.
   The existing registration certifies it if its measurement is in the
   registration's measurement set; otherwise add the measurement and
   re-sign.

A joiner whose measurement is not in the allow-list, or whose manifest
differs, is refused by every member and **does not start** (`none of the
N configured peers provided the enclave key … refusing to start a new
deployment identity`); it would otherwise have minted an identity that is
not the deployment's and cannot read the shared store. Fix the allow-list
or the manifest and restart it. The store is shared exactly as in 2.1.
The joiner's log names the reason (`peer manifest digest … differs from
the required …`, or the measurement); the member only sees the joiner
abort the handshake and logs `a joiner aborted the handshake … (see the
joiner's log)` at INFO. A WARN `joiner rejected` on the member is the
other direction: the member's policy refused the joiner.

On Kata (`kata-qemu-snp`) and similar guests, a volume inside the guest
is a tmpfs copy, so `identity_cache_path` does not survive pod
recreation; every recreated pod starts as a joiner and `peers` is what
keeps the identity. The cache is a convenience there, not the source.
Kata sizes the guest from the pod's CPU and memory requests and limits
(`static_sandbox_resource_mgmt`) on top of the runtime class default of
one vCPU and 2 GiB; a pod that asks for no CPU runs on one core and the
batch prover cannot parallelise. Ask for the vCPU count of the size you
want (`resources.requests.cpu`, section 2.4; the test cluster's
`requests.cpu: 8` boots an 8 vCPU guest) and check it in the guest
(`nr_cpus=` in `/proc/cmdline`), since the vCPU count is part of the
measurement. The launch measurement is the Kata guest's, not the
reference profile's: the release fragment carries it as the
`kata-qemu-snp` rows (section 2.4), one per vCPU count, for the Kata
release the row's label names. On another Kata release, record the
measurement from the boot log and pin it (`--accept-measurement`, the
registration's measurement set).

### 2.3 Where a measurement comes from

On SEV-SNP the **measurement is not a hash of the BDP binary**. It is the
launch digest the AMD Secure Processor computes over the guest's initial
memory image when the VM starts: with measured direct boot that is the
OVMF firmware, the kernel, the initrd and the kernel command line, plus the
vCPU count and model. The same BDP binary in a different image (other
kernel, other cmdline, more vCPUs) has a different measurement; the same
image on another host of the same CPU family has the same one. It is
48 bytes and appears verbatim in the attestation report; verifiers and
peers read it from there and only from there.

Three ways to obtain the value for `peer_measurements` (and for the
CLI's `--accept-measurement` and `attester sign`'s
`--also-measurement`):

1. **From a running instance.** The identity request log line prints
   `measurement=<hex>`, and the CLI prints `Measurement:` after verifying
   a stream. Simplest, but only after the image has booted once, so for a
   rolling upgrade boot the new image once in isolation (no `peers`, and
   not yet listed by the members), read the value, then roll.
2. **Precomputed from the image**, before it ever boots, with
   `cli tee measure` (a wrapper over the `sev` crate's calculator, the same
   one behind `sev-snp-measure`). Give it exactly the files and settings
   the VMM launches with, and it prints the digest the PSP will produce.
   This is the right way to update members' allow-lists ahead of a
   rollout and to publish an expected measurement alongside a release
   (design §9.1 reproducible builds; section 2.4 is the CI step that does
   so).

   ```sh
   # Measured direct boot on QEMU, 4 vCPUs, Milan hosts:
   cli tee measure \
     --ovmf /usr/share/ovmf/OVMF.amdsev.fd \
     --kernel /boot/vmlinuz-6.8.0 --initrd /boot/initrd.img-6.8.0 \
     --cmdline "console=ttyS0 root=/dev/vda1 ro" \
     --vcpus 4 --cpu-type EPYC-Milan --vmm qemu
   #   → 48-byte hex on stdout

   # Firmware-only image (kernel inside the disk, not measured):
   cli tee measure --ovmf ./OVMF.fd --vcpus 2 --cpu-type EPYC-Genoa

   # Reuse a published OVMF hash instead of hashing the file's pages:
   cli tee measure --ovmf ./OVMF.fd --ovmf-hash 3a9f… --vcpus 4

   # Feed it into a registration next to the measurement the instance
   # reports itself (a rolling upgrade under two images, design §9.2):
   M=$(cli tee measure --ovmf ./OVMF.fd --kernel ./vmlinuz --initrd ./initrd.img \
        --cmdline "$CMDLINE" --vcpus 4 2>/dev/null)
   cli attester sign --key attester.seed \
     --identity-request /var/lib/bdp/identity-request.json \
     --also-measurement "$M" --out registration.hex
   ```

   A registration is always signed from an instance's identity request
   (section 4.2): the measurement and TCB it certifies are read out of the
   verified attestation document, never typed. A precomputed digest can
   only be *added* to that set, with `--also-measurement`.

   **The enclave names its attester.** The identity request carries
   `attester_binding`: `Ed25519("bdp-enclave-v1" ‖ 0x15 ‖ attester_address)`
   under the enclave key, taken in-TEE at boot for the address in
   `fingerprint.attester`. `attester sign` copies it into the payload, which
   makes the registration **version 2**, and refuses to write a registration
   whose binding names a different address than the signing key's — the
   enclave was configured for someone else, so L2 would refuse it anyway.

   A request without the field (an older build) would yield a version-1
   registration, and `attester sign` refuses it. Version 1 is accepted by
   `EnclaveRegistry` only while its `minRegistrationVersion` is 1. A chain
   minted with pso-chain 0.35 or later starts at 2, and on an older chain
   governance can raise it to 2; either way an unbound registration reverts
   `UnsupportedRegistrationVersion(1)`. Reboot the deployment on a current
   build with its attester configured and sign the new identity request. For
   a registry still at version 1, `--allow-unbound` signs the version-1 file
   with a warning. Version 2 does **not** change `rm_digest` or the report, so nothing
   needs re-attesting — but a deployment already registered on chain must be
   `revoke`d by governance before it can register again
   (`AlreadyRegistered`).

   Why it exists: version 1 proves the attester certifies the enclave and
   nothing more. The report and the manifest travel in the clear with every
   `SyncCommitment`, so any other active attester could sign its own payload
   over the same `(enclave_pk, rm_digest)` and register the deployment under
   its own address first. The enclave's signature is the only thing that
   names who may register it, and `report_data` covers it through
   `enclave_pk`.

   The result is only as good as the inputs: a different vCPU count, CPU
   model, VMM, OVMF build, command line or guest feature set
   (`--guest-features`, the VMSA `SEV_FEATURES`; `0x1` = SNPActive only)
   gives a different digest, and the value must be compared with what a
   booted instance actually reports (method 1) at least once per image.
3. **From the registration.** `cli attester show` lists the measurements
   the attester certified; if the deployment is registered, that set and
   the allow-list should agree.

Two consequences worth remembering: a **homogeneous deployment needs no
`peer_measurements` at all**, because an instance's own measurement is
always allowed and every member boots the same image; and the local
profile's measurement is synthetic (`SHA-256("bdp-tee-local-v{version}")`),
derived from the crate version rather than from any image, so it changes
only when the crate version does.

---

### 2.4 Published measurements

Each release publishes `attestation-registry-<version>.json` (RFC-0013): the
launch measurements of two guest profiles under `deploy/snp/` and the
SHA-256 of every release binary. The **reference guest profile**
(`reference-guest.json`: Ubuntu's `/usr/share/ovmf/OVMF.amdsev.fd`, `qemu`,
`guest_features = 0x1`, one entry per **guest size** and CPU model; the
profile also records the `ovmf` package build and the archive URL so the
OVMF can be fetched after Ubuntu drops the build) and the **Kata guest
profile** (`kata-guest.json`, below). The label of every entry names the
version, the profile (for Kata), the size, its vCPU count, the CPU model,
the guest features and the SHA-256 of the OVMF that was measured.

The sizes, published for `EPYC-Milan` and `EPYC-Genoa` each:

| Size | vCPUs | Memory | Launch with |
|---|---|---|---|
| `xsmall` | 1 | 2 GiB | `-smp 1 -m 2G` |
| `small` | 2 | 4 GiB | `-smp 2 -m 4G` |
| `large` | 4 | 8 GiB | `-smp 4 -m 8G` |
| `xlarge` | 8 | 16 GiB | `-smp 8 -m 16G` |
| `xxlarge` | 16 | 32 GiB | `-smp 16 -m 32G` |

The vCPU count is part of the launch digest (the PSP measures one VMSA
per vCPU), so a guest lands on a size's measurement only with exactly
that many vCPUs. The memory is **not** measured: it is what the size is
documented and sized for (the prover runs one proof per vCPU and holds
the SRS and the account's tree), and a guest may run with more or less
and still land on the row. Proving is CPU-bound and scales with vCPUs,
so pick the size by the batch sizes the deployment syncs, and remember
that changing a running deployment's size changes its measurement: pin
the new one, add it to the registration's measurement set, re-sign.

A **Kata** guest (`kata-qemu-snp`, as kata-deploy installs it) is a
different profile: measured direct boot (QEMU `kernel-hashes=on`) of
Kata's own firmware (`/opt/kata/share/ovmf/AMDSEV.fd`), confidential
kernel and initrd, with the command line the Kata runtime composes
(`nr_cpus=<vCPUs>` in it, then the RuntimeClass's `kernel_params`), and
`-cpu EPYC-v4` whatever the host, so one row per size covers Milan,
Genoa and Turin hosts. `deploy/snp/kata-guest.json` pins one Kata
release: the `kata-static` tarball, the three files by their node path
and SHA-256, and the command line with `{vcpus}` for the count. The
release workflow extracts exactly those members and the script refuses
to measure a file whose digest is not the pinned one, so a Kata upgrade
is a reviewed change to the profile, never a silent move of the rows.
Labels read `bdp v3.0.0 · kata-qemu-snp 3.25.0 · xlarge · 8 vCPU ·
EPYC-v4 · …`; pick the row by the vCPU count the guest booted with
(section 2.2). A cluster on another Kata release, or with `kernel_params`
overridden in the RuntimeClass or a pod annotation, has its own
measurement: read it from the boot log and pin it.

The fragment is a verifier-registry fragment (section 5.1): a verifier
passes it next to its own policy, an operator launching either profile
lands on one of its measurements, and `scripts/measure-release.sh`
reproduces it from the same inputs (`--reference` per profile). The
reference profile measures the firmware only (no kernel, initrd or
command line: the CVM boots its encrypted image through the firmware's
embedded loader), so its rows pin the firmware and the vCPU shape and the
kernel is pinned by the image. A deployment that uses another firmware,
kernel or vCPU count computes its own with `cli tee measure --json` and
publishes that.
The release fragment is signed by the release signing key (RFC-0016;
section 10): a verifier that lists the key under `release_signers` counts
measurements only from fragments it signed, so a self-computed fragment
has to be signed by an accepted key too before it counts there.

A release page holds one fragment and needs access to the repository. The
**public release registry** at <https://psonet.github.io/bank-data-provider/>
holds every fragment at a stable URL: the release workflow rebuilds it
after every release
(`scripts/build-release-registry.sh`, workflow `release-registry.yml`)
from the release listing, verifying every fragment under the pinned
release key before it is copied, byte for byte, to
`fragments/attestation-registry-<version>.json`, and commits the result
to the repository's `registry` branch, which Pages serves. Every publish
is a commit: pin one to name an exact registry state, and read the
branch's history to see what changed. `releases.json` indexes
them — version, tag, publication date, the fragment's SHA-256 and signers,
and its measurements and binary digests copied out — and maps each
measurement to the versions that published it (the reference profile
measures the firmware and vCPU shape only, so consecutive releases share
measurements and differ in their binaries). A fragment the current CLI
cannot read (an earlier registry schema), or that only a key no longer
in `RELEASE_SIGNING_PUBLIC_KEY` or `RELEASE_SIGNING_RETIRED_PUBLIC_KEYS`
signed, is listed under `unverifiable_fragments` and not mirrored; a
fragment whose signature does not verify fails the whole run, and a
rebuild that would drop a fragment the branch already serves is refused
(delete it from the `registry` branch by hand first). The index is a
directory, not a trust root: it is unsigned, and a verifier checks the
fragment it points at under the release key exactly as it would one from
the release page. The site is public while the repository is private:
everything on it is already public by intent (measurements, binary
digests, signatures), and nothing else is written to the branch.

`releases.json`, field by field:

| Field | Meaning |
|---|---|
| `format`, `format_version` | `bdp-release-registry-index`, `1`. A consumer refuses another format or a higher version. |
| `source_repository` | The GitHub repository the listing was built from. |
| `fragment_schema_version` | The `schema_version` every mirrored fragment has (`1`). |
| `latest` | The newest release with a verified fragment, pre-releases included. |
| `latest_stable` | The newest such release whose version carries no pre-release tag, or `null` while there is none. A production consumer follows this one. |
| `releases[]` | Newest first: `version`, `tag`, `prerelease`, `published_at`, `fragment` (the mirrored file's path), `fragment_sha256`, `signers` (the keys whose signatures verified), and the fragment's `measurements` and `binaries` copied out for convenience. |
| `measurements` | Launch measurement (lowercase hex) → `{platform, versions}`: every version whose fragment published it, oldest first. |
| `unverifiable_fragments[]` | Releases whose fragment the publishing CLI could not read as its schema, or that only a key no longer accepted signed: `version`, `tag`, `reason`. Not mirrored. |
| `releases_without_fragment[]` | Tags that published no fragment (releases before RFC-0013). |

A tampered fragment is never listed under `unverifiable_fragments`: a
signature that does not verify fails the whole publish, and the
publisher trusts the CLI's "unreadable" verdict only when the reason
names another schema. The `measurements` and `binaries` copied into the
index are for lookup; a verifier still takes them from the signed
fragment.

## 3. Removing an instance from an enclave

Design target: eviction by resharing, making the departed member's share
inert (§5.3). Not built. Today an instance is removed by stopping it; what
else is needed depends on whether its key material is considered
compromised.

| Situation | Local profile | SNP profile |
|---|---|---|
| Planned scale-in, host trusted | Stop the process. The identity is shared, nothing changes for verifiers. | Stop the VM and delete its identity cache. The key stays with the remaining members; nothing changes for verifiers. Remove the host from other members' `peers`. |
| Host or key compromised | Rotate: new `sealing_key` on **every** remaining instance (they share it), new identity request, new registration (section 4), restart. Verifiers that pinned the old `enclave_public_key` must accept the new one; the attester address is unchanged, which is how the design distinguishes rotation from a new operator. | The key is shared, so the whole deployment rotates: stop the compromised VM, remove its measurement from `peer_measurements` if it was distinct, delete every member's identity cache, restart the members without `peers` once (genesis) and with `peers` afterwards, register the new key. There is no revocation record for verifiers yet (see below). |
| Decommissioning the whole deployment | Stop all instances, destroy the sealing key, and stop presenting the registration. | Stop all instances. |

What is missing and how to compensate meanwhile:

- **Revocation.** The design puts lifecycle status on L2 and lets either
  the attester or governance flip a registration to `revoked`. Nothing
  records revocation today, so a stolen registration file plus a stolen
  sealing key would still verify. Compensate by treating the sealing key
  as the secret it is (compromise = rotate, section above) and by keeping
  the set of active `enclave_public_key` values in your consumer-side
  configuration, which the CLI's `--accept-measurement` flag only
  approximates.
- **Cross-instance serialization.** Stopping an instance mid-sync leaves
  no partial writes (stores write only on `Finished`), but a consent whose
  sync was interrupted simply restarts from its last cursor on the next
  request.

---

## 4. Registering an enclave (the L2 step)

A deployment is registered on L2: the SRA's attester key (its secp256k1
wallet key, §4.1) signs `(enclave_pk, measurement set, platform_tcb,
rm_digest)`, and one transaction from that key hands the signed
registration, the enclave's SEV-SNP report with its VCEK and the runtime
manifest to the `EnclaveRegistry` contract, which verifies all of it and
records the deployment under the attester's Ethereum address with a
lifecycle status (design §10.3; RFC-0008, addendum of 2026-09-22). The
same registration bytes are also installed in the enclave, which discloses
them in every `SyncCommitment` so a verifier without chain access can still
tell which attester stands behind an enclave key.

The steps, in order: **keygen → boot → sign → register**, then
**reattest / add-measurement / retire** over the deployment's life.

```mermaid
flowchart LR
    K[cli attester keygen] --> S
    B[enclave boot writes identity-request.json] --> S[cli attester sign]
    S --> R[cli attester register]
    S --> F[tee.deployment_registration_file]
    R --> L[(EnclaveRegistry)]
    L --> A[reattest / add-measurement / retire]
```

Which attester is *registered* is the chain's question: an infrastructure
runs one attester, the `AttestersRegistry` contract is the only registry of
them, and `register` requires the sender to be an active member. The
verifiers in this repository establish which attester signed and stop
there; a consumer that needs membership asks the `EnclaveRegistry`
(`isActive`, `isActiveFor`).

### 4.1 Create the attester key (once per SRA)

```sh
cli attester keygen --out /secure/attester.seed
# Attester seed written to /secure/attester.seed (secret — the SRA's wallet key, the organisation's credential)
#   Public key:       02a1…                                  (33 bytes, compressed)
#   Attester address: 0x5e4A…                                (EIP-55 checksummed)
```

`keygen` refuses to overwrite an existing file (`cli release keygen` too):
generating over a seed that is still in use would silently retire an
operator identity. Move the old file away first if that is really what
you want.

The attester key is the organisation's **secp256k1 wallet key**, and the
printed address is its ordinary **Ethereum address** — the address the
`AttestersRegistry` lists and the `EnclaveRegistry` records as the
deployment's attester, derived the standard way (`keccak256` of the
uncompressed public key without its `0x04` prefix, last 20 bytes). It is
printed EIP-55 checksummed for copying; the checksum is a typo check on
the same 20 bytes, so tools that lower-case it are talking about the same
attester.

The seed file holds the 32-byte scalar as hex. Losing it means a new SRA
identity; leaking it lets someone speak for you wherever the SRA is
recognised — though not certify an enclave of their own making, since a
registration is only ever signed from a verified attestation document
(4.2) — so treat it as a production secret
(`chmod 600`, custody, backup) rather than a file on a laptop. It is not
configured on the BDP host: the BDP's own requests are signed by its
enclave, which this key registers.

L2 lists an Ed25519 *consensus* key next to each attester. That key is the
attester node's own L2 identity; the BDP never holds or uses it.

#### Or: keep the key in a remote signer

The attester key can instead live in a
[Pop Signer](https://github.com/celestiaorg/popsigner), so that no seed file
exists on any host: the CLI (`--signer-url`) sends each digest to the signer
and gets the signature back. Nothing downstream can tell: the signature is
the same bytes a seed file would produce, so registrations and L2
transactions are unchanged.

1. Generate a **secp256k1** key inside the signer. Its Ethereum address is
   the SRA's attester address: register it in the `AttestersRegistry` as
   you would the address `keygen` prints.
2. Issue an API key **bound to that one key**, with the `keys:read` and
   `keys:sign` scopes. Leaking it lets someone sign as the attester until
   you revoke it, but revoking and reissuing it changes nothing else: the
   attester key stays where it was, under the same address.
3. Provide it to the CLI through the environment as `POPSIGNER_API_KEY`,
   never as a command-line flag.

The signer must sign the 32-byte digest it is given **as is** (`prehashed`).
A control plane that hashes it again produces signatures over a different
digest. The CLI recovers the signer from every signature, so this fails at
once with `the signature does not recover the attester …` instead of being
sent anywhere. The psonet fork of the control plane honours the flag from
commit `0db26f73`.

The signer URL must be `https://`. Plain `http://` is accepted only to a
non-global IP literal (loopback, RFC 1918, CGNAT, link-local), and only with
`--signer-allow-private-ips`. A host name never qualifies, `localhost`
included.

### 4.2 Boot, then sign a registration

Set `tee.identity_request_file` and the instance writes its identity
request at boot: platform, enclave key, manifest digest **and the
canonical manifest bytes** (`runtime_manifest`), measurement, and the
attestation document with its certificate chain. Sign from that file:

```sh
cli attester sign \
  --key /secure/attester.seed \
  --identity-request /var/lib/bdp/identity-request.json \
  --amd-crl milan.crl \                    # SNP: also refuse a revoked chain
  --out registration.hex
```

With the key in a remote signer (4.1), replace `--key` with the signer. The
same applies to every command below that takes `--key`:

```sh
export POPSIGNER_API_KEY=…                # bound to the attester key
cli attester sign \
  --signer-url https://signer.example \
  --signer-key-id 6f1c2a51-3f0e-4d3c-9a0b-6a2f9e8d7c41 \
  --identity-request /var/lib/bdp/identity-request.json \
  --out registration.hex
```

The CLI reads the key from the signer before it does anything else, so a
wrong URL, key id or API key fails before any verification or signing.

The CLI **verifies the document before signing**: on SEV-SNP the chain to
AMD's roots, the report signature, the identity binding of the enclave key
and manifest digest, debug and migration off, a report requested at VMPL 0,
and the CRL when passed; the
measurement and TCB that go into the registration are read out of the
verified report, never typed. It also refuses a request whose
`runtime_manifest` does not hash to its `rm_digest`. A local-profile
request is self-signed and certifies configuration, not hardware: signing
it needs `--allow-local` and is for development; it cannot be registered
on L2 (4.3).

What signing deliberately does **not** check, so that a registration is
not read as a policy decision: it does not require SMT to be off, does
not apply TCB floors, does not compare the measurement with any
allow-list or published release fragment, and does not refuse a CRL that
is past its `nextUpdate` — only debugging and migration must be off (plus
the CRL, when passed, must not revoke the chain). Certifying "this key
came out of this measured enclave" is the attester's job; deciding which
measurements and TCB levels are acceptable is the verifier's, through its
registry (section 5.1) and the contract's allow-lists (4.3). Pass
`--also-measurement <hex>` to accept a second measurement during a rolling
upgrade (design §9.2). Inspect the result with `cli attester show
--registration registration.hex`; it decodes the payload, checks the
signature and prints the address the signature recovers to.

**Install the enclave-side copy**: copy `registration.hex` to the hosts,
set `tee.deployment_registration_file`, restart. The log now reads
`Deployment registered under attester 0x5e4a…`. If the file does not
certify the running enclave, startup fails with the exact mismatch
(`enclave key`, `measurement`, or `rm_digest`), which is the intended
protection against serving under a stale certificate (threat A7). These
are the same bytes the transaction below submits.

**When to re-sign.** Anything the runtime manifest carries changes
`rm_digest` and needs a new registration (and a new on-chain record, since
`rm_digest` is fixed in the record):

- a new binary (a new measurement) — unless it is the same deployment
  under a second certified measurement, which is `add-measurement` (4.4);
- provider, upstream URL, provider environment, bank identifier scheme or
  credential id;
- the SRS the proofs are made under (section 7.3);
- the peer allow-list of an SNP deployment (section 2.2);
- the exchange-rate service: `exchange_rate.endpoint`, or the CA bundle in
  `exchange_rate.tls.ca_certificate` (its pins are disclosed; RFC-0018);
- the reference check: `exchange_rate.reference.enabled`, the `sources`
  list (and so the hosts the adapters fetch from — a new build of the
  adapters can move one), `max_deviation_bps`, `mode` and
  `lookback_days` (RFC-0018). `window_days`, `max_route_len` and
  `refresh_interval_secs` are not disclosed and change nothing here;
- the fingerprint epoch calendar: `fingerprint.calendar.genesis_secs` and
  `day_secs` (RFC-0020).

Nothing about the deduplication committee is in the manifest (RFC-0015),
so a committee key rotation never requires a re-signed registration.

Inert settings — bind addresses, store connection, timings, log level —
are not in the manifest and change nothing here.

### 4.3 Register on L2

```sh
cli attester register \
  --rpc http://127.0.0.1:8546 \
  --chain-id 31337 \
  --key /secure/attester.seed \
  --registration registration.hex \
  --identity-request /var/lib/bdp/identity-request.json \
  --amd-crl milan.crl
# SEV-SNP report verified: chain to AMD's roots, identity binding, debug and migration off, VMPL 0, chain not revoked
# Product line: Milan (from the VCEK issuer)
# Registration certifies the verified document (attester 0x5e4A…)
# register transaction
#   From:                 0x5e4A… (attester)
#   Enclave key:          0x9f2c…
#   To:                   0x5200…0002
#   Chain id:             31337
#   Nonce:                7
#   Gas limit:            8000000
#   maxFeePerGas:         0
#   maxPriorityFeePerGas: 0
#   Value:                0
#   Calldata:             3552 bytes
# register: mined in block 1234, status ok, gas used 912345
# 0x…                                          (transaction hash, stdout)
```

`--rpc` is the node's SRA (attesters) port. From pso-chain 0.35 it binds
`127.0.0.1:8546` by default, so run the CLI on the node's host. To reach it
from elsewhere, the node operator sets `attesters_rpc_addr` explicitly and
firewalls the port. Remote callers then share the node's per-IP limits
(`PSO_USERS_SUBMIT_RPS`, default 4 submissions per second, burst 32; and
`PSO_USERS_ETH_CALL_RPS`), and behind a reverse proxy they cannot be
exempted, so a remote attester registering many deployments at once can be
throttled.

`register` runs the **same verification as `sign`** on the identity request,
then checks the registration certifies exactly that document (enclave key,
measurement, `rm_digest`) and was signed by `--key` — the contract
requires the sender to be the attester the registration recovers to — and
sends `register(registration, report, vcek, product, manifest)`:

| Argument | Where it comes from |
|---|---|
| `registration` | `registration.hex`, the `DeploymentRegistration` bytes (payload ‖ 65-byte signature) |
| `report` | the identity request's 1184-byte SEV-SNP report |
| `vcek` | the leaf of the identity request's `cert_chain` (DER) |
| `product` | the AMD product line read from the VCEK's issuer (`CN=SEV-Milan` → 1, Genoa 2, Turin 3); `--product` must agree with it, and stands in only when the issuer is unknown |
| `manifest` | the identity request's `runtime_manifest` bytes; the contract recomputes `rm_digest` from them |

Only an **SEV-SNP** deployment can be registered: the contract verifies the
report natively and has no root of trust for a self-signed local-profile
document. An identity request without `runtime_manifest` was written by an
enclave that predates the field; boot it from a release that writes the
bytes and sign again.

What the CLI does **not** check is the contract's, and a revert names it:
the attester must be active in the `AttestersRegistry`
(`AttesterNotActive`, `AttesterNotPermitted`), the measurement must be on
the contract's allow-list (`MeasurementNotAllowed`; governance sets it from
the published release fragment, section 2.4), the reported TCB must be at
or above the product line's floor (`TcbBelowFloor(reported, floor)`), the
chip must not be revoked, and the manifest's provider, base URL,
environment and build profile must satisfy the provider's policy
(`ProviderNotAllowed`, `BaseUrlMismatch`, `EnvironmentNotAllowed`,
`NotReleaseBuild`). `AlreadyRegistered(enclavePk)` means the key already
has a live record — `reattest` or `add-measurement` is what you want.

**The transaction.** The L2 is feeless and senders hold no balance, so the
CLI signs an EIP-1559 transaction with **both fee fields zero**, value
zero and an explicit gas limit (8,000,000): a transaction carrying any
non-zero fee is accepted by the pool and never built into a block. That is
also what a stock Ethereum client produces here — its fee estimator reads
a chain of zero rewards, falls back to a one-wei minimum and signs a fee
the sender cannot pay — so the CLI sets both fields itself rather than
leaving them to be filled in. It reads the chain id (`eth_chainId`), the
registry's code (`eth_getCode`) and the attester's pending nonce
(`eth_getTransactionCount`), signs with the attester key, sends
(`eth_sendRawTransaction`) and waits for the receipt for up to
`--tx-timeout` seconds (120 by default).
Two refusals happen before anything is signed: a node reporting another
chain than the `--chain-id` you named, and a `--registry` address that
holds no code on the node's chain (a call to it would be mined as a
successful no-op). `--chain-id` is required: the registry is a predeploy,
so it holds code on every sibling PSO chain, and only the chain id
separates an endpoint pointed at the wrong one from the right one.
`--registry` defaults to the address the chain publishes for the contract
(`0x5200…0002`) and is passed only for a chain that holds it somewhere
else; a mixed-case address must be the EIP-55 checksummed spelling of its
bytes. The node itself must be built against `pso-chain-abi` 0.30 or
newer: its pool's table of permitted selectors is compiled in, and an
older binary answers the send with `MethodNotPermitted` for every
registry verb however the attester's permission bits are set. A revert
reported by the pool is decoded from the error's data; a transaction mined
with status 0 is replayed with `eth_call` at its block
to read the reason. The message names that reason as the replay's,
because it is: `eth_call` at block N sees the state the whole of block N
produced, so another transaction in that same block can change what the
replay answers. A timeout prints the hash and stops: the transaction
is still live in the pool, so check it before sending again rather than
assuming it failed.

The exit status separates the two: **3** is an outcome that leaves a
transaction the node may still mine — the wait for a receipt ending
without one, a send that failed with no answer the node stands behind
such as a proxy error or a dropped connection, and a send the node
refused with `already known` because it holds these exact bytes — and
**1** is a refusal that put nothing on the chain (a send the node itself
rejected, a revert, a chain-id mismatch, a registry address without
code). A wrapper script
branches on 3 to mean "do not send this again" without reading stderr.

A send is never repeated: a transaction the node answered for is live in
the pool, and sending it again under a fresh nonce would put the same call
on the chain twice, so the hash is what to check the chain with before
sending anything again. No error names the `--rpc` endpoint — an error
says what failed, not where — so an endpoint carrying a credential stays
out of logs.

`--dry-run` verifies everything, prints the transaction fields — chain id,
nonce, gas limit and both zero fees, read back off the request a send
would sign — and writes the calldata to stdout without sending; use it to
inspect what would go out or to hand the calldata to another signer.

### 4.4 Over the deployment's life

With RFC-0009 the SNP enclave key is stable (sealed cache, peers), so one
record covers the whole deployment: boot the first member, sign and
register its identity request, install the registration on every member.
Only a genesis (no cache, no reachable peer) produces a key the
registration does not certify; the log then says so and the process starts
unregistered until re-signed.

The three lifecycle verbs take the same inputs as `register` minus the
registration, and the same `--dry-run`:

```sh
# A new release: an instance running the new measurement re-attests the same
# enclave key. The measurement must be allow-listed on the contract and, for
# the enclave-side copy, in a re-signed registration (--also-measurement).
cli attester add-measurement --rpc … --chain-id … --key … \
  --identity-request /var/lib/bdp/identity-request.json --amd-crl milan.crl

# Firmware or microcode moved: raise the recorded TCB and record the chip,
# under a measurement the record already carries.
cli attester reattest --rpc … --chain-id … --key … \
  --identity-request /var/lib/bdp/identity-request.json --amd-crl milan.crl

# Decommission: the record stays active for the registry's grace period so
# consumers can drain it.
cli attester retire --rpc … --chain-id … --key … --enclave-pk <hex>
cli attester retire --rpc … --chain-id … --key … --identity-request identity-request.json
```

`add-measurement` and `reattest` verify the identity request exactly as
`sign` does and name the record by the enclave key the verified report
binds; `--enclave-pk` may repeat it but cannot name another record.
`retire` needs no document, only the key; `--identity-request` reads
`enclave_public_key` out of the file as written, without verifying the
report behind it, so check the `Enclave key` line every send prints
against the record you mean to retire. `revoke` — clearing a record
outright — is governance's, not the attester's.

### 4.5 What consumers do with it

The CLI verifies the registration's signature — under the disclosed
compressed key and by recovering the signer's address from it, which must
be the same address — and that it certifies the commitment's enclave key,
the report's measurement and the manifest digest, then prints the attester
address (`Registration: certified by attester 0x5e4a… ✓`). It does not
decide whether that attester is a registered one: there is no attester
list on the verifier side, the `AttestersRegistry` is the registry, and
the transaction processor checks it there — and checks the deployment
itself through `EnclaveRegistry.isActiveFor`. `--require-production`
rejects a stream without a registration or with one that does not verify.

---

## 5. Verifying enclave signatures

Every artefact the enclave produces is a signature under the boot-attested
`enclave_public_key`, framed with a domain separator and a purpose tag so
no artefact can be mistaken for another:

```text
DST = "bdp-enclave-v1"
IDENTITY        0x01   report_data = SHA-512(DST ‖ 0x01 ‖ enclave_pk ‖ rm_digest)
SYNC_CHANGE     0x11   Ed25519(DST ‖ 0x11 ‖ ctx ‖ change_payload)
SETTLEMENT      0x12   reserved
SYNC_COMMITMENT 0x13   Ed25519(DST ‖ 0x13 ‖ ctx ‖ commitment_payload)
RA_TLS          0x14   report_data = SHA-512(DST ‖ 0x14 ‖ SHA-256(tls_public_key) ‖ rm_digest)
REGISTRATION    0x21   secp256k1_recoverable_attester(
                           keccak256(DST ‖ 0x21 ‖ registration_payload))
                       — r(32) ‖ s(32) ‖ v(1), v ∈ {27, 28}, s low

ctx = SHA-256(consent_id) ‖ SHA-256(account_id)      — the session you asked for
```

Verification order, as the CLI does it and as a consumer should:

1. **Manifest digest.** `rm_digest = SHA-256(canonical(runtime_manifest))`.
   It is not on the wire; compute it (`manifest_digest`).
2. **Attestation.** Local: `verify_local_attestation(report, version,
   enclave_pk, rm_digest)` checks the COSE signature, `pcrs[0]` against
   the claimed version, and that `user_data` is the identity binding.
   SNP: `verify_snp_attestation_with_crls(report, cert_chain,
   SnpRoots::amd(), enclave_pk, rm_digest, policy, crls)` pins the ARK to
   AMD's roots, verifies VCEK → ASK → ARK and the report signature, checks
   the binding, and applies the policy (accepted measurements, TCB floors,
   debug and migration off). The AMD CRL whose issuer is the chain's ARK
   is verified under the ARK and consulted for the ASK and ARK serials,
   and the chip id — taken from the VCEK's `hwID`, not from the report
   (RFC-0016, section 10) — is checked against the verifier's
   `revoked_chip_ids`; the production policy refuses a chain it could not
   check, a stale list, an empty measurement list, empty TCB floors, a
   masked or unbound chip id, a VLEK-signed report, and a report requested
   at a VMPL other than 0. Pass `&[]` for
   `crls` when the caller holds none. Both return the
   **measurement read from the verified document**; never trust a
   measurement from anywhere else. A local document's summary also names
   the P-384 key that signed it, which `local_attestation_keys` pins.
3. **Per-change signatures.** For each `TransactionChange`,
   `verify_change_signature(consent_id, account_id, ChangeFields {
   change_type, id_hash, content_hash, prev_proof, curr_proof },
   signature, enclave_pk)`. Rebuild `id_hash = SHA-256(id)` and
   `content_hash` with `compute_content_hash` from the streamed fields; a
   change lifted from another consent, account or session fails here.
4. **Commitment signature.** `verify_commitment_signature(consent_id,
   account_id, CommitmentFields { prev_commitment_root, commitment_root,
   next_cursor, transaction_count, sync_timestamp_secs, rm_digest,
   sequence, evidence_digest }, signature, enclave_pk)`. This is what
   binds the cursor progression, the live count, the manifest, the
   account's sequence number and the reference evidence to the session.
   `evidence_digest` is not on the wire either: it is
   `evidence_digest(reference_evidence)` — the canonical digest of the
   disclosed `reference_evidence`, all zero when the commitment carries
   none (RFC-0018).
4a. **Reference evidence** (RFC-0018). Three checks over what the digest
   of step 4 stands for, all pure functions of the stream, the manifest
   and the chains you resolve:
   - `verify_reference_evidence_digest(evidence, &evidence_digest,
     changes_carry_routes)`: a stream whose changes name
     `reference_route`s must disclose evidence; disclosed evidence must be
     what was signed.
   - `verify_reference_sources(evidence, manifest, chains, roots, policy)`:
     for every disclosed bank — its key is enabled in the manifest and its
     host is the manifest's (and the registry's `reference_sources`) host
     for that key; the chain resolved for its `leaf_sha256` hashes to it,
     validates for server authentication at `observed_at` against `roots`
     (`RootSet::bundled()` plus the registry's `reference_roots`) and
     names the host. `chains` is what you resolved, keyed by leaf hash:
     the provider serves each chain it observed at
     `GET /tee/reference-certs/{leaf_sha256_hex}` on its management
     surface (PEM, leaf first; 404 when it never saw the leaf), or a
     Certificate Transparency log answers a fingerprint lookup. Cache the
     verdict per leaf hash: a bank's leaf changes on rotation only.
   - `verify_reference_route(RouteFields { route, from, to,
     service_rate, has_settlement_amount, posted, settlement_day },
     evidence, report.verified_keys(), manifest)` for every change with a
     route: the record is posted and carries a settlement instant, the
     indices resolve to rows of verified sources each dated within
     `[settlement day − lookback_days, settlement day]`, the hops chain from
     the record's currency to the settlement currency, the cross rate and
     the deviation are recomputed (`deviation_bps`, the enclave's own
     arithmetic from `bdp-seal-codec`) and compared with the manifest's
     `max_deviation_bps`. Under `reference_mode = refuse` a change
     carrying a settlement amount at a breaching rate fails
     (`BreachUnderRefuse`); under `warn` the breach is in the returned
     `Deviation`. A route that does not resolve is the enclave
     contradicting itself and is a rejection under any policy.
4b. **Proofs.** Load the SRS the prover runs (`install_srs_from_spec`,
   section 7) and confirm `check_srs_digest(manifest.srs_digest)`; then
   for every change `verify_change_proof(commitment_root,
   prev_commitment_root, ProofFields { change_type, id_hash,
   content_hash, prev_proof, curr_proof })`: the post-mutation proof must
   open `commitment_root` (to the content hash, or to absence for
   `REMOVED`), and an `ADDED` change's pre-mutation proof must open
   `prev_commitment_root` to absence (RFC-0010, RFC-0011). An `ADDED`
   change without one fails (`MissingPreviousProof`): it cannot show the
   key was new.
5. **Registration.** `verify_registration(RegistrationFields {
   enclave_public_key: <the commitment's>, measurements, platform_tcb,
   rm_digest: <recomputed>, attester_public_key, signature }, enclave_pk,
   measurement, rm_digest)` returns the attester address; membership in
   the L2 `AttestersRegistry` is the transaction processor's check, not
   this one's. The registration's
   certified key and manifest digest are deliberately not on the wire: the
   verifier plugs in the commitment's, so a registration for another key
   or manifest fails its signature.
6. **Source policy.** `SourcePolicy::production().evaluate(manifest)`:
   provider is not `mock`, release build, production host and environment
   for the provider, non-zero sealing key, not the development SRS
   (`forbid_dev_srs`; `accepted_srs_digests` must be non-empty and pins
   the SRS), the bank-identifier scheme fits the disclosed
   `jurisdiction`, the upstream pinned to a CA the policy lists for the
   provider (`accepted_upstream_pins`; a provider with no list is
   refused; RFC-0016), and the reference check enabled with every source
   accepted from the accepted host (`reference_sources`; a policy with
   no list is refused), the tolerance within `max_accepted_deviation_bps`
   and, when `require_refuse_mode`, the mode `refuse` (RFC-0018). The
   manifest also discloses the rate service (`exchange_rate_endpoint`,
   `exchange_rate_pins`), which the CLI prints and no policy field judges
   yet. It discloses the fingerprint epoch calendar
   (`fingerprint_genesis_secs`, `fingerprint_day_secs`; RFC-0020), which
   the CLI prints and a registry with `fingerprint_calendar` set holds to
   the network's: a deployment on another calendar computes fingerprints
   that deduplicate against nothing.
7. **Continuity.** Keep the last `(sequence, commitment_root)` accepted
   for the account and require the next commitment to carry
   `sequence + 1` with that root as its `prev_commitment_root`
   (RFC-0012). A different previous root with the next sequence is a
   fork from an older cursor; a repeated or lower sequence is a replay or
   a rollback; both are the prover's problem to explain, not yours to
   accept.

Steps 1, 2, 5 and 6 depend only on the boot identity, so their result may
be cached per `(enclave_public_key, rm_digest)`, for as long as the CRL
consulted in step 2 is current; steps 3, 4, 4b and 7 run per payload, and
step 4a's chain verdicts cache per leaf hash.
The measurements step 2 accepts should come from a release fragment the
release signing key signed (section 10), not from a file someone handed
you. The library is `bdp-sync-validator`; the C FFI (built with
`cargo build -p bdp-sync-validator --features ffi`) exposes
`bdp_verify_change_signature`, `bdp_verify_commitment_signature` (with
the `evidence_digest` argument since RFC-0018) and `bdp_verify_proof` for
non-Rust consumers.

The CLI runs step 4a with `--settlement-currency <CODE>` (so the stream
carries rates and routes), `--reference-certs-url http://<management
host:port>` (chains are fetched from the provider's retrieval endpoint,
once per leaf), `--reference-cert <pem>` (a chain you resolved yourself,
leaf first; repeatable) and `--reference-root <pem>` (roots beyond the
bundled set and the registry's; repeatable). It prints the evidence
summary — every source with its leaf hash and observation time, the row
count, a `REF` column with each change's recomputed deviation and the
breaches — beside the manifest, which now also shows the rate service, the
enabled sources, the tolerance and the mode.

What verification does **not** tell you: that the bank data itself is
genuine. The commitment and signatures prove the attested code emitted
exactly these changes; authenticity of the upstream rests on the
measurement (approved binary) and the manifest (approved data source). See
design §10.2.

### 5.1 The verifier registry

The policy inputs of the steps above (accepted measurements, TCB floors,
accepted SRS digests, the production switch) are one reviewed JSON
document rather than a set of flags (RFC-0013):

```json
{
  "schema_version": 1,
  "require_production": true,
  "measurements": [ { "measurement": "8c1e…", "label": "bdp v1.4.0 · 2 vCPU · EPYC-Milan · qemu", "platform": "snp" } ],
  "revoked_measurements": [ "3f77…" ],
  "tcb_floors":   { "snp": 21, "microcode": 209 },
  "srs_digests":  [ "61c0…" ],
  "binaries":     [ { "name": "plaid-server", "sha256": "…" } ],
  "upstream_pins": { "teller": [ "4f8b…" ] },
  "reference_sources": { "ECB": "data-api.ecb.europa.eu", "FED": "www.federalreserve.gov" },
  "reference_roots": [],
  "max_accepted_deviation_bps": 500,
  "require_reference_check": true,
  "require_refuse_mode": false,
  "fingerprint_calendar": { "genesis_secs": 1767225600, "day_secs": 86400 },
  "release_signers": [ { "public_key": "5f9c…", "label": "release signing key" } ],
  "amd_crls": [ "-----BEGIN X509 CRL-----…" ],
  "revoked_chip_ids": [],
  "local_attestation_keys": []
}
```

| Field | What it decides |
|-------|-----------------|
| `require_production` | Apply the production attestation and source policies (same as `--require-production`). |
| `attesters` | Whose registration of an enclave key is accepted (section 4.5). |
| `measurements` | Which launch measurements are accepted; 48 bytes for SNP, 32 for the local profile. |
| `tcb_floors` | Minimum version per TCB component (`bootloader`, `tee`, `snp`, `microcode`). |
| `srs_digests` | Which KZG SRS the proofs may be made under (section 7). |
| `binaries` | Release binary digests; informational (section 2.4). |
| `upstream_pins` | Per provider, the SHA-256 of the DER CA certificates a deployment may pin its upstream to (section 10). |
| `release_signers` | Ed25519 keys whose signature a release fragment must carry for its measurements and binaries to count. psonet's key is `6f7e91328ae122e13e952dcb8aead1ccaa7c8d5c87357021dfa68f528aae41ad` (`deploy/verifier/registry.example.json` ships it); pin it from a channel you trust, not from a fragment. |
| `amd_crls` | AMD certificate revocation lists consulted under the chain's ARK (section 10). |
| `revoked_chip_ids` | Chip ids this verifier no longer trusts (section 10). |
| `revoked_measurements` | Launch measurements withdrawn by this verifier; removed from the merge whoever signed them (section 10). |
| `local_attestation_keys` | Local-profile signing keys accepted (section 10). |
| `reference_sources` | Per central-bank source key, the one host a deployment may fetch it from; under production every enabled source of a manifest must be listed with this host (RFC-0018). |
| `reference_roots` | PEM root certificates (one string or a list) bank chains may validate against, on top of the bundled Mozilla roots (RFC-0018). |
| `max_accepted_deviation_bps` | Cap on the reference tolerance a manifest may disclose (RFC-0018). Absent means no cap (`u32::MAX`); the check runs either way. Merging takes the minimum. |
| `require_reference_check` | Refuse a manifest whose reference check is disabled; implied by `require_production` (RFC-0018). |
| `require_refuse_mode` | Refuse a manifest in `warn` mode (RFC-0018). Off by default: `refuse` is not the recommended mode until the deviation distribution is known. |
| `fingerprint_calendar` | The network's fingerprint epoch calendar, `{ "genesis_secs": …, "day_secs": … }` (`day_secs` defaults to 86400): a manifest that discloses another is refused (RFC-0020). Absent means no calendar rule. Merging keeps the first file's that names one. |

`amd_crls`, `revoked_chip_ids`, `revoked_measurements` and
`local_attestation_keys` are the revocation and trust-root inputs of
section 10 (RFC-0016). `revoked_measurements` names launch measurements
this verifier has withdrawn: every entry is removed from the merged
`measurements` whichever document carried it and whoever signed it, and
the derived policy never accepts one.

`release_signers` (RFC-0016) names the Ed25519 keys whose signature a
release fragment must carry. Two flags, two kinds of file: `--registry`
is **your policy** and the only place `release_signers`, attesters, pins,
digests, keys and floors are read from; `--release-fragment` is a file a
release published, which contributes `measurements` and `binaries` only,
and only when a listed signer signed it (its `signatures` field). The CLI
says which fragments it ignored and why, and which carried policy fields
it dropped. A fragment can never name its own signer.

The two flags are not interchangeable, and the CLI refuses to confuse
them. A `--registry` file carrying `signatures` is a release fragment, not
a policy, and is refused with "pass it as `--release-fragment`" (exit 2) —
as policy its attesters, signers and pins would be taken at face value.
Under production — `--require-production` or any policy file's
`require_production`; the two are OR-ed — passing `--release-fragment`
with no `release_signers` in the policy is refused too (exit 2), because
nothing could check the fragment. Without production such a fragment still
counts and the CLI warns that its measurements were not checked.

`upstream_pins` (RFC-0016) lists, per provider, the SHA-256 of the DER CA
certificates a deployment may pin its upstream to; a provider absent from
it may be pinned to anything, one present only to what is listed. The
digests are the verifier's own — obtained from the provider's public
chain, not from the deployment's manifest (section 10). The all-zero
values in `registry.example.json` are placeholders: they parse, and they
reject every production stream until they are replaced.

There is nothing here about the deduplication committee. Since RFC-0015 a
deployment configures none and every seal carries the committee key it was
made under, and whether that key is the committee's is L2's question
(section 9.3).

`cli transaction load … --registry policy.json --release-fragment
attestation-registry-1.4.0.json` merges the policy files (lists union,
floors take the maximum, `max_accepted_deviation_bps` the minimum, the
booleans if any says so, a `reference_sources` key the host of the first
file that named it, `fingerprint_calendar` the first file's that names one), adds the fragment's signed measurements, and the
flags add to the result. The reference fields are policy fields: a
fragment cannot add a root, a source or a requirement. Library consumers load the same file with
`VerifierRegistry::load` and derive `attestation_policy()` and
`source_policy()`. A malformed file is refused
naming the field. `deploy/verifier/registry.example.json` is a template.
Each release publishes its measurements as a registry fragment
(section 2.4).

The registry carries no attester list. Which attester signed a
deployment's registration is established by `verify_registration` and
printed; whether that attester is registered is the L2 `AttestersRegistry`'s
answer, asked by the transaction processor, not by a file (RFC-0013).

### 5.2 Between instances: what a peer checks (RA-TLS)

When one instance talks to another (today: only to hand over the enclave
key), each side presents a certificate for a fresh TLS key whose evidence
extension carries the platform, enclave type, native report, certificate
chain and runtime manifest. The verifier (`bdp-ra-tls`) then:

1. verifies the report exactly as in step 2 above (SNP chain to a trusted
   root and report signature, or the Local document), and reads the
   measurement out of it;
2. recomputes `rm_digest` from the disclosed manifest and checks the
   report's `REPORT_DATA` equals the `RA_TLS` binding of **this
   certificate's own public key** and that digest, so genuine evidence
   cannot be transplanted onto another key;
3. applies the attestation policy: measurement in the peer allow-list
   (`peer_measurements`, plus the instance's own), debugging and migration
   disabled, TCB floors;
4. requires the peer's `rm_digest` to equal its own: same code, same data
   source, same allow-list.

Both directions run these checks, so a member never hands the key to an
unlisted binary and a joiner never accepts a key from one. A rejected peer
sees the handshake fail; with TLS 1.3 a client learns of the server's
rejection on its first read, which is why the join exchange treats a
failed read as a failed handshake.

---

## 6. How the storage is encrypted

Every value in the store is sealed by the enclave (RFC-0010 Stage 2,
RFC-0014), under one of two keys chosen per namespace: the **deployment
key** for what must outlive any window (consents and sync heads) and a
**daily epoch key** for TTL-bounded working state (snapshots, tree
states and held Plaid changes), which is erased by dropping the day's key.
Heartbeats are plaintext. The transaction stream is never persisted, except
the Plaid changes not yet delivered (`plaid_sync`, RFC-0020). The design's full
scheme (§5–6: epoch KEKs derived by a threshold OPRF) is not built.

### 6.1 What the store holds

| Namespace | Content | Protection |
|---|---|---|
| `consent_records` | Consent metadata and the provider tokens (`provider_data`) | **Sealed, `seed`** (6.2): the database, its backups and anyone with SQL access see ciphertext; readable for the life of the enclave identity |
| `pending_index`, `provider_ref_index` | `installation_id:institution_id` / provider reference → consent id | Values sealed, `seed`; the lookup **keys are plaintext identifiers** (design §6.4 blinding is not built) |
| `sync_heads` | Per-account commitment sequence, cursor, root and lease (RFC-0012) | Sealed, `seed`: losing a head breaks the account's chain, so it never expires with an epoch; erased with the consent |
| `snapshots` | `transaction_id → SHA-256(content)` per `(consent, account, cursor)` | Sealed, `epoch` (6.4): unreadable once the day's epoch is dropped; 60-day TTL; erased with the consent on delete (RFC-0014) |
| `sync_state` | Verkle tree state: KZG commitments and leaf hashes | Sealed, `epoch`; 60-day TTL; erased with the consent on delete (RFC-0014) |
| `plaid_sync` | Per `(consent, account, cursor)`: the account's Plaid cursor and the transactions its stream reported that the submitter has not received yet (RFC-0020) | Sealed, `epoch` only (the configuration refuses another strategy); 60-day TTL; the next sync deletes its predecessor's state; erased with the consent on delete |
| `instances` | Instance heartbeats (RFC-0012) | Plaintext (`none`): 15-second liveness records |
| `store_meta` | One row per UTC day, `epoch:<day>`: that day's epoch key (RFC-0014) | Sealed under the wrap key; inserted with compare-and-swap; dropped after `epoch_retention_days` |
| `tee.snp.identity_cache_path` (a file, not in the KV store) | The SNP enclave seed | Ciphertext under an HKDF of `SNP_GET_DERIVED_KEY`, so only this guest on this chip (and, by default, this binary) can open it |

Transactions, accounts, balances and names are **never persisted**
outside `plaid_sync`; they exist in memory during a gRPC stream only.
`plaid_sync` holds the canonical and descriptive fields of the transactions
an account's Plaid stream reported and the submitter has not yet received,
never a raw provider payload. Confidentiality of financial data at rest is
therefore a data-flow property everywhere else, and a cryptographic one in
`plaid_sync`, where an operator with database access reads ciphertext.

### 6.2 The envelope

```text
seed_kek   = HKDF-SHA256(enclave_seed, "bdp-store-kek-v1")          kek_id = SHA-256(kek)[..8]
wrap_kek   = HKDF-SHA256(enclave_seed, "bdp-store-epoch-wrap-v1")
epoch_kek  = 32 random bytes per UTC day, stored as store_meta/epoch:<day> sealed under wrap_kek
dek        = random 32 bytes per write
wrap       = XChaCha20-Poly1305(kek,  wrap_nonce, dek,   aad = ns ‖ key ‖ "wrap"    ‖ v1)
ciphertext = XChaCha20-Poly1305(dek,  nonce,      value, aad = ns ‖ key ‖ "payload" ‖ v1)
record     = "BDPENV1" ‖ kek_id ‖ wrap_nonce ‖ wrap ‖ nonce ‖ ciphertext
```

One record format for every namespace; the namespace's strategy (6.1,
`tee.store_envelope.namespaces`) decides whether `kek` is the seed key,
today's epoch key, or none.

- **The keys exist only where the enclave key exists.** Both root keys are
  derived from the enclave's Ed25519 seed: on the local profile that seed
  comes from `sealing_key`, on SEV-SNP it is the seed of RFC-0009 (guest
  memory, sealed cache, RA-TLS to joiners). Every instance of a deployment
  derives the same keys; they are never written anywhere; a re-genesis
  (new enclave key) is a new store key, and the old records are gone (6.6).
  The epoch keys are random and live in the store, but only sealed under
  the wrap key, so they too open only inside this deployment's enclave.
- **Records are bound to their place.** The AAD carries the namespace and
  the key, so a ciphertext copied to another consent id or namespace fails
  to open. A flipped byte fails authentication; a record from another
  deployment is reported by `kek_id` as "sealed under key … but this
  deployment's key is …".
- **The store is built before the enclave boots**, so each binary hands
  the wrapped namespaces an empty keyring and installs the derived keys
  right after `build_enclave`; a request that somehow arrived earlier
  fails closed. Look for `Store envelope enabled (RFC-0010, RFC-0014)` with
  the `kek_id`, today's day number and the epochs held in the startup log.
- **`none` writes plaintext** and refuses to read sealed records; it is
  for namespaces with nothing to protect (heartbeats) or for development,
  not a way to fall back on a sealed namespace. With a sealed strategy, a
  record without the `BDPENV1` prefix is a read error.

### 6.4 Epoch keys and erasure (RFC-0014)

The `epoch` namespaces (`snapshots` and `sync_state` by default, Plaid's `plaid_sync` always) are sealed
under a key that changes every UTC day and is **erased by deleting it**:

- **A day's key is created on first use.** The first instance to seal on a
  new day draws 32 random bytes, seals them under the wrap key and inserts
  `store_meta/epoch:<day>` with a compare-and-swap at version 0. A second
  instance racing it loses the insert and opens the winner's row
  (`store envelope: epoch created day=…` appears on one instance only).
  There is no configured epoch, no ledger and no restart order: every
  instance takes the day from its own clock, and two instances on either
  side of midnight simply hold two live keys, both readable.
- **Old days stay readable while their row exists.** At boot every epoch
  row is opened into memory (`epochs=[…]` on the startup line); a record
  whose `kek_id` an instance does not hold makes it re-list the rows once
  (another instance may have opened a new day) before it gives up.
- **Erasure is the janitor dropping the row.** Every instance runs an
  hourly prune that deletes `epoch:<day>` for days older than
  `tee.store_envelope.epoch_retention_days` (default 60) and forgets the
  key (`store envelope: epochs past retention erased days=[…]`). A record
  under a dropped day reads as **absent**
  (`record sealed under an erased epoch: reading it as absent`) and a scan
  skips it (`skipped records sealed under an erased epoch erased=…`): for a
  snapshot or a tree state that means a fresh load on the next sync, which
  the fingerprint service's deduplication absorbs. The row itself goes
  with its namespace TTL. Keep `commitment.retention_days` at or below
  `epoch_retention_days`, or rows outlive their keys and every read of
  them is a fresh load.
- **Consents and sync heads never expire this way.** They are `seed`
  namespaces: a consent extended every 180 days for years, or an account
  not synced for months, is still readable. Their erasure is
  `DeleteConsent`'s cascade and the retention janitor (6.5).

What this does and does not prove: dropping an epoch row erases its
records for an honest enclave reading the live store — no instance holds
the key once its memory copy is gone, and it cannot be re-derived. A
backup taken before the drop still holds the sealed row, and an instance
that already has the key keeps it until its next prune. Deleting an epoch
row is the janitor's job; do not delete rows by hand, and do not grant
`DELETE` on `store_meta` to operators. The setting is not in the runtime
manifest, so a verifier cannot see it on the wire. The design's threshold
variant would make erasure a destruction.

**Changing a namespace's strategy** takes effect for new writes at the
next boot; existing records still open under whichever key sealed them
(the header names it). Moving a namespace to `none` while it holds sealed
records makes every read of them fail (`a sealed record was read from a
namespace configured as plaintext`); a namespace the store does not open,
or `store_meta`, is refused at boot
(`tee.store_envelope.namespaces names an unknown namespace …`).

### 6.5 Retention

Consents that can no longer produce data can be deleted by a janitor
(`consent.retention`, RFC-0014): `Revoked`, `Expired` and `Error` consents
`terminal_days` (default 30) after their last update, and consents still
awaiting authorization `pending_hours` (default 24) after their last
update. The pending window restarts when `RecoverConsent` moves a consent
back into the pending state, so a user re-authorizing an old consent is
not swept mid-flow. Deletion goes through the same path as
`DeleteConsent`: the provider is told, and the consent's snapshots, tree
states, sync heads, held Plaid changes and pending-index entry are erased
with the record (`Consent sync state erased snapshots=… sync_states=…
sync_heads=… extra=…`, where `extra` counts the provider's own
namespaces: `plaid_sync` for Plaid).
Authorized consents are never touched.

The janitor is **off by default** (`enabled = false`): consent-service
owns the consent lifecycle today, and a BDP that deletes on its own clock
changes what other services see. Turn it on deliberately, per deployment.
Zero horizons are refused. The first sweep runs 30–90 s after boot (so the
store keys are installed and instances do not sweep in lockstep); a consent
another instance's sweep already deleted is not an error. `DeleteConsent`
always cascades, janitor or not.

Erasure refuses while a sync holds one of the consent's account leases
(section 8.1): `DeleteConsent` answers `ABORTED … retry in Ns`, and the
janitor logs `Retention could not delete consent` and retries on its next
sweep. Nothing is deleted on that path — the erasure runs before the
provider is told, so a refusal leaves the consent whole and the retry
repeats the whole operation.

The refusal lasts as long as the sync does. The lease is renewed page by
page (section 8.1), so a long stream keeps `DeleteConsent` failing for
its whole duration, and for up to `commitment.sync_lease_secs`
(default 120) after it stops, which is when an abandoned lease expires.
Only a consent revoked or expired mid-sync can be in that state: a sync
starts on an authorized consent, and `DeleteConsent` refuses an
authorized consent with `FAILED_PRECONDITION` long before it reaches the
lease. To delete such a consent, wait out the stream (or let the janitor
pick it up on its next sweep).

### 6.6 What losing the key means

Both store keys follow the enclave key. If a deployment loses its enclave
identity (every instance lost its sealed cache and no peer is up; see
section 3), the new enclave derives a different seed key and wrap key:
every consent record and sync head becomes unreadable, and the epoch rows
no longer open (`epoch:<day> is sealed under wrap key … but this
deployment's is …: the enclave identity changed, or this store belongs to
another deployment` stops the boot). Users re-consent. The design accepts
this (OQ-G4: re-fetchable state). Keep at least one member alive during
host migrations, exactly as for the signing identity.

### 6.7 What an operator must still do

- Encrypt the PostgreSQL volume and connection (`sslmode=require` in the
  store connection string; disk encryption on the host). The envelope
  protects token bytes, not index keys or metadata such as record
  timestamps and sizes.
- Treat the consent store as a credential store: restrict who can read it,
  log access, and revoke and delete consents when a host is suspected
  compromised. Revoking at the provider invalidates the token wherever a
  copy of it went; deleting removes the record from the store.
- Keep the TTLs on `snapshots`, `sync_state` and `plaid_sync` (`commitment.retention_days`,
  default 21) at or below `tee.store_envelope.epoch_retention_days`
  (default 60). They are the backstop, not the deletion path: since
  RFC-0014 `DeleteConsent` and the retention janitor erase a consent's
  snapshots, tree states, sync heads and held Plaid changes with the
  record (section 6.5),
  and a row that outlives its epoch key is unreadable anyway (6.4).
- On SNP, guest memory is encrypted by the platform, so the in-memory
  transaction stream and the store key are protected from the host; on the
  local profile they are not.

### 6.8 What the design adds later

Epoch keys derived by a threshold OPRF across attested instances (no
single instance holds the key), erasure as provable key destruction
(design §5.5, G8) rather than a row deleted from the live store, and
blinded index keys (§6.4). The record format already carries `kek_id`, so
none of that changes what is stored.

---

## 7. The Verkle SRS (RFC-0010)

Every RFC-0003 proof is a KZG opening under a structured reference string
(SRS). Until RFC-0010 the SRS was compiled in with a trapdoor derived from
a public string, so anyone could forge proofs. Now each binary **loads**
its SRS at startup from a source you pin, and **discloses** which one it
loaded:

```text
srs_digest = SHA-256(canonical SRS bytes)   → runtime manifest (schema 3) → every SyncCommitment
```

The manifest digest is bound into the boot report and into the
registration, so an operator cannot change the SRS without a new boot
(and, because `rm_digest` changes, a re-signed registration).

### 7.1 Choosing and pinning the source

The production curve is BLS12-381 and the tree needs 256 monomial powers
of τ in G₁ plus τ·G₂. The **Ethereum KZG ceremony** (EIP-4844) provides
exactly this, published by `ethereum/consensus-specs` as
`presets/mainnet/trusted_setups/trusted_setup_4096.json`. Fetch it once
from GitHub, verify it, and host the copy where your deployment can reach
it (an S3 bucket, a config volume, or the GitHub URL itself):

```sh
curl -fsSLo trusted_setup_4096.json \
  https://raw.githubusercontent.com/ethereum/consensus-specs/<tag>/presets/mainnet/trusted_setups/trusted_setup_4096.json
shasum -a 256 trusted_setup_4096.json
# f8e44a31ebf0a6d0734dcb301b0716e2c77f3ae18ed0cab0870fbcc2ca55616f
```

Then pin it:

```hocon
commitment {
  srs {
    source = "file:///etc/bdp/trusted_setup_4096.json"   # or a bare path, or an http(s) URL
    format = "ethereum-kzg-json"
    sha256 = "f8e44a31ebf0a6d0734dcb301b0716e2c77f3ae18ed0cab0870fbcc2ca55616f"
  }
}
```

At startup the binary fetches the bytes (`file://`, a bare path or
`http(s)://`; one attempt, no size cap — the pin is checked before
anything is parsed), checks the pin (`SRS pin mismatch` is a startup
failure), checks that the setup is built on the standard generators and
that `e(τᵏ⁺¹·G₁, G₂) = e(τᵏ·G₁, τ·G₂)` for every power, derives the tree's Lagrange basis and
logs `KZG SRS installed from pinned source` with the `srs_digest`. The
generator check matters: the RFC-0011 extension offset `H` is hashed to
the curve independently of the setup, and its nothing-up-my-sleeve
property assumes the basis is built on `G₁`; a setup on `s·G₁` for a
known `s` would pass the pairing check and make `H` a known polynomial.
Leaving the section out keeps the embedded development SRS and logs a
warning; the mock provider runs that way. Under `tee.platform = "snp"`
the binary refuses to start without a ceremony SRS.

The `srs_digest` covers the canonical bytes **including the Lagrange
basis this release derives** from the ceremony's monomial points, so it
identifies the setup *as this code uses it*: the Ethereum ceremony
setup's digest is

```text
21395a905fe4ee9f089b2330d5198e159e436164452f64be195d93f80468ff47
```

(pinned by `crates/bdp-sync-commitment-verkle/tests/ceremony_srs.rs`,
which fails if the derivation changes). This is the value to put in
`accepted_srs_digests` and to compare with `SRS disclosed`. (The Aztec Ignition transcript is over BN254, not the production
curve; it is not usable here.)

The other non-development format, `bdp-srs-bin`, is those canonical bytes
themselves (`KzgSrs::canonical_bytes`); the Lagrange basis they carry is
derived again from the monomial points on load and a mismatch is refused.
**No shipped tool writes them**:
`generate-srs` only regenerates the development SRS, and neither the CLI
nor the servers can export. Producing a `bdp-srs-bin` file today means a
Rust one-liner against `bdp-sync-commitment-verkle`:

```rust
std::fs::write("srs.bin", parse_ethereum_kzg_json(&json)?.canonical_bytes())?;
```

Prefer `ethereum-kzg-json` and pin the ceremony file directly. The format
matters for one consumer: the validator's C ABI `bdp_install_srs` accepts
**only** `bdp-srs-bin` bytes, so a C caller that wants a production SRS
must convert the ceremony file first (`bdp_install_dev_srs` is the only
other install entry point, and it installs the development SRS).

### 7.2 Verifying proofs with the CLI

Give the CLI the same file and pin:

```sh
cli transaction load … \
  --srs ./trusted_setup_4096.json \
  --srs-sha256 f8e44a31ebf0a6d0734dcb301b0716e2c77f3ae18ed0cab0870fbcc2ca55616f
```

```text
--- Sync Commitment (RFC-0003 / RFC-0010) ---
  Root:           8f…
  Prev root:      a3…
  Transactions:   42
  SRS loaded:     2139…
  SRS disclosed:  2139… (matches) ✓
  Proofs:         42/42 verified against the root ✓
```

`SRS disclosed … DIFFERS` means the prover runs a different SRS than the
one you loaded: the proofs are not checked (they cannot be), and with
`--require-production` the stream is rejected. A digest labelled
`DEVELOPMENT SRS, public trapdoor` is the embedded one;
`--require-production` rejects it through the source policy
(`forbid_dev_srs`). Consumers using the validator library do the same
with `install_srs_from_spec` / `check_srs_digest` / `verify_change_proof`.

### 7.3 Rotating the SRS

Change `commitment.srs`, restart every instance of the deployment (they
must agree, or they will refuse each other's RA-TLS handshakes because
`rm_digest` differs), and re-sign the registration (section 4.2) since
it binds `rm_digest`. On SNP the enclave key survives the restart, so the
`enclave_public_key` does not change.

## 8. Concurrency, restores and clones (RFC-0012)

Everything in sections 5 to 7 is a statement about one sync. This section
is about how syncs of one account relate to each other, and what an
operator sees when a deployment's state stops being one line.

### 8.1 One sync per account

Every write in the KV layer is versioned, and the deployment keeps one
`sync_heads` record per `(consent, account)`: the number of commitments
emitted so far (`sequence`), the last cursor and root, and a lease. A sync
takes the lease before it reads any state and advances the head when it
finishes, both with compare-and-swap, so two instances can never extend
the same account at once. A client that hits a live lease gets

```text
ABORTED: a sync of consent … account … is in progress; retry in 118s
```

and retries. The lease is **renewed on every page**, so a long initial
sync holds its account for as long as it runs; a sync that ends early —
the instance crashed, or the client abandoned the stream — leaves its
lease behind, and it is taken over `commitment.sync_lease_secs` (default
120, at least 1) after its last page. A sync whose lease was nevertheless
taken over learns it at its next page and stops there rather than after
streaming everything. Distinct accounts never wait for each other, and
nothing serializes across consents.

A lease whose `expires_at` lies more than **twice** `sync_lease_secs`
ahead of the reader's clock is treated as stale: no instance grants a
lease longer than `sync_lease_secs`, and the second one is the allowance
for the two clocks disagreeing (8.5). Inside that window the lease is
honoured, so an instance whose clock lags cannot pre-empt a peer's fresh
lease; beyond it, a guest whose clock ran far ahead cannot lock an
account for everyone.

If an account is nevertheless stuck behind a lease, there are two
recoveries — there is no CLI command that clears a lease in place (the
`sync_heads` value is bincode, so editing it in the store by hand is not
practical):

1. **Let the lease expire.** Stop every instance, wait
   `sync_lease_secs` (up to twice that if the holder's clock ran ahead),
   and start them again. The next sync finds the lease expired and takes
   it over; the account keeps its `sequence` and root, and consumers see
   no fork.
2. **Delete the `sync_heads` row** (`<consent_id>:<account_id>`) **and
   restart every instance** (8.3). Deleting the row does *not* preserve
   the sequence: the account restarts at `sequence` 1, every instance
   that had already advanced it past 1 refuses it with `StateRegressed`
   until it is restarted, and consumers holding a newer root see a fork.
   Use this only when the head itself is unusable.

### 8.2 What consumers see

Every `SyncCommitment` carries `sequence` (signed). A consumer that
remembers the last `(sequence, commitment_root)` it accepted checks that
the next commitment is `(sequence + 1, prev_commitment_root = root)`:

```sh
cli transaction continue … --after 7:8730856c…
```

```text
  Sequence:       8
  Continuity:     follows #7 ✓
```

The check uses the **last** `SyncCommitment` of a stream — a multi-page
stream's earlier commitments are not chained by the CLI — and a stream
that ends without one carries nothing to check: under `--after` or
`--require-production` the CLI prints

```text
  Root:           none (the stream ended without a SyncCommitment) ✗
```

and exits non-zero.

Continuing from an older cursor is still allowed (a client may have lost
a response); the result is a fork the consumer can see (`Sequence: 9`
with a previous root that is not its last), not a silent overwrite.

A fresh `load` (no cursor) on an account that already has a sequence is
the same kind of fork: the tree starts again from genesis (`Prev root`
all-zero) while the sequence advances. That is the designed signal, not
failover; to check that a surviving instance continued a stopped one's
state, use `continue` with the last cursor and `--after`.

A cursor the store holds no state for (expired, or never issued) is
refused with `INVALID_ARGUMENT` and the typed `CursorStateNotHeldError`
instead of being continued from an empty tree. A cursor whose stored
state does not open to the root the head recorded for it is refused with
`INVALID_ARGUMENT` too; neither emits a commitment. Tree states expire
after `commitment.retention_days` while `sync_heads` rows do not, so an
account left idle longer than that can only start again with a fresh
`load`, which reads the requested day and not the days since its last
cursor.

**What a `REMOVED` change means.** On the snapshot-diff path (the mock,
Yapily, Teller) the adapter reports a *mutable* record — one still
pending — that stops appearing in the provider's fetch as removed; an
immutable one that leaves the window is dropped silently. A provider's
continuation window must therefore keep returning pending records until
they settle, and return them once more when they do, so that settlement
is a `MODIFIED` change rather than a disappearance. Yapily and Teller
resume from their cursor's `oldest_mutable_tx`; the mock's window is
`[cursor, now)` on the initiation date **plus every still-pending record
and every record settled since the cursor**, and a cancelled record is
excluded outright, which reads as `REMOVED`. A continuation that lists
an account's pending records as `REMOVED` and a later full load that
re-adds them unchanged is this contract being broken on the provider
side, not a store or proof problem.

### 8.3 A database restored from backup

If the store is rolled back under a running instance, the next sync of
any account the instance already advanced past the restored head fails:

```text
FAILED_PRECONDITION: sync head of consent … regressed: this enclave advanced it to 12, the store holds 9
```

and the instance's heartbeat (8.4) quarantines it as soon as it notices
its own record is gone. The rule is the design's (§7.6): a restored-behind
instance stops rather than re-emitting successors of roots that already
have them. To recover, restart **every** instance after the restore; a
fresh process has no memory of the higher sequence and continues from
the restored heads, while one that was not restarted keeps refusing every
account it had advanced past the restored head, for as long as it runs.
Consumers holding a newer `(sequence, root)` than the restored
deployment will reject its next commitment as not following theirs; that
is the intended signal that a rollback happened.

### 8.4 Clones and restored snapshots

Each instance draws a random instance id at boot and rewrites
`instance:<id>` in the `instances` namespace every `tee.heartbeat_secs` (default 15) with a
compare-and-swap on the version it wrote last. Two guests running from
one snapshot share the id and the expectation; the second one to beat
loses and quarantines itself:

```text
ERROR instance record written by another holder of this instance id: a clone or a restored snapshot is running; QUARANTINED (restart one of the two)
```

A store restored from a backup taken *after* this instance booted shows a
different message (`instance record is older than this instance last
wrote it: the store was restored from a backup; QUARANTINED`); a store
that no longer has the record at all, `instance record gone`.

A quarantined instance refuses syncs with `UNAVAILABLE: instance
quarantined …`, reports the transaction service `NOT_SERVING` on the gRPC
health service (so a load balancer stops routing syncs to it), answers
`503 {"status":"quarantined"}` on the management `/health` (so a
Kubernetes readiness probe takes the pod out of rotation), keeps its
identity, and keeps serving its key to peers. Only syncs are refused: the
consent RPCs (initialize, revoke, extend, delete) still run and still
mutate consent state, so a quarantined instance left in a load balancer
keeps changing the deployment's data. Stop one of the two (the older one,
if you can tell) and restart the other; a restart draws a new instance
id. `tee.heartbeat_secs = 0` disables the check for a single-instance
development setup.

A store that is merely **unreachable** does not quarantine anything: the
heartbeat retries with backoff and the next successful compare-and-swap
decides — it succeeds (nothing happened) or conflicts (a real clone or
rollback). A fleet-wide database blip therefore costs nothing.

### 8.5 What the mechanism relies on

- **Guest and store restored separately.** The heartbeat and the
  in-process sequence mark catch a store rolled back under a running
  guest and a guest cloned against a live store. A *consistent* snapshot
  of guest and store restored together is invisible to both: the guest's
  record and its mark were restored with it. Consumers still see the
  fork (8.2); the deployment does not. The design calls this the bounded
  residual (§7.6).
- **Clocks.** `expires_at` is compared across instances, so their clocks
  must agree to within one `sync_lease_secs`: inside that bound a live
  lease is always honoured and an expired one is always taken over.
  Beyond it a lease is either stolen while its holder still syncs (a
  clock behind the holder's by more than a lease) or held past its
  intended end (a clock ahead), never both, and the far-future rule
  (8.1) caps the second case at twice `sync_lease_secs`. Under SNP the
  host controls guest time; these rules bound what a skewed clock can
  do, they do not remove the dependency.
- **One `sync_lease_secs` fleet-wide.** The rule assumes every instance
  is configured with the same `commitment.sync_lease_secs`, and nothing
  enforces it: each instance judges a lease against *its own* value.
  **Lowering** it needs a stop-all/start-all — during a rolling restart
  an instance with the smaller value reads its peers' fresh leases as
  far-future and steals them, and the account is then synced twice. The
  tolerance absorbs a decrease down to half the old value and no
  further, and clock skew eats into that margin, so do not rely on it.
  **Raising** it is safe with a rolling restart: the larger value only
  widens the window the restarted instance honours.
- **Restarts after a restore.** Every instance must restart (8.3); one
  forgotten instance stays broken for the accounts it had advanced.

---

## 9. Settlement seals (RFC-0015)

A sync's `SyncCommitment` carries one `BatchSeal` per claim pool the sync
claimed into and the committee certified — one deduplication context,
split by the key epoch each record was claimed under (`pool_epoch`), at
most five pools — and one `BatchSettlement`: the enclave's single
signature over the totals of all of them.

```text
seal_id       = SHA-256("bdp-seal-id-v3" ‖ ctx ‖ sequence ‖ pool_epoch ‖ count ‖ f_fold)
settlement_id = SHA-256("bdp-settlement-id-v1" ‖ ctx ‖ sequence)
settle_sig    = Ed25519( DST ‖ 0x12 ‖ ctx ‖ rm_digest ‖ commitment_root ‖ sequence
                         ‖ currency ‖ units ‖ atto ‖ worldwide_day ‖ count ‖ f_fold )
claim_sig     = Ed25519( DST ‖ 0x1A ‖ ctx ‖ settlement_id ‖ rm_digest
                         ‖ currency ‖ units ‖ atto ‖ worldwide_day ‖ referrer )
```

The settlement's `count` is the sum of the seals' counts and `f_fold` the
sum of their folds (in the BN254 field); `worldwide_day` is the day the
request named (`ListTransactionsRequest.worldwide_day`, RFC-0019, §9.7) —
no seal carries a day. L2 checks the seals add up to the totals and
settles the context once, by `settlement_id`. The enclave signs only when no pool is missing
for a reason a retry could fix (§9.2). `rm_digest` (the manifest the
enclave booted with) is not on the wire: every verifier supplies its own,
so a settlement by the same enclave key booted under another manifest
fails. `commitment_root` and `sequence` name the committed state the total
came from.

`claim_sig` (RFC-0023) states the same total and day for the claim a
consumer makes with the settlement, bound to it by `ctx` and
`settlement_id`, and to the referrer the request named
(`ListTransactionsRequest.referrer`, 20 bytes; all zero for none), which
`BatchSettlement.referrer` echoes.

Each seal discloses the committee key the enclave verified the
committee's handle under, as the fingerprint service delivered it
(`BatchSeal.fs_group_key`, with `handle_dst` beside it). It is not inside
`settle_sig`: L2 verifies every handle itself, under the key its epoch
directory holds.

Each pool is certified under the attestation key of **its own epoch**,
`PK_att(pool_epoch)` (RFC-0019), not the epoch live when it was sealed, so
`pool_epoch` names both the pool and the key the certificate verifies
under. A certificate the service answers for any other epoch is refused
(`handle_invalid`). A pool past the service's retention has no key and
cannot be sealed.

Beside the key, every seal carries the pool epoch's **directory entry**
(`epoch_entry_canonical`, `epoch_entry_sig_prev`): the fingerprint
service's canonical statement that `fs_group_key` is the committee's
attestation key for `pool_epoch`, signed by the epoch before it. The
enclave checks the entry is consistent, is for `pool_epoch`, and names
exactly the key *and* the tag it verified the handle under, and refuses the
seal otherwise (`epoch_entry_invalid` on `prover_seals`). The tag is half that statement:
the registry verifies the next epoch's signature under the tag the entry
stores, so an entry naming another one describes a key nobody can re-check
this seal under. The previous committee's signature is L2's to verify,
against the `FsEpochRegistry`'s chain (§9.6). The enclave signs neither
field: the entry's authenticity is the chain's, not the enclave's.

### 9.0 What `count` and `f_fold` say about a batch

Every seal states two things about the batch's contents, beside the money:

| Field | What it means to you |
|---|---|
| `count` | how many **distinct fingerprints** the sync won under this context. Not the number of transactions delivered: a record delivered twice in one sync is one claim to the deduplication network and one here, and a record another SRA claimed first is not counted at all |
| `f_fold` | the 32-byte fold of exactly those fingerprints under the same context — the one aggregate anyone can recompute from the records and compare |

They are the two aggregates the fingerprint service checked against the
claims it finalized for the cursor, and the committee **signs them** in the
handle (`"bdp-fs-handle-v4"`, beside the pool epoch). So a certificate is a
statement about *this* batch and cannot be re-used over a batch of another
size or another set of fingerprints; a certificate that arrives naming
different ones is refused as `handle_invalid` and nothing is sealed. They
are inside the seal's `seal_id`, which L2 recomputes, and the settlement
signs their sums, so they are also the enclave's statement, not the
host's.

What to do with them in practice:

- **Reconciling a settlement with a sync.** `count` is what to compare
  with the records of that context in the stream (the ones delivered with
  a fingerprint), not with the transaction count of the commitment, which
  counts the whole account.
- **A count lower than the records delivered is normal.** Records another
  SRA claimed first arrive without a fingerprint and are not part of the
  batch; so are repeat deliveries of one record, and — under a
  `settlement_currency` — records the provider could not settle
  (`FINGERPRINT_SKIP_REASON_NOT_SETTLEABLE`, the settlement skip reason
  beside it saying why), which are never claimed (RFC-0017).
- **`f_fold` is for a verifier, not for an eye.** Comparing the first
  bytes tells you two seals are not the same batch; agreeing on the full
  value is what the standalone verifier and the service do.
- **A seal without them is a seal from an older provider.** Nothing
  current produces one; a verifier refuses it rather than checking it
  under a guessed message (see §9.3).

### 9.1 Turning sealing on

Nothing about the deduplication committee. There is no committee key, id
or hash-to-curve tag in the configuration and no pin in the runtime
manifest (`fs_committee` was reserved zero from RFC-0015 and dropped in
manifest schema 6): the fingerprint
service returns the group key and the tag with every seal it signs, the
enclave verifies the handle under exactly those, and the seal discloses
both. A committee key rotation therefore touches no BDP configuration, no
manifest digest and no registration.

Every deployment proposes a seal for each claimed pool, signed by its
**enclave** — as is every evaluation and every claim it sends (RFC-0015
Stage 4, RFC-0020). No key is configured for it; one optional knob remains:

```hocon
fingerprint {
  seal_attempts = 3                                     # proposals per pool within one sync
}
```

The epoch calendar is the service's and has to be configured to match it
(RFC-0020):

```hocon
fingerprint {
  calendar {
    genesis_secs = 1767225600                           # required: the Unix second epoch 0 begins at
    day_secs = 86400                                    # the default; shorter only on a test cluster
  }
}
```

`genesis_secs` is the service's `dedup.genesis_secs`. `day_secs` is the
service's `dedup.epoch_len_secs` divided by 7 — an epoch is seven calendar
days — so a service on the default `epoch_len_secs = 604800` is `day_secs =
86400`; `epoch_len_secs` itself is not the value to write here.

The enclave derives each record's key epoch from it: the epoch whose key
evaluates the record's blinded point, and the claim pool its fingerprint is
recorded in. A deployment on another calendar than the service's starts and
serves, and its fingerprints deduplicate against nothing, so the manifest
discloses both values (`fingerprint_genesis_secs`, `fingerprint_day_secs`).
A missing `genesis_secs` or a zero `day_secs` stops the process at startup.

Every evaluation and claim also names the L2 the deployment is registered
on, inside the enclave's signature (RFC-0020):

```hocon
fingerprint {
  l2_chain_id = 54321                                   # required: the --chain-id the registration was sent with
}
```

A missing `l2_chain_id` stops the process at startup. It is not in the
manifest.

**What the fingerprint service is sent (RFC-0020).** The fingerprint is
computed in the enclave. Per key epoch of a page the provider makes two
calls: `EvaluateBlinded`, with one blinded curve point per record, and
`ClaimBatch`, with the batch context, the epoch and each record's id and
fingerprint. No field of a transaction is in either — not the bank
identifier, the amount or the settlement instant — so a service operator, or
a host on a plaintext link (`fingerprint.tls_enabled = false`), sees how
many records of which epoch a page holds, their ids and their fingerprints,
and nothing else. The service has to serve both RPCs. Against one that
does not — a release that answers `unimplemented` — every sync with records
to fingerprint fails with `UNAVAILABLE`
(`fingerprint_pages_total{outcome="unimplemented"}`) and is retried until
the service is upgraded; no record is delivered without its fingerprint for
it.

The bank-identifier scheme a deployment emits is part of every fingerprint,
and the enclave puts it there itself: the service sees no identifier it
could refuse. A scheme the network does not use yields
fingerprints that deduplicate against nothing, without an error; the
manifest's `bank_identifier_scheme` is what a verifier's policy holds it to.

The retired `fingerprint.attester_key_file` stops the process at startup
if it is still set: remove it, and the attester key from the host.

**The fingerprint service must hold the enclave.** It verifies each
evaluation, claim and proposal under the request's `enclave_pk` and accepts it only
if L2's `EnclaveRegistry` holds that key as an active deployment registered
under the request's `attester` — so the deployment has to be registered
(section 4) under `fingerprint.attester`, and the registration has to stay
active (attester active, measurement allowlisted, TCB at the floor, no
revoked chip). A deployment the service does not hold gets
`permission denied` on every request: its pages are served without
fingerprints and their records cannot be claimed again. That is why the
provider sends nothing until a registration is installed (section 9.5). A
service that cannot reach L2 answers `unavailable`, which fails the sync
for a retry and spends nothing.

**Restarting the committee on Kubernetes.** The fingerprint service
refuses to start when its persisted DKG share files are readable beyond
their owner (`the DKG share file … is readable beyond its owner (mode
0660)`), and a pod with `securityContext.fsGroup` set gets exactly that:
kubelet re-applies group read/write to the whole volume on every mount.
The refusal is correct; keep the deployment from provoking it with
`fsGroupChangePolicy: OnRootMismatch` next to `fsGroup`, so ownership is
only rewritten when the volume root does not already match. The first
committee restart after the initial DKG is where this shows up.

The boot log confirms it, once, at startup:

```text
INFO batch sealing: seal proposals are signed by the enclave and sent once the deployment is registered (RFC-0015) attester=0x9f2c… seal_attempts=3
```

### 9.2 What to expect per batch

Every claimed batch of every sync ends in exactly one
`prover_seals_total{outcome}`:

| `outcome` | What happened |
|---|---|
| `sealed` | the committee certified the batch; the `SyncCommitment` carries its `BatchSeal`, and the settlement covers it |
| `unavailable` | no certificate within `fingerprint.seal_attempts` proposals, for reasons a later sync can fix: the service timed out, was unreachable or answered with a transient status, or recorded the attempt without certifying it. **The enclave signs no settlement and the sync fails with `UNAVAILABLE`**, and the consumer's retry of the same cursor proposes again |
| `committee_error` | the service refused the proposal; no retry changes that, so the sync completes and this pool carries no seal. The log carries its reason |
| `invalid_amount` | a record's `atto` is not below 10^18, or the total does not fit a `u64`; the enclave certifies no total it did not compute exactly |
| `handle_invalid` | a certificate arrived that does not verify under the key and tag it came with, or that is for another epoch than the pool — a broken or dishonest service, or one still signing the v3 handle |
| `epoch_entry_invalid` | the directory entry delivered with the certificate is not a consistent entry for the pool's epoch and the key and tag the handle verified under — a broken or dishonest service |

Two `committee_error` reasons are worth telling apart in the log, because
the fixes are different:

- `attester rejected: …` — the service did not authenticate the request.
  Its reason names which: no signer recovered (a producer bug), an
  address other than the declared one (the key file is not
  `fingerprint.attester`'s), or an address it does not accept (the
  address is missing from the service's `attesters`).
- `the declared count or fold is not this cursor's finalized claims` —
  the two views of the batch differ. The BDP proposed the fingerprints it
  was told it won; the service recomputed the fold over the claims it
  finalized for that cursor and got something else. **This is a
  disagreement about the batch's contents, not a transient fault**: the
  same proposal will be refused again, and retrying cannot resolve it.
  Investigate with the cursor (`context` in the log) on both sides —
  claims finalized after the claim was answered, a claim answered by a node
  that later lost the record, or two deployments claiming under one
  context. The records themselves are unaffected: they were claimed
  before the seal was proposed and stay claimed.

A certificate carries **no day** (RFC-0019): the committee states only
facts about the batch. The day the settlement is offered under is the one
the request named, checked by the enclave (§9.7). A fingerprint service
that still signs the v3 handle (which carried a day) produces certificates
the enclave refuses as `handle_invalid`: the service, L2 and the provider
change over together.

**A seal is retried inside the sync.** Each pool gets up to
`fingerprint.seal_attempts` proposals (default 3, at least 1), with pauses
of 0.5 s, 1 s, 2 s, … between them, and each proposal re-sends the
identical request, which the service answers idempotently. A `SealBatch`
that times out is not a lost seal: the BDP first reads the attempt back by
its `seal_id` (`GetSealedBatch`) and uses the certificate stored on it,
proposing again only if the read finds none. Each retry logs `batch seal
not obtained, proposing again` with its reason and the attempt number. A
refusal is not retried. The sync request waits on all of it — up to
`seal_attempts × (timeout_secs + one recovery read)` per pool, plus the
pauses, pools one after another — so the consumer's deadline for a sync has
to allow for that.

**More than five pools fail the sync.** One settlement carries at most
five seals. The service claims into a pool only while its epoch is within
retention (the epoch and the three after it), and nothing settled after the
request's end is claimed, so a sync claims into at most the current weekly
pool, the three before it and, at an epoch boundary, the next. A sync that
needs more is a fault — a changed calendar — and fails with an internal
error rather than settle without some of its pools.

**A re-run of a failed sync is a new attempt.** The seal id derives from
the context, the account's commitment sequence, the pool and the pool's
count and fold, and the sequence advances when the commitment is emitted,
before anything is sealed. A consumer that retries the same cursor therefore seals the same
batch (same context, same pool) under a new `seal_id`. The service keeps
every attempt and accepts a new one while the batch is only proposed — a
seal request does not freeze the pool; settlement does — as long as its
count and fold describe the pool as it stands now. Two consequences:

- the pools the failed run had already sealed are sealed again by the
  re-run, not lost;
- a re-run that claims **fewer** records than the earlier run (the bank
  dropped one between the two) cannot seal that pool: the earlier run's
  claim stays in the service's pool, so the count and fold are refused as
  `committee_error`, and that pool is delivered without a seal.

The same `seal_id` with other contents is a conflict, refused as
`committee_error`.

### 9.3 What a verifier does

Nothing to configure either. The settlement is verified under the
stream's enclave key with the manifest digest the verifier recomputes and
the commitment's root and sequence, after checking what L2 checks of the
seals: each `seal_id` rederives from the seal's own contents, the pools
ascend, and the counts and folds add up to the settlement's totals. The
settlement's day must be the day the command requested (`--worldwide-day`):
any other is a provider defect, reported as `the settlement is for day …,
the request named …`. Each seal prints its pool, the key it names and the
tag it was used with:

```text
  Seal #1:        pool 5, committee key 8f2c1a04… dst BDP-FS-HANDLE-V1-BLS12381G1_XMD:SHA-256_SSWU_RO_
  Seal #2:        pool 6, committee key 3b9d07e2… dst BDP-FS-HANDLE-V1-BLS12381G1_XMD:SHA-256_SSWU_RO_
  Settlement:     3 claimed record(s) in 2 pool(s), 1234 units of 978 on day 20260924, ctx c7c7… ✓
  Seals:          2/2 settled under the enclave key ✓
```

A seal whose key is not a compressed BLS12-381 G2 point verified no
handle, so it certifies nothing: it prints
`committee key is not a compressed BLS12-381 G2 point: …` and counts as a
failure, `✗`, not as a seal this verifier cannot judge. A settlement that
does not verify fails every seal it covers, and so does a seal whose fold
is not 32 bytes — `seal f_fold is 0 bytes, not the 32 of a fold` —
because its contents are inside its id and the settlement's sums, so there
is nothing to check it against. A stream that disclosed no runtime
manifest has no digest to check the signature against, so it reads
`Settlement: no manifest, not checked` and its seals count as not
verifiable: `0/2 settled under the enclave key ? (2 not verifiable)`. The
tick is only for a stream whose every seal is settled by a settlement that
verified, `✗` means one failed, and with `--require-production` anything
but the tick is a rejection.

What this establishes is exactly: *this measured enclave certified this
total, over this many distinct fingerprints with this fold, for this
context and the day the request named, sealed in these pools against these
committee keys*. Whether that key is the deduplication committee's key for
the seal's `pool_epoch` is not a question the stream answers, and not one a registry file at each consumer
could keep current. L2 answers it, against the committee's on-chain epoch
directory, and additionally settles each context once and
checks the posting window; the transaction itself is signed with the attester
key.

### 9.4 Rotating or retiring a committee key

A rotation is the committee's business and reaches the BDP only through
the seals it signs: a pool of the new epoch is certified under the new
key, a pool of an earlier epoch still under its own epoch's key, the
enclave verifies each under what it was handed, and the seal discloses
that key. No configuration changes, no manifest digest moves, no
registration is re-signed, and verifiers have nothing to update.

Settlements already made over seals under a retired key keep verifying:
each seal names the key it was made under, and there is no way to
invalidate a signature the enclave already made. Whether a settlement against a retired key is
still *accepted* is L2's decision: it refuses a unit whose pool epoch is
past retention by its own clock (`PoolEpochRetired`, RFC-0019).

### 9.5 Before the deployment is registered

The enclave key exists only once the deployment has booted, and the
registration is issued over it, so every deployment starts unregistered at
least once. Until a registration for `fingerprint.attester` is installed,
the provider sends **nothing** to the fingerprint service: the service
would refuse the requests, and refused records are spent for good.
It warns at boot (`Deployment is unregistered: no
tee.deployment_registration_file; nothing is sent to the deduplication
service …`), and every sync with records to fingerprint fails with
`UNAVAILABLE` — counted as `fingerprint_pages_total{outcome="unregistered"}`
— so the consumer retries it later. A page with nothing to claim streams as
usual.

First start, in order:

1. Boot with `tee.identity_request_file` set; the instance writes its
   identity request and logs `enclave_public_key`.
2. `cli attester sign` the request (section 4.2).
3. `cli attester register` it on L2 (section 4.3) and wait for the
   transaction to finalise. Do this **before** the next step: a provider
   with a registration the service cannot see on L2 sends pages that are
   refused.
4. Set `tee.deployment_registration_file` and restart. The enclave key is
   unchanged by the restart only where it survives one (below).

A registration for another attester than `fingerprint.attester` counts as
none (`registered_for_another_attester`), and a warning at boot says so.

**When the enclave key changes, register again.** Under SEV-SNP the key
survives a restart only through the sealed identity cache
(`tee.snp.identity_cache_path`) or the RFC-0009 peer path; without either,
every boot is a new key. With `seal_with_measurement = true` (the default)
the cache does not survive a binary upgrade either, so **every upgrade is a
new key**: the old `tee.deployment_registration_file` no longer certifies
the enclave and stops the boot (design threat A7). Clear it, boot, and
repeat steps 2–4; claims and seals stall until the new key is registered.
Instances share one key — and one registration — only through the peer
path. The local profile derives its key from `tee.sealing_key`, a
host-visible secret: it is for development, registered with
`adminRegister` on a devnet or against a fingerprint service that does not
authenticate.

### 9.6 Advancing the committee's epoch chain on L2

L2 verifies a seal's committee key against the `FsEpochRegistry` entry of
the seal's `pool_epoch`: the
fingerprint service's per-epoch attestation keys, each epoch signed by the
key of the epoch before it, appended in order by `advance(SignedEpoch[])`
from the registry's head. Epoch 0 is the admin's to install (`anchor`);
every epoch after it can be appended by anyone who holds the chain — bar
the first append after an admin `truncate`, which the contract reserves for
its admin — and a seal whose pool epoch is above the registry's head
cannot settle until someone does. The CLI assembles the chain from the two
places it lives — the head from the node (`fsEpoch_head`), the entries from
the fingerprint service (`GetEpoch`) — and sends it:

```sh
cli fs-epoch advance \
  --rpc http://127.0.0.1:8546 \
  --chain-id 31337 \
  --key /secure/attester.seed \
  --fs fingerprint.example:8443 --fs-tls \
  --to 5 --out chain.json
# FsEpochRegistry head: epoch 3 (opens 20260401, digest 7c1f4a9b02e5d311)
#   Epoch 4:        opens 20260501, key 9a3e77c410b2ed58…, digest 44b0e1c8a97f2d63…
#   Epoch 5:        opens 20260601, key c0571fb9e2a4830d…, digest e912cb670a5d4f18…
# Chain written to chain.json
# advance (epochs 4..=5) transaction
#   From:                 0x5e4A… (attester)
#   To:                   0x5200…0003
#   Chain id:             31337
#   Nonce:                8
#   Gas limit:            8000000
#   maxFeePerGas:         0
#   maxPriorityFeePerGas: 0
#   Value:                0
#   Calldata:             1732 bytes
# advance (epochs 4..=5): mined in block 1240, status ok, gas used 1304512
# 0x…                                          (transaction hash, stdout)
```

The command prints one line per epoch (its opening day, key and digest);
`--out` writes the head, every entry with its decoded fields and the
calldata as JSON. `--dry-run` stops after the transaction fields and puts
the calldata on stdout, so the chain can be inspected without sending it.

Before anything is encoded every entry is checked the way the enclave
checks the one on a seal — the bytes parse to an entry for that epoch, the
digest is theirs, the key is a subgroup point — and linked: `prev_hash`
must be the digest before it (the head's for the first), `start_wwd` must
open after the epoch before, and the previous committee's signature must be
present. What the contract would revert (`BadPrevHash`,
`StartWwdNotIncreasing`, `InvalidKey`, `InvalidDst`) is therefore refused
here by name, and only `BadEpochSignature` is the chain's to find. When the
head is already at or past `--to` the command says so and sends nothing; a
registry nobody anchored is reported as such.

The `Epoch` struct sent is built from the fields the entry's canonical
bytes decode to, not from the fields the service echoes beside them: those
bytes are the statement the previous committee signed and the contract
rehashes (`digestOf`), so the argument and the signature cannot disagree.

Each epoch costs the registry a BLS pairing and the hash-to-G1 in front of
it, a G2 subgroup check on the new key and fifteen fresh storage words for
the entry (300,000 of it storage) — roughly 650,000 gas — so one call
carries at most **eight** epochs against the 8,000,000 gas limit the CLI
stamps on every registry transaction. A longer catch-up is a sequence of
calls, each naming its own `--to`; the command says which one to start
with.

The transaction is the enclave registry's in every other respect (§4.3):
the same feeless shape, the same `--chain-id` check and code check before
anything is signed, the same `--tx-timeout` wait, the same exit codes (3
when the node may still mine it, 1 for a refusal that changed nothing), the
same rule that no error names the endpoint, and the same node requirement (a
binary built against `pso-chain-abi` 0.30 or newer; an older pool table
answers `advance` with `MethodNotPermitted`). `--registry` is the one
difference: the head comes from the node's `fsEpoch_head`, which answers for
the registry the node itself is configured with (`[l2] fs_epoch_registry`)
and takes no address, so a `--registry` other than the address the chain
publishes for this contract (`0x5200…0003`) is refused — the chain would be
built against one contract and appended to another. A chain that holds the
registry elsewhere is advanced through a node configured for it. The
contract takes `advance` from any sender, except the first append after an
admin `truncate`, which it reserves for its admin and refuses with
`NotAdmin`; so `--key` only has to be an attester key the members lane
admits — `advance` rides the same `SubmitSpendingUnit` bit as the
enclave-registry verbs (§4.3). A revert is decoded to its
`IFsEpochRegistry` error name.

### 9.7 The settlement day (RFC-0019)

Every `ListTransactions` names the worldwide day it settles under
(`worldwide_day`, `YYYYMMDD`), and the settlement signs exactly that day.
The provider checks the request against it before anything is fetched:

| Check | Refused as |
|---|---|
| `worldwide_day` is a calendar date | `INVALID_ARGUMENT` (`InvalidRequestError`) |
| `end_timestamp` is `(D+1) 00:00` in some UTC offset from −12:00 to +14:00, so in `[D 10:00Z, (D+1) 12:00Z]` | `INVALID_ARGUMENT` (`InvalidRequestError`) |
| a first sync's `start_timestamp` is `end_timestamp − 24h` | `INVALID_ARGUMENT` (`InvalidRequestError`) |
| the cursor carries an earlier day than `worldwide_day` | `INVALID_ARGUMENT` (`WorldwideDayNotAfterCursorError`: `consent_id`, `cursor_day`, `requested_day`), not retryable |
| `end_timestamp` is at most `tee.sync_day.end_timestamp_tolerance_secs` (default 3600) after the enclave's clock | `FAILED_PRECONDITION` (`DayNotEndedError`: `worldwide_day`, `end_timestamp`, `provider_time`), retryable once the day has ended |

The tolerance reads the host's clock and is a sanity check: a host that
sets the clock ahead lets a day through before it ends, and records settled
later that day then move to the next day's unit.

**Every cursor carries the day of the sync that issued it**, under a MAC
key the enclave derives (`derive_key("bdp-cursor-mac-v1")`, installed at
boot beside the store envelope keys; the boot logs `Sync cursor key
installed (RFC-0019)`). A day retried from the same cursor passes as often
as needed; a cursor saved after day D's sync refuses D, so a cursor chain
settles at most one sync per day. The key survives a restart exactly as the
enclave key does (§9.5): a new enclave key means new cursor keys, and every
cursor issued before it is refused (`cursor integrity check failed`), so
submitters start their chains again with a first sync. A cursor that does
not decode or verify under the enclave's key is `INVALID_ARGUMENT`
(`InvalidRequestError`; the provider logs `Invalid cursor: …`); there is no
other cursor format.

```hocon
tee {
  sync_day {
    end_timestamp_tolerance_secs = 3600   # default
  }
}
```

**Nothing settled after `end_timestamp` is claimed.** Such a record is
delivered with `FINGERPRINT_SKIP_REASON_FUTURE_DATED` where it is delivered
at all, and the adapter keeps it for the next day's sync. How old a record
may be is the fingerprint service's rule, applied per key epoch by its
consensus clock: the enclave derives a record's epoch from
`fingerprint.calendar`, and an epoch past the service's retention is
refused on the evaluation or on the claim, so each of its records comes back
`FINGERPRINT_SKIP_REASON_SETTLED_TOO_LONG_AGO` while the page's other epochs
are claimed. The provider does not filter by age itself. A key epoch
the service refuses as ahead of its own fails the sync with
`UNAVAILABLE` (logged `the fingerprint service refused records as in a key
epoch ahead of its own`, counted as
`fingerprint_pages_total{outcome="refused_epoch_ahead"}`): the service's
applied time lags, and the retry claims the record once it catches up.

## 10. What a verifier trusts (RFC-0016)

A verifier trusts an enclave signature when the code is measured and
published, the hardware chain reaches the vendor, and the configuration
is the production one. The manifest carries what the measurement does not
fix; RFC-0016 adds two fields to it (schema 5) so a production policy can
check the configuration a deployment runs against.

A schema bump is a hard break, not an extension: the schema version is
part of the canonical form, so a verifier from this stack rejects every
deployment that still discloses an older schema (`Unsupported manifest
schema version 5 (verifier knows 6)`) and every stream from it fails.
Upgrade the deployments first and the verifiers last.

- **`jurisdiction`** — `teller.jurisdiction` (default `US`),
  `yapily.jurisdiction` (default `GB`), Plaid's existing `jurisdiction`;
  `mock` for the mock. The production policy has a table of which
  bank-identifier schemes fit which jurisdiction (`US` → `aba`; `GB`, `EU`
  and the EU codes → `dbc` or `bic`; `AU` → `aubsb`; …) and rejects a
  pair outside it (`scheme 'dbc' does not fit jurisdiction 'US'`) or a
  jurisdiction it has no rule for.
- **Signed releases.** The release workflow signs
  `attestation-registry-<version>.json` with the release signing key
  (`cli release sign`, seed from the `RELEASE_SIGNING_SEED` secret) over its
  measurements and binaries; labels stay editable. `cli release verify
  --registry <file> --signer <key>` checks a fragment; a fragment whose
  signature does not verify is refused outright, wherever it is passed.
  List the key under `release_signers` in your policy file, pass the
  release's file with `--release-fragment`, and a measurement counts only
  when a signed fragment carries it, whether it came from a release page
  or from someone's `cli tee measure --json`. A fragment contributes
  nothing but measurements and binaries: it cannot add a signer, an
  attester or a pin.
  Generate a key with `cli release keygen --out release.seed` (it refuses
  to overwrite an existing file); the public key it prints is what
  verifiers pin, from a channel they trust.
- **Custody of the release signing key.** The seed exists in exactly one
  place in CI: the `RELEASE_SIGNING_SEED` secret of the GitHub
  **`release` environment**. The release workflow is split so that only
  one job can read it (`sign-fragment`): that job runs in the environment,
  holds `contents: read` and nothing else, builds nothing, and passes the
  signed fragment on as an artifact. A separate job with `contents: write`
  downloads it, re-verifies it with `cli release verify --signer
  <RELEASE_SIGNING_PUBLIC_KEY>` and publishes it; it never sees the seed.
  The workflow's default permission is `contents: read`, and
  `packages: write` is granted only to the image job.

  The rest is repository settings the workflow cannot enforce; configure
  them once, and treat them as part of the release:

  - [ ] Environment `release` exists and holds `RELEASE_SIGNING_SEED`.
  - [ ] It has **required reviewers** (someone other than the person
        pushing the tag must approve the deployment).
  - [ ] Its **deployment branches and tags** rule allows `v*` tags only,
        so no branch build can reach the seed.
  - [ ] A repository **tag protection / ruleset for `v*`**, so pushing a
        release tag is not the same right as pushing a commit.
  - [ ] The repository variable `RELEASE_SIGNING_PUBLIC_KEY` holds the
        public key (`6f7e91328ae122e13e952dcb8aead1ccaa7c8d5c87357021dfa68f528aae41ad` for psonet's releases). Every job that checks it, the registry publisher included, **fails** when it
        is unset — there is no fallback to verifying a signature against
        the key that made it — so a wrong seed fails the run instead of
        shipping a fragment nobody's policy accepts. The optional
        `RELEASE_SIGNING_RETIRED_PUBLIC_KEYS` (whitespace-separated) names
        the rotated-out keys whose fragments the registry still mirrors.
  - [ ] The seed's copy of record is in the organisation's secret store,
        not on a laptop; `cli release keygen` refuses to overwrite one.
  - [ ] GitHub Pages is enabled with source **Deploy from a branch**,
        branch `registry`, folder `/`, so the public release registry
        (section 2.4) is served. The publishing job writes only that
        branch, re-verifies every fragment under
        `RELEASE_SIGNING_PUBLIC_KEY` before it does, and never sees the
        seed.

  Without the environment gate, condition 3 is only as strong as anyone's
  push rights: a `workflow_dispatch` or a throwaway workflow could sign
  measurements of its choosing.
- **Rotating the release key.** Planned rotation, no compromise:
  1. `cli release keygen --out release-2.seed`; publish the new public
     key on the same channel as the old one.
  2. Add it to `release_signers` in the verifier registries **next to**
     the old key (both count during the overlap).
  3. Replace `RELEASE_SIGNING_SEED` in the `release` environment and
     re-sign the releases still in use (`cli release sign --registry
     attestation-registry-<version>.json --key release-2.seed --label
     "release <version> (key 2)"`); a fragment may carry several
     signatures, so re-signing does not invalidate the old one. Set
     `RELEASE_SIGNING_PUBLIC_KEY` to the new key and add the old one to
     `RELEASE_SIGNING_RETIRED_PUBLIC_KEYS`, so the public release registry
     (section 2.4) keeps mirroring the fragments only the old key signed.
     A key is retired by moving it to that list, never by deleting it:
     with the key gone the fragments only it signed become unverifiable,
     the build drops them, and the publisher refuses to remove a fragment
     the branch already serves, so every later release fails to publish
     the registry until the key is restored or those fragments are
     deleted from the branch by hand (the compromise procedure below).
  4. Once every verifier has the new key, remove the old one from
     `release_signers`.

  On **compromise** the order is the opposite: remove the compromised key
  from `release_signers` first and tell verifiers to do the same, then
  list every measurement that key signed and that you did not intend to
  publish under `revoked_measurements` (section 5.1), then rotate as
  above but leave the compromised key out of
  `RELEASE_SIGNING_RETIRED_PUBLIC_KEYS` and delete the fragments only it
  signed from the `registry` branch: the next build lists them as
  unverifiable instead of mirroring them (it refuses to drop a published
  fragment on its own). A fragment signed by a key nobody lists counts
  for nothing, and a revoked measurement is refused even in a fragment
  signed by a key that is still listed.
- **Withdrawing a release.** A signed fragment cannot be unsigned: it is
  published, and anyone holding a copy can still hand it to a verifier.
  Withdrawal is therefore the verifier's, not the release's — list the
  measurement under `revoked_measurements` in your policy file. The merge
  removes it from `measurements` whichever document carried it and
  whichever signer signed it, and the derived policy never accepts it, so
  a stream from that build is rejected like an unknown one. Keep the entry
  after the fragment stops being distributed: old copies do not expire.
- **`upstream_pins`** — set `<provider>.upstream_ca_file` to a PEM bundle
  of the CA certificate(s) the provider's API is served under. The HTTP
  client then trusts **only** those certificates for the upstream (the
  platform root store is off), and the manifest discloses their SHA-256
  digests. The boot log prints `Upstream CA pinned (RFC-0016) pins=1
  jurisdiction=US`, or a warning that the platform store is in use. The
  production policy rejects an unpinned upstream (`upstream client trusts
  the platform root store`) and, when the registry lists `upstream_pins`
  for the provider, any pin outside that list. Because the measurement
  covers the client, a binary that does not enforce the pins cannot claim
  them.

Both change `rm_digest`, so setting or rotating them means re-signing the
registration (section 4.2). The CLI prints them on the `Manifest:` line
and the `upstream pins:` line under it.

**Where a verifier gets the pins.** Not from the deployment it is
verifying: a pin read off that deployment's own manifest says only that
it pinned whatever it pinned, which is the thing in question. The pin is
the verifier's statement about the public CA that fronts the provider's
API — `api.teller.io`, `production.plaid.com`, `api.yapily.com`. Check
the provider's current certificate chain from an independent client
(`openssl s_client -showcerts -connect api.teller.io:443 </dev/null`,
likewise for the others), pin the root of that chain, and add its
announced successor while a CA rotation is in flight. The digest is over
the DER: `openssl x509 -in ca.pem -outform DER | sha256sum`. Pin the CA
the provider publishes, not an intermediate that rotates on its own
schedule.

**A CA rotation is a fleet-wide event.** The day a provider begins
serving under a new root, every pinned deployment fails closed at once —
its HTTP client refuses the upstream, because that is what pinning is
for — and the fix changes the manifest, `rm_digest` and the registration
together with `upstream_ca_file`. Treat it as a release: put the
successor CA in the bundle *before* the provider switches, re-sign the
registration, let verifiers list both digests, then drop the retired one.

`deploy/verifier/registry.example.json` ships one all-zero placeholder
pin per provider to show the shape; a registry that keeps the
placeholders rejects every production stream (`upstream pin … is not in
the verifier registry`), which is the intended failure until an operator
puts real digests there.

- **Chain revocation.** AMD publishes, per product, a CRL signed by the
  ARK that lists revoked ASK and ARK certificates
  (`https://kdsintf.amd.com/vcek/v1/<product>/crl`, DER). Keep it in the
  registry (`amd_crls`, PEM or base64 DER) or pass `--amd-crl <file>`. The
  CLI verifies every CRL that names the chain's ARK under the ARK's key,
  consults them all for the ASK and ARK serials (a stale list next to a
  fresh one cannot hide a revocation), and prints `Revocation: CRL by the
  chain's ARK consulted ✓`, adding `past its next update: refresh it`
  when no consulted list is current. The production policy rejects a
  chain it could not check (`no revocation list for the chain's root was
  available`) and one whose lists are all stale; any policy rejects a
  revoked certificate; a CRL that names the ARK but does not verify makes
  the stream fail rather than pass. A PEM file may hold several lists.
  Lists are matched by issuer, so a CRL for another product line — a
  Milan list handed to a verifier of Genoa reports — names no ARK in the
  chain, is not consulted, and leaves the chain unchecked: under the
  production policy that is a refusal (`no revocation list for the
  chain's root was available`), so keep one CRL per product you verify.
  Refresh on the cadence AMD states in `nextUpdate`. An instance reads
  `tee.snp.amd_crl_file` **once, at boot**: a refreshed file reaches the
  peer path only after a restart, and a list that goes stale while the
  process runs refuses every joiner until then.
- **Chip revocation.** The CLI prints the `Chip id:` line; an
  organisation that stops trusting a machine lists it under
  `revoked_chip_ids` and its reports are rejected (`chip … is revoked by
  this verifier`), whatever AMD says. The id is taken from the **VCEK's
  `hwID` extension**, not from the report: a host that sets
  `MASK_CHIP_ID` makes the firmware write zeros into `CHIP_ID` in every
  report of that platform, and the host is the party a revocation names.
  So the verifier also refuses, whenever `revoked_chip_ids` is non-empty
  or the policy is the production one:
  - an all-zero report id (`the host hid its chip id in the report
    (MASK_CHIP_ID)`), even when the certificate's `hwID` names the chip
    and the revocation list was matched against it;
  - a certificate with no `hwID` to bind the report to (`carries no hwID
    extension`);
  - and, under any policy, a report whose `CHIP_ID` and whose
    certificate's `hwID` name different chips.

  The `Chip id:` line says which of the two it printed. On a host you
  control, leave `MASK_CHIP_ID` clear; a masked platform can only be
  verified by a permissive policy with no chip revocation list, which is
  a development setting.
- **VLEK-signed reports are refused under production.** `KEY_INFO` says
  which key signed a report: the chip-unique VCEK (0) or the per-provider
  VLEK (1). Only the VCEK is in scope for this stack. A VLEK chain does
  verify — its ASVK is signed by the same AMD ARK — but the key is issued
  per provider, not per chip, and its certificate carries no `hwID`, so
  the report names no machine and `revoked_chip_ids` has nothing to match;
  the production policy therefore rejects it (`this verifier supports the
  VCEK only`). A cloud image that attests with a VLEK cannot be verified
  here; use a host that serves the VCEK chain.
- **Only VMPL 0 reports are accepted under production.** A report states
  the VMPL it was requested at; one requested from a less privileged
  level, as a guest OS under an SVSM does, is rejected by the production
  and peer policies
  (`report was requested at VMPL 1, only VMPL 0 is accepted`), and
  `cli attester sign` refuses to certify it.
- **Trusted development roots.** A local-profile stream prints
  `Local key:`, the P-384 key that signed the document. With
  `local_attestation_keys` empty any key is accepted (the development
  setting, marked as such in the output); with keys listed, a document
  under any other key is rejected by the policy engine itself
  (`LocalKeyNotTrusted`), in the CLI, in RA-TLS and in any library
  consumer. The local profile runs through the same `evaluate` as
  hardware, with honest flags (debug, migration and SMT all "enabled"),
  so it is attributable to a party the verifier chose but never a
  hardware statement: `--require-production` still rejects it.

## Known gaps to plan around


- **SNP certificate table.** Hosts that do not provision the VCEK/ASK/ARK
  table in the extended report are covered by the KDS fallback
  (`tee.snp.kds`, RFC-0013) **only when the report is VCEK-signed and
  the chip id is not masked**: the guest fetches the chain for its own
  chip id and TCB from `kdsintf.amd.com` and verifies it to AMD's roots
  before starting. What the fallback cannot do, and refuses by name at
  boot: a VLEK-signed report (`KEY_INFO.SIGNING_KEY = 1` — AWS's model;
  a provisioned VLEK table boots, its chain verifies under AMD's ARK like a
  VCEK's, but production verifiers refuse VLEK-signed reports — RFC-0016:
  no per-chip identity — so a VLEK host cannot run a production deployment) and a report whose `CHIP_ID` is all zeros (`MASK_CHIP_ID` set
  on the host). The guest needs egress to the KDS (or a mirror named in
  `base_url`) on table-less hosts, **and a CA bundle** (`ca-certificates`
  in the image): the fetch trusts the platform store, and a scratch image
  without one fails with `GET …: error sending request`. Firmware older
  than report version 3 does not state the product, so set
  `tee.snp.kds.product` there.
- **First SNP boot on hardware** has not been done; the report, derived-key
  and RA-TLS paths are exercised only through their traits and a
  generated AMD-shaped PKI in tests.
- **Seals need the service to accept the attester.** The BDP side of
  settlement is built (RFC-0015): a seal is proposed per claimed batch,
  signed with the organisation's attester key, and the enclave verifies the
  committee's handle under the key and tag delivered with it before it
  settles the sync. A deployment whose address the fingerprint service does
  not accept produces no seals. A batch whose records straddle a committee
  epoch boundary is sealed once per epoch pool, under one context, and
  settled once over all of them.
- **Continuity is deployment-local.** Syncs of one account are serialized
  and a rolled-back or cloned instance quarantines itself (section 8), but
  nothing outside the deployment anchors the heads: a store restored from
  backup with every instance restarted continues from the restored heads,
  detectable only by consumers that kept the last `(sequence, root)`.
  Reconciliation against an external finalized state waits for the
  settlement path (design §7.6).
- **No L2** (sections 3 and 4); revocation of an enclave's registration
  waits for it, while revocation of the hardware chain and of a chip id is
  the verifier's (section 10). The runtime registration endpoint is a
  convenience now that the SNP key is stable, not a prerequisite.
- **Whole-cohort restart of an SNP deployment** whose members all lost
  their caches (for example a simultaneous host migration) is a re-genesis
  that must be re-registered; stagger such operations.
- **Previous-state proofs** are checked for every change: absence for
  ADDED (RFC-0011), and for MODIFIED and REMOVED the `prev_value` the
  change discloses, the field element the tree held under the previous
  root. A stream from a provider before 3.0.0 carries no `prev_value`, and
  its MODIFIED / REMOVED changes fail verification (`MissingPreviousValue`).

---

## Appendix: `tee` configuration reference

```hocon
tee {
  platform = "local"                           # "local" | "snp"

  # local profile
  sealing_key = "<64 hex chars>"               # openssl rand -hex 32; all-zero is refused
  allow_insecure_sealing_key = false           # accept the all-zero key (development only)

  # both profiles
  deployment_registration_file = "/etc/bdp/registration.hex"   # from `cli attester sign`

  # store envelope (RFC-0010, RFC-0014); the values below are the built-in defaults
  store_envelope {
    epoch_retention_days = 60                  # days of epoch keys kept; older ones are dropped (erased)
    namespaces {                               # "seed" (life of the identity) | "epoch" (daily key) | "none"
      consent_records    = "seed"
      pending_index      = "seed"
      provider_ref_index = "seed"
      sync_heads         = "seed"
      snapshots          = "epoch"
      sync_state         = "epoch"
      plaid_sync         = "epoch"             # Plaid binary only (the others refuse the key); always "epoch"
      instances          = "none"
    }
  }

  heartbeat_secs = 15                          # RFC-0012 clone / restore check; 0 disables

  # snp profile (RFC-0009)
  snp {
    identity_cache_path   = "/var/lib/bdp/identity.seal"  # sealed seed; keeps the key across restarts
    seal_with_measurement = true                           # false: cache survives upgrades, guest policy only
    peer_listen_address   = "[::]:8443"                    # serve the key to attested joiners
    peers                 = ["bdp-a:8443", "bdp-b:8443"]   # ask these, in order, when the cache misses
    peer_measurements     = ["8c1e…", "a04f…"]             # who may join; own measurement always allowed;
                                                           # disclosed in the runtime manifest
    join_timeout_secs     = 10                             # per peer
    join_handshake_timeout_secs = 5                        # listener: TLS handshake deadline per joiner
    max_joins_per_source  = 4                              # listener: connections per source address; joiners
                                                           # behind a shared NAT or L4 proxy share it
    join_rounds           = 6                              # rounds over the peer list, with backoff
    allow_genesis         = false                          # peers configured but none answered: refuse (default)
                                                           # or start a NEW deployment identity (true, one boot)
    peer_tcb_floors       { snp = 21, microcode = 209 }    # floors a peer must report; required with
                                                           # peers or peer_listen_address
    peer_revoked_chip_ids = []                             # chip ids (hex, 64 bytes) no peer may run on
    amd_crl_file          = "/etc/bdp/amd-milan.crl"       # revocation checked for peers' chains; required
                                                           # with peers or peer_listen_address.
                                                           # The peer policy is the production one, so a list
                                                           # past its nextUpdate refuses EVERY joiner: refresh
                                                           # it on AMD's cadence.
                                                           # A file that is not a CRL fails at startup.
    kds {                                                  # RFC-0013: when the host provisions no certificate table
      enabled      = true                                  # fetch VCEK → ASK → ARK from AMD's KDS; verified to
                                                           # AMD's roots before the enclave starts
      base_url     = "https://kdsintf.amd.com"             # or a mirror / egress proxy (https unless
                                                           # allow_insecure_base_url = true, lab only)
      product      = "auto"                                # auto | Milan | Genoa | Turin | Venice (set for report version < 3)
      timeout_secs = 10
      retries      = 4                                     # on 429 / 5xx / connection errors, with backoff
      # cache_dir  = "/var/lib/bdp"                        # keep a verified chain between starts, named by chip id and
                                                           # TCB; default: the directory of identity_cache_path
      # allow_insecure_base_url = false                    # permit http:// for a loopback stand-in or proxy; never in production
    }
  }
}

consent {
  retention {                                  # RFC-0014: consents that can no longer produce data
    enabled             = false                # off by default: consent-service owns the lifecycle
    terminal_days       = 30                   # revoked / expired / errored, after their last update
    pending_hours       = 24                   # still awaiting authorization, after the last update
    sweep_interval_secs = 3600
  }
}

teller {                                       # likewise plaid { … } / yapily { … }
  jurisdiction     = "US"                      # RFC-0016: disclosed in the manifest; must fit bank_identifier_scheme
  upstream_ca_file = "/etc/bdp/teller-ca.pem"  # RFC-0016: the only CA(s) trusted for the upstream; digests disclosed
}

fingerprint {                                  # RFC-0015: no committee is configured — it is
                                               # disclosed with each seal (section 9.1)
  attester = "0x…"                             # the attester the deployment is registered
                                               # under; no key here — the enclave signs
                                               # every request (section 9.5)
  l2_chain_id = 54321                          # RFC-0020: the L2 it is registered on
  calendar {                                   # RFC-0020: the service's epoch calendar,
    genesis_secs = 1767225600                  # disclosed in the manifest (section 9.1)
  }
}

commitment {
  sync_lease_secs = 120                        # RFC-0012: how long a crashed sync blocks its account
  srs {                                        # RFC-0010; omit for the embedded development SRS
    source = "https://…/trusted_setup_4096.json"   # file:///…, a bare path, s3 via any https URL
    format = "ethereum-kzg-json"               # | "bdp-srs-bin" | "embedded-dev"
    sha256 = "f8e44a31…616f"                   # of the raw bytes; startup fails on mismatch
  }
}
```

| Startup outcome | Log line to look for |
|---|---|
| Key restored from the cache | `SEV-SNP enclave identity restored from the cache; registration remains valid` |
| Key received from a member | `SEV-SNP enclave identity received from a deployment member; registration remains valid` |
| New identity (register it) | `SEV-SNP enclave generated a NEW identity: register it (cli attester sign)…` |
| Registration installed | `Deployment registered under attester 0x…` |
| Unregistered | `Deployment is unregistered: no tee.deployment_registration_file; nothing is sent to the deduplication service…` (syncs with records to fingerprint fail `UNAVAILABLE` until registered; section 9.5) |
| Retired attester key setting (startup failure) | `fingerprint.attester_key_file (…) is no longer used: every request to the deduplication service is signed by the enclave…` |
| Serving the key | `Serving the enclave key to attested peers (RFC-0009)` |
| SRS installed | `KZG SRS installed from pinned source` (a warning names the development SRS) |
| Store envelope on | `Store envelope enabled (RFC-0010, RFC-0014) kek_id=… today=… epochs=[…] pruned=[…] epoch_retention_days=60 namespaces={…}` |
| Consent records plaintext | `tee.store_envelope.namespaces.consent_records = "none": consent records (provider tokens) are written in PLAINTEXT` |
| Epoch created | `store envelope: epoch created day=…` (the first instance to seal on a new day; section 6.4) |
| Epochs erased | `store envelope: epochs past retention erased days=[…]` (the hourly janitor) |
| Erased record read | `record sealed under an erased epoch: reading it as absent namespace=… key=… kek_id=…` (a snapshot or tree state; the next sync is a fresh load) |
| Erased records skipped | `skipped records sealed under an erased epoch erased=…` (a scan) |
| Another deployment's store (startup failure) | `epoch:<day> is sealed under wrap key … but this deployment's is …: the enclave identity changed, or this store belongs to another deployment` |
| Bad envelope config (startup failure) | `tee.store_envelope.namespaces names an unknown namespace …`, `… store_meta holds the epoch rows and is always sealed`, `tee.store_envelope.epoch_retention_days must be at least 1` |
| Consent erased | `Consent sync state erased … snapshots=… sync_states=… sync_heads=… extra=…` |
| Consent with no record erased | `Erased the sync state of a consent with no record … snapshots=… sync_states=… sync_heads=… extra=…` |
| Retention | `consent retention janitor started (RFC-0014)`, `Consent deleted by retention … reason=…` |
| Retention failed on one consent | `Retention could not delete consent consent_id=… reason=… error=…` (the sweep goes on; the next one retries) |
| Retention policy refused (startup failure) | `Invalid \`consent.retention\` config (RFC-0014): consent.retention.terminal_days must be at least 1`; the janitor's own backstop is `consent retention janitor not started: invalid policy` |
| Batch sealing | `batch sealing: seal proposals are signed by the enclave and sent once the deployment is registered (RFC-0015) attester=… seal_attempts=…` |
| Upstream pinned | `Upstream CA pinned (RFC-0016) pins=… jurisdiction=…`, or `no <provider>.upstream_ca_file configured: …` |
| Seal | `Batch settlement signed … pools=… worldwide_day=…`; refused: `batch not sealed … error=committee: …` (an enclave the service does not hold: `enclave rejected: …`); unregistered: `batch not sealed … error=… the deployment is not registered …` |
| Page not sent | `page not sent: the enclave does not sign it; failing the request so it can be retried` (unregistered, or registered under another attester; section 9.5) |
| Seal outcomes (metric) | `prover_seals_total{outcome}` — one per claimed batch: `sealed`, `unavailable` (the sync failed for a retry), `invalid_amount`, `handle_invalid`, `epoch_entry_invalid`, `committee_error` (RFC-0015) |
| Fingerprint service behind (RFC-0019, §9.7) | `the fingerprint service refused records as in a key epoch ahead of its own; failing the request so it can be retried` (the sync fails with `UNAVAILABLE`; `fingerprint_pages_total{outcome="refused_epoch_ahead"}`) |
| Settlement day refused (RFC-0019, §9.7) | gRPC `INVALID_ARGUMENT`: `worldwide_day … is not a YYYYMMDD calendar date`, `end_timestamp … does not end local day …`, `a first sync reads one day: …` (`InvalidRequestError`), `the cursor of consent … was issued by the sync of worldwide day …` (`WorldwideDayNotAfterCursorError`); gRPC `FAILED_PRECONDITION`: `worldwide_day … has not ended: …` (`DayNotEndedError`) |
| Host-provisioned chain refused (startup failure) | `the host-provisioned chain does not verify for this report` (`UnverifiedChain`; the fetched chain fails the same way with `the fetched chain …`) |
| Heartbeat started | `instance heartbeat started (RFC-0012)` with the instance id |
| Quarantined (clone) | `instance record written by another holder of this instance id: a clone or a restored snapshot is running; QUARANTINED (restart one of the two)` |
| Quarantined (store rolled back) | `instance record is older than this instance last wrote it: the store was restored from a backup; QUARANTINED (restart on the restored store)`; a store that lost the record altogether: `instance record gone: the store was rolled back or replaced; QUARANTINED` |
| Store unreachable | `instance heartbeat write failed; retrying` (a warning): the heartbeat retries with backoff and quarantines nothing; the next successful compare-and-swap decides |
| Peer refused a joiner | `key distribution: joiner rejected` (member side), `could not obtain the enclave key from peer` (joiner side) |
