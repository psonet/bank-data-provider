# RFC-0004: TEE Execution with Attested Code and Certificate Pinning

- **Status**: Partially Implemented
- **Created**: 2026-02-22
- **Depends on**: RFC-0003 (Verkle tree commitment)

### Implementation Status

The following parts of this RFC are implemented:

- ✅ Attestation domain types (`TeePlatform`, `EnclaveType`, `AttestationReport`) — in `bdp-sync-prover`
- ✅ `EnclaveOperations` trait (sync, not async; no seal/unseal)
- ✅ `LocalEnclave` (development enclave in `bdp-sync-prover-local`)
- ✅ Ed25519 signing key derivation via HKDF-SHA256
- ✅ Per-change Ed25519 signing (`SignedChange`, `signing_payload`) — session-bound and domain-separated since RFC-0008
- ✅ One IDENTITY report per boot + commitment signature (RFC-0008 Stage 2)
- ✅ `TransactionSyncProver` pipeline stage (signs changes + generates attestation)
- ✅ `EnclaveVerifierRegistry` for multi-enclave attestation verification dispatch
- ✅ Proto wire format (`attestation.proto` with `enclave_type_id`/`enclave_type_version`)
- ✅ gRPC mapping (`SyncCommitment` includes attestation, `enclave_public_key`, `sync_timestamp`)

Not yet implemented:

- ✅ Sealed consent storage — as the store envelope with epoch keys (RFC-0010, RFC-0014), not a `SealedKvStore` wrapper
- ✅ Certificate pinning — `<provider>.upstream_ca_file` makes the client trust only that CA bundle and the manifest discloses its digests (`upstream_pins`, RFC-0016); the CA is configured, not embedded
- ✅ AMD SEV-SNP backend (RFC-0008, RFC-0009, RFC-0013); ⬜ Intel TDX, AWS Nitro
- ✅ Client-side attestation verification library (`bdp-sync-validator`)
- ⬜ Reproducible build pipeline — measurements are published and release-signed per release (RFC-0013, RFC-0016); the build is not yet reproducible by others

> **Superseded in part by [RFC-0008](0008-tee-attestation-plane.md)**,
> which hardens the enclave identity (zero-key refusal), replaces the
> per-sync `report_data` with one IDENTITY report per boot, domain-separates
> and session-binds the signatures, adds the attested runtime manifest, and
> introduces the AMD SEV-SNP profile. Read RFC-0008 for the current wire and
> verification contract; the sections below describe the original design.

> **Note:** Some code examples below still reflect the RFC's original
> design. Where the implementation diverges, a callout box notes the
> actual code. See the source files in `crates/bdp-sync-prover/` and
> `crates/bdp-sync-prover-local/` for the canonical implementation.

## Problem Statement

RFC-0003 provides cryptographic commitment (commitment root) and delta proofs, but
a verifier still cannot answer two fundamental questions:

1. **Code integrity** — Is the server running the expected, unmodified
   bdp binary? A compromised operator could run modified code
   that computes valid proofs over fabricated data.

2. **Data provenance** — Did the transaction data actually originate from the
   bank's API, or was it generated locally? A malicious server could call
   `tree.insert()` with arbitrary data and produce a valid root.

Without these guarantees, the tree commitment proves internal consistency
("this root matches these changes") but not external truthfulness ("these
changes reflect reality").

### Trust Chain Gap

```mermaid
flowchart LR
    BankAPI[Bank API] -- "?" --> Server
    Server -- "Tree proof ✓" --> Verifier

    Server -. "Trust me,\nI fetched this data" .-> Verifier
    BankAPI -. "No proof of\ndata origin" .-> Server
    Server -. "No proof of\ncode identity" .-> Verifier
```

## Proposed Solution

Run the bank data provider inside a **Trusted Execution Environment (TEE)**.
The TEE attestation proves the **exact binary** running inside the enclave.
Since the binary itself performs bank API certificate verification (standard
TLS with cert pinning), there is no need for separate TLS session proofs —
the attested code is the proof of correct TLS handling.

### Key Insight: Attested Code Subsumes TLS Proofs

A separate per-session TLS binding (RA-TLS outbound) would be needed if the
verifier couldn't trust the code. But with TEE attestation, the verifier
already trusts the binary via its measurement hash. The binary:

1. Sends TLS ciphertext through an untrusted network proxy on the host
2. Terminates TLS **inside the enclave** (session keys never leave enclave memory)
3. Verifies the bank API's certificate against a pinned/trusted CA root
4. Parses the response and feeds it into the Verkle tree

If the measurement matches, the verifier knows this exact code ran
unmodified. The code does TLS verification correctly, so the data must
have come from the bank API. No additional per-session proof is required.

This also avoids the complexity of binding multiple TLS sessions — the
pagination loop may make N separate HTTP requests to the bank API across
N TLS sessions. Capturing and verifying each session's transcript would
add significant complexity for no additional security benefit when the code
is already attested.

### Trust Chain (Complete)

```mermaid
flowchart LR
    BankAPI["Bank API\n(provider)"] -- "TCP" --> Proxy["Network Proxy\n(untrusted host)"]
    Proxy -- "vsock / virtio" --> Enclave
    Enclave -- "Attestation" --> Verifier

    subgraph Enclave[TEE Enclave]
        direction TB
        TLS["TLS termination\n+ cert pinning"]
        CommitmentRoot[Commitment Root]
    end

    subgraph Verifier
        direction TB
        V1["1. Attestation report ✓"]
        V2["2. Code measurement ✓"]
        V3["3. Tree proofs ✓"]
        V4["→ Code genuine\n→ Data real\n→ Set complete"]
    end
```

### Network Proxy

TEE enclaves have **no direct network access**. All network I/O is mediated
by a proxy process running on the untrusted host:

| Platform | Network Channel | Proxy Mechanism |
|---|---|---|
| AWS Nitro Enclaves | vsock (AF_VSOCK) | Host-side proxy bridges vsock ↔ TCP |
| Intel SGX | OCalls to host | Host application forwards network syscalls |
| Intel TDX | virtio-net | Hypervisor-managed virtual NIC |
| AMD SEV-SNP | virtio-net | Hypervisor-managed virtual NIC |

The proxy is **untrusted** — it is operated by the host and can observe,
delay, reorder, or drop TCP packets. However, it **cannot** break TLS:

```mermaid
flowchart LR
    subgraph Host["Untrusted Host"]
        Proxy["Network Proxy"]
    end

    subgraph Enclave["TEE Enclave"]
        TLS["TLS Client\n(cert-pinned)"]
    end

    BankAPI["Bank API"] <-- "TCP packets\n(encrypted TLS)" --> Proxy
    Proxy <-- "vsock / virtio\n(encrypted TLS)" --> TLS

    style Proxy fill:#fee,stroke:#c00
    style Enclave fill:#efe,stroke:#0a0
```

The proxy sees only encrypted TLS ciphertext. The TLS handshake and
certificate verification happen **inside the enclave**. The pinned CA cert
is part of the binary measurement. Even if the operator runs a malicious
proxy, it cannot:

- **Decrypt** traffic (no access to TLS session keys)
- **Forge** a bank API response (cert pinning rejects non-pinned certificates)
- **Replay** old responses from a different session (TLS session binding prevents this)

The proxy **can**:
- **Block** traffic → denial of service (detectable, not integrity violation)
- **Delay** traffic → stale data (detectable via `sync_timestamp`)
- **Observe** traffic metadata (timing, packet sizes) → side channel, but
  not a data integrity issue

## Background: TEE

### Trusted Execution Environment

A TEE is a hardware-isolated execution environment that protects code and data
from the host operating system and the server operator. Relevant platforms:

| Platform | Vendor | Key Feature |
|---|---|---|
| Intel SGX | Intel | Per-process enclaves, small TCB |
| Intel TDX | Intel | Full VM isolation, larger workloads |
| AMD SEV-SNP | AMD | VM-level encryption + integrity |
| ARM CCA | ARM | Realm-based isolation |
| AWS Nitro Enclaves | AWS | VM-level, integrated with AWS KMS |

Each platform provides a **measurement** (hash of loaded code + configuration)
and a hardware-signed **attestation report** that a remote verifier can check.

### Remote Attestation

The enclave generates an attestation report containing:

- **Measurement** (MRENCLAVE/MRTD/...) — hash of the loaded binary
- **Report data** — enclave-chosen data bound into the report (we put the
  commitment root here)
- **Hardware signature** — signed by the CPU's attestation key, verifiable
  against the vendor's root certificate

A verifier checks:
1. Signature chains to the hardware vendor's CA
2. Measurement matches the expected binary hash (built reproducibly)
3. Report data matches the claimed commitment root

### Reproducible Builds

The measurement is the linchpin of trust. For a verifier to know what code
the measurement represents, the binary must be **reproducibly buildable**:

```mermaid
flowchart LR
    Source["Source code\n(public)"] -- "deterministic build" --> Binary
    Binary -- "TEE load" --> Measurement

    Source -- "verifier builds\nindependently" --> Expected["Expected\nmeasurement"]
    Expected -- "compare" --> Measurement
```

If the measurements match, the verifier knows the binary came from the
audited source code.

## Architecture

### Component Layout

Storage lives **outside** the enclave on the untrusted host. The enclave
encrypts (seals) all state before writing and decrypts (unseals) after
reading. The host-side storage sees only opaque ciphertext blobs — it
cannot read or tamper with the data without detection.

```mermaid
flowchart TB
    Internet["Bank API"] <--> NetworkProxy

    subgraph Host["Host Machine (untrusted)"]
        direction TB
        NetworkProxy["Network Proxy\n(TCP ↔ vsock/virtio)"]
        KVStore["KV Store\n(opaque encrypted blobs)"]

        subgraph Enclave["TEE Enclave"]
            direction TB
            subgraph Binary["bdp binary\n(measurement = hash of this binary)"]
                direction LR
                ProviderClient["Provider Client\n(TLS + cert pin)"]
                SyncSvc["SyncService\n(seal/unseal +\ncommitment +\nattestation)"]
                gRPCServer["gRPC\nServer"]
            end
        end

        NetworkProxy <-- "vsock / virtio\n(TLS ciphertext)" --> ProviderClient
        SyncSvc <-- "vsock / virtio\n(encrypted KV ops)" --> KVStore
    end

    Verifier["Verifier / Client"] <--> gRPCServer

    style NetworkProxy fill:#fee,stroke:#c00
    style KVStore fill:#fee,stroke:#c00
    style Enclave fill:#efe,stroke:#0a0
```

**Why storage is outside the TEE:**

- TEE enclaves have **limited memory** (typically 128 MB–4 GB EPC for SGX,
  or VM RAM for TDX/SEV-SNP). Keeping persistent state inside the enclave
  wastes protected memory.
- Enclaves are **ephemeral** — they can be destroyed and recreated. State
  must survive enclave restarts.
- The enclave's sealing key ensures **only the same binary** (same
  measurement) can decrypt the data. The host-side KV store is just an
  opaque blob bucket.

### Data Flow

```mermaid
sequenceDiagram
    participant Verifier as Verifier / Client
    participant Enclave as TEE Enclave
    participant KV as KV Store (untrusted host)
    participant Proxy as Network Proxy (untrusted)
    participant Bank as Bank API (provider)
    participant HW as TEE Hardware

    Note over Enclave: Binary measurement = M<br/>Binary contains provider cert pin

    Verifier->>Enclave: gRPC ListTransactions
    Note over Verifier: Verifier already knows M<br/>(built from audited source)

    Enclave->>KV: get(scope_key)
    KV-->>Enclave: encrypted blob (or empty)
    Enclave->>Enclave: Unseal → previous tree state

    loop For each provider page (N pages)
        Enclave->>Proxy: TLS ciphertext (via vsock/virtio)
        Proxy->>Bank: TCP forwarding
        Bank-->>Proxy: TCP response
        Proxy-->>Enclave: TLS ciphertext (via vsock/virtio)
        Note over Enclave: TLS termination + cert pinning<br/>inside enclave — proxy sees<br/>only encrypted bytes
        Enclave->>Enclave: Parse + insert into tree
    end

    Enclave->>Enclave: Compute delta + proofs (RFC-0002, RFC-0003)

    loop For each change
        Enclave-->>Verifier: TransactionChange + tree proofs
    end

    Enclave->>HW: Generate attestation (report_data = commitment_root)
    HW-->>Enclave: Hardware-signed attestation report

    Enclave-->>Verifier: SyncCommitment with attestation

    Enclave->>Enclave: Seal tree state → encrypted blob
    Enclave->>KV: put(scope_key, encrypted blob)

    Verifier->>Verifier: Verify attestation signature (HW vendor CA)
    Verifier->>Verifier: Verify measurement M matches expected
    Verifier->>Verifier: Verify report_data contains correct commitment_root
    Verifier->>Verifier: Verify tree proofs (RFC-0003)
```

### Certificate Pinning

The binary includes each provider's expected TLS CA certificate at build
time. This is part of the binary and therefore part of the measurement.
The `reqwest` client is configured with pinned certificates:

```rust
/// Configure the HTTP client with provider certificate pinning.
///
/// The pinned certificate is compiled into the binary, making it
/// part of the TEE measurement. A MITM attack would require a
/// valid provider certificate, which the operator cannot obtain.
fn build_pinned_client(config: &ProviderTlsConfig) -> reqwest::Client {
    let mut builder = reqwest::Client::builder()
        .tls_built_in_root_certs(false);  // Disable system CA store

    for cert_pem in config.ca_certs {
        let ca = reqwest::Certificate::from_pem(cert_pem).unwrap();
        builder = builder.add_root_certificate(ca);
    }

    builder.build().unwrap()
}

/// Provider CA certificate, embedded at compile time.
/// Part of the binary measurement — verifier can audit this.
const PROVIDER_CA_PEM: &[u8] = include_bytes!("../certs/provider-ca.pem");
```

**Why this is sufficient:**

The operator controls the network but cannot forge a valid TLS certificate
for the bank API without compromising its CA. The binary (proven by
measurement) only accepts connections verified against the pinned cert.
Therefore: attested binary + cert pinning = data provenance.

## Changes Required

### 1. Attestation Types (`crates/bdp-sync-prover/src/attestation.rs`)

> **Implemented.** The types below match the current source.

```rust
/// TEE platform that produced an attestation report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TeePlatform {
    AwsNitro = 1,
    IntelTdx = 2,
    IntelSgx = 3,
    AmdSevSnp = 4,
    /// Local/development mode — self-signed, no hardware root of trust.
    Local = 255,
}

/// Identifies the software implementation running inside a TEE.
///
/// While `TeePlatform` identifies the *hardware*, `EnclaveType`
/// identifies the *software* — which binary, at which version,
/// produced this attestation.  The `(platform, enclave_type)` pair
/// enables a verifier to dispatch to the correct verification logic.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EnclaveType {
    /// Crate name, e.g. `"bdp-sync-prover-local"`.
    pub id: String,
    /// Semantic version, e.g. `"0.1.0"`.
    pub version: String,
}

/// Attestation evidence produced by the TEE.
#[derive(Debug, Clone)]
pub struct AttestationReport {
    /// TEE platform (Nitro, TDX, SGX, SEV-SNP, Local).
    pub platform: TeePlatform,
    /// Software implementation that produced this report.
    pub enclave_type: EnclaveType,
    /// Raw attestation report (platform-specific binary format).
    pub report: Vec<u8>,
    /// Measurement of the running binary (SHA-256).
    pub measurement: [u8; 32],
    /// Enclave-chosen data bound into the report.
    /// Layout: [0..32) = SHA-256(commitment_root), [32..64) = Ed25519 public key
    pub report_data: [u8; 64],
}
```

No `TlsBinding` type — cert verification is handled by the attested code.

### 2. Proto Definitions

#### `attestation.proto`

> **Implemented.** The proto below matches the current source at
> `crates/bdp-grpc/proto/net/pso/sra/provider/attestation/v1/attestation.proto`.

```protobuf
syntax = "proto3";
package net.pso.sra.provider.attestation.v1;

enum TeePlatform {
  TEE_PLATFORM_UNSPECIFIED = 0;
  TEE_PLATFORM_AWS_NITRO = 1;
  TEE_PLATFORM_INTEL_TDX = 2;
  TEE_PLATFORM_INTEL_SGX = 3;
  TEE_PLATFORM_AMD_SEV_SNP = 4;
  TEE_PLATFORM_LOCAL = 255;
}

message AttestationReport {
  TeePlatform platform = 1;
  bytes report = 2;
  bytes measurement = 3;
  // [0..32) = SHA-256(commitment_root)
  // [32..64) = Ed25519 verifying key
  bytes report_data = 4;
  // Enclave software implementation identifier (e.g. "bdp-sync-prover-local").
  string enclave_type_id = 5;
  // Semantic version of the enclave implementation (e.g. "0.1.0").
  string enclave_type_version = 6;
}
```

#### `transaction_service.proto` — Extend `SyncCommitment`

```protobuf
import "net/pso/sra/provider/attestation/v1/attestation.proto";

message SyncCommitment {
  // Cursor for the next sync.
  string next_cursor = 1;

  // Commitment root after this sync.
  bytes commitment_root = 2;

  // Commitment root from the previous sync (empty for initial sync).
  bytes prev_commitment_root = 3;

  // Number of transactions committed in the current tree.
  uint64 transaction_count = 4;

  // TEE attestation proving code integrity.
  // report_data binds the commitment_root and enclave public key.
  // Data provenance is implicit: the attested code performs
  // certificate-pinned TLS to the bank API.
  net.pso.sra.provider.attestation.v1.AttestationReport attestation = 5;

  // Enclave's Ed25519 public key for per-change signature verification.
  // This key is derived deterministically from the enclave's sealing key
  // (same measurement → same key). It is also bound into the attestation
  // report_data, so a verifier can confirm the key belongs to the
  // attested enclave.
  //
  // The transaction processor uses this key to verify individual
  // SignedChange items without replaying the full sync.
  bytes enclave_public_key = 6;

  // Timestamp of this sync.
  google.protobuf.Timestamp sync_timestamp = 7;
}
```

### 3. Enclave Abstraction Trait

> **Implemented.** The trait below matches the current source at
> `crates/bdp-sync-prover/src/enclave.rs`. Key differences from the
> original RFC design: all methods are **synchronous** (no `async`),
> `seal`/`unseal` are deferred to a future iteration, and
> `enclave_type()` was added for multi-enclave verification support.

```rust
/// Abstraction over TEE operations.
///
/// Implementations exist per platform (Nitro, TDX, SGX, SEV-SNP).
/// A local implementation is used for development and testing.
pub trait EnclaveOperations: Send + Sync {
    /// Return the enclave type identifying this software implementation.
    ///
    /// The `(platform, enclave_type)` pair uniquely identifies the
    /// attestation source, enabling the verifier to dispatch to the
    /// correct verification logic and expected measurements.
    fn enclave_type(&self) -> EnclaveType;

    /// Generate an attestation report binding the given `report_data`
    /// to the enclave's measurement and platform identity.
    ///
    /// `report_data` layout (64 bytes):
    /// - `[0..32)`  SHA-256(commitment_root)
    /// - `[32..64)` Ed25519 verifying key
    fn generate_attestation(
        &self,
        report_data: &[u8; 64],
    ) -> Result<AttestationReport, EnclaveError>;

    /// Sign `message` with the enclave's Ed25519 signing key.
    /// Returns a 64-byte Ed25519 signature.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, EnclaveError>;

    /// Return the 32-byte Ed25519 verifying (public) key.
    fn public_key(&self) -> [u8; 32];
}
```

Note: no `get_tls_binding()` method — not needed. The `sign()` and
`public_key()` methods are the per-change origin proof mechanism.
The `seal`/`unseal` methods from the original design are deferred to
a future iteration when sealed KV storage is implemented.

### 4. Signing Key Derivation and Per-Change Signatures

The enclave derives a **deterministic Ed25519 signing key** from its
sealing key. This key is stable across enclave restarts (same
measurement → same sealing key → same signing key) and unique per binary
(different measurement → different key).

```rust
use ed25519_dalek::{SigningKey, VerifyingKey};
use hkdf::Hkdf;
use sha2::Sha256;

/// Derive an Ed25519 signing keypair from the enclave's sealing key.
///
/// The derivation is deterministic: same sealing key → same keypair.
/// This means the signing identity is stable across enclave restarts
/// as long as the binary measurement is unchanged.
fn derive_signing_key(sealing_key: &[u8; 32]) -> SigningKey {
    let hkdf = Hkdf::<Sha256>::new(None, sealing_key);
    let mut okm = [0u8; 32];
    hkdf.expand(b"sra-provider-signing-key-v1", &mut okm)
        .expect("32 bytes is valid for HKDF-SHA256");
    SigningKey::from_bytes(&okm)
}
```

**Why Ed25519:**

- 64-byte signatures, 32-byte public keys — compact enough for per-change
  signatures without significant bandwidth overhead
- Deterministic signing (no nonce management)
- Widely supported verification libraries across languages
- No trusted setup

**Public key binding in attestation:**

The enclave's public key is included in `report_data` alongside the commitment
root, binding the signing identity to the hardware attestation:

> **Implemented.** The implementation uses option B with SHA-256 hashing
> of the commitment root to normalize its size (the Verkle root is a
> 48-byte compressed BLS12-381 point, which doesn't fit in 32 bytes).
> The `sync_timestamp` is in the `SyncCommitment` message, not in
> `report_data`.

```
report_data layout (64 bytes):
  [0..32)   SHA-256(commitment_root)  — hash of the Verkle root
  [32..64)  public_key                — Ed25519 verifying key (32 bytes)
```

The verifier confirms the public key is hardware-bound: any signature
verifiable with this key was produced inside the attested enclave. The
commitment root is bound via its SHA-256 hash (the raw Verkle root is
a 48-byte G1 point, so hashing normalizes it to 32 bytes).

**Signing payload:**

> **Implemented.** The signing payload below matches the current source at
> `crates/bdp-sync-prover/src/signing.rs`. The payload uses `id_hash`
> and `content_hash` (pre-computed on the `Transaction`) rather than
> `commitment_root`/`prev_commitment_root`, and length-prefixes proof
> bytes to prevent ambiguity.

Each `CommitmentChange<TransactionChange>` is signed over a canonical
payload:

```text
[change_type: 1 byte]          // 1=ADDED, 2=MODIFIED, 3=REMOVED
[id_hash: 32 bytes]            // SHA-256(transaction_id)
[content_hash: 32 bytes]       // SHA-256 of transaction fields (0 for REMOVED)
[prev_proof_len: 4 bytes LE]   // 0 when prev_proof is absent
[prev_proof: variable]         // empty when prev_proof is absent
[curr_proof_len: 4 bytes LE]
[curr_proof: variable]
```

Length-prefixing the proofs prevents ambiguity when proof sizes vary.
When `prev_proof` is absent (e.g. `ADDED` changes during initial sync
where the key path does not yet exist in the tree), `prev_proof_len` is
zero and no proof bytes follow.

**What the payload does not cover yet.** `TransactionChange.fingerprint`
— the cross-provider deduplication fingerprint — is *not* covered by this
signature, even though the stage that produces it runs before the prover.
Binding it belongs to the wider attestation and identity work, not here:
it changes these bytes for every change on the wire, so every verifier
has to move in the same release, and that coordination is that feature's
to carry. Until it lands, a consumer that needs a fingerprint bound to
the enclave identity cannot rely on this field.

The pipeline stage that adds it therefore signs *through* the prover
rather than around it: it implements `ProvedChange`, which yields the
`CommitmentChange` the payload is built from, so inserting it leaves
these bytes untouched. `crates/bdp-sync-prover/src/signing.rs` pins the
layout in a test for exactly that reason — any stage added between the
commitment stage and the prover must not be able to move a signature.

**3rd-party verification of a single change:**

A transaction processor receives a `SignedChange` and verifies it
without needing the full tree or replaying the sync:

```rust
/// Verify a single signed change independently.
///
/// The verifier needs:
/// 1. The signed change (proved change + signature)
/// 2. The enclave's public key (from the SyncCommitment's attestation)
/// 3. The commitment roots (from the SyncCommitment)
///
/// This is the primary verification path for the transaction processor
/// when processing individual transactions for spending unit accumulation.
/// For amendment handling, the transaction processor compares the current
/// MODIFIED transaction against its own previously accumulated state.
pub fn verify_signed_change(
    signed: &SignedChange,
    enclave_pubkey: &VerifyingKey,
    commitment_root: &[u8; 32],
    prev_commitment_root: &[u8; 32],
) -> Result<(), VerificationError> {
    // 1. Reconstruct the signing payload
    let payload = signing_payload(
        signed.proved.change_type(),
        signed.proved.transaction(),
        &signed.proved.prev_proof_bytes(),
        &signed.proved.curr_proof_bytes(),
        commitment_root,
        prev_commitment_root,
    );

    // 2. Verify Ed25519 signature
    enclave_pubkey
        .verify_strict(&payload, &signed.signature)
        .map_err(|_| VerificationError::InvalidSignature)?;

    // 3. Verify tree proofs (RFC-0003)
    verify_proofs(
        &signed.proved,
        prev_commitment_root,
        commitment_root,
    )?;

    Ok(())
}
```

**Amendment flow with proof-carrying evidence:**

When the transaction processor detects a `MODIFIED` change, it computes
the amendment delta by comparing the current transaction against the
previous state it already accumulated. The transaction processor — not
the bank data provider — computes the fingerprint and stores only
`(id, fingerprint, amount)`:

```
Transaction Processor receives SignedChange::Modified { transaction, ... }

1. Verify signature → confirms origin from attested enclave
2. Verify prev_proof → confirms a leaf existed at prev_root (old content hash)
3. Verify curr_proof → confirms `transaction` is in tree at curr_root
4. Look up previously accumulated state for this transaction ID
     previous_amount = accumulated_state[transaction.id].amount
5. Compute fingerprint from signed data:
     fingerprint = SHA-256(bic || amount.currency || amount.units
                           || amount.atto || datetime)
     (fingerprint inputs are covered by the enclave signature)
6. Store (id, fingerprint, amount) — no other details persisted
7. Compute amendment delta:
     amendment_amount = transaction.amount - previous_amount
     if amendment_amount < 0 → refund amendment
     if amendment_amount > 0 → additional consumption amendment
8. Emit amendment record carrying:
     - current SignedChange (transaction + proof + signature)
     - previous SignedChange from accumulated history (if retained)
     - enclave public key + attestation (from SyncCommitment)
   Any downstream verifier can independently re-verify the chain:
   signature → enclave public key → attestation → measurement → code
```

### 5. External Sealed KV Storage

All persistent state (tree state from RFC-0003, snapshots from RFC-0002)
is stored **outside** the TEE on the untrusted host. The enclave
encrypts before writing and decrypts after reading. The host-side
storage is a simple key-value store that holds opaque byte blobs.

#### KV Store Trait

The storage interface is a minimal key-value API. Both `CommitmentStateStore`
(RFC-0003) and `SnapshotStore` (RFC-0002) are implemented on top of this
single trait:

```rust
/// Minimal key-value store for opaque byte blobs.
///
/// Runs on the untrusted host. The enclave seals (encrypts) data
/// before calling `put` and unseals (decrypts) after `get`.
/// The store never sees plaintext.
pub trait KvStore: Send + Sync {
    /// Get a value by key. Returns `None` if the key does not exist.
    fn get(
        &self,
        key: &str,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, KvError>> + Send;

    /// Put a value by key, replacing any previous value.
    fn put(
        &self,
        key: &str,
        value: &[u8],
    ) -> impl Future<Output = Result<(), KvError>> + Send;

    /// Delete a key. No-op if the key does not exist.
    fn delete(
        &self,
        key: &str,
    ) -> impl Future<Output = Result<(), KvError>> + Send;
}
```

Keys are composite strings scoped by purpose:

| Purpose | Key format | Value |
|---|---|---|
| Tree state (RFC-0003) | `tree:{consent_id}:{account_id}` | Sealed `SyncState` blob |
| Mutable snapshot (RFC-0002) | `snap:{consent_id}:{account_id}` | Sealed `Snapshot` blob |

#### Sealed Store Wrapper

The `SealedKvStore` wraps a `KvStore` with enclave seal/unseal. All
higher-level stores (`CommitmentStateStore`, `SnapshotStore`) use this as
their backend:

```rust
/// Wraps a KvStore with enclave-side encryption.
///
/// - `put`: serialize → seal (encrypt inside enclave) → store ciphertext
/// - `get`: load ciphertext → unseal (decrypt inside enclave) → deserialize
///
/// The host-side KvStore never sees plaintext. If the operator tampers
/// with the stored blob, unseal fails (AEAD authentication check).
pub struct SealedKvStore<E, K> {
    enclave: Arc<E>,
    inner: Arc<K>,
}

impl<E: EnclaveOperations, K: KvStore> SealedKvStore<E, K> {
    pub async fn load<T: Deserialize>(&self, key: &str) -> Result<Option<T>, DomainError> {
        let sealed = self.inner.get(key).await?;
        match sealed {
            None => Ok(None),
            Some(ciphertext) => {
                let plaintext = self.enclave.unseal(&ciphertext)?;
                Ok(Some(T::deserialize(&plaintext)?))
            }
        }
    }

    pub async fn store<T: Serialize>(&self, key: &str, value: &T) -> Result<(), DomainError> {
        let plaintext = value.serialize()?;
        let ciphertext = self.enclave.seal(&plaintext)?;
        self.inner.put(key, &ciphertext).await?;
        Ok(())
    }

    pub async fn remove(&self, key: &str) -> Result<(), DomainError> {
        self.inner.delete(key).await?;
        Ok(())
    }
}
```

**Tamper detection**: The enclave uses authenticated encryption (AES-GCM
or similar AEAD). If the operator modifies even a single byte of the
stored ciphertext, `unseal` fails with an authentication error. The
enclave detects this and rejects the corrupted state.

#### KV Backend Selection

The `KvStore` trait can be backed by any key-value storage. The storage
runs on the untrusted host — it only handles opaque encrypted blobs.

| Backend | Type | Rust crate | Value limit | Best for |
|---|---|---|---|---|
| [redb](https://github.com/cberner/redb) | Embedded, pure Rust | `redb` | Unlimited | Development, single-host production |
| [RocksDB](https://rocksdb.org/) | Embedded, C++ FFI | `rocksdb` | Unlimited | Production, high write throughput |
| [SQLite](https://sqlite.org/) | Embedded, C FFI | `rusqlite` | ~1 GB | Production, single-host, proven reliability |
| [LMDB](https://www.symas.com/lmdb) | Embedded, C FFI | `heed` | map_size | Production, fast reads |
| [Redis](https://redis.io/) | External service | `redis` | 512 MB | Production, stateless host (enclave can migrate) |
| [S3](https://aws.amazon.com/s3/) / [MinIO](https://min.io/) | External service | `aws-sdk-s3` | 5 TB | Cold storage, archival, multi-region |

**Not recommended for hot-path sealed storage:**

| Backend | Why not |
|---|---|
| [FoundationDB](https://www.foundationdb.org/) | 100 KB hard value limit — tree state blobs (320 KB–1 MB) don't fit without chunking. ACID transactions and distributed consensus are unnecessary for single-writer sealed blob storage. |
| etcd | 1.5 MB soft value limit, 2 GB total storage cap. Designed for config/coordination, not blob storage. |
| TiKV | Operational complexity (requires PD cluster). Designed for distributed workloads far beyond single-enclave needs. |

**Recommended approach:**

- **Development / PoC**: `redb` — pure Rust, zero dependencies, single
  file, ACID. Simplest path to a working system.
- **Single-host production**: `RocksDB` or `SQLite` — battle-tested,
  handles the value sizes (tree state ≈ 320 KB–1 MB) well.
- **Stateless host production**: `Redis` — decouples state from the host
  machine. The enclave can be destroyed and recreated on a different host,
  reconnecting to the same Redis instance. Use AOF persistence.

The `KvStore` trait makes the backend swappable without changing any
enclave code. The enclave communicates with the host-side store via
vsock / virtio (same channel as the network proxy).

#### Future: Audit / Investigation Storage

The hot-path `KvStore` holds only the **current** sealed state (tree +
snapshot). It overwrites on each sync — no history is retained. For
future investigation and audit purposes, a separate append-only store
could record:

- Each `SyncCommitment` (commitment root, prev root, attestation, timestamp)
- Individual `TransactionChange` records with proofs
- Consent lifecycle events (created, revoked, expired)

This audit layer has different requirements than the hot-path storage:
small records (~100 B–10 KB each), append-only, high durability,
range queries by time and consent. Candidates like
[FoundationDB](https://www.foundationdb.org/) (ACID transactions,
distributed, simulation-tested correctness) or a time-series database
would fit well here — the 100 KB value limit is not a concern for
individual audit records. This is out of scope for this RFC but noted
as a natural extension.

### 5. Attestation in Sync Pipeline

> **Implemented.** See `crates/bdp-sync-prover/src/prover.rs`.
> The `TransactionSyncProver` pipeline stage performs this
> automatically on the final batch.

At the end of the sync, bind the commitment root hash and public key
into an attestation report:

```rust
// After tree is finalized and all changes + proofs signed:
let sync_timestamp = Utc::now();
let enclave_pubkey = enclave.public_key();

let mut report_data = [0u8; 64];
let root_hash: [u8; 32] = Sha256::digest(commitment_root.as_ref()).into();
report_data[0..32].copy_from_slice(&root_hash);
report_data[32..64].copy_from_slice(&enclave_pubkey);

let attestation = enclave.generate_attestation(&report_data)?;

yield SyncCommitment {
    next_cursor,
    commitment_root,
    prev_commitment_root,
    transaction_count,
    attestation,
    enclave_public_key: enclave_pubkey.to_vec(),
    sync_timestamp,
};
```

### 6. Certificate Pinning Configuration

Cert pinning config is part of the binary (and therefore part of the measurement).
Support multiple providers by embedding their CA certs:

```rust
/// Provider TLS configuration — compiled into the binary.
pub struct ProviderTlsConfig {
    /// Allowed hostnames for this provider.
    pub hostnames: &'static [&'static str],
    /// CA certificate(s) to trust for this provider.
    pub ca_certs: &'static [&'static [u8]],
}
```

Each provider implementation defines its own `ProviderTlsConfig` with
the appropriate hostnames and CA certificates. These are compiled into
the binary and become part of the TEE measurement.

### 7. Pipeline Integration

> **Implemented.** Attestation is a separate composable pipeline stage
> (`TransactionSyncProver`) rather than being wired into a monolithic
> `SyncService`. See `crates/bdp-sync-prover/src/prover.rs`.

The `TransactionSyncProver` wraps the commitment layer
(`TransactionSyncCommitment`) and enriches the pipeline:

```text
TransactionSyncAdapter       (raw changes — RFC-0002)
  → TransactionSyncCommitment  (commitment proofs — RFC-0003)
    → TransactionSyncProver    (enclave signatures + attestation — RFC-0004)
      → TransactionSyncOrchestrator  (pagination, streaming)
```

```rust
pub struct TransactionSyncProver<B, E> {
    inner: Arc<B>,      // commitment layer
    enclave: Arc<E>,    // EnclaveOperations
}
```

For each batch:
1. Delegate to inner pipeline for commitment-proved changes
2. Sign each `CommitmentChange<TransactionChange>` with the enclave's Ed25519 key
3. On the final batch: generate attestation binding SHA-256(commitment_root) + public key in report_data
4. Emit `AttestedBatchCommitment` containing the attestation, enclave public key, and sync timestamp

## Verification (Client / Verifier Side)

```rust
pub fn verify_attested_sync(
    commitment: &SyncCommitment,
    expected_measurement: &[u8; 32],
    prev_root: &[u8; 32],
    changes: &[SignedChange],
) -> Result<(), VerificationError> {
    // 1. Verify TEE attestation report signature
    //    (chains to hardware vendor CA — Intel, AMD, AWS, etc.)
    verify_attestation_signature(&commitment.attestation)?;

    // 2. Verify binary measurement matches expected
    //    (verifier computed this by building the same source)
    if commitment.attestation.measurement != *expected_measurement {
        return Err(VerificationError::UnexpectedMeasurement);
    }

    // 3. Verify report_data encodes SHA-256(commitment_root) + public key
    let mut expected_report_data = [0u8; 64];
    let root_hash: [u8; 32] = Sha256::digest(&commitment.commitment_root).into();
    expected_report_data[0..32].copy_from_slice(&root_hash);
    expected_report_data[32..64].copy_from_slice(&commitment.enclave_public_key);

    if commitment.attestation.report_data != expected_report_data {
        return Err(VerificationError::ReportDataMismatch);
    }

    // 4. Verify prev_root matches our stored root from last sync
    if commitment.prev_commitment_root != *prev_root {
        return Err(VerificationError::PrevRootMismatch);
    }

    // 5. Verify per-change signatures and tree proofs (RFC-0003)
    let enclave_pubkey = VerifyingKey::from_bytes(&commitment.enclave_public_key)?;
    for signed in changes {
        verify_signed_change(
            signed,
            &enclave_pubkey,
            &commitment.commitment_root,
            &commitment.prev_commitment_root,
        )?;
    }

    // 6. Verify completeness — replaying changes yields curr_root
    verify_tree_proofs(prev_root, &commitment.commitment_root, changes)?;

    // Trust chain complete:
    //   Measurement ✓ → code is genuine
    //   Code has cert pinning → data came from bank API
    //   Public key in report_data ✓ → signing key belongs to enclave
    //   Per-change signatures ✓ → each change was produced by this enclave
    //   Commitment root in report_data ✓ → root is bound to this execution
    //   Tree proofs ✓ → changes are correct and complete
    Ok(())
}
```

## Client Verification Requirements

The combined design of RFC-0002 (delta sync), RFC-0003 (tree commitment),
and RFC-0004 (TEE attestation + per-change signatures) enables a client to
prove that it correctly processes all transactions received from a specific
bank data provider within specific boundaries — without hiding or adding
anything. The following requirements must be satisfied for these guarantees
to hold.

### R1. Completeness — The client processed every transaction change

The client must verify that applying all received `SignedChange` items to
`prev_commitment_root` reproduces the `commitment_root` in the `SyncCommitment`. This
is the **tree replay check** (RFC-0003). If the bank data provider omitted
a change, or the client discarded a change, the replayed root will not
match.

**Mechanism**: The Verkle tree is a deterministic authenticated data
structure. Any insertion, modification, or removal changes the root. The
only way to arrive at `commitment_root` from `prev_commitment_root` is to apply
*exactly* the changes that the bank data provider applied inside the
enclave. Omitting even one change produces a different root.

### R2. No fabrication — Every change originated from the attested enclave

The client must verify the Ed25519 signature on each `SignedChange` against
the `enclave_public_key` from the `SyncCommitment`. The client must also
verify that the public key is bound into the attestation `report_data[32..64)`.

**Mechanism**: The signing key exists only inside enclave memory (derived
from the sealing key via HKDF). Neither the client nor the server
operator can forge a valid signature. A fabricated change would fail
signature verification. The trust chain is:

```
signature → enclave_public_key → report_data → attestation → hardware CA
```

### R3. Data provenance — Transaction data came from the bank API

The client must verify the TEE attestation report: the hardware signature
chains to the vendor's CA, and the `measurement` matches the expected hash
from a reproducible build of the audited source code.

**Mechanism**: The attested binary includes certificate-pinned TLS to the
bank API. The binary terminates TLS inside the enclave, verifies the bank's
certificate against the pinned CA, and only then processes the response.
The operator cannot intercept, forge, or substitute bank API responses.
Since the measurement proves *which code* ran, and the code does cert-pinned
TLS, the verifier knows transitively that the data came from the bank.

### R4. Non-modification — Transaction data was not altered after receipt

The client must verify the tree proofs on each `SignedChange`:

- For `ADDED`: `prev_proof` (when present) proves the transaction was
  absent from the previous tree; it is `None` on initial sync when the
  key path does not yet exist. `curr_proof` proves it is present with
  the correct `content_hash` in the current tree.
- For `MODIFIED`: `prev_proof` proves the old content hash was in the tree;
  `curr_proof` proves the new `content_hash(transaction)` is in the current
  tree. The old leaf value is encoded in the proof itself.
- For `REMOVED`: `prev_proof` proves the transaction existed; `curr_proof`
  proves it is now absent.

**Mechanism**: The `content_hash` covers all transaction fields (id, BIC,
name, status, amount, timestamps, is_consumption). The enclave signature
covers the content hash. If any field were altered after signing, the
content hash would change and the signature would fail.

### R5. Boundary scoping — Changes are tied to specific sync boundaries

The client must verify that `prev_commitment_root` in the `SyncCommitment`
matches the `commitment_root` from the previous sync. This forms a chain:

```
sync₁.commitment_root = sync₂.prev_commitment_root
sync₂.commitment_root = sync₃.prev_commitment_root
...
```

**Mechanism**: Each `SyncCommitment` links to the previous one via
`prev_commitment_root`. The client can prove: "between sync N and sync N+1,
exactly these changes occurred." A break in the chain (mismatched roots)
indicates that the bank data provider's state was tampered with or reset.

### R6. Self-contained evidence — Each change is independently verifiable

Each `SignedChange` must be verifiable without replaying the full sync.
A 3rd party receiving a single `SignedChange` + the `SyncCommitment` can
independently verify origin, integrity, and tree membership.

**Mechanism**: The `verify_signed_change()` function (section 4) performs
all checks on a single change: signature verification, tree proof
verification, and content hash consistency. The client can forward
individual `SignedChange` items as proof-carrying evidence to downstream
systems.

## Achieved Guarantees

When all requirements (R1–R6) are satisfied, the client achieves the
following guarantees. These hold even if the client itself is untrusted
— any 3rd party can independently re-verify the evidence.

### G1. Provable correct aggregation

The client can prove to any 3rd party that it processed **all and only**
the transactions from a specific bank data provider. The proof consists of:

1. The ordered set of `SignedChange` items (each carrying enclave
   signature + tree proofs)
2. The `SyncCommitment` (commitment roots + attestation + enclave public key)

A verifier replays the changes against `prev_commitment_root`, confirms the
result matches `commitment_root`, verifies all signatures, and verifies the
attestation. If all checks pass, the client's claimed aggregation is
correct — no transaction was hidden, no transaction was fabricated.

### G2. Provable data origin

The client can prove that every transaction it processed originated from
the bank API — not from the server operator, not from the client itself.
The proof chain is:

```
Per-change Ed25519 signature
  → enclave public key (bound in attestation report_data)
    → TEE attestation (hardware-signed, measurement verified)
      → reproducible build (measurement = hash of audited source)
        → source code includes cert-pinned TLS to bank API
          → data came from the bank
```

This chain is end-to-end verifiable by any party that has:
- The hardware vendor's CA certificate (public)
- The expected measurement hash (computed from public source code)

### G3. Provable non-modification

The client can prove that the transaction data it holds has not been
altered since the bank data provider received it from the bank API.
Each transaction's `content_hash` is a leaf in the Verkle tree. The commitment
root is bound into the attestation `report_data`. The enclave signature
covers the content hash. Altering any field invalidates the hash, which
invalidates the tree proof, which invalidates the signature.

The client stores only `(id, fingerprint, amount)` for compliance, but
retains the `SignedChange` items as evidence. The fingerprint is computed
from signed data (BIC, amount, currency, datetime) — all of which are
covered by the enclave signature via the content hash. A 3rd party can
verify the fingerprint inputs are authentic without seeing the raw
transaction details.

### G4. Provable amendment tracking

When a transaction is modified by the bank, the `MODIFIED` change carries
the current transaction state with tree proofs under an enclave signature.
The `prev_proof` encodes the old leaf value (content hash of the previous
state), and the `curr_proof` proves the new state. The client can prove:

- That the tree leaf value changed (old content hash in `prev_proof`
  differs from new content hash in `curr_proof`)
- What the transaction looks like after the change (current state,
  verified against `commitment_root`)
- That the change was attested by the enclave
- The exact amendment delta, by comparing the current transaction against
  the previously accumulated state for that transaction ID

The transaction processor tracks transaction states across syncs, so it
can compute `current.amount - previous_amount` from its own history. The
client forwards the current `SignedChange` plus its accumulated previous
state as evidence when raising refund or additional consumption amendments.
Any downstream system can verify the current change independently via the
enclave signature; the previous state is verifiable via the `SignedChange`
from the earlier sync (which the transaction processor retains).

### G5. Verifiable cross-SRA deduplication

When multiple SRAs (bank data provider instances) report the same
underlying bank transaction, the client can prove deduplication is
justified. Each SRA produces independently signed changes. The client
computes the fingerprint (`SHA-256(bic || currency || amount || datetime)`)
from each signed transaction. Matching fingerprints from different SRAs,
each with valid enclave signatures, prove the same underlying transaction
— the client can deduplicate without hiding legitimate distinct
transactions.

### Guarantee summary

| Guarantee | What the client proves | Evidence |
|---|---|---|
| **G1 — Correct aggregation** | Processed all and only the received changes | `SignedChange` set + `SyncCommitment` replay |
| **G2 — Data origin** | Every transaction came from the bank API | Signature → attestation → measurement → cert-pinned TLS |
| **G3 — Non-modification** | Transaction data was not altered | Content hash → tree proof → enclave signature |
| **G4 — Amendment tracking** | Exact change between two transaction states | `MODIFIED` SignedChange + accumulated previous state from earlier sync |
| **G5 — Cross-SRA dedup** | Same bank transaction from multiple sources | Matching fingerprints with independent enclave signatures |

## TEE Platform Support

### Phase 1: Intel TDX (recommended starting point)

- Full VM isolation (no code splitting needed — the whole binary runs as-is)
- Attestation via Intel DCAP (Data Center Attestation Primitives)
- Network via virtio-net (hypervisor-managed virtual NIC)
- No separate proxy binary needed — the hypervisor routes packets
- Available on Azure (DCsv3/DCdsv3), GCP (C3 Confidential)

### Phase 2: AWS Nitro Enclaves

- Natural fit for AWS deployments
- `nsm_lib` for attestation
- KMS integration for sealed storage (key policies bound to PCR measurements)
- Network via vsock (AF_VSOCK) — requires a host-side proxy to bridge
  vsock ↔ TCP (e.g. `vsock-proxy` or a custom forwarder)
- The enclave has **no** network interface; all I/O goes through vsock

### Phase 3: AMD SEV-SNP

- Alternative to TDX for AMD-based cloud instances
- Similar VM-level isolation model
- Network via virtio-net (same as TDX)
- Attestation via AMD SEV-SNP report

### Development: Local Enclave

> **Implemented.** The `LocalEnclave` lives in the separate
> `bdp-sync-prover-local` crate (keeps heavy crypto deps out of
> `bdp-sync-prover`). It uses `TeePlatform::Local` instead of a
> `Mock` variant.

For local development and CI, the `LocalEnclave` provides a software-only
`EnclaveOperations` implementation:

- **Keys**: HKDF-SHA256 derives Ed25519 (signing) and P-384 (attestation
  signing) keypairs from a 32-byte sealing key.
- **Attestation**: Produces a CBOR-encoded COSE_Sign1 document
  (same structure as AWS Nitro) signed with the P-384 key.
  `TeePlatform::Local` signals to verifiers that there is no
  hardware root of trust.
- **Enclave type**: Returns `EnclaveType { id: "bdp-sync-prover-local",
  version: env!("CARGO_PKG_VERSION") }`.

```rust
pub struct LocalEnclave {
    measurement: [u8; 32],
    signing_key: SigningKey,          // Ed25519
    attestation_key: p384::SecretKey, // P-384 (COSE_Sign1)
}

impl LocalEnclave {
    pub fn new(sealing_key: [u8; 32]) -> Self { ... }
}

impl EnclaveOperations for LocalEnclave {
    fn enclave_type(&self) -> EnclaveType {
        EnclaveType {
            id: "bdp-sync-prover-local".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }

    fn generate_attestation(&self, report_data: &[u8; 64])
        -> Result<AttestationReport, EnclaveError>
    {
        // COSE_Sign1-encoded attestation document (CBOR tag 18).
        // Platform: TeePlatform::Local (no hardware root of trust).
        ...
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, EnclaveError> {
        use ed25519_dalek::Signer;
        Ok(self.signing_key.sign(message).to_bytes().to_vec())
    }

    fn public_key(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }
}
```

## Certificate Rotation

Bank API providers may rotate their TLS certificates. Since the CA cert
is compiled into the binary (part of the measurement), rotation requires:

1. Update the embedded CA cert in source
2. Rebuild the binary → new measurement
3. Deploy the new binary to the TEE
4. Publish the new expected measurement to verifiers

This is acceptable because:
- CA root certs rotate rarely (years)
- Intermediate cert rotation is handled by standard TLS (the root is what's pinned)
- The build/deploy cycle is the same as any code change

For more flexibility, pin the **CA root** rather than the leaf certificate.
Provider CA roots (e.g., DigiCert, Let's Encrypt) rotate on a multi-year
cadence.

## Implementation Order

1. ~~**`KvStore` trait**~~ — ✅ Already existed (pre-RFC-0004).
2. ~~**Attestation types**~~ — ✅ `TeePlatform`, `EnclaveType`, `AttestationReport` in `bdp-sync-prover`.
3. ~~**Proto definitions**~~ — ✅ `attestation.proto` with `enclave_type_id`/`enclave_type_version`, `SyncCommitment` extended.
4. ~~**`EnclaveOperations` trait**~~ — ✅ Synchronous trait with `enclave_type()`, attestation, signing, public key.
5. ~~**Signing key derivation**~~ — ✅ `derive_signing_key()` via HKDF-SHA256 in `bdp-sync-prover-local`.
6. ~~**`LocalEnclave`**~~ — ✅ Development implementation with Ed25519 signing, P-384 COSE_Sign1 attestation, HKDF key derivation.
7. ~~**Per-change signing**~~ — ✅ `SignedChange`, `signing_payload()` in `bdp-sync-prover`.
8. ~~**`TransactionSyncProver` pipeline stage**~~ — ✅ Signs changes + generates attestation at sync completion.
9. ~~**`EnclaveVerifierRegistry`**~~ — ✅ Multi-enclave verification dispatch keyed by `(TeePlatform, enclave_type_id)`.
10. ~~**gRPC mapping**~~ — ✅ `TransactionChange` includes `signature`; `SyncCommitment` includes attestation, `enclave_public_key`, `sync_timestamp`.
11. **`SealedKvStore`** — enclave-side seal/unseal wrapper over `KvStore`.
12. ~~**Certificate pinning**~~ — ✅ RFC-0016: `upstream_ca_file` per provider, `reqwest` trusts only that bundle, digests disclosed in the runtime manifest.
13. **Verification library** — client-side attestation + per-change signature
    verification. Include `verify_signed_change()` for independent single-change
    verification by the transaction processor.
14. **Reproducible build** — Dockerfile/Nix config for deterministic binary.
15. **TDX integration** — real `EnclaveOperations` for Intel TDX.
16. **Nitro integration** — real `EnclaveOperations` for AWS Nitro Enclaves.

## Testing Strategy

### Unit Tests

- **Report data encoding**: Verify `report_data` layout matches spec
  (commitment_root at [0..32), public_key at [32..64)).
- **Signing key derivation**: Same sealing key → same keypair.
  Different sealing key → different keypair. Derivation is deterministic.
- **Per-change signature**: Sign a `ProvedChange` → verify with public
  key → passes. Tamper with payload → verification fails.
- **Signing payload determinism**: Same proved change → same signing
  payload. Different change types produce different payloads.
- **Sealed storage round-trip**: Seal → unseal → data matches.
  Different sealing key → unseal fails.
- **Mock attestation**: Generate and verify mock attestation reports.
  Verify public key in report_data matches `enclave.public_key()`.
- **Cert pinning**: Verify client rejects non-pinned certificates.
- **KV store implementations**: Each `KvStore` backend passes the same
  test suite — `put`/`get`/`delete`, overwrite, missing key, binary
  values.
- **Tampered ciphertext**: Flip a byte in stored ciphertext → `unseal`
  fails with authentication error.

### Integration Tests (Mock Enclave)

- **Full attested sync**: Run complete sync with `MockEnclave` → verify
  attestation `report_data` contains correct commitment root.
- **Tampered attestation rejection**: Modify `report_data` → verification
  fails.
- **Measurement mismatch**: Change expected measurement → verification
  rejects.
- **Sealed state tampering**: Modify sealed bytes in KV store → unseal
  fails.
- **External KV round-trip**: Store tree state via `SealedKvStore` →
  reload in a new `SyncService` instance → commitment root matches. Verify
  the raw bytes in the KV store are encrypted (not plaintext).
- **Per-change signature verification**: Full sync with `MockEnclave` →
  verify each `SignedChange` independently using
  `verify_signed_change()`. Tamper with one change → signature fails.
- **Public key binding**: Verify `SyncCommitment.enclave_public_key`
  matches the public key in `attestation.report_data[32..64)`.
- **Signing key stability**: Restart `MockEnclave` with same sealing
  key → produces same public key. Different sealing key → different
  public key.
- **Amendment verification**: Emit a `MODIFIED` change → verify the
  current transaction is covered by the signature and tree proofs.
  Verify the `prev_proof` encodes the old leaf value. Transaction
  processor computes the amendment delta from accumulated history.

### TEE Platform Tests (CI/CD with real hardware)

- **TDX attestation**: Generate real attestation on TDX VM → verify with
  Intel DCAP.
- **Sealed storage persistence**: Seal state to external KV, restart
  enclave (same measurement) → unseal succeeds. Different measurement →
  unseal fails.
- **Signing key persistence**: Restart enclave (same measurement) →
  signing key is stable → signatures from previous session verify with
  current public key.
- **End-to-end**: Verifier receives stream → checks attestation signature
  against Intel CA → checks measurement → checks public key binding →
  checks per-change signatures → checks tree proofs → all pass.

## Security Considerations

- **Side-channel attacks**: TEEs are subject to side-channel attacks
  (cache timing, speculative execution). The bank data provider processes
  financial data but not long-lived cryptographic secrets beyond the sealing
  key, limiting the impact. Production deployments should follow platform
  hardening guides.

- **Reproducible builds**: The binary must be built reproducibly so
  verifiers can independently compute the expected measurement. Use
  deterministic Rust builds with pinned toolchain (`rust-toolchain.toml`),
  locked dependencies (`Cargo.lock`), and a reproducible build environment
  (Nix or Docker with fixed base image).

- **Clock trust**: The `sync_timestamp` is set by the enclave. On TDX/SEV-SNP
  the guest controls its clock, so a malicious operator could set a wrong
  timestamp. Mitigate by having the verifier check the timestamp is within
  a reasonable window of its own clock.

- **Network proxy attacks**: The untrusted network proxy mediates all
  enclave traffic and could:
  - **Block** traffic → denial of service (detectable, not data forgery)
  - **Delay** traffic → stale data (detectable via `sync_timestamp`)
  - **MITM** traffic → rejected by cert pinning inside the enclave
    (proxy cannot forge the provider's CA-signed certificate)
  - **Replay** old TLS records → rejected by TLS 1.3 anti-replay
    (sequence numbers, session binding)
  - **Observe** traffic metadata (timing, sizes) → side channel for
    inferring transaction volume, but not data content
  - **Redirect** to a different host → rejected by cert pinning
    (only the pinned CA is trusted; hostname verification inside enclave)

- **External storage attacks**: The KV store runs on the untrusted host.
  The operator can:
  - **Read** stored blobs → sees only ciphertext (AEAD-encrypted)
  - **Delete** blobs → denial of service; enclave detects missing state
    and falls back to initial sync
  - **Tamper** with blobs → `unseal` fails (AEAD authentication tag check)
  - **Replay** old blobs → enclave loads stale tree state; the next sync
    produces a valid but outdated `prev_root`. The verifier can detect
    this if it remembers the most recent `commitment_root` from previous syncs.
    Mitigation: include a monotonic counter in sealed state and reject
    stale versions.
  - **Observe** blob sizes and access patterns → side channel for
    inferring transaction volume, but not data content

- **Enclave migration**: If the enclave is destroyed and recreated (same
  measurement), sealed state can be recovered from the external KV store.
  If the measurement changes (code update), a migration path is needed —
  the old enclave exports state sealed to the new measurement, or state
  is re-bootstrapped from scratch.

- **CA compromise**: If a provider's pinned CA is compromised, an attacker
  could MITM the connection. This is the same risk as any TLS-dependent
  system. Mitigation: pin at the narrowest practical level (CA root, not
  system trust store) and monitor for CA incidents.

- **Signing key security**: The Ed25519 signing key is derived from the
  sealing key via HKDF. It exists only in enclave memory — never sealed
  to external storage. The sealing key is hardware-protected (only
  accessible by the same measurement). Key compromise requires either
  TEE side-channel extraction or a flaw in the HKDF derivation. The
  signing key is **not** a long-lived secret on disk — it is re-derived
  on each enclave startup from the hardware sealing key.

- **Per-change signature overhead**: Each `SignedChange` adds 64 bytes
  (Ed25519 signature). For a sync with 1,000 changes, this is ~64 KB
  total — negligible compared to the transaction data and tree proofs.
  Signing is fast (~50 μs per signature on modern hardware), so the
  computational overhead is also minimal.

- **Signature replay**: A signed change is bound to specific commitment roots
  (`commitment_root` and `prev_commitment_root` are part of the signing payload).
  Replaying a signature in a different tree context fails verification.
  A 3rd party receiving a `SignedChange` out of context can still verify
  it — but the commitment roots in the payload tell the verifier exactly which
  sync produced this change.

## Alternatives Considered

### 1. RA-TLS with Per-Session Binding

Capture TLS transcript hashes for each HTTP request to the bank API and include
them in the attestation. Rejected because:
- Multiple TLS sessions per sync (pagination) → multiple bindings to manage
- The attested code already guarantees correct TLS handling via cert pinning
- Adds complexity without additional security benefit when code is attested
- TLS transcript capture requires hooking into the TLS library internals

### 2. TLS Notarization (TLSNotary / DECO)

Use a multi-party protocol to prove TLS session contents without TEE
hardware. Not chosen as primary approach because:
- Requires a notary server (additional trust assumption)
- Higher latency (MPC overhead per TLS record)
- Doesn't benefit from TEE's simpler trust model

Could be a fallback for environments without TEE hardware.

### 3. Zero-Knowledge Proofs of TLS (zkTLS)

Use ZK proofs to prove TLS session contents. Not chosen because:
- Extremely high prover cost for full TLS session proofs
- Still experimental (no production-ready implementations for TLS 1.3)
- Can be layered on top later as the technology matures

### 4. TEE Without Certificate Pinning

Rely on the system CA store inside the enclave. Rejected because:
- The system CA store is not part of the binary measurement
- The operator could potentially inject a rogue CA into the enclave's
  trust store before loading
- Cert pinning at build time makes the trust anchor part of the
  measurement, eliminating this attack vector
