# bdp-fingerprint

Client for the cross-provider deduplication fingerprint service. Computes a
fingerprint for each pulled record by calling the service once per page, so
the value is produced where the record data already is.

The pipeline stage that uses it is
[`bdp-sync-fingerprint`](../bdp-sync-fingerprint/). This crate classifies
failures — `FingerprintError::is_retryable` separates a service that is down
from a response that is malformed — and the stage decides what to do with the
distinction.

## Architecture

```mermaid
graph TD
    STAGE["TransactionSyncFingerprinter<br/><i>bdp-sync-fingerprint</i>"]
    CLIENT["FingerprintClient<br/><i>bdp-fingerprint</i>"]
    ELIG["eligibility<br/><i>settlement window</i>"]
    IDL["Vendored IDL<br/><i>proto/</i>"]
    FS["Fingerprint Service"]

    STAGE --> ELIG
    STAGE --> CLIENT
    CLIENT --> IDL
    CLIENT -->|"one call per page"| FS

    style CLIENT fill:#e1f5fe,stroke:#0288d1
```

## Modules

| Module | Purpose |
|--------|---------|
| `client` | The client and its wire mapping (`FingerprintClient`, `DedupVerdict`, `RecordFingerprint`), the signed claim page (`UnsignedClaimPage`, `ClaimPage`) and the batch seal (`SealProposal`, `SealAnswer`) |
| `config` | Connection and window settings, deserialized from the app config |
| `eligibility` | Which records may be sent, and why that filter is load-bearing |
| `error` | Failure classification, for metrics and for telling an operator where to look |

## Authenticated requests

A claim page and a seal proposal both write to the service's replicated
state, so the service accepts each only with the **enclave's** Ed25519
signature over it (`bdp_seal_codec::request`), under the request's
`enclave_pk`, which must be an active L2 `EnclaveRegistry` deployment of the
request's `attester`. This client holds no key. `UnsignedClaimPage` builds a
page for the wire and rebuilds the bytes to sign from that request
(`signing_body`), the way the service rebuilds them from what it receives,
so what is signed is what is sent; `signed` attaches the caller's signature
and `compute_batch` sends it.

A refusal is `PERMISSION_DENIED` with `EnclaveRejectedError`. A service that
cannot check the enclave because its view of L2 is unavailable answers
`UNAVAILABLE` (`EnclaveRegistryUnavailableError`), which is retryable.

## The batch seal

`seal_batch` sends a proposal the caller already signed with the enclave
key — the attester, the cursor, the seal id, the count, the fold of the
fingerprints the batch won and the pool — and returns the committee's
certificate: the epoch and day it established, the group key, tag and
signature a handle is verified under, and the signing epoch's directory
entry (`EpochEntry`, from `bdp-seal-codec`): the canonical statement that
the group key is the committee's attestation key for that epoch, signed by
the epoch before it. Nothing is verified here; the caller is the enclave,
and it verifies the handle under exactly what it was handed and checks the
entry names that key.

`get_epoch` reads one epoch of the same directory (`GetEpoch`), for a
caller assembling the chain the L2 registry verifies; `Ok(None)` is the
service's `NOT_FOUND`.

`get_sealed_batch` reads one attempt's certificate back out of finalized
state, named by its `seal_id`: the certificate is stored on the attempt's
record, so the bytes are the ones `seal_batch` returned. That is what a lost
answer costs. A seal request proposes an attempt rather than freezing the
batch; a sync re-run from the same cursor proposes a sibling under a new
`seal_id`, which is why the read names the attempt instead of the cursor.

Both read the typed detail out of the status trailer, so a refusal says
whether this deployment's enclave is not one the service accepts
(`EnclaveRejectedError`) or the batch described is not the batch the
service holds (`DedupRejectedError`). The status codes alone do not say,
and the two have entirely different fixes.

## Eligibility is not an optimisation

The service rejects a claim batch **whole** when any record in it names an
epoch outside the served window, so one stale record costs the entire page its
fingerprints. Records are therefore filtered before the call rather than
discovered from its failure.

`MAX_SETTLEMENT_AGE_DAYS` (21) is the largest settlement age the service
accepts under *every* epoch phase. Lowering it is safe; raising it is a
correctness bug, not a tuning decision -- a record settled on an epoch's final
day is already expired at 22 days, and sending it fails the whole page.

## Configuration

```hocon
fingerprint {
    endpoint = "fingerprint.example:8443"  # required — host:port
    tls_enabled = true                     # optional, defaults to false (plaintext)
    attester = "0x…"                       # required — this SRA's address, 20 bytes of hex

    # optional — canonical values, rarely set
    timeout_secs = 10
    max_settlement_age_days = 21
    future_skew_secs = 300
}
```

`attester` is the Ethereum address of the SRA's secp256k1 attester (wallet)
key — the key that signs this deployment's registration, RFC-0008 — written
as hex with or without `0x`, in any case. The key itself is not configured
here: requests are signed by the enclave the registration certifies. L2's per-attester Ed25519 consensus
key is the attester node's own identity and is not used here.

There is no on/off switch and no `Default` impl, and the providers' embedded
`default.conf` supplies no endpoint either: a deployment that omits this
section fails to start naming the missing key, rather than resolving to a
placeholder and quietly fingerprinting nothing.

The endpoint is one key rather than a host and a port because that is what it
is downstream: it is passed to the client as the *service name* with no address
set, so the transport's DNS resolver handles it -- the service is addressed by
domain name. Nothing resolves or connects at construction, so a service that is
down at startup cannot stop the process from starting. What is checked at
startup is the shape: an endpoint naming no port, or written as a URL, is a
configuration error rather than a provider that dials nothing.

A URL is rejected rather than trimmed because the scheme would read as the
thing that selects TLS, which `tls_enabled` does.

## Transport security

`tls_enabled` decides it, and defaults to `false` — plaintext HTTP/2, for a
service reachable only over a trusted network path. A service behind an ingress
with a publicly issued certificate needs nothing but the flag: it is then
verified against the platform's root certificates the way a browser would,
under the host being dialled.

The optional `tls` section exists only for what the flag cannot say:

```hocon
tls {
    ca_certificate = "/etc/ssl/fingerprint-ca.pem"  # a private CA, added to the platform roots
    server_name = "fingerprint.internal"            # when the certificate names something else
}
```

Three things are handled here rather than left to configuration. ALPN advertises
`h2`, without which a TLS-terminating gRPC server has nothing to negotiate. A
TLS setting that cannot be honoured — a CA file that is missing or unreadable —
fails at startup, since the alternative is a provider that starts and then
cannot reach the service at all. And a `tls` section without `tls_enabled` is
refused rather than ignored: it reads as a secured connection, and silently
making it a plaintext one is the kind of difference nobody notices until it
matters.

## Vendored IDL

`proto/` is copied verbatim from the fingerprint service and never edited
here, so a plain `diff -r` is a complete drift check. See
[`proto/VENDORED.md`](proto/VENDORED.md) for the source revision and the
resync procedure.

## Dependencies

| Dependency | Purpose |
|------------|---------|
| `volo-grpc` / `volo` / `pilota` | gRPC transport and generated bindings |
| `chrono` | Settlement-age eligibility window |
| `serde` | Config deserialization |
| `thiserror` | Error classification |
