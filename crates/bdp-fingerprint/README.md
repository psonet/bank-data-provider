# bdp-fingerprint

Client for the cross-provider deduplication fingerprint service. A record's
fingerprint is computed in the enclave (RFC-0020): this crate builds the
canonical preimage a record is fingerprinted from, has the service evaluate
the blinded points the enclave derives from it, and records the fingerprints
the enclave finalizes from the answer. The service is sent no transaction
field: an evaluate page is points, a claim is record ids and fingerprints.

The pipeline stage that uses it is
[`bdp-sync-fingerprint`](../bdp-sync-fingerprint/). This crate classifies
failures — `FingerprintError::is_retryable` separates a service that is down
or answered incompletely from one that refused the request — and the stage
decides what to do with the distinction.

## Architecture

```mermaid
graph TD
    STAGE["TransactionSyncFingerprinter<br/><i>bdp-sync-fingerprint</i>"]
    CLIENT["FingerprintClient<br/><i>bdp-fingerprint</i>"]
    ELIG["eligibility<br/><i>settlement window</i>"]
    CONTRACT["fp-client<br/><i>the service's contract:<br/>wire types, canonical preimage,<br/>calendar, signed layouts</i>"]
    OPRF["oprf<br/><i>bdp-sync-prover:<br/>blind, unblind, finalize</i>"]
    FS["Fingerprint Service"]

    STAGE --> ELIG
    STAGE --> OPRF
    STAGE --> CLIENT
    CLIENT --> CONTRACT
    CLIENT -->|"per key epoch of a page:<br/>EvaluateBlinded, then ClaimBatch"| FS

    style CLIENT fill:#e1f5fe,stroke:#0288d1
```

## Modules

| Module | Purpose |
|--------|---------|
| `client` | The client and its wire mapping (`FingerprintClient`, `DedupVerdict`, `RecordFingerprint`), a record's canonical preimage (`FingerprintRequestItem`), the signed evaluate page (`UnsignedEvaluatePage`, `EvaluatePage`) and fingerprint claim (`UnsignedFingerprintClaim`, `FingerprintClaim`), and the batch seal (`SealProposal`, `SealAnswer`) |
| `config` | Connection settings, the attester, the L2 chain id and the epoch calendar, deserialized from the app config |
| `eligibility` | Which records may be fingerprinted, and why that filter is load-bearing |
| `error` | Failure classification, for metrics and for telling an operator where to look |

## The claim path

One evaluation and one claim per key epoch of a page (RFC-0020). A request
names one epoch, so the pipeline stage groups a page's records by the epoch
`pool_epoch` derives from each settlement instant on the configured calendar.

| Step | Where |
|------|-------|
| `canonical(tx)`: `FingerprintRequestItem::new`, with the service's own `fp-canonical` | here, in the enclave |
| `H1`, blind | `bdp_sync_prover::oprf`, in the enclave |
| `evaluate_blinded`: the committee evaluates the blinded points | the service |
| unblind, finalize to `F` | `bdp_sync_prover::oprf`, in the enclave |
| `claim_batch`: record `(ctx, pool_epoch, F)`, first or duplicate | the service |

`evaluate_blinded` answers one evaluated point per blinded point, in the
page's order; whether each is a point of the group is the unblinding's check.
`claim_batch` answers one `DedupVerdict` per item, in the claim's order. An
answer that leaves an item out or holds more results than items is an error
for the whole request (`MissingResult`, `SurplusResult`), retryable. An
evaluation records nothing: a sync that fails between the two calls has
claimed nothing, and its retry blinds again.

A record's direction is always debit in the preimage, its bank identifier is
normalised by `fp-canonical`, and a record whose identifier is not
scheme-prefixed, or whose currency the service's enum does not know, cannot
be built into an item at all (`Unsendable`).

## Authenticated requests

An evaluation applies the epoch's key to the points it is handed, and a
claim and a seal proposal both write to the service's replicated state, so
the service accepts each only with the **enclave's** Ed25519 signature over
it, under the request's `enclave_pk`, which must be an active L2
`EnclaveRegistry` deployment of the request's `attester`:

```text
evaluate page = "bdp-enclave-v1" ‖ 0x18 ‖ u64le(l2_chain_id) ‖ attester(20)
              ‖ u32le(fs_epoch) ‖ u32le(n) ‖ n × blinded(48)
claim         = "bdp-enclave-v1" ‖ 0x19 ‖ u64le(l2_chain_id) ‖ attester(20)
              ‖ ctx(32) ‖ u32le(fs_epoch) ‖ u32le(n) ‖ n × ( lp(item_id) ‖ F(32) )
```

Both layouts are built by the service's own `fp-canonical`
(`evaluate_page_message`, `fingerprint_claim_message`), called here, where
the transport already is; the seal's is `bdp_seal_codec::request`. This
client holds no key. `UnsignedEvaluatePage` and `UnsignedFingerprintClaim`
build a request for the wire and rebuild the bytes to sign from that request
(`signing_body`), the way the service rebuilds them from what it receives,
so what is signed is what is sent; `signed` attaches the caller's signature.

A refusal is `PERMISSION_DENIED` with `EnclaveRejectedError`. A service that
cannot check the enclave because its view of L2 is unavailable answers
`UNAVAILABLE` (`EnclaveRegistryUnavailableError`), which is retryable.

## The batch seal

`seal_batch` sends a proposal the caller already signed with the enclave
key — the attester, the cursor, the seal id, the count, the fold of the
fingerprints the batch won and the pool — and returns the committee's
certificate: the epoch whose key signed it (always the pool's own epoch,
RFC-0019), the group key, tag and signature a handle is verified under, and
that epoch's directory entry (`EpochEntry`, from `bdp-seal-codec`): the
canonical statement that the group key is the committee's attestation key
for that epoch, signed by the epoch before it. The certificate carries no
day. Nothing is verified here; the caller is the enclave,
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

## Eligibility

Two rules decide what is fingerprinted, and neither reads a clock (RFC-0019): a
record must have settled, since the settlement instant selects the key
epoch, and nothing settled after the request's `end_timestamp` is claimed,
since it belongs to a later day's sync (`FUTURE_DATED`).

How old a record may be is the service's rule, applied per key epoch by its
consensus clock. A request names one epoch, and an epoch the service does
not serve is refused on either call with `EpochRefusal`
(`EPOCH_REFUSAL_EXPIRED`, past retention; `EPOCH_REFUSAL_AHEAD`, not served
yet): nothing is evaluated or recorded for it, and the page's other epochs
are claimed. The client answers it as a `ClaimRefusal`, which the pipeline
stage puts on every record of the epoch as `DedupVerdict::Refused`. The
stage reports an expired epoch as `SETTLED_TOO_LONG_AGO`, and fails
the sync retryably on an epoch ahead: a record settled inside the window can
be ahead of the service's epochs only while the service's applied time lags,
so the retry claims it once the service catches up.

## Configuration

```hocon
fingerprint {
    endpoint = "fingerprint.example:8443"  # required — host:port
    tls_enabled = true                     # optional, defaults to false (plaintext)
    attester = "0x…"                       # required — this SRA's address, 20 bytes of hex
    l2_chain_id = 54321                    # required — the chain id of the L2 the deployment is registered on

    calendar {
        genesis_secs = 1767225600          # required — the network's epoch-0 instant, Unix seconds
        day_secs = 86400                   # optional, defaults to 86400; zero is refused
    }

    # optional — canonical values, rarely set
    timeout_secs = 10
    seal_attempts = 3
}
```

`attester` is the Ethereum address of the SRA's secp256k1 attester (wallet)
key — the key that signs this deployment's registration, RFC-0008 — written
as hex with or without `0x`, in any case. The key itself is not configured
here: requests are signed by the enclave the registration certifies. L2's per-attester Ed25519 consensus
key is the attester node's own identity and is not used here.

`l2_chain_id` is the chain id of the L2 whose `EnclaveRegistry` records the
deployment — the `--chain-id` its registration was sent with. Every evaluate
page and fingerprint claim carries it inside the enclave's signature
(RFC-0020). It has no default: a placeholder would sign every request for a
chain the deployment is not registered on.

`calendar` is the fingerprint service's epoch calendar (RFC-0020): the
instant its epoch 0 begins and the length of one of its days. The enclave
derives each record's key epoch from it — the epoch whose key evaluates the
record's blinded point, and the claim pool its fingerprint is recorded in —
so both values
are the network's and are disclosed in the runtime manifest
(`fingerprint_genesis_secs`, `fingerprint_day_secs`); a verifier's policy
can name the calendar and refuse any other. `genesis_secs` is the service's `dedup.genesis_secs`, and `day_secs` is
the service's `dedup.epoch_len_secs` divided by 7, since an epoch is seven
calendar days: `epoch_len_secs` itself is not the value to write here.
`genesis_secs` has no default
because a wrong one fails silently: the fingerprints deduplicate against
nothing. `day_secs` is 86 400 except on a test cluster that compresses the
calendar.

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
    ca_certificate = "/etc/ssl/fingerprint-ca.pem"  # a private CA, trusted exclusively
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

## The service's contract

The wire types, the canonical preimage, the epoch calendar and the
signed-message layouts are the fingerprint service's own: its `fp-client`
crate, a git dependency pinned to a commit in the workspace manifest and
taken with `default-features = false`, which leaves out the OPRF client half
on the committee's curve library. The wire types are re-exported as `v2` and
`common`. Nothing of the contract is copied into this repository.

## Dependencies

| Dependency | Purpose |
|------------|---------|
| `fp-client` | The service's contract: generated `fingerprint.v2` clients, `canonical(tx)`, the calendar, the signed layouts |
| `volo-grpc` / `volo` / `pilota` | gRPC transport |
| `chrono` | Settlement-age eligibility window |
| `serde` | Config deserialization |
| `thiserror` | Error classification |
