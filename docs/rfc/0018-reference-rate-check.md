# RFC-0018: Reference Rate Check — Central-Bank Rates as Attested Evidence

- **Status**: Implemented
- **Created**: 2026-09-21
- **Depends on**: RFC-0008 (runtime manifest, one IDENTITY report per boot),
  RFC-0012 (commitment sequence and continuity), RFC-0016 (upstream pinning,
  verifier registry), RFC-0017 (settlement amount, the exchange-rate stage)
- **Revises**: RFC-0017 Stage 3 "The reference check", which this RFC
  replaces in detail

## Problem Statement

RFC-0017 converts every consumption record into the request's settlement
currency at a rate obtained from one exchange-rate service. The enclave
signs the converted amounts and the seal totals built from them, so a wrong
or manipulated rate becomes an attested wrong number. RFC-0017 Stage 3
proposed checking each rate against the quote currency's central bank with
a tolerance, and stopped at a sketch: a per-day cache, a `deviation`
configuration block, two metrics, and "the banks join the manifest's
pins".

Three questions the sketch left open decide whether the check is itself
verifiable, which is the point of running it inside the enclave:

1. **Which certificate the bank presented.** A verifier of a stream must be
   able to establish that the reference rates came from the bank, over a
   connection whose certificate chained to roots the verifier accepts, at
   the time the sync ran. A pin set fixed by the operator says which CA the
   enclave *would* accept; it does not say which certificate it *saw*.
2. **How a reference is computed for a pair no single bank publishes.** A
   record in NOK settled in JPY has no home bank publishing NOK/JPY. The
   route through intermediate currencies, and which banks it uses, must be
   deterministic so a verifier reproduces it.
3. **How the cache stays bounded.** A deployment runs for months; a cache of
   bank data that only grows is a memory leak with a long fuse.

## Non-Goals

- Replacing the exchange-rate service. The applied rate always comes from
  the service; the reference decides only whether that rate is accepted,
  warned about or refused. Falling back to a bank rate when the service is
  unreachable changes the trust model and is not proposed here.
- Binding the settlement amount or the reference route under the
  per-change signature. RFC-0017 lists this as an open question for its own
  RFC; this RFC attests the reference through the commitment signature
  instead (see "Reference evidence").
- Historical revocation of a bank's certificate. OCSP answers are not
  retained by anyone the verifier can ask; the check is chain validity at
  the observation time, and the limit is stated.

## Design

### Two layers: what is fixed at boot, what is observed per sync

The runtime manifest is bound into the enclave's one hardware report at
boot (RFC-0008) and cannot change until the next boot. A certificate a
bank presents during a sync is therefore not a manifest fact. It is a
**sync fact**, and the place for sync facts is the `SyncCommitment`, whose
payload is signed under the boot-attested enclave key and chained to the
account's sequence (RFC-0012). The design splits accordingly:

| Layer | Bound how | Carries |
|---|---|---|
| Runtime manifest, schema 7 | `rm_digest` in `REPORT_DATA`, once per boot | Enabled reference sources and their hosts; the exchange-rate service endpoint and its pins; tolerance in basis points; mode |
| Reference evidence, one per sync | `evidence_digest` in the `SYNC_COMMITMENT` payload | Per bank used in this session: SHA-256 of the DER leaf certificate it presented, host, observation time. The rate rows the session's references were computed from |

The manifest tells a verifier the policy the enclave ran under; the
evidence tells it what the enclave saw and used while it ran. Neither can
be altered after the fact without breaking a hardware-rooted signature.

### Runtime manifest schema 7

Appended to the schema 6 canonical form (RFC-0016), same conventions:
`lp(x) = u32le(len) ‖ x`, lists sorted so equal sets give equal bytes. The
frozen prefix of RFC-0008's addendum (schema version and the first four
string fields) is untouched: schema 7 only appends. The on-chain
`EnclaveRegistry` admits a schema up to its `maxSchema`, so a deployment
registering a schema 7 manifest needs that bound raised to 7 first; the
contract itself does not change.

```text
‖ lp(exchange_rate_endpoint)                              host:port the RFC-0017 client dials
‖ u32le(n) ‖ [ exchange_rate_pin (32 bytes) ]*            SHA-256 of each CA DER the client trusts exclusively; empty = platform roots (or plaintext)
‖ u32le(n) ‖ [ lp(source_key) ‖ lp(source_host) ]*        enabled reference sources, one entry per (key, host), sorted by (key, host)
‖ u32le(max_deviation_bps)                                tolerance, basis points (500 = 5.00 %)
‖ u8(mode)                                                0 = warn, 1 = refuse
‖ u32le(lookback_days)                                    carry-forward bound, days
```

`source_key` is the `pso-cbr-providers` key (`ECB`, `FED`, `ECB:CHF`);
`source_host` is the host the adapter fetches from. There is no host
rewrite: the adapters' endpoint URLs are compiled-in constants and so
already under the launch measurement. The manifest discloses the host
anyway so a verifier reads the data sources from the stream, and knows
which name the bank's leaf certificate must carry, without consulting the
binary. An adapter with several hosts is several entries with the same
key; the list is sorted by `(key, host)` and deduplicated, so equal
configurations give equal bytes. An empty list is how a verifier reads
`enabled = false`; `max_deviation_bps`, `mode` and `lookback_days` are
disclosed either way. `lookback_days` is disclosed so a verifier can hold
every row of a route to the window the enclave was bound by:
`settlement day − lookback_days ≤ value_date ≤ settlement day`.

The exchange-rate pins carry the meaning RFC-0016's `upstream_pins` have:
a configured `exchange_rate.tls.ca_certificate` is trusted **exclusively**
(this stage changed the client from adding the CA to the platform roots),
so the list names every CA the connection may chain to and nothing a
verifier cannot see.

The roots bank TLS is validated against are the TLS stack's bundled
Mozilla roots, compiled in and therefore measured; they are not
configurable and not disclosed separately. A verifier validates a
disclosed chain against its own accepted root set.

`max_deviation_bps` and `mode` are disclosed because they decide what the
enclave refuses. `window_days`, `lookback_days` and `max_route_len` are
not: they shape which rows the enclave has at hand, but a verifier judges
the reference from the rows and the route the evidence discloses, so no
value of these could make a wrong reference pass. They stay operator
configuration, as does the refresh interval.

### Reference evidence

Assembled by the exchange-rate stage over a sync session and handed to the
prover at `Finished`, next to the commitment.

```text
u16le(schema_version = 1)
‖ u32le(n) ‖ [ lp(source_key) ‖ lp(host) ‖ i64le(observed_at_secs) ‖ leaf_sha256 (32 bytes) ]*    sorted by (source_key, observed_at_secs, leaf_sha256, host)
‖ u32le(m) ‖ [ lp(source_key) ‖ u16le(base) ‖ u16le(quote) ‖ i32le(value_date) ‖ lp(rate) ]*      sorted by (source_key, base, quote, value_date, rate)

evidence_digest = SHA-256(canonical bytes)
```

Both orders are the total orders the evidence types (`bdp-seal-codec`)
implement `Ord` with, so one comparison sorts, deduplicates and fixes the
wire indices; "sorted by source_key" alone would leave two observations of
one bank in an order the bytes do not determine.

- `leaf_sha256` is the SHA-256 of the DER end-entity certificate the bank
  presented on the connection whose response supplied rows used in this
  session, as recorded by the capture described below. `observed_at_secs`
  is when that handshake completed. If a bank was fetched more than once
  during the session under different leaves (a rotation mid-session),
  both entries appear.
- Rows are the published rates the session's references were computed
  from — every hop of every route, once each. `base` and `quote` are ISO
  4217 numeric codes; `value_date` is days since 1970-01-01, the value date
  the bank attached (the publication date, not the day it was carried to);
  `rate` is the `rust_decimal` normalized decimal string, as published,
  nominal one.

`CommitmentPayload` (RFC-0008, `identity.rs`) gains one trailing field:

```text
‖ evidence_digest (32 bytes)        all zero when the session converted nothing or the check is disabled
```

This changes the `SYNC_COMMITMENT` layout, a cross-repo contract:
`bdp-sync-validator` and the conformance vectors move with it.

### Certificate capture and retrieval

`pso-cbr-providers` talks HTTPS through `reqwest` on rustls. Neither exposes
the peer chain to the caller, so the crate gains a `tls-evidence` feature: a
`ServerCertVerifier` that delegates every decision to the ordinary webpki
verifier over the bundled roots and, on success, records the presented
chain (leaf first, DER) under the server name. The recorder never relaxes
verification: a chain webpki rejects is rejected, and nothing is recorded.

The enclave builds a fresh client and recorder for **every fetch**, so the
recorder it reads afterwards has seen that fetch's handshakes and no other:
a client pooling connections across fetches would serve a later fetch over
an earlier handshake, and a recorder shared by concurrent fetches would
hold the chains of several banks at once. A fetch therefore returns its
rows and the chain that served them as one answer; rows that come back
without a chain for one of the source's declared hosts are not held. Each
held value date keeps the chain of the fetch that first delivered it, and a
check discloses, per hop, the chain held with that hop's row — read from
the same snapshot as the route, never from a later fetch.

Only the leaf hash travels on the stream, 32 bytes per bank. The enclave
stores every distinct chain it observed in its store under the leaf hash,
in a declared namespace (the SQL store refuses undeclared ones), and the
provider serves it:

```text
GET /tee/reference-certs/{leaf_sha256_hex}      → 200, application/x-pem-file, the chain leaf first
                                                 → 404 when this instance never observed that leaf
```

Certificates are public documents; the endpoint discloses nothing an
observer of the bank's TLS could not see. A verifier resolves a hash there,
or independently through a Certificate Transparency log lookup by
fingerprint, and then checks that the DER hashes to the disclosed value,
that the chain validates against the verifier's own accepted roots, and that the leaf named `host` and was within its validity period at
`observed_at`. The result is cached per leaf hash: a bank's leaf changes
only on rotation, so the cost is paid once per rotation, not per sync.

### Reference calculation

The graph produces only the reference. The applied rate is the service's,
and the settlement amount stays `amount × service rate` (RFC-0017).

1. **Quote day.** The UTC calendar date of the record's settlement instant
   — the quote instant of RFC-0017, the same instant the service was asked
   for. Only settled records are quoted, so every checked record has one.
2. **Per-provider snapshot.** For each enabled source, the day's own
   publication when there is one, otherwise the latest earlier one within
   `lookback_days` (`pso_cbr_core::carry_forward::snapshot`). Each row
   keeps its own value date, so a carried value is visible as such.
3. **Day graph.** Nodes are currencies; each snapshot row is an undirected
   edge labelled with its source, since a published `1 EUR = 1.0956 USD`
   serves both directions. Built once per day, cached, rebuilt when the
   refresh adds rows for that day.
4. **Route.** Breadth-first search from the record's currency to the
   settlement currency; the route with the fewest banks wins. Among routes
   of equal length, prefer the one whose sources publish more pairs in
   that snapshot, summed over the route; break the remaining tie
   lexicographically by source key. Every step is deterministic on the
   snapshot, so a verifier holding the same rows reproduces the route.
   A route longer than `max_route_len` (default 3) yields no reference.
   With no route, the skip is `UNAVAILABLE` when a source that has not
   answered a fetch yet could still supply one — every row a source
   publishes touches its home currency, so it could at most join that
   currency to any other — and `NO_ROUTE` when even those edges leave the
   pair beyond the bound.
5. **Cross rate.** Walk the route in `rust_decimal::Decimal` with no
   intermediate rounding: at each hop multiply by the row's rate when the
   row's base is the currency held, otherwise divide. The result is
   `1 source = R settlement`.
6. **Deviation.** Convert the service rate from `Money` (units, atto) to
   `Decimal` and compute `|service ÷ R − 1|`, compared in basis points with
   `max_deviation_bps`. A record already in the settlement currency has
   rate one and is not checked.
7. **Mode.** Under `warn` the service rate is applied whatever the check
   said, and the breach or skip is counted and disclosed. Under `refuse`
   only a checked rate within tolerance settles the record: a breach
   withholds the amount with `RATE_OUT_OF_TOLERANCE`, a check that could
   not run (steps 2–5 yielding no reference: `NO_ROUTE`, `UNAVAILABLE`,
   `OUTSIDE_WINDOW`) withholds it with `RATE_UNCHECKED` and the reference
   skip reason saying why — except while a bank that could supply the
   route is still due its first answer, when the request fails retryably
   instead (on the wire the record would read `UNAVAILABLE`). A record without a settlement amount is not
   claimed into the deduplication batch (RFC-0017 "A stage in the sync
   pipeline"): the fingerprint stage runs after this one and claims settled
   records only, so under `refuse` a batch is exactly the records whose
   rates were checked and passed, plus those already in the settlement
   currency.

Hops may carry different value dates because banks have different
holidays; the evidence records each row with its own. The route-finding
and cross-rate arithmetic are pure functions of a set of rows and belong
in `pso-cbr-core` next to `carry_forward` and `Rebased`, where a verifier
implemented in Rust can call the same code.

### Cache

One in-memory table per compiled-in source (not only the ones bound to a
home currency), keyed by value date, holding the rows as published.

- **Warm start.** On boot, fetch `[today − window_days − 10, today]` per
  source through the `pso-cbr-core` back-fill driver, so that the first day
  of the window has a value if the bank published within the ten days
  before it. Serving starts once every source has answered or failed;
  a source that failed is retried by the refresh and yields no reference
  until it succeeds.
- **Refresh.** Every `refresh_interval_secs` (default 3600), each source
  fetches `[last held value date, today]` only. Days already held are
  never refetched: a bank's later revision of a published figure is
  ignored, first value wins, and the RFC records that as a deliberate
  choice in favour of reproducibility.
- **Eviction.** On every refresh tick, rows with a value date before
  `today − window_days − lookback_days` are dropped, and day graphs for
  those days with them. The resident set is thereby bounded by window,
  sources and pairs, independent of uptime.
- **Instants outside the window.** A record quoted before
  `today − window_days` (a first sync of a consent, a backfill of old
  transactions) is not checked: it is delivered with
  `REFERENCE_SKIP_REASON_OUTSIDE_WINDOW` and counted. The cache never
  fetches on demand, so the window and lookback settings are the whole
  eviction strategy and the only thing that sizes the cache. Widening the
  check to older records is a matter of raising `window_days`. The
  default of 45 covers the oldest record a sync may still convert: the
  network's 21-day look-back on transactions, the 23-day settlement
  period, and one day so the bound holds whichever timezone the record's
  quote day falls in.
- **Failure.** A bank that cannot be reached is an absent snapshot, never a
  failed request: the record is delivered, the reason is
  `reference_unavailable`, and the metric counts it. The reference is a
  check, and a check that cannot run must not stop the sync — under `warn`
  the record is converted and claimed with the skip disclosed; under
  `refuse` it is delivered unconverted (`RATE_UNCHECKED`) and unclaimed,
  which is what `refuse` means, and the cursor still advances. The one
  exception is a bank still due its first answer: under `refuse` that
  fails the request retryably, since the answer is on its way; a bank
  whose fetch failed is absent until a refresh succeeds.

### Configuration

```hocon
exchange_rate {
  endpoint = "rates.example:8443"            # RFC-0017, unchanged
  # ...
  reference {
    enabled              = true
    sources              = ["ECB", "FED", "BOE", "BOJ", "NB", "NBP", "CBR", "CFETS"]   # default: every compiled-in source without credentials
    max_deviation_bps    = 500               # 5.00 %; disclosed in the manifest
    mode                 = "warn"            # or "refuse"; disclosed. "refuse": settle and claim checked rates only; needs enabled = true
    window_days          = 45                # 21 (network look-back) + 23 (settlement period) + 1 (timezone buffer)
    lookback_days        = 10                # carry-forward bound; disclosed in the manifest
    max_route_len        = 3
    refresh_interval_secs      = 3600
  }
}
```

`FRED` requires an API key and is not in the default source list; a
deployment that enables it discloses the key as a credential commitment
(RFC-0008 `credential_commitment`), never the key.

`mode` decides what a record whose rate did not pass the check becomes.
`warn`: the rate is applied, the record is settled and claimed, and the
breach or skip is counted and disclosed on the change. `refuse`: only a
checked rate within tolerance settles a record; a breach delivers the
record with `RATE_OUT_OF_TOLERANCE`, a check that could not run with
`RATE_UNCHECKED` (the reference skip reason says why), and in both cases
the record is **not claimed** into the deduplication batch — a record
belongs in a settlement batch only when it can be settled (RFC-0017). A
record already in the settlement currency needs no check and is settled
and claimed under either mode. `mode = "refuse"` with `enabled = false` is
a startup error: nothing could ever be checked, so nothing in a foreign
currency could ever be settled or claimed.

### What the wire carries

Additive. On `SyncCommitment`:

```protobuf
// The banks this session's references came from and the rows they were
// computed from. Its canonical digest is the trailing field of the
// SYNC_COMMITMENT payload; a verifier recomputes it. Absent when the
// session converted nothing or the reference check is disabled.
ReferenceEvidence reference_evidence = 14;      // 13 is `sequence` (RFC-0012)

message ReferenceEvidence {
  message Source {
    string source_key = 1;                        // pso-cbr-providers key
    string host = 2;
    google.protobuf.Timestamp observed_at = 3;
    bytes leaf_sha256 = 4;                        // SHA-256 of the DER end-entity certificate
  }
  message Row {
    string source_key = 1;
    net.pso.common.v1.Currency base = 2;
    net.pso.common.v1.Currency quote = 3;
    string value_date = 4;                        // the bank's value date, RFC 3339 full-date (YYYY-MM-DD)
    string rate = 5;                              // decimal string, as published, nominal 1
  }
  repeated Source sources = 1;
  repeated Row rows = 2;                          // order = canonical order
}
```

On `TransactionChange.exchange_rate` (`ExchangeRate`, RFC-0017):

```protobuf
// Indices into SyncCommitment.reference_evidence.rows, in route order from
// the record's currency to the settlement currency. Empty when the record
// had no reference (reference_skip_reason says why).
repeated uint32 reference_route = 4;
ReferenceSkipReason reference_skip_reason = 5;

enum ReferenceSkipReason {
  REFERENCE_SKIP_REASON_UNSPECIFIED = 0;    // a reference was computed
  REFERENCE_SKIP_REASON_DISABLED = 1;
  REFERENCE_SKIP_REASON_NO_ROUTE = 2;       // no route within max_route_len on that day
  REFERENCE_SKIP_REASON_UNAVAILABLE = 3;    // a source that could supply the route has not answered
  REFERENCE_SKIP_REASON_SAME_CURRENCY = 4;
  REFERENCE_SKIP_REASON_OUTSIDE_WINDOW = 5; // quoted before today − window_days
}
```

`SettlementAmountSkipReason.RATE_OUT_OF_TOLERANCE = 5` (RFC-0017) is what a
breach in `refuse` mode delivers, and `RATE_UNCHECKED = 10` what a check
that could not run delivers under `refuse`; the change still carries its
route, or its skip reason, so the verifier can see what the enclave saw,
and carries `FingerprintSkipReason.NOT_SETTLEABLE = 11`, since a record
without a settlement amount is not claimed. The deviation itself is not
carried: a verifier recomputes it.

### Deviation arithmetic

`deviation_bps = round(|service ÷ reference − 1| × 10 000)`, computed in
`rust_decimal::Decimal` with the crate's `round()`, which rounds to the
nearest integer with ties to even. The one implementation lives in
`bdp_seal_codec::reference::deviation_bps` and both the enclave and the
verifier call it, so the two cannot disagree by a rounding rule.

### Verification

Added to the sequence of the operations guide, section 5:

1. **Manifest.** Recompute `rm_digest` over schema 7 (step 1 as today).
2. **Evidence digest.** Canonicalize `reference_evidence`, hash, and
   confirm the value is the trailing field of the signed
   `SYNC_COMMITMENT` payload (step 4). A commitment with routes on its
   changes but an all-zero digest fails.
3. **Sources.** For every evidence source: its key is in the manifest's
   enabled list and its host equals the manifest's host for that key;
   resolve `leaf_sha256` (the retrieval endpoint, or a CT log), confirm
   the DER hashes to it, validate the chain at `observed_at` against the
   verifier's own accepted roots (its platform store, or `reference_roots`
   in its registry), and confirm the leaf names `host`. Cache per leaf
   hash.
4. **Routes.** For every change with a route: the record is settled
   (posted) and carries a settlement instant, since only settled records
   are rated (RFC-0017); each index resolves to a row whose source has a
   verified entry in step 3 and whose `value_date` lies within
   `[settlement day − lookback_days, settlement day]` — never after the
   record settled, never older than the enclave may carry a row; the route
   starts at the record's currency and ends at the settlement currency;
   recompute the
   cross rate and the deviation; compare with `max_deviation_bps`. Under
   `mode = refuse` a change carrying both a settlement amount and a
   breaching route fails, as does one carrying a fingerprint with no
   settlement amount or with a settlement amount at an unchecked rate
   (the enclave claims settled, checked records only); under `warn` the
   breach is reported.
5. **Policy.** The verifier's registry gains `reference_roots` (PEM roots
   added to the bundled Mozilla set for step 3), `reference_sources`
   (accepted host per source key), `max_accepted_deviation_bps`,
   `require_reference_check` and `require_refuse_mode`. The production
   source policy requires the check (a manifest with no enabled source is
   refused, as is a policy that lists no accepted source), refuses a
   manifest whose tolerance exceeds the cap, whose mode is `warn` when the
   policy requires `refuse`, or whose sources are not all accepted from the
   accepted host. `refuse` is not required by default (see Open
   Questions).

Steps 1 and 5 depend on boot identity and cache per
`(enclave_public_key, rm_digest)`; step 3 caches per leaf hash; steps 2
and 4 run per payload.

### Metrics

| Metric | Labels | Meaning |
|---|---|---|
| `exchange_rate_reference_deviation_bps` (histogram) | `pair`, `route_len` | Deviation of each checked rate |
| `exchange_rate_reference_breaches_total` | `pair`, `mode` | Checks over tolerance |
| `exchange_rate_reference_skipped_total` | `reason` | Records without a reference, by skip reason |
| `exchange_rate_reference_cache_rows` (gauge) | `source` | Rows resident per source |
| `exchange_rate_reference_cache_age_days` (gauge) | `source` | Days since the newest value date held |
| `exchange_rate_reference_fetches_total` | `source`, `outcome` | Refresh and warm-start fetches |

### Threats and residuals

- **A bank reached through an attacker's certificate.** The chain must
  validate against the measured bundled roots and the leaf hash is
  attested; an
  attacker with a mis-issued certificate from an accepted root is the
  residual, the same one every TLS client carries. The disclosed leaf
  hash makes it detectable after the fact through CT.
- **Service and reference both wrong the same way.** The reference is
  independent by construction (the banks, not the service); a correlated
  error in the banks' own publications is outside what this check can
  see.
- **Stale carry-forward across a long holiday** produces an honest
  reference that is days old; the evidence shows the value date, and
  `warn` is the default until a deployment knows its pairs' distribution.
- **The enclave lying about the chain or the rows** is excluded by the
  measurement: the capture and the evidence are the measured code's, and
  the digest is under its signature.
- **Revocation** of a bank's leaf between observation and verification is
  not detectable; stated as a limit.

## Stages

Stacked pull requests, RFC-0017's stack continued.

### Stage 0 — `pso-cbr-providers` — *planned*

- `cbr-core`: `route` module (day graph from rows, shortest route with the
  pair-count tie-break, cross-rate walk in `Decimal`); fetch endpoint
  hosts on `ProviderInfo`.
- `cbr-providers`: `tls-evidence` feature with the recording verifier.
- Release; this repository depends on it by git tag.
- **Milestone**: a fixture set of rows yields the documented route for a
  two-hop pair and the same route from a shuffled input; the recorder
  returns the chain a test TLS server presented and records nothing when
  webpki rejects it.

### Stage 1 — `bdp-reference-rate` — *implemented*

- Configuration section; client through the recorder over the bundled
  roots; per-source cache with warm start, hourly incremental refresh and
  window eviction; day graphs; the deviation check; a per-session evidence collector; the
  chain store keyed by leaf hash.
- **Milestone**: against a fake `RateProvider`, a simulated ninety days of
  refresh ticks keeps the row count flat; a Monday holiday is served by
  Friday's row with age recorded; a record quoted before the window is
  delivered with `OUTSIDE_WINDOW` and triggers no fetch.
- **As built**: the section is `ReferenceConfig` in `bdp-exchange-rate`
  (deserialized beside `exchange_rate`, read by the new crate); the cache
  holds only the *configured* sources rather than every compiled-in one,
  and by default every compiled-in source without credentials; the
  per-day cache is of the carry-forward snapshot, with the graph built
  over it per lookup; each warm-start or refresh fetch is bounded by a
  90 s timeout so a silent bank never holds the boot; a source with rows
  but no recorded chain is `unavailable`; rows in a currency without a
  current ISO 4217 code are not held. The evidence types
  (`ReferenceEvidence`, `ReferenceRow`, `ReferenceSource`) live in
  `bdp-seal-codec`, beside the other layouts verifiers share, with the
  canonical bytes to follow in stage 3. `pso-cbr-providers` and
  `pso-cbr-core` are git dependencies pinned to the stage 0 commit until
  the crate's first release, when the pin becomes a tag; taking them moved
  the workspace toolchain to 1.98, the crate's `rust-version`.

### Stage 2 — Pipeline and HTTP — *implemented*

- `CheckedExchangeRateSource` around the gRPC source, implementing both
  `rate` and the batched `rates` of RFC-0017 Stage 5 so the check runs per
  returned rate whichever way the page was fetched; `RateOutOfTolerance`
  to skip reason 5; `reference_route` and `reference_skip_reason` on the
  delivered `ExchangeRate`; session evidence handed to the prover at
  `Finished`; the retrieval endpoint; the metrics.
- **Milestone**: on the mock server a stub breach converts under `warn`
  and delivers skip reason 5 under `refuse`; every route on the stream
  resolves into the commitment's rows.
- **As built**: the verdict per query and the quoted rate ride in the
  sync's `RateSession` (`ReferenceSession`, an extension slot the session
  gained), so `Rate` and the source trait are unchanged; the stage
  discloses the rate and its route in `ConvertedChange::quoted`, also for
  a refused rate, and resolves route indices against the session's
  canonical evidence after each page's lookups — sound because the
  commitment stage releases every change of a sync with its final page.
  The evidence reaches the prover through the stage's summary
  (`ConversionSummary`, read through the prover's new
  `CommitmentSummary` seam) into `AttestedBatchCommitment::reference_evidence`;
  it is not on the wire or in the signed payload yet (stage 3). The
  retrieval endpoint is on the management HTTP server, the provider's one
  operator-facing HTTP surface; the milestone's "on the mock server" is
  met at the stage over the real gRPC source and the fake rate service,
  with fake banks as the reference.
- **Revised with RFC-0017 stage 4**: the exchange-rate stage now runs
  before the fingerprint stage, which wraps its change, so a refused rate
  leaves its record unclaimed rather than in a batch with no total; `refuse` gained the "checked"
  half of its meaning (`RATE_UNCHECKED`, applied by the decorator to every
  skip but `SAME_CURRENCY`), and `refuse` with the check disabled became a
  startup error (`ReferenceConfig::validate`). A retryable rate-service
  failure now fails the request before any claim of the page goes out.

### Stage 3 — Attestation and wire — *implemented*

- Manifest schema 7; `reference_evidence` on the commitment; the digest
  in the `SYNC_COMMITMENT` payload; `bdp-sync-validator` canonical forms
  and policy rules, including hash resolution and chain validation; CLI
  output; `registry.example.json`; the re-sign list in the operations
  guide (section 4.2) and the verification sequence (section 5);
  conformance vectors.
- **Milestone**: the CLI verifies a stream end to end, rejects a leaf hash
  the endpoint cannot resolve or whose chain fails at `observed_at`,
  rejects a route whose recomputed deviation breaches under `refuse`, and
  recomputes a two-hop reference equal to the enclave's.
- **As built**:
  - `SyncCommitment.reference_evidence` is field **14**: 13 was already
    `sequence` (RFC-0012). `Row.value_date` is an RFC 3339 `full-date`
    string, not `google.type.Date`: the provider's code generator emits no
    file descriptor for googleapis files, and the API's typed-error type
    URLs are derived from descriptors, so the import would not compile.
  - The evidence lists are sorted by the full `Ord` of the codec types
    (sources by `(key, observed_at, leaf, host)`, rows by `(key, base,
    quote, value_date, rate)`), and the canonical bytes, the digest and
    the deviation arithmetic live in `bdp-seal-codec`, called by both the
    enclave (`bdp-reference-rate`) and the verifier.
  - `reference_sources` in the manifest is one entry per `(key, host)`,
    sorted and deduplicated; `exchange_rate_pins` is the exclusive trust
    set of the rate client, which this stage switched from additive
    trust (RFC-0017 "Egress and classification" amended).
  - The `SYNC_COMMITMENT` payload gained the trailing `evidence_digest`;
    the validator's `CommitmentFields`, its C ABI
    `bdp_verify_commitment_signature` (a new `evidence_digest` pointer
    before `signature`) and the RA-TLS evidence extension (version 4,
    manifest schema 7) moved with it. The conformance vectors are the
    pinned-layout tests of `bdp-seal-codec` and the validator's
    byte-for-byte cross-checks against the prover; no separate vector
    file exists for the payload today.
  - Verifier library (`bdp_sync_validator::reference`):
    `verify_reference_evidence_digest(evidence, signed_digest,
    changes_carry_routes)`, `verify_reference_sources(evidence, manifest,
    chains, roots, policy) -> SourceReport` (one verdict per source,
    keyed by leaf for memoization), `verify_chain` as the memoizable unit,
    `verify_reference_route(RouteFields, evidence, verified_sources,
    manifest) -> Deviation`, and `RootSet` (bundled Mozilla roots plus the
    registry's `reference_roots`). Chains are validated with webpki for
    server authentication at `observed_at`; a route leans only on sources
    every disclosed entry of which verified.
  - Registry: `reference_roots` (a PEM string or a list), `reference_sources`,
    `max_accepted_deviation_bps`, `require_reference_check`,
    `require_refuse_mode`; all policy fields a fragment cannot set. Merge:
    lists union, the cap takes the minimum, the booleans OR, a source key
    keeps the host of the first document that named it. The production
    policy requires the check and an accepted-source list, not `refuse`.
  - CLI `transaction load`/`continue`: `--settlement-currency <CODE>`
    (asks for conversion, so the stream carries routes),
    `--reference-certs-url <BASE>` (the provider's management surface;
    chains are fetched once per leaf from `<BASE>/tee/reference-certs/{hex}`),
    `--reference-cert <PEM>` (a chain resolved elsewhere, e.g. from a CT
    log; repeatable), `--reference-root <PEM>` (extra roots; repeatable).
    There is no default for the URL: the CLI knows only the gRPC address.
    A route that does not resolve, or a breach under `refuse`, rejects the
    stream under every policy; an unverified source rejects it under
    `--require-production` and is reported otherwise.

## Open Questions

- **Leaf hash versus SPKI hash.** The leaf certificate hash changes on every
  renewal even when the key does not; an SPKI hash would be stable across
  renewals but says nothing about validity period or host name. This RFC
  chooses the certificate hash for the validity check it enables.
- **First value wins.** A bank's revision of a published rate is ignored
  by design. If revisions turn out to be common for some source, a
  bounded re-fetch of the last few days is the remedy, disclosed as a
  manifest change.
- **Whether `refuse` becomes the default.** As RFC-0017: not until the
  deviation distribution per pair is known on live data. For the same
  reason the production verifier policy does not require `refuse`; a
  verifier that wants it sets `require_refuse_mode` in its registry.
- **A policy on the rate service's pins.** The manifest discloses
  `exchange_rate_endpoint` and `exchange_rate_pins`, and the CLI prints
  them, but no registry field judges them yet (RFC-0016's `upstream_pins`
  is per provider and does not apply). A verifier that wants to pin the
  rate service's CA needs a `exchange_rate_pins` list and a
  `require_exchange_rate_pins` switch in a later stage.
