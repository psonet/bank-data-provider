# bdp-reference-rate

Central-bank reference rates for the exchange-rate stage (RFC-0018). Every
rate the exchange-rate service quotes (RFC-0017) is held against a reference
routed through the rates the central banks publish, and what the check used
— which bank said what, under which certificate — is handed to the prover as
evidence a reader can recompute from.

The stage that uses it is [`bdp-sync-exchange-rate`](../bdp-sync-exchange-rate/);
the banks come from `pso-cbr-providers` (its `route` module and its
`tls-evidence` recording client). This crate decides nothing about which
rate is applied: the applied rate is always the service's, and the
reference decides only whether it is accepted, warned about or refused.

## Architecture

```text
                       ┌──────────────── boot ────────────────┐
central banks ──TLS──▶ │ RecordedSource ─▶ ReferenceRates      │  warm start, then a refresh task
 (bundled roots)       │  rows + chain   ─▶ ChainStore         │  every refresh_interval_secs
                       └──────────────────────────────────────┘
                                          │ check(source, quote, at, rate)
gRPC source ─▶ CheckedExchangeRateSource ─┤
                                          ▼ ReferenceSession (in the sync's RateSession)
               TransactionSyncExchangeRate: route indices on the change,
                                            evidence in the summary ─▶ prover
management HTTP: GET /tee/reference-certs/{leaf_sha256_hex} ◀── ChainStore
```

| Module | Purpose |
|--------|---------|
| `reference` | `ReferenceRates`: one table per source keyed by value date; warm start over `[today − window_days − lookback_days, today]`, refresh over `[last held value date, today]` (a held day is never refetched: first value wins), eviction below the horizon; `check`, the RFC-0018 "Reference calculation" |
| `source` | `EvidencedSource`, a bank whose fetch answers its rows together with the certificate chain that served them (`Fetched`); `RecordedSource`, a compiled-in source fetched over a `tls-evidence` recording client of its own per fetch; and the resolution of `exchange_rate.reference.sources` |
| `checked` | `CheckedExchangeRateSource`, the decorator over the gRPC source: `rate` and `rates` both checked per query; `refuse` turns a breach into the query's permanent `RateOutOfTolerance` and a rate the check could not judge into its permanent `RateUnchecked` — only a checked rate within tolerance settles a record |
| `session` | `ReferenceSession`: the verdict per query and the distinct rows and sources a sync's routes used, as `ReferenceEvidence` in canonical order |
| `store` | `ChainStore`: every observed certificate chain under its leaf SHA-256, in the provider's `reference_certs` namespace (`KvChainStore`) or in memory |
| `http` | The retrieval endpoint's `Router`, merged into the management server |
| `fake` (feature `test-util`) | A bank publishing a fixed table on business days under a certificate it can rotate or withhold, a stepped clock |

## The reference

For a record in `source` settled in `quote`, quoted at `at`:

1. the quote day is the UTC date of `at`; a day before `today − window_days`
   is `OUTSIDE_WINDOW` and triggers no fetch;
2. per fetched source, the day's own publication or the latest earlier one
   within `lookback_days` (`carry_forward::snapshot`), each row keeping its
   own value date;
3. the day's rows form an undirected graph (`pso_cbr_core::route::Graph`);
   the route with the fewest rows from `source` to `quote`, at most
   `max_route_len`, ties broken by published pair count then source key,
   is the reference's route; none within the bound is `UNAVAILABLE` when
   a source that has not answered a fetch yet could still supply one (its
   rows all touch its home currency, so at most it joins that currency to
   any other), and `NO_ROUTE` otherwise;
4. the cross rate along the route in `Decimal`, with no rounding step;
5. `|service ÷ reference − 1|` in basis points, rounded to nearest, ties
   to even (`bdp_seal_codec::reference::deviation_bps`), against
   `max_deviation_bps`.

The snapshot of a day is cached and rebuilt when a refresh adds rows; the
graph is a view over it, built per lookup. Rows in a currency without a
current ISO 4217 code are not held: the wire cannot name them.

## Configuration

```hocon
exchange_rate {
  # ... RFC-0017
  reference {
    enabled              = true      # off: every record says DISABLED, no bank is contacted
    sources              = ["ECB", "FED", "BOE", "BOJ", "NB", "NBP", "CBR", "CFETS"]
                                     # default: every compiled-in source that needs no credential
    max_deviation_bps    = 500       # 5.00 %
    mode                 = "warn"    # or "refuse": settle and claim checked rates only; needs enabled = true
    window_days          = 45        # 21 (network look-back) + 23 (settlement period) + 1
    lookback_days        = 10        # carry-forward bound
    max_route_len        = 3
    refresh_interval_secs = 3600
  }
}
```

The section is deserialized beside `exchange_rate` in `bdp-exchange-rate`
(`ReferenceConfig`). `FRED` needs `FRED_API_KEY` in the environment and is
not fetched unless named. `mode = "refuse"` with `enabled = false` is
refused at boot (`ReferenceConfig::validate`): under `refuse` only a
checked rate settles a record and only a settled record is claimed into
the deduplication batch, so a disabled check would leave nothing in a
foreign currency claimable. Endpoints and trust roots are not configurable:
the adapters' URLs are compiled-in constants and the recording client
validates against the TLS stack's bundled roots, so both are under the
launch measurement.

## Rows and their certificates

A fetch answers its rows and the chain of the connection that served them
together. `RecordedSource` builds a fresh recording client for every fetch,
so the recorder it reads afterwards saw that fetch's handshakes and no
other: no connection pooled from an earlier fetch, no concurrent fetch of
another bank. Rows that come back without a chain for one of the source's
declared hosts are not held — the fetch counts as failed.

Each held value date keeps the chain of the fetch that first delivered it,
and the day snapshot carries those chains beside its rows, so a check reads
the route and the certificates it discloses in one read. After a rotation,
days held before it are disclosed under the old leaf and days fetched after
it under the new one; a session that used both lists both.

## Boot and serving

`ReferenceRates::boot` resolves the sources, logs the effective
configuration (sources, hosts, tolerance, mode, window), fetches every
source's window concurrently — each bounded by `FETCH_TIMEOUT` (90 s), so a
bank that does not answer is left to the refresh and never holds the boot —
and spawns the refresh task. `bdp-tee-boot` runs it before the provider
serves and wraps the gRPC source in `CheckedExchangeRateSource`.

Every chain the recorder accepted is kept under its leaf hash and served at
`GET /tee/reference-certs/{leaf_sha256_hex}` on the management HTTP
server: `200 application/x-pem-file` with the chain end-entity first,
`404` for a leaf this instance never observed, `400` for anything but 64
hex characters.

## Metrics

| Metric | Labels | Meaning |
|---|---|---|
| `exchange_rate_reference_deviation_bps` (histogram) | `pair`, `route_len` | Deviation of each checked rate |
| `exchange_rate_reference_breaches_total` | `pair`, `mode` | Checks over tolerance |
| `exchange_rate_reference_skipped_total` | `reason` | Records without a reference, by skip reason |
| `exchange_rate_reference_cache_rows` (gauge) | `source` | Rows resident per source |
| `exchange_rate_reference_cache_age_days` (gauge) | `source` | Days since the newest value date held (`-1` while empty) |
| `exchange_rate_reference_fetches_total` | `source`, `outcome` | Warm-start and refresh fetches: `ok`, `error`, `timeout` |

## What travels

On each change, `ExchangeRate.reference_route` (indices into the sync's
evidence rows, in route order) or `ExchangeRate.reference_skip_reason`; a
rate refused under `refuse` carries `SETTLEMENT_AMOUNT_SKIP_REASON_RATE_OUT_OF_TOLERANCE`
(a breach) or `SETTLEMENT_AMOUNT_SKIP_REASON_RATE_UNCHECKED` (a check that
could not run) and still its route or skip, and the record is delivered
unclaimed (`FINGERPRINT_SKIP_REASON_NOT_SETTLEABLE`): the fingerprint stage
runs above the exchange-rate stage and claims only settled records. The
evidence itself (`bdp_seal_codec::reference::ReferenceEvidence`) reaches
the prover through the fingerprint stage's summary in
`AttestedBatchCommitment::reference_evidence`; its canonical bytes, the
digest in the `SYNC_COMMITMENT` payload and the wire message are RFC-0018
stage 3.
