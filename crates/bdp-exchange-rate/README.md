# bdp-exchange-rate

Client for the exchange-rate service (RFC-0017). The sync pipeline converts
each consumption record's amount into the currency the caller settles the
consent in; this crate obtains the rate and applies it.

The pipeline stage that uses it is
[`bdp-sync-exchange-rate`](../bdp-sync-exchange-rate/). This crate answers
one question — what is the rate — and one calculation — what is this amount
at that rate — and classifies failures (`ExchangeRateError::is_retryable`)
so the stage can decide whether to fail the request or deliver the record
without a settlement amount.

## Modules

| Module | Purpose |
|--------|---------|
| `client` | `ExchangeRateSource` and its gRPC implementation, including the typed-detail decoding of a failed call's trailer |
| `config` | The `exchange_rate` configuration section |
| `error` | Failure classification, for the stage and for metric labels |
| `rate` | `Rate`, and `convert`: amount × rate, half-up to 18 decimals; `vectors/conversion.json` pins the cases a consumer converting on its own must reproduce |

## The contract IDL

The service speaks `net.pso.sra.exchange_rate.v1.CurrencyExchangeRateService`,
published to the Buf Schema Registry as
[`buf.build/psonet/pso-currency-exchange-rate`](https://buf.build/psonet/pso-currency-exchange-rate).
That module depends on
[`buf.build/psonet/pso-protobuf-common`](https://buf.build/psonet/pso-protobuf-common)
for `net.pso.common.v1.{Currency,Money}` and the error-detail options, and on
googleapis for `google.type.Interval`.

`proto/` is the `buf export` of that module at one BSR commit, dependencies
included, and `build.rs` generates the volo bindings from it (`volo.yml`).
Nothing under `proto/` is edited here:

- the pin — the module's BSR commit, with its release label beside it — is
  the table in [`scripts/sync-idl.sh`](../../scripts/sync-idl.sh);
- `scripts/sync-idl.sh` re-exports the tree, and `scripts/sync-idl.sh --check`
  (run by CI) fails when the committed tree differs from the pinned export;
- the tree is committed so a build needs neither `buf` nor the registry.

To take a new contract release, resolve its label to a commit with
`buf registry module label info buf.build/psonet/pso-currency-exchange-rate:<label>`,
update the table, run the script and `cargo check -p bdp-exchange-rate`.

Why not `deps:` in `buf.yaml` with a `buf.lock`: buf resolves a dependency
only for a module that imports it, and no `.proto` in this repository
imports the contract — the provider API carries its own
`net.pso.sra.provider.common.v1` money types. The script's pin plays the
lock's role.
