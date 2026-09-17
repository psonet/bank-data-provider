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

Nothing of the contract is committed here. `build.rs` exports the module at
one pinned BSR commit — dependencies included — into `OUT_DIR` with
`buf export` (through [`bdp-idl-build`](../bdp-idl-build/)) and generates the
volo bindings from it. Building therefore needs the `buf` CLI and, on a cold
build directory, the registry.

The pin is the `CONTRACT_COMMIT` constant in `build.rs`, with its release
label beside it. To take a new contract release, resolve the label:

```sh
buf registry module label info buf.build/psonet/pso-currency-exchange-rate:<label>
```

and replace the commit; the next `cargo build` regenerates.

Why a literal commit and not `deps:` in the workspace `buf.yaml`: buf
resolves a dependency only for a module that imports it, and no `.proto` in
this repository imports the contract — the provider is a client of the
service. `pso-protobuf-common`, which the provider API does import, *is* a
`buf.yaml` dependency and `bdp-grpc` reads its pin from `buf.lock`.
