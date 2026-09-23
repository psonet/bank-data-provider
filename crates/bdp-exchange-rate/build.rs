//! Generates the exchange-rate service client bindings.
//!
//! The contract is `buf.build/psonet/pso-currency-exchange-rate` on the Buf
//! Schema Registry; nothing of it is committed here. The build exports the
//! module at the pinned commit — with what it imports: `pso-protobuf-common`
//! for Currency, Money and the error-detail options, googleapis for
//! `google.type.Interval` — into `OUT_DIR` and generates from there. See
//! `bdp-idl-build` for what that asks of the build environment.
//!
//! The pin is a literal commit rather than `buf.lock` because no `.proto` in
//! this repository imports the contract (the provider is a client of the
//! service), and buf refuses a `deps` entry nothing imports. To take a new
//! release, resolve its label and replace the commit:
//!
//! ```sh
//! buf registry module label info buf.build/psonet/pso-currency-exchange-rate:v0.3.0
//! ```
//!
//! While a contract change is still unpublished, the build can take the
//! module from a local checkout instead of the registry:
//! `BDP_IDL_SOURCE_PSO_CURRENCY_EXCHANGE_RATE=<dir>` (see `bdp-idl-build`).
//! The pin is then ignored and the build prints a warning saying so.

use std::env;
use std::path::PathBuf;

const CONTRACT: &str = "buf.build/psonet/pso-currency-exchange-rate";
/// Label `v0.3.0`: the first release with `BatchGetExchangeRates`
/// (RFC-0017 stage 5).
const CONTRACT_COMMIT: &str = "7fbed74b9ddf4eb792f18841cb2502d5";
const SERVICE: &str = "net/pso/sra/exchange_rate/v1/exchange_rate_service.proto";

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let idl = bdp_idl_build::export(CONTRACT, CONTRACT_COMMIT, &out_dir);
    let service = idl.join(SERVICE);

    volo_build::Builder::protobuf()
        .filename("proto_gen.rs".into())
        .add_service(&service)
        .keep_unknown_fields([service.clone()])
        .include_dirs(vec![idl])
        // Generate every imported message even when no RPC references it
        // directly — the typed error details only ever travel packed into the
        // `grpc-status-details-bin` trailer.
        .ignore_unused(false)
        // No reflection descriptors: a client has no use for them, and
        // pilota-build emits a descriptor dependency on
        // google/type/interval.proto without defining it (the file has no items
        // generated directly), so the generated code would not compile with
        // them on.
        .with_descriptor(false)
        .write()
        .expect("generating the exchange-rate service bindings");
}
