//! Generates the provider API bindings.
//!
//! `proto/` is this repository's API module (`buf.yaml` at the workspace root).
//! Its one dependency, `buf.build/psonet/pso-protobuf-common` for
//! `net.pso.common.v1`, is exported from the Buf Schema Registry at the commit
//! `buf.lock` records, into `OUT_DIR`, and compiled alongside.
//!
//! No googleapis module: pilota-build emits no file descriptor for a
//! `google/type/*` file, and `error.rs` derives the typed-detail type URLs
//! from descriptors, so a `google.type.Date` in the API would not compile
//! with descriptors on. Dates the API carries are RFC 3339 `full-date`
//! strings (RFC-0018 `ReferenceEvidence.Row.value_date`).
//!
//! `grpc.health.v1`, which every provider binary serves, is not part of the
//! API module: nothing in it imports the health service, and buf refuses a
//! `deps` entry nothing imports, so — as for the exchange-rate contract — it
//! is exported from `buf.build/grpc/grpc` at a commit pinned here. To bump it,
//! `buf registry module commit list buf.build/grpc/grpc` (or the module page)
//! names the commits. See `bdp-idl-build` for what the export asks of the
//! build environment.

use std::env;
use std::path::PathBuf;

const COMMON: &str = "buf.build/psonet/pso-protobuf-common";
const GRPC: &str = "buf.build/grpc/grpc";
/// `buf.build/grpc/grpc` as of 2026-09-15: `Health` with `Check`, `Watch` and `List`.
const GRPC_COMMIT: &str = "d49c978ac9cc4c41b4b27496fa813524";
const HEALTH: &str = "grpc/health/v1/health.proto";

const SERVICES: [&str; 3] = [
    "proto/net/pso/sra/provider/transaction/v1/transaction_service.proto",
    "proto/net/pso/sra/provider/account/v1/account_service.proto",
    "proto/net/pso/sra/provider/consent/v1/consent_service.proto",
];

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=proto");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let buf_lock = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"))
        .join("../../buf.lock");
    let common = bdp_idl_build::export(
        COMMON,
        &bdp_idl_build::locked_commit(&buf_lock, COMMON),
        &out_dir,
    );
    let grpc = bdp_idl_build::export_paths(GRPC, GRPC_COMMIT, &out_dir, &[HEALTH]);
    let health = grpc.join(HEALTH);

    let mut builder = volo_build::Builder::protobuf()
        .filename("proto_gen.rs".into())
        .include_dirs(vec![PathBuf::from("proto"), common, grpc])
        .add_service(&health)
        .keep_unknown_fields([health.clone()])
        // Generate every imported message even when no RPC references it
        // directly — the typed error details only ever travel packed into the
        // `grpc-status-details-bin` trailer.
        .ignore_unused(false)
        .with_descriptor(true);
    for service in SERVICES {
        builder = builder
            .add_service(service)
            .keep_unknown_fields([PathBuf::from(service)]);
    }
    builder
        .write()
        .expect("generating the provider API bindings");
}
