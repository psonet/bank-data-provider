//! Generates the provider API bindings.
//!
//! `proto/` is this repository's API module (`buf.yaml` at the workspace root).
//! Its one dependency, `buf.build/psonet/pso-protobuf-common` for
//! `net.pso.common.v1`, is exported from the Buf Schema Registry at the commit
//! `buf.lock` records, into `OUT_DIR`, and compiled alongside. See
//! `bdp-idl-build` for what that asks of the build environment.

use std::env;
use std::path::PathBuf;

const COMMON: &str = "buf.build/psonet/pso-protobuf-common";

const SERVICES: [&str; 4] = [
    "proto/net/pso/sra/provider/transaction/v1/transaction_service.proto",
    "proto/net/pso/sra/provider/account/v1/account_service.proto",
    "proto/net/pso/sra/provider/consent/v1/consent_service.proto",
    "proto/grpc/health/v1/health.proto",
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

    let mut builder = volo_build::Builder::protobuf()
        .filename("proto_gen.rs".into())
        .include_dirs(vec![PathBuf::from("proto"), common])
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
