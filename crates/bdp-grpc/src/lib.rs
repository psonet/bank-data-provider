#![cfg_attr(test, allow(clippy::unimplemented))]

mod r#gen {
    include!(concat!(env!("OUT_DIR"), "/proto_gen.rs"));
}

pub mod account_service;
pub mod config;
pub mod consent_service;
pub mod error;
pub mod institution_service;
pub mod transaction_service;

pub use account_service::AccountServiceGrpcApi;
pub use consent_service::ConsentServiceGrpcApi;
pub use institution_service::InstitutionServiceGrpcApi;
pub use r#gen::proto_gen::*;
pub use transaction_service::TransactionGrpcApi;
