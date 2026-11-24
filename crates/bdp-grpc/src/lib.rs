mod r#gen {
    include!(concat!(env!("OUT_DIR"), "/proto_gen.rs"));
}

pub mod account_service;
pub mod auth;
pub mod config;
pub mod consent_service;
pub mod error;
pub mod health_service;
pub mod transaction_service;

pub use account_service::AccountServiceGrpcApi;
pub use consent_service::ConsentServiceGrpcApi;
pub use health_service::{HealthRegistry, HealthStatus, ServingFlag};
pub use r#gen::proto_gen::*;
pub use transaction_service::{TransactionGrpcApi, DEFAULT_END_TIMESTAMP_TOLERANCE_SECS};
