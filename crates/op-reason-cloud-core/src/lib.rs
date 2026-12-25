//! Core library for `op-reason-cloud`: on-demand short-lived AWS and GCP
//! credential brokering backed by 1Password and `op-reason`.

pub mod aws_login;
pub mod aws_sso;
pub mod broker;
pub mod config;
pub mod error;
pub mod gcp;
pub mod op_runner;
pub mod reason;
pub mod secret;

pub use broker::{
    BrokerStatus, CredentialBroker, CredentialFrontend, CredentialRequest, CredentialResponse,
};
pub use config::{BrokerConfig, Config, OpConfig, OpRef, ProfileConfig, ProfileKind};
pub use error::BrokerError;
pub use op_runner::{CommandOpRunner, OpRunner};
pub use reason::{CallerContext, ENV_CALLER_ID, ENV_REASON, ENV_REASON_SOURCE};
pub use secret::SecretString;
