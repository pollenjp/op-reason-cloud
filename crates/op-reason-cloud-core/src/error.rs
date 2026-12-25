use thiserror::Error;

/// Errors returned by `op-reason-cloud-core`.
///
/// Secret values are never embedded in any error variant or display message.
#[derive(Debug, Error)]
pub enum BrokerError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("profile not found: {0}")]
    ProfileNotFound(String),

    #[error("profile '{profile}' has kind '{actual}', expected '{expected}'")]
    ProfileKindMismatch {
        profile: String,
        expected: &'static str,
        actual: &'static str,
    },

    #[error("1Password / op-reason execution failed: {0}")]
    OpRunner(String),

    #[error("1Password / op-reason approval timed out after {0}s")]
    OpTimeout(u64),

    #[error("AWS SSO token exchange failed: {0}")]
    AwsSso(String),

    #[error("AWS Login token exchange failed: {0}")]
    AwsLogin(String),

    #[error("DPoP proof generation failed: {0}")]
    Dpop(String),

    #[error("GCP token exchange failed: {0}")]
    Gcp(String),

    #[error("HTTP request error: {0}")]
    Http(String),

    #[error("I/O error: {0}")]
    Io(String),
}

impl From<std::io::Error> for BrokerError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}
