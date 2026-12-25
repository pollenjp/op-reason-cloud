use crate::error::BrokerError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

/// Environment variable that overrides the default `config.toml` path.
pub const ENV_CONFIG_PATH: &str = "OPREASON_CLOUD_CONFIG";

/// Default AWS Login session maximum lifetime (12 hours).
pub const DEFAULT_AWS_LOGIN_SESSION_MAX_SECS: u64 = 12 * 60 * 60;

/// Default GCP Service Account impersonated token lifetime (1 hour).
pub const DEFAULT_GCP_TOKEN_LIFETIME_SECS: u64 = 3600;

/// Default `op` / `op-reason` execution timeout (10 minutes for interactive approval).
pub const DEFAULT_OP_TIMEOUT_SECS: u64 = 600;

/// Default per-call approval cache max TTL (5 minutes).
pub const DEFAULT_CACHE_TTL_SECS: u64 = 300;

/// Default OAuth scope for GCP impersonated tokens.
pub const DEFAULT_GCP_SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";

/// A validated 1Password secret reference (`op://<vault>/<item>/<field>`).
///
/// Plaintext secrets are strictly rejected at parse time so they can never be
/// stored inside `config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct OpRef(String);

impl OpRef {
    /// Parse and validate a 1Password secret reference.
    pub fn parse(raw: &str) -> Result<Self, BrokerError> {
        let trimmed = raw.trim();
        let Some(rest) = trimmed.strip_prefix("op://") else {
            return Err(BrokerError::Config(
                "secret reference must start with 'op://' (plaintext secrets are forbidden in config.toml)"
                    .to_owned(),
            ));
        };
        if trimmed.chars().any(|c| c.is_control()) {
            return Err(BrokerError::Config(
                "secret reference must not contain control characters".to_owned(),
            ));
        }
        let segments: Vec<&str> = rest.split('/').collect();
        if segments.len() < 3 || segments.iter().any(|s| s.trim().is_empty()) {
            return Err(BrokerError::Config(
                "secret reference must have the form 'op://<vault>/<item>/<field>' (or 'op://<vault>/<item>/<section>/<field>')"
                    .to_owned(),
            ));
        }
        Ok(Self(trimmed.to_owned()))
    }

    /// Full `op://...` string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Vault component (`<vault>`).
    pub fn vault(&self) -> &str {
        self.segments().next().unwrap_or_default()
    }

    /// Item component (`<item>`).
    pub fn item(&self) -> &str {
        self.segments().nth(1).unwrap_or_default()
    }

    /// Optional section component if 4 segments (`op://vault/item/section/field`).
    pub fn section(&self) -> Option<&str> {
        let segs: Vec<&str> = self.segments().collect();
        if segs.len() >= 4 { Some(segs[2]) } else { None }
    }

    /// Field component (final segment).
    pub fn field(&self) -> &str {
        self.segments().last().unwrap_or_default()
    }

    fn segments(&self) -> impl Iterator<Item = &str> {
        self.0.strip_prefix("op://").unwrap_or("").split('/')
    }
}

impl fmt::Display for OpRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for OpRef {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        OpRef::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Top-level `config.toml` structure.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub op: OpConfig,
    #[serde(default)]
    pub broker: BrokerConfig,
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileConfig>,
}

/// Configuration for invoking `op` / `op-reason`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpConfig {
    /// Optional explicit binary path or command name (`op`, `op-reason`, or full path).
    pub binary: Option<String>,
    /// Maximum seconds to wait for `op-reason` approval and execution.
    #[serde(default = "default_op_timeout_secs")]
    pub timeout_secs: u64,
}

impl Default for OpConfig {
    fn default() -> Self {
        Self {
            binary: None,
            timeout_secs: default_op_timeout_secs(),
        }
    }
}

fn default_op_timeout_secs() -> u64 {
    DEFAULT_OP_TIMEOUT_SECS
}

/// Configuration for broker caching and local IPC endpoints.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrokerConfig {
    /// Maximum per-call cache lifetime in seconds (always bounded by token expiry minus margin).
    #[serde(default = "default_cache_ttl_secs")]
    pub cache_ttl_secs: u64,
    /// Optional custom Unix domain socket path (Linux/macOS).
    pub socket_path: Option<PathBuf>,
    /// Optional custom Windows Named Pipe name (e.g. `\\.\pipe\op-reason-cloud`).
    pub pipe_name: Option<String>,
}

impl Default for BrokerConfig {
    fn default() -> Self {
        Self {
            cache_ttl_secs: default_cache_ttl_secs(),
            socket_path: None,
            pipe_name: None,
        }
    }
}

fn default_cache_ttl_secs() -> u64 {
    DEFAULT_CACHE_TTL_SECS
}

/// Profile kind discriminator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProfileKind {
    AwsSso,
    AwsLogin,
    Gcp,
}

impl ProfileKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AwsSso => "aws-sso",
            Self::AwsLogin => "aws-login",
            Self::Gcp => "gcp",
        }
    }
}

/// Per-profile cloud authentication configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ProfileConfig {
    AwsSso(AwsSsoProfile),
    AwsLogin(AwsLoginProfile),
    Gcp(GcpProfile),
}

impl ProfileConfig {
    pub fn kind(&self) -> ProfileKind {
        match self {
            Self::AwsSso(_) => ProfileKind::AwsSso,
            Self::AwsLogin(_) => ProfileKind::AwsLogin,
            Self::Gcp(_) => ProfileKind::Gcp,
        }
    }

    pub fn secret_ref(&self) -> &OpRef {
        match self {
            Self::AwsSso(p) => &p.cache_ref,
            Self::AwsLogin(p) => &p.cache_ref,
            Self::Gcp(p) => &p.credentials_ref,
        }
    }

    pub fn validate(&self, name: &str) -> Result<(), BrokerError> {
        match self {
            Self::AwsSso(p) => {
                if p.region.trim().is_empty() {
                    return Err(BrokerError::Config(format!(
                        "profile '{name}': aws-sso requires non-empty 'region'"
                    )));
                }
                if p.account_id.trim().is_empty() {
                    return Err(BrokerError::Config(format!(
                        "profile '{name}': aws-sso requires non-empty 'account_id'"
                    )));
                }
                if p.role_name.trim().is_empty() {
                    return Err(BrokerError::Config(format!(
                        "profile '{name}': aws-sso requires non-empty 'role_name'"
                    )));
                }
            }
            Self::AwsLogin(p) => {
                if p.region.trim().is_empty() {
                    return Err(BrokerError::Config(format!(
                        "profile '{name}': aws-login requires non-empty 'region'"
                    )));
                }
                if p.session_max_lifetime_secs == 0 {
                    return Err(BrokerError::Config(format!(
                        "profile '{name}': aws-login 'session_max_lifetime_secs' must be > 0"
                    )));
                }
            }
            Self::Gcp(p) => {
                if p.scopes.is_empty() {
                    return Err(BrokerError::Config(format!(
                        "profile '{name}': gcp 'scopes' must not be empty"
                    )));
                }
                if p.token_lifetime_secs == 0 || p.token_lifetime_secs > 43200 {
                    return Err(BrokerError::Config(format!(
                        "profile '{name}': gcp 'token_lifetime_secs' must be between 1 and 43200"
                    )));
                }
                if let Some(sa) = &p.impersonate_service_account
                    && !sa.contains('@')
                {
                    return Err(BrokerError::Config(format!(
                        "profile '{name}': gcp 'impersonate_service_account' must be an email address"
                    )));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AwsSsoProfile {
    /// 1Password reference to the SSO cache JSON (`op://vault/item/field`).
    pub cache_ref: OpRef,
    /// AWS SSO region (e.g. `ap-northeast-1`).
    pub region: String,
    /// Target AWS account ID (12 digits).
    pub account_id: String,
    /// Target IAM Identity Center permission set / role name.
    pub role_name: String,
    /// Optional SSO start URL metadata (informational / used by `login` helper).
    pub start_url: Option<String>,
    /// Optional override for OIDC endpoint base URL (mainly for tests / custom partitions).
    pub oidc_endpoint: Option<String>,
    /// Optional override for SSO Portal endpoint base URL (mainly for tests / custom partitions).
    pub sso_endpoint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AwsLoginProfile {
    /// 1Password reference to the `aws login` cache JSON (`op://vault/item/field`).
    pub cache_ref: OpRef,
    /// AWS Sign-In region (e.g. `us-east-1`, `ap-northeast-1`).
    #[serde(default = "default_aws_login_region")]
    pub region: String,
    /// Maximum lifetime of in-memory rotated refresh token session (default 12 hours).
    #[serde(default = "default_aws_login_session_max_secs")]
    pub session_max_lifetime_secs: u64,
    /// Optional override for Sign-In token endpoint URL (mainly for tests).
    pub signin_endpoint: Option<String>,
}

fn default_aws_login_region() -> String {
    "us-east-1".to_owned()
}

fn default_aws_login_session_max_secs() -> u64 {
    DEFAULT_AWS_LOGIN_SESSION_MAX_SECS
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GcpProfile {
    /// 1Password reference to authorized-user OAuth JSON (`op://vault/item/field`).
    pub credentials_ref: OpRef,
    /// Optional Service Account email to impersonate; when set, user OAuth token never leaves broker.
    pub impersonate_service_account: Option<String>,
    /// OAuth scopes requested for the impersonated token.
    #[serde(default = "default_gcp_scopes")]
    pub scopes: Vec<String>,
    /// Requested lifetime for the impersonated SA token in seconds (default 3600).
    #[serde(default = "default_gcp_token_lifetime_secs")]
    pub token_lifetime_secs: u64,
    /// Optional quota project ID injected alongside the access token.
    pub quota_project_id: Option<String>,
    /// Optional override for OAuth token endpoint (mainly for tests).
    pub oauth_token_endpoint: Option<String>,
    /// Optional override for IAM Credentials base URL (mainly for tests).
    pub iam_credentials_endpoint: Option<String>,
}

fn default_gcp_scopes() -> Vec<String> {
    vec![DEFAULT_GCP_SCOPE.to_owned()]
}

fn default_gcp_token_lifetime_secs() -> u64 {
    DEFAULT_GCP_TOKEN_LIFETIME_SECS
}

impl Config {
    /// Resolve the default `config.toml` path for the current OS.
    pub fn default_path() -> Result<PathBuf, BrokerError> {
        if let Some(override_path) = std::env::var_os(ENV_CONFIG_PATH)
            && !override_path.is_empty()
        {
            return Ok(PathBuf::from(override_path));
        }
        #[cfg(windows)]
        {
            let base = dirs::data_local_dir().ok_or_else(|| {
                BrokerError::Config("could not determine %LOCALAPPDATA% directory".to_owned())
            })?;
            Ok(base.join("op-reason-cloud").join("config.toml"))
        }
        #[cfg(not(windows))]
        {
            if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
                && !xdg.is_empty()
            {
                return Ok(PathBuf::from(xdg)
                    .join("op-reason-cloud")
                    .join("config.toml"));
            }
            let home = dirs::home_dir().ok_or_else(|| {
                BrokerError::Config("could not determine user home directory".to_owned())
            })?;
            Ok(home
                .join(".config")
                .join("op-reason-cloud")
                .join("config.toml"))
        }
    }

    /// Parse and validate `config.toml` from a TOML string.
    pub fn from_toml_str(content: &str) -> Result<Self, BrokerError> {
        let cfg: Config =
            toml::from_str(content).map_err(|e| BrokerError::Config(e.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Load and validate `config.toml` from disk.
    pub fn load_from_path(path: &Path) -> Result<Self, BrokerError> {
        let content = std::fs::read_to_string(path).map_err(|e| {
            BrokerError::Config(format!("failed to read config '{}': {e}", path.display()))
        })?;
        Self::from_toml_str(&content)
    }

    /// Load from the default OS path (or `OPREASON_CLOUD_CONFIG`).
    pub fn load_default() -> Result<Self, BrokerError> {
        let path = Self::default_path()?;
        Self::load_from_path(&path)
    }

    /// Validate all profiles and broker settings.
    pub fn validate(&self) -> Result<(), BrokerError> {
        if self.op.timeout_secs == 0 {
            return Err(BrokerError::Config(
                "op.timeout_secs must be greater than 0".to_owned(),
            ));
        }
        for (name, profile) in &self.profiles {
            if name.trim().is_empty() {
                return Err(BrokerError::Config(
                    "profile name must not be empty".to_owned(),
                ));
            }
            profile.validate(name)?;
        }
        Ok(())
    }

    /// Lookup a profile by name.
    pub fn profile(&self, name: &str) -> Result<&ProfileConfig, BrokerError> {
        self.profiles
            .get(name)
            .ok_or_else(|| BrokerError::ProfileNotFound(name.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn op_ref_accepts_valid_three_and_four_segment_refs() {
        let r3 = OpRef::parse("op://Private/aws-sso-example/cache_json").unwrap();
        assert_eq!(r3.vault(), "Private");
        assert_eq!(r3.item(), "aws-sso-example");
        assert_eq!(r3.section(), None);
        assert_eq!(r3.field(), "cache_json");

        let r4 = OpRef::parse("op://Vault/Item/Section/field").unwrap();
        assert_eq!(r4.section(), Some("Section"));
        assert_eq!(r4.field(), "field");
    }

    #[test]
    fn op_ref_rejects_plaintext_and_malformed_values() {
        assert!(OpRef::parse("plain-refresh-token").is_err());
        assert!(OpRef::parse("op://Private/only-two").is_err());
        assert!(OpRef::parse("op://Private//field").is_err());
        assert!(OpRef::parse("op://Private/item/field\nnewline").is_err());
    }

    #[test]
    fn config_rejects_plaintext_secret_in_profile() {
        let toml = r#"
[profiles.bad]
kind = "gcp"
credentials_ref = "1//0gPlaintextRefreshToken"
"#;
        let err = Config::from_toml_str(toml).unwrap_err();
        assert!(err.to_string().contains("op://"));
    }

    #[test]
    fn config_parses_all_three_profile_kinds() {
        let toml = r#"
[op]
timeout_secs = 300

[broker]
cache_ttl_secs = 120

[profiles.aws-dev]
kind = "aws-sso"
cache_ref = "op://Private/aws-sso-example/cache_json"
region = "ap-northeast-1"
account_id = "123456789012"
role_name = "DeveloperReadOnly"

[profiles.aws-root]
kind = "aws-login"
cache_ref = "op://Private/aws-login-example/cache_json"
region = "us-east-1"

[profiles.gcp-dev]
kind = "gcp"
credentials_ref = "op://Private/gcp-oauth-example/credentials_json"
impersonate_service_account = "deployer@example-project.iam.gserviceaccount.com"
"#;
        let cfg = Config::from_toml_str(toml).unwrap();
        assert_eq!(cfg.profiles.len(), 3);
        assert_eq!(cfg.profile("aws-dev").unwrap().kind(), ProfileKind::AwsSso);
        assert_eq!(
            cfg.profile("aws-root").unwrap().kind(),
            ProfileKind::AwsLogin
        );
        assert_eq!(cfg.profile("gcp-dev").unwrap().kind(), ProfileKind::Gcp);
    }
}
