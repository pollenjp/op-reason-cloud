use crate::aws_login::{self, AwsLoginCache};
use crate::aws_sso::{self, AwsCredentials, AwsSsoCache, SSO_REFRESH_MARGIN_SECS};
use crate::config::{
    AwsLoginProfile, AwsSsoProfile, Config, GcpProfile, ProfileConfig, ProfileKind,
};
use crate::error::BrokerError;
use crate::gcp::{self, GcpAccessToken, GcpAuthorizedUser};
use crate::op_runner::{BoxFuture, OpRunner};
use crate::reason::CallerContext;
use crate::secret::SecretString;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Safety margin subtracted from upstream token expiry when caching per-call credentials.
const CACHE_EXPIRY_MARGIN_SECS: i64 = 60;

/// Kind of credential requested through the broker boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CredentialKind {
    Aws,
    Gcp,
}

/// Delivery-agnostic credential request passed from frontends into [`CredentialBroker`].
///
/// Both v0.1 frontends (`aws-credential-process`, `gcp-env`, IPC daemon) and future
/// frontends (Option B Virtual FS, per-process `GCE_METADATA_HOST` proxy) construct
/// this request without modifying the core broker.
#[derive(Debug, Clone)]
pub struct CredentialRequest {
    pub profile: String,
    pub kind: CredentialKind,
    pub caller: CallerContext,
}

/// Delivery-agnostic short-lived credential response produced by [`CredentialBroker`].
#[derive(Debug, Clone)]
pub enum CredentialResponse {
    Aws(AwsCredentials),
    Gcp(GcpAccessToken),
}

/// Extension boundary for credential delivery frontends.
///
/// Future frontends (such as a FUSE/WinFsp virtual filesystem provider or a
/// per-process `GCE_METADATA_HOST` HTTP proxy for generic GCP ADC) implement
/// this trait to render short-lived credentials produced by [`CredentialBroker`].
pub trait CredentialFrontend: Send + Sync {
    type Output;

    fn deliver<'a, R: OpRunner + 'a>(
        &'a self,
        broker: &'a CredentialBroker<R>,
        request: CredentialRequest,
    ) -> BoxFuture<'a, Result<Self::Output, BrokerError>>;
}

/// Non-secret runtime status snapshot of the broker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerStatus {
    pub cached_per_call_entries: usize,
    pub active_aws_login_sessions: usize,
    pub active_aws_sso_sessions: usize,
}

/// In-memory per-call cached credential.
#[derive(Clone)]
struct CachedCredential {
    value: CachedValue,
    cache_expires_at: DateTime<Utc>,
}

#[derive(Clone)]
enum CachedValue {
    Aws(AwsCredentials),
    Gcp(GcpAccessToken),
}

/// In-memory rotated refresh token session for `aws login` (never written back to 1Password).
#[derive(Zeroize, ZeroizeOnDrop)]
struct AwsLoginSession {
    initial_seed_hash: [u8; 32],
    rotated_refresh_token: SecretString,
    #[zeroize(skip)]
    session_expires_at: DateTime<Utc>,
}

/// In-memory refreshed SSO token session for `aws sso` (avoids unnecessary OIDC refreshes
/// within the daemon lifetime while still requiring `op-reason` per new caller root).
#[derive(Zeroize, ZeroizeOnDrop)]
struct AwsSsoSession {
    initial_seed_hash: [u8; 32],
    access_token: SecretString,
    #[zeroize(skip)]
    access_expires_at: DateTime<Utc>,
    refresh_token: Option<SecretString>,
}

#[derive(Default)]
struct BrokerInner {
    /// Per-call approval & short-lived credential cache, keyed by `(caller_root_id, profile_name)`.
    per_call_cache: HashMap<(String, String), CachedCredential>,
    /// In-memory rotated `aws login` sessions, keyed by `profile_name`.
    aws_login_sessions: HashMap<String, AwsLoginSession>,
    /// In-memory refreshed `aws sso` sessions, keyed by `profile_name`.
    aws_sso_sessions: HashMap<String, AwsSsoSession>,
}

impl BrokerInner {
    fn prune_expired(&mut self, now: DateTime<Utc>) {
        self.per_call_cache
            .retain(|_, entry| entry.cache_expires_at > now);
        self.aws_login_sessions
            .retain(|_, sess| sess.session_expires_at > now);
        self.aws_sso_sessions
            .retain(|_, sess| sess.access_expires_at > now || sess.refresh_token.is_some());
    }
}

/// Core short-lived credential broker orchestrating `op-reason`, token exchange,
/// per-call approval caching, and in-memory refresh token rotation.
pub struct CredentialBroker<R: OpRunner> {
    config: Config,
    op_runner: R,
    http: reqwest::Client,
    /// Single mutex protecting all in-memory state.
    ///
    /// Invariant: never held across `.await`, HTTP requests, or `OpRunner` invocations.
    state: Mutex<BrokerInner>,
}

impl<R: OpRunner> CredentialBroker<R> {
    /// Create a new broker using a default `rustls`-backed HTTP client.
    pub fn new(config: Config, op_runner: R) -> Result<Self, BrokerError> {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .user_agent(concat!("op-reason-cloud/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| BrokerError::Http(format!("failed to initialize HTTP client: {e}")))?;
        Ok(Self::with_http_client(config, op_runner, http))
    }

    /// Create a new broker with an explicit `reqwest::Client`.
    pub fn with_http_client(config: Config, op_runner: R, http: reqwest::Client) -> Self {
        Self {
            config,
            op_runner,
            http,
            state: Mutex::new(BrokerInner::default()),
        }
    }

    /// Access the loaded configuration.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Access the underlying `OpRunner`.
    pub fn op_runner(&self) -> &R {
        &self.op_runner
    }

    /// Inspect non-secret runtime cache/session counts.
    pub fn status(&self) -> BrokerStatus {
        let now = Utc::now();
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.prune_expired(now);
        BrokerStatus {
            cached_per_call_entries: guard.per_call_cache.len(),
            active_aws_login_sessions: guard.aws_login_sessions.len(),
            active_aws_sso_sessions: guard.aws_sso_sessions.len(),
        }
    }

    /// Clear all cached credentials and in-memory rotation sessions (zeroizing secrets).
    pub fn clear_cache(&self) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.per_call_cache.clear();
        guard.aws_login_sessions.clear();
        guard.aws_sso_sessions.clear();
    }

    /// Fulfill a delivery-agnostic [`CredentialRequest`] at the current wall-clock time.
    pub async fn fulfill(&self, req: CredentialRequest) -> Result<CredentialResponse, BrokerError> {
        self.fulfill_at(req, Utc::now()).await
    }

    /// Fulfill a [`CredentialRequest`] using an explicit timestamp (for deterministic tests).
    pub async fn fulfill_at(
        &self,
        req: CredentialRequest,
        now: DateTime<Utc>,
    ) -> Result<CredentialResponse, BrokerError> {
        match req.kind {
            CredentialKind::Aws => {
                let creds = self
                    .get_aws_credentials_at(&req.profile, &req.caller, now)
                    .await?;
                Ok(CredentialResponse::Aws(creds))
            }
            CredentialKind::Gcp => {
                let token = self
                    .get_gcp_access_token_at(&req.profile, &req.caller, now)
                    .await?;
                Ok(CredentialResponse::Gcp(token))
            }
        }
    }

    /// Obtain short-lived AWS STS credentials for an `aws-sso` or `aws-login` profile.
    pub async fn get_aws_credentials(
        &self,
        profile_name: &str,
        caller: &CallerContext,
    ) -> Result<AwsCredentials, BrokerError> {
        self.get_aws_credentials_at(profile_name, caller, Utc::now())
            .await
    }

    /// Deterministic-time variant of [`Self::get_aws_credentials`].
    pub async fn get_aws_credentials_at(
        &self,
        profile_name: &str,
        caller: &CallerContext,
        now: DateTime<Utc>,
    ) -> Result<AwsCredentials, BrokerError> {
        let profile = self.config.profile(profile_name)?.clone();
        match profile {
            ProfileConfig::AwsSso(sso) => {
                if let Some(CachedValue::Aws(creds)) =
                    self.lookup_per_call_cache(&caller.caller_root_id, profile_name, now)
                {
                    return Ok(creds);
                }
                let creds = self
                    .exchange_aws_sso(profile_name, &sso, caller, now)
                    .await?;
                self.store_per_call_cache(
                    &caller.caller_root_id,
                    profile_name,
                    CachedValue::Aws(creds.clone()),
                    creds.expiration,
                    now,
                );
                Ok(creds)
            }
            ProfileConfig::AwsLogin(login) => {
                if let Some(CachedValue::Aws(creds)) =
                    self.lookup_per_call_cache(&caller.caller_root_id, profile_name, now)
                {
                    return Ok(creds);
                }
                let creds = self
                    .exchange_aws_login(profile_name, &login, caller, now)
                    .await?;
                self.store_per_call_cache(
                    &caller.caller_root_id,
                    profile_name,
                    CachedValue::Aws(creds.clone()),
                    creds.expiration,
                    now,
                );
                Ok(creds)
            }
            ProfileConfig::Gcp(_) => Err(BrokerError::ProfileKindMismatch {
                profile: profile_name.to_owned(),
                expected: "aws-sso or aws-login",
                actual: ProfileKind::Gcp.as_str(),
            }),
        }
    }

    /// Obtain a short-lived GCP access token (with optional SA impersonation).
    pub async fn get_gcp_access_token(
        &self,
        profile_name: &str,
        caller: &CallerContext,
    ) -> Result<GcpAccessToken, BrokerError> {
        self.get_gcp_access_token_at(profile_name, caller, Utc::now())
            .await
    }

    /// Deterministic-time variant of [`Self::get_gcp_access_token`].
    pub async fn get_gcp_access_token_at(
        &self,
        profile_name: &str,
        caller: &CallerContext,
        now: DateTime<Utc>,
    ) -> Result<GcpAccessToken, BrokerError> {
        let profile = self.config.profile(profile_name)?.clone();
        let gcp_profile = match profile {
            ProfileConfig::Gcp(p) => p,
            other => {
                return Err(BrokerError::ProfileKindMismatch {
                    profile: profile_name.to_owned(),
                    expected: ProfileKind::Gcp.as_str(),
                    actual: other.kind().as_str(),
                });
            }
        };

        if let Some(CachedValue::Gcp(token)) =
            self.lookup_per_call_cache(&caller.caller_root_id, profile_name, now)
        {
            return Ok(token);
        }

        let token = self
            .exchange_gcp(profile_name, &gcp_profile, caller, now)
            .await?;
        self.store_per_call_cache(
            &caller.caller_root_id,
            profile_name,
            CachedValue::Gcp(token.clone()),
            token.expires_at,
            now,
        );
        Ok(token)
    }

    async fn exchange_aws_sso(
        &self,
        profile_name: &str,
        profile: &AwsSsoProfile,
        caller: &CallerContext,
        now: DateTime<Utc>,
    ) -> Result<AwsCredentials, BrokerError> {
        let reason = caller.format_op_reason("aws-sso", profile_name);
        let raw_secret = self
            .op_runner
            .read_secret(&profile.cache_ref, &reason)
            .await?;
        let cache = AwsSsoCache::from_secret_json(&raw_secret)?;
        let seed_hash = cache.seed_fingerprint();

        // Check if broker memory already has a newer valid access token or rotated refresh token for this seed.
        let mem_session = {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.aws_sso_sessions.get(profile_name).and_then(|s| {
                if s.initial_seed_hash == seed_hash {
                    Some((
                        s.access_token.clone(),
                        s.access_expires_at,
                        s.refresh_token.clone(),
                    ))
                } else {
                    None
                }
            })
        };

        let active_access_token = if let Some((tok, exp, _)) = &mem_session
            && *exp > now + Duration::seconds(SSO_REFRESH_MARGIN_SECS)
        {
            tok.clone()
        } else if let Some((tok, _)) = cache.valid_access_token(now) {
            tok.clone()
        } else {
            let refresh_token = mem_session
                .as_ref()
                .and_then(|(_, _, rt)| rt.clone())
                .or_else(|| cache.refresh_token.clone())
                .ok_or_else(|| {
                    BrokerError::AwsSso(
                        "SSO accessToken expired and no refreshToken is available; re-run `op-reason-cloud login aws-sso`"
                            .to_owned(),
                    )
                })?;
            let client_id = cache.client_id.as_deref().ok_or_else(|| {
                BrokerError::AwsSso("SSO cache missing clientId for OIDC token refresh".to_owned())
            })?;
            let client_secret = cache.client_secret.as_ref().ok_or_else(|| {
                BrokerError::AwsSso(
                    "SSO cache missing clientSecret for OIDC token refresh".to_owned(),
                )
            })?;

            let refreshed = aws_sso::refresh_sso_oidc_token(
                &self.http,
                profile,
                client_id,
                client_secret,
                &refresh_token,
                now,
            )
            .await?;

            // Keep refreshed SSO token in broker memory (lock held briefly, no I/O).
            {
                let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                guard.aws_sso_sessions.insert(
                    profile_name.to_owned(),
                    AwsSsoSession {
                        initial_seed_hash: seed_hash,
                        access_token: refreshed.access_token.clone(),
                        access_expires_at: refreshed.expires_at,
                        refresh_token: refreshed.refresh_token.clone().or(Some(refresh_token)),
                    },
                );
            }

            refreshed.access_token
        };

        aws_sso::get_role_credentials(&self.http, profile, &active_access_token).await
    }

    async fn exchange_aws_login(
        &self,
        profile_name: &str,
        profile: &AwsLoginProfile,
        caller: &CallerContext,
        now: DateTime<Utc>,
    ) -> Result<AwsCredentials, BrokerError> {
        // Always read from 1Password on cache miss so op-reason enforces approval per caller root.
        let reason = caller.format_op_reason("aws-login", profile_name);
        let raw_secret = self
            .op_runner
            .read_secret(&profile.cache_ref, &reason)
            .await?;
        let cache = AwsLoginCache::from_secret_json(&raw_secret)?;
        let seed_hash = cache.refresh_token.sha256_fingerprint();

        // Select the in-memory rotated refresh token if this 1Password seed already has an active
        // (non-expired) session in daemon memory; otherwise start from the 1Password seed.
        let (active_refresh_token, existing_session_exp) = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.prune_expired(now);
            match guard.aws_login_sessions.get(profile_name) {
                Some(sess)
                    if sess.initial_seed_hash == seed_hash && sess.session_expires_at > now =>
                {
                    (
                        sess.rotated_refresh_token.clone(),
                        Some(sess.session_expires_at),
                    )
                }
                _ => {
                    // Seed changed (fresh login) or previous session expired -> drop old state.
                    guard.aws_login_sessions.remove(profile_name);
                    (cache.refresh_token.clone(), None)
                }
            }
        };

        let result = aws_login::exchange_refresh_token(
            &self.http,
            profile,
            cache.region.as_deref(),
            &cache.client_id,
            &active_refresh_token,
            &cache.dpop_key,
            now,
        )
        .await?;

        // Store rotated refresh token in memory ONLY (never write back to 1Password).
        if let Some(rotated) = result.rotated_refresh_token {
            let session_expires_at = existing_session_exp.unwrap_or_else(|| {
                now + Duration::seconds(profile.session_max_lifetime_secs as i64)
            });
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.aws_login_sessions.insert(
                profile_name.to_owned(),
                AwsLoginSession {
                    initial_seed_hash: seed_hash,
                    rotated_refresh_token: rotated,
                    session_expires_at,
                },
            );
        }

        Ok(result.credentials)
    }

    async fn exchange_gcp(
        &self,
        profile_name: &str,
        profile: &GcpProfile,
        caller: &CallerContext,
        now: DateTime<Utc>,
    ) -> Result<GcpAccessToken, BrokerError> {
        let action = if profile.impersonate_service_account.is_some() {
            "gcp-impersonate"
        } else {
            "gcp-oauth"
        };
        let reason = caller.format_op_reason(action, profile_name);
        let raw_secret = self
            .op_runner
            .read_secret(&profile.credentials_ref, &reason)
            .await?;
        let creds = GcpAuthorizedUser::from_secret_json(&raw_secret)?;
        gcp::obtain_gcp_token(&self.http, profile, &creds, now).await
    }

    fn lookup_per_call_cache(
        &self,
        caller_root_id: &str,
        profile_name: &str,
        now: DateTime<Utc>,
    ) -> Option<CachedValue> {
        if self.config.broker.cache_ttl_secs == 0 {
            return None;
        }
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.prune_expired(now);
        let key = (caller_root_id.to_owned(), profile_name.to_owned());
        guard
            .per_call_cache
            .get(&key)
            .filter(|entry| entry.cache_expires_at > now)
            .map(|entry| entry.value.clone())
    }

    fn store_per_call_cache(
        &self,
        caller_root_id: &str,
        profile_name: &str,
        value: CachedValue,
        token_expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) {
        if self.config.broker.cache_ttl_secs == 0 {
            return;
        }
        let max_by_ttl = now + Duration::seconds(self.config.broker.cache_ttl_secs as i64);
        let max_by_token = token_expires_at - Duration::seconds(CACHE_EXPIRY_MARGIN_SECS);
        let cache_expires_at = max_by_ttl.min(max_by_token);
        if cache_expires_at <= now {
            return;
        }
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.per_call_cache.insert(
            (caller_root_id.to_owned(), profile_name.to_owned()),
            CachedCredential {
                value,
                cache_expires_at,
            },
        );
    }
}
