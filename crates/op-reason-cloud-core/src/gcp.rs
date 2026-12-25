use crate::config::GcpProfile;
use crate::error::BrokerError;
use crate::secret::SecretString;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Default Google OAuth2 token endpoint.
pub const DEFAULT_GCP_OAUTH_TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";

/// Default Google IAM Credentials API base URL.
pub const DEFAULT_GCP_IAM_CREDENTIALS_ENDPOINT: &str = "https://iamcredentials.googleapis.com";

/// Authorized-user OAuth credentials JSON stored in 1Password
/// (compatible with `gcloud auth application-default login` schema).
#[derive(Debug, Clone, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct GcpAuthorizedUser {
    pub refresh_token: SecretString,
    pub client_id: String,
    pub client_secret: SecretString,
    #[serde(default)]
    pub quota_project_id: Option<String>,
}

impl GcpAuthorizedUser {
    /// Parse authorized-user JSON from 1Password.
    pub fn from_secret_json(secret: &SecretString) -> Result<Self, BrokerError> {
        let parsed: Self = serde_json::from_str(secret.expose_secret()).map_err(|_| {
            BrokerError::Gcp(
                "1Password GCP credentials payload is not valid authorized_user JSON".to_owned(),
            )
        })?;
        if parsed.refresh_token.is_empty()
            || parsed.client_id.is_empty()
            || parsed.client_secret.is_empty()
        {
            return Err(BrokerError::Gcp(
                "GCP credentials JSON must include non-empty refresh_token, client_id, and client_secret"
                    .to_owned(),
            ));
        }
        Ok(parsed)
    }
}

/// Short-lived GCP OAuth2 access token returned by the broker.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct GcpAccessToken {
    pub access_token: SecretString,
    #[zeroize(skip)]
    pub expires_at: DateTime<Utc>,
    pub impersonated_service_account: Option<String>,
    pub quota_project_id: Option<String>,
}

impl std::fmt::Debug for GcpAccessToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GcpAccessToken")
            .field("access_token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field(
                "impersonated_service_account",
                &self.impersonated_service_account,
            )
            .field("quota_project_id", &self.quota_project_id)
            .finish()
    }
}

/// Exchange a GCP authorized-user `refresh_token` for a short-lived user access token,
/// and if `impersonate_service_account` is configured, exchange that user token inside
/// the broker for a short-lived Service Account access token and immediately zeroize/drop
/// the user token so it never reaches any child process.
pub async fn obtain_gcp_token(
    http: &reqwest::Client,
    profile: &GcpProfile,
    creds: &GcpAuthorizedUser,
    now: DateTime<Utc>,
) -> Result<GcpAccessToken, BrokerError> {
    let (user_access_token, user_expires_at) =
        exchange_user_oauth_token(http, profile, creds, now).await?;

    let quota_project_id = profile
        .quota_project_id
        .clone()
        .or_else(|| creds.quota_project_id.clone());

    if let Some(sa_email) = &profile.impersonate_service_account {
        let sa_result = impersonate_service_account(
            http,
            profile,
            &user_access_token,
            sa_email,
            &profile.scopes,
            profile.token_lifetime_secs,
        )
        .await;
        // Explicitly drop (and zeroize) the user's broader OAuth token immediately.
        drop(user_access_token);
        let mut token = sa_result?;
        token.quota_project_id = quota_project_id;
        Ok(token)
    } else {
        Ok(GcpAccessToken {
            access_token: user_access_token,
            expires_at: user_expires_at,
            impersonated_service_account: None,
            quota_project_id,
        })
    }
}

/// Exchange an authorized-user `refresh_token` at `oauth2.googleapis.com/token`.
async fn exchange_user_oauth_token(
    http: &reqwest::Client,
    profile: &GcpProfile,
    creds: &GcpAuthorizedUser,
    now: DateTime<Utc>,
) -> Result<(SecretString, DateTime<Utc>), BrokerError> {
    let endpoint = profile
        .oauth_token_endpoint
        .as_deref()
        .unwrap_or(DEFAULT_GCP_OAUTH_TOKEN_ENDPOINT);

    #[derive(Deserialize)]
    struct OAuthTokenResp {
        access_token: SecretString,
        expires_in: i64,
    }

    let form_params = [
        ("grant_type", "refresh_token"),
        ("client_id", creds.client_id.as_str()),
        ("client_secret", creds.client_secret.expose_secret()),
        ("refresh_token", creds.refresh_token.expose_secret()),
    ];

    let resp = http
        .post(endpoint)
        .form(&form_params)
        .send()
        .await
        .map_err(|e| BrokerError::Http(format!("GCP OAuth2 token exchange failed: {e}")))?;

    let status = resp.status();
    if !status.is_success() {
        return Err(BrokerError::Gcp(format!(
            "GCP OAuth2 token endpoint returned HTTP {status} (re-run `op-reason-cloud login gcp` if refresh_token was revoked)"
        )));
    }

    let parsed: OAuthTokenResp = resp.json().await.map_err(|_| {
        BrokerError::Gcp("GCP OAuth2 token endpoint returned malformed JSON".to_owned())
    })?;

    let expires_at = now + Duration::seconds(parsed.expires_in.max(60));
    Ok((parsed.access_token, expires_at))
}

/// Call IAM Credentials API `:generateAccessToken` for a target Service Account.
async fn impersonate_service_account(
    http: &reqwest::Client,
    profile: &GcpProfile,
    user_access_token: &SecretString,
    service_account: &str,
    scopes: &[String],
    lifetime_secs: u64,
) -> Result<GcpAccessToken, BrokerError> {
    let base = profile
        .iam_credentials_endpoint
        .as_deref()
        .unwrap_or(DEFAULT_GCP_IAM_CREDENTIALS_ENDPOINT)
        .trim_end_matches('/');

    let url = format!("{base}/v1/projects/-/serviceAccounts/{service_account}:generateAccessToken");

    #[derive(Serialize)]
    struct GenerateAccessTokenReq<'a> {
        scope: &'a [String],
        lifetime: String,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct GenerateAccessTokenResp {
        access_token: SecretString,
        expire_time: DateTime<Utc>,
    }

    let req_body = GenerateAccessTokenReq {
        scope: scopes,
        lifetime: format!("{lifetime_secs}s"),
    };

    let resp = http
        .post(&url)
        .bearer_auth(user_access_token.expose_secret())
        .json(&req_body)
        .send()
        .await
        .map_err(|e| {
            BrokerError::Http(format!(
                "GCP IAM Credentials generateAccessToken request failed: {e}"
            ))
        })?;

    let status = resp.status();
    if !status.is_success() {
        return Err(BrokerError::Gcp(format!(
            "GCP IAM Credentials generateAccessToken for '{service_account}' returned HTTP {status}"
        )));
    }

    let parsed: GenerateAccessTokenResp = resp.json().await.map_err(|_| {
        BrokerError::Gcp(
            "GCP IAM Credentials generateAccessToken returned malformed JSON".to_owned(),
        )
    })?;

    Ok(GcpAccessToken {
        access_token: parsed.access_token,
        expires_at: parsed.expire_time,
        impersonated_service_account: Some(service_account.to_owned()),
        quota_project_id: None,
    })
}
