use crate::config::AwsSsoProfile;
use crate::error::BrokerError;
use crate::secret::SecretString;
use chrono::{DateTime, Duration, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Safety margin before considering an SSO access token expired (5 minutes).
pub const SSO_REFRESH_MARGIN_SECS: i64 = 300;

/// Short-lived AWS STS credentials returned by the broker.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct AwsCredentials {
    pub access_key_id: String,
    pub secret_access_key: SecretString,
    pub session_token: SecretString,
    #[zeroize(skip)]
    pub expiration: DateTime<Utc>,
}

impl std::fmt::Debug for AwsCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsCredentials")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .field("session_token", &"[REDACTED]")
            .field("expiration", &self.expiration)
            .finish()
    }
}

impl AwsCredentials {
    /// Serialize to AWS CLI / SDK `credential_process` Version 1 JSON format.
    pub fn to_credential_process_json(&self) -> Result<String, BrokerError> {
        #[derive(Serialize)]
        #[serde(rename_all = "PascalCase")]
        struct Wire<'a> {
            version: u8,
            access_key_id: &'a str,
            secret_access_key: &'a str,
            session_token: &'a str,
            expiration: String,
        }

        let wire = Wire {
            version: 1,
            access_key_id: &self.access_key_id,
            secret_access_key: self.secret_access_key.expose_secret(),
            session_token: self.session_token.expose_secret(),
            expiration: self.expiration.to_rfc3339(),
        };
        serde_json::to_string(&wire).map_err(|e| {
            BrokerError::AwsSso(format!("failed to serialize credential_process JSON: {e}"))
        })
    }
}

/// SSO cache document stored in 1Password (compatible with `~/.aws/sso/cache/*.json`).
#[derive(Debug, Clone, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct AwsSsoCache {
    pub access_token: Option<SecretString>,
    #[zeroize(skip)]
    pub expires_at: Option<DateTime<Utc>>,
    pub refresh_token: Option<SecretString>,
    pub client_id: Option<String>,
    pub client_secret: Option<SecretString>,
    pub start_url: Option<String>,
    pub region: Option<String>,
}

impl AwsSsoCache {
    /// Parse an SSO cache JSON string stored in 1Password.
    pub fn from_secret_json(secret: &SecretString) -> Result<Self, BrokerError> {
        serde_json::from_str(secret.expose_secret()).map_err(|_| {
            BrokerError::AwsSso(
                "1Password SSO cache payload is not valid JSON matching AWS SSO cache schema"
                    .to_owned(),
            )
        })
    }

    /// Compute an in-memory fingerprint of the seed credentials to detect re-login.
    pub fn seed_fingerprint(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        if let Some(rt) = &self.refresh_token {
            hasher.update(b"rt:");
            hasher.update(rt.expose_secret().as_bytes());
        } else if let Some(at) = &self.access_token {
            hasher.update(b"at:");
            hasher.update(at.expose_secret().as_bytes());
        }
        if let Some(cid) = &self.client_id {
            hasher.update(b"|cid:");
            hasher.update(cid.as_bytes());
        }
        hasher.finalize().into()
    }

    /// Return a valid access token if present and outside the refresh safety margin.
    pub fn valid_access_token(&self, now: DateTime<Utc>) -> Option<(&SecretString, DateTime<Utc>)> {
        let token = self.access_token.as_ref()?;
        if token.is_empty() {
            return None;
        }
        let exp = self.expires_at?;
        if exp > now + Duration::seconds(SSO_REFRESH_MARGIN_SECS) {
            Some((token, exp))
        } else {
            None
        }
    }
}

/// Refreshed SSO OIDC token output.
///
/// Secret fields are wrapped in [`SecretString`], which zeroizes on drop.
#[derive(Debug, Clone)]
pub struct RefreshedSsoToken {
    pub access_token: SecretString,
    pub expires_at: DateTime<Utc>,
    pub refresh_token: Option<SecretString>,
}

/// Refresh an expired AWS SSO OIDC access token via `CreateToken`.
pub async fn refresh_sso_oidc_token(
    http: &reqwest::Client,
    profile: &AwsSsoProfile,
    client_id: &str,
    client_secret: &SecretString,
    refresh_token: &SecretString,
    now: DateTime<Utc>,
) -> Result<RefreshedSsoToken, BrokerError> {
    let base = profile
        .oidc_endpoint
        .as_deref()
        .map(|s| s.trim_end_matches('/').to_owned())
        .unwrap_or_else(|| format!("https://oidc.{}.amazonaws.com", profile.region));
    let url = format!("{base}/token");

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct CreateTokenReq<'a> {
        client_id: &'a str,
        client_secret: &'a str,
        grant_type: &'static str,
        refresh_token: &'a str,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct CreateTokenResp {
        access_token: SecretString,
        expires_in: i64,
        refresh_token: Option<SecretString>,
    }

    let body = CreateTokenReq {
        client_id,
        client_secret: client_secret.expose_secret(),
        grant_type: "refresh_token",
        refresh_token: refresh_token.expose_secret(),
    };

    let resp = http
        .post(&url)
        .json(&body)
        .send()
        .await
        .map_err(|e| BrokerError::Http(format!("SSO OIDC CreateToken request failed: {e}")))?;

    let status = resp.status();
    if !status.is_success() {
        return Err(BrokerError::AwsSso(format!(
            "SSO OIDC CreateToken returned HTTP {status} (re-run `op-reason-cloud login aws-sso` if your SSO session expired)"
        )));
    }

    let parsed: CreateTokenResp = resp.json().await.map_err(|_| {
        BrokerError::AwsSso("SSO OIDC CreateToken returned malformed JSON".to_owned())
    })?;

    Ok(RefreshedSsoToken {
        access_token: parsed.access_token,
        expires_at: now + Duration::seconds(parsed.expires_in.max(60)),
        refresh_token: parsed.refresh_token,
    })
}

/// Exchange an AWS SSO access token for temporary STS role credentials via `sso:GetRoleCredentials`.
pub async fn get_role_credentials(
    http: &reqwest::Client,
    profile: &AwsSsoProfile,
    access_token: &SecretString,
) -> Result<AwsCredentials, BrokerError> {
    let base = profile
        .sso_endpoint
        .as_deref()
        .map(|s| s.trim_end_matches('/').to_owned())
        .unwrap_or_else(|| format!("https://portal.sso.{}.amazonaws.com", profile.region));

    let mut url = url::Url::parse(&format!("{base}/federation/credentials"))
        .map_err(|e| BrokerError::AwsSso(format!("invalid SSO portal endpoint: {e}")))?;
    url.query_pairs_mut()
        .append_pair("account_id", &profile.account_id)
        .append_pair("role_name", &profile.role_name);

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct GetRoleCredentialsResp {
        role_credentials: RoleCredentials,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct RoleCredentials {
        access_key_id: String,
        secret_access_key: SecretString,
        session_token: SecretString,
        expiration: i64,
    }

    let resp = http
        .get(url)
        .header("x-amz-sso_bearer_token", access_token.expose_secret())
        .send()
        .await
        .map_err(|e| BrokerError::Http(format!("SSO GetRoleCredentials request failed: {e}")))?;

    let status = resp.status();
    if !status.is_success() {
        return Err(BrokerError::AwsSso(format!(
            "SSO GetRoleCredentials returned HTTP {status}"
        )));
    }

    let parsed: GetRoleCredentialsResp = resp.json().await.map_err(|_| {
        BrokerError::AwsSso("SSO GetRoleCredentials returned malformed JSON".to_owned())
    })?;

    let rc = parsed.role_credentials;
    let expiration = Utc
        .timestamp_millis_opt(rc.expiration)
        .single()
        .ok_or_else(|| BrokerError::AwsSso("invalid expiration timestamp from SSO".to_owned()))?;

    Ok(AwsCredentials {
        access_key_id: rc.access_key_id,
        secret_access_key: rc.secret_access_key,
        session_token: rc.session_token,
        expiration,
    })
}
