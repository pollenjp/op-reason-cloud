use crate::aws_sso::AwsCredentials;
use crate::config::AwsLoginProfile;
use crate::error::BrokerError;
use crate::secret::SecretString;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use p256::SecretKey;
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use p256::pkcs8::DecodePrivateKey;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Default short-lived STS lifetime returned by AWS Sign-In `CreateOAuth2Token` (15 minutes).
const DEFAULT_LOGIN_TOKEN_EXPIRES_IN_SECS: i64 = 900;

/// `aws login` cache document stored in 1Password (compatible with `~/.aws/login/cache/*.json`).
#[derive(Debug, Clone, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct AwsLoginCache {
    #[serde(rename = "refreshToken", alias = "refresh_token")]
    pub refresh_token: SecretString,
    #[serde(rename = "dpopKey", alias = "dpop_key")]
    pub dpop_key: SecretString,
    #[serde(rename = "clientId", alias = "client_id")]
    pub client_id: String,
    #[serde(default)]
    pub region: Option<String>,
}

impl AwsLoginCache {
    /// Parse an `aws login` cache JSON string from 1Password.
    pub fn from_secret_json(secret: &SecretString) -> Result<Self, BrokerError> {
        let parsed: Self = serde_json::from_str(secret.expose_secret()).map_err(|_| {
            BrokerError::AwsLogin(
                "1Password AWS Login cache payload is not valid JSON matching `aws login` cache schema"
                    .to_owned(),
            )
        })?;
        if parsed.refresh_token.is_empty()
            || parsed.dpop_key.is_empty()
            || parsed.client_id.is_empty()
        {
            return Err(BrokerError::AwsLogin(
                "AWS Login cache JSON must include non-empty refreshToken, dpopKey, and clientId"
                    .to_owned(),
            ));
        }
        Ok(parsed)
    }
}

/// Output of an AWS Sign-In `CreateOAuth2Token` refresh exchange.
///
/// Secret fields (`AwsCredentials`, `SecretString`) individually zeroize on drop.
#[derive(Debug, Clone)]
pub struct AwsLoginExchangeResult {
    pub credentials: AwsCredentials,
    /// Rotated `refresh_token` returned by AWS Sign-In, kept in broker memory only.
    pub rotated_refresh_token: Option<SecretString>,
}

/// Parse a PEM-encoded P-256 private key (supports both PKCS#8 `PRIVATE KEY` and SEC1 `EC PRIVATE KEY`).
pub fn parse_p256_signing_key(pem: &SecretString) -> Result<SigningKey, BrokerError> {
    let text = pem.expose_secret().trim();
    if let Ok(key) = SigningKey::from_pkcs8_pem(text) {
        return Ok(key);
    }
    if let Ok(secret_key) = SecretKey::from_sec1_pem(text) {
        return Ok(SigningKey::from(secret_key));
    }
    Err(BrokerError::Dpop(
        "dpopKey must be a valid P-256 private key in PKCS#8 or SEC1 PEM format".to_owned(),
    ))
}

/// Build an RFC 9449 DPoP Proof JWT (`typ = "dpop+jwt"`, `alg = "ES256"`) signed with
/// the client's P-256 DPoP private key.
pub fn build_dpop_proof(
    dpop_key_pem: &SecretString,
    http_method: &str,
    endpoint_url: &str,
    now: DateTime<Utc>,
) -> Result<String, BrokerError> {
    let signing_key = parse_p256_signing_key(dpop_key_pem)?;
    let verifying_key = signing_key.verifying_key();
    let encoded_point = verifying_key.to_encoded_point(false);
    let x = encoded_point.x().ok_or_else(|| {
        BrokerError::Dpop("failed to extract P-256 public key X coordinate".to_owned())
    })?;
    let y = encoded_point.y().ok_or_else(|| {
        BrokerError::Dpop("failed to extract P-256 public key Y coordinate".to_owned())
    })?;

    let mut parsed_url = url::Url::parse(endpoint_url)
        .map_err(|e| BrokerError::Dpop(format!("invalid endpoint URL for DPoP htu: {e}")))?;
    // RFC 9449 §4.2: htu excludes query and fragment parts.
    parsed_url.set_query(None);
    parsed_url.set_fragment(None);
    let htu = parsed_url.to_string();

    #[derive(Serialize)]
    struct EcJwk {
        crv: &'static str,
        kty: &'static str,
        x: String,
        y: String,
    }

    #[derive(Serialize)]
    struct DpopHeader {
        alg: &'static str,
        jwk: EcJwk,
        typ: &'static str,
    }

    #[derive(Serialize)]
    struct DpopClaims<'a> {
        htm: &'a str,
        htu: &'a str,
        iat: i64,
        jti: String,
    }

    let header = DpopHeader {
        alg: "ES256",
        jwk: EcJwk {
            crv: "P-256",
            kty: "EC",
            x: URL_SAFE_NO_PAD.encode(x),
            y: URL_SAFE_NO_PAD.encode(y),
        },
        typ: "dpop+jwt",
    };

    let claims = DpopClaims {
        htm: http_method,
        htu: &htu,
        iat: now.timestamp(),
        jti: Uuid::new_v4().to_string(),
    };

    let header_json = serde_json::to_vec(&header)
        .map_err(|e| BrokerError::Dpop(format!("failed to encode DPoP header: {e}")))?;
    let claims_json = serde_json::to_vec(&claims)
        .map_err(|e| BrokerError::Dpop(format!("failed to encode DPoP claims: {e}")))?;

    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header_json),
        URL_SAFE_NO_PAD.encode(claims_json)
    );

    // ES256 JWS signature is IEEE P1363 raw 64-byte (r || s).
    let signature: Signature = signing_key.sign(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(signature.to_bytes());
    Ok(format!("{signing_input}.{sig_b64}"))
}

/// Resolve the AWS Sign-In `CreateOAuth2Token` endpoint for a profile.
pub fn resolve_signin_endpoint(profile: &AwsLoginProfile, cache_region: Option<&str>) -> String {
    if let Some(custom) = &profile.signin_endpoint {
        let trimmed = custom.trim_end_matches('/');
        if trimmed.ends_with("/v1/token") {
            return trimmed.to_owned();
        }
        return format!("{trimmed}/v1/token");
    }
    let region = cache_region
        .filter(|r| !r.trim().is_empty())
        .unwrap_or(&profile.region);
    format!("https://{region}.signin.aws.amazon.com/v1/token")
}

/// Exchange an AWS Login `refresh_token` for 15-minute STS credentials using
/// RFC 9449 DPoP proof signing (`POST /v1/token`, `CreateOAuth2Token`).
pub async fn exchange_refresh_token(
    http: &reqwest::Client,
    profile: &AwsLoginProfile,
    cache_region: Option<&str>,
    client_id: &str,
    active_refresh_token: &SecretString,
    dpop_key_pem: &SecretString,
    now: DateTime<Utc>,
) -> Result<AwsLoginExchangeResult, BrokerError> {
    let endpoint = resolve_signin_endpoint(profile, cache_region);
    let dpop_proof = build_dpop_proof(dpop_key_pem, "POST", &endpoint, now)?;

    #[derive(Serialize)]
    struct TokenReq<'a> {
        client_id: &'a str,
        grant_type: &'static str,
        refresh_token: &'a str,
    }

    let body = TokenReq {
        client_id,
        grant_type: "refresh_token",
        refresh_token: active_refresh_token.expose_secret(),
    };

    let resp = http
        .post(&endpoint)
        .header("DPoP", dpop_proof)
        .json(&body)
        .send()
        .await
        .map_err(|e| {
            BrokerError::Http(format!("AWS Sign-In CreateOAuth2Token request failed: {e}"))
        })?;

    let status = resp.status();
    if !status.is_success() {
        return Err(BrokerError::AwsLogin(format!(
            "AWS Sign-In CreateOAuth2Token returned HTTP {status} (re-run `op-reason-cloud login aws` if the 12-hour session expired)"
        )));
    }

    let wire: WireTokenResp = resp.json().await.map_err(|_| {
        BrokerError::AwsLogin("AWS Sign-In CreateOAuth2Token returned malformed JSON".to_owned())
    })?;
    let payload = wire.into_payload()?;

    let expires_in = payload
        .expires_in
        .unwrap_or(DEFAULT_LOGIN_TOKEN_EXPIRES_IN_SECS)
        .max(60);
    let expiration = now + Duration::seconds(expires_in);

    Ok(AwsLoginExchangeResult {
        credentials: AwsCredentials {
            access_key_id: payload.access_token.access_key_id,
            secret_access_key: payload.access_token.secret_access_key,
            session_token: payload.access_token.session_token,
            expiration,
        },
        rotated_refresh_token: payload.refresh_token.filter(|rt| !rt.is_empty()),
    })
}

#[derive(Deserialize)]
#[serde(untagged)]
enum WireTokenResp {
    Wrapped {
        #[serde(rename = "tokenOutput")]
        token_output: TokenPayload,
    },
    Direct(TokenPayload),
}

impl WireTokenResp {
    fn into_payload(self) -> Result<TokenPayload, BrokerError> {
        match self {
            Self::Wrapped { token_output } => Ok(token_output),
            Self::Direct(p) => Ok(p),
        }
    }
}

#[derive(Deserialize)]
struct TokenPayload {
    #[serde(rename = "access_token", alias = "accessToken")]
    access_token: LoginAccessToken,
    #[serde(rename = "expires_in", alias = "expiresIn")]
    expires_in: Option<i64>,
    #[serde(rename = "refresh_token", alias = "refreshToken")]
    refresh_token: Option<SecretString>,
}

#[derive(Deserialize)]
struct LoginAccessToken {
    #[serde(rename = "accessKeyId", alias = "access_key_id")]
    access_key_id: String,
    #[serde(rename = "secretAccessKey", alias = "secret_access_key")]
    secret_access_key: SecretString,
    #[serde(rename = "sessionToken", alias = "session_token")]
    session_token: SecretString,
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{VerifyingKey, signature::Verifier};
    use p256::pkcs8::EncodePrivateKey;

    #[test]
    fn dpop_proof_has_valid_rfc9449_structure_and_verifiable_es256_signature() {
        let sk = SecretKey::from_slice(&[7u8; 32]).unwrap();
        let pem = SecretString::new(
            sk.to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
                .unwrap()
                .to_string(),
        );
        let now = Utc::now();
        let proof = build_dpop_proof(
            &pem,
            "POST",
            "https://us-east-1.signin.aws.amazon.com/v1/token?foo=bar#frag",
            now,
        )
        .unwrap();

        let parts: Vec<&str> = proof.split('.').collect();
        assert_eq!(parts.len(), 3);

        let header: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        assert_eq!(header["typ"], "dpop+jwt");
        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["jwk"]["kty"], "EC");
        assert_eq!(header["jwk"]["crv"], "P-256");

        let payload: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(payload["htm"], "POST");
        assert_eq!(
            payload["htu"],
            "https://us-east-1.signin.aws.amazon.com/v1/token"
        );
        assert_eq!(payload["iat"], now.timestamp());
        assert!(payload["jti"].as_str().is_some_and(|s| !s.is_empty()));

        // Verify signature against public key
        let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        assert_eq!(sig_bytes.len(), 64);
        let sig = Signature::from_slice(&sig_bytes).unwrap();
        let vk = VerifyingKey::from(sk.public_key());
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        vk.verify(signing_input.as_bytes(), &sig).unwrap();
    }
}
