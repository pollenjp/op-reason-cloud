use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{Duration, Utc};
use op_reason_cloud_core::aws_login;
use op_reason_cloud_core::broker::CredentialBroker;
use op_reason_cloud_core::config::{Config, OpRef};
use op_reason_cloud_core::error::BrokerError;
use op_reason_cloud_core::op_runner::{BoxFuture, OpRunner};
use op_reason_cloud_core::reason::CallerContext;
use op_reason_cloud_core::secret::SecretString;
use p256::SecretKey;
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use p256::pkcs8::EncodePrivateKey;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Default)]
struct FakeOpRunner {
    secrets: Mutex<HashMap<String, SecretString>>,
    reads: Mutex<Vec<(String, String)>>,
    writes: Mutex<Vec<(String, String)>>,
}

impl FakeOpRunner {
    fn set(&self, op_ref: &str, value: impl Into<String>) {
        let mut guard = self.secrets.lock().unwrap_or_else(PoisonError::into_inner);
        guard.insert(op_ref.to_owned(), SecretString::new(value.into()));
    }

    fn read_count(&self) -> usize {
        self.reads
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    fn write_count(&self) -> usize {
        self.writes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    fn last_read_reason(&self) -> Option<String> {
        self.reads
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last()
            .map(|(_, reason)| reason.clone())
    }
}

impl OpRunner for FakeOpRunner {
    fn read_secret<'a>(
        &'a self,
        op_ref: &'a OpRef,
        reason: &'a str,
    ) -> BoxFuture<'a, Result<SecretString, BrokerError>> {
        Box::pin(async move {
            {
                let mut reads = self.reads.lock().unwrap_or_else(PoisonError::into_inner);
                reads.push((op_ref.as_str().to_owned(), reason.to_owned()));
            }
            let secrets = self.secrets.lock().unwrap_or_else(PoisonError::into_inner);
            secrets
                .get(op_ref.as_str())
                .cloned()
                .ok_or_else(|| BrokerError::OpRunner(format!("missing fake item {op_ref}")))
        })
    }

    fn write_secret<'a>(
        &'a self,
        op_ref: &'a OpRef,
        value: &'a SecretString,
        reason: &'a str,
    ) -> BoxFuture<'a, Result<(), BrokerError>> {
        Box::pin(async move {
            {
                let mut writes = self.writes.lock().unwrap_or_else(PoisonError::into_inner);
                writes.push((op_ref.as_str().to_owned(), reason.to_owned()));
            }
            let mut secrets = self.secrets.lock().unwrap_or_else(PoisonError::into_inner);
            secrets.insert(op_ref.as_str().to_owned(), value.clone());
            Ok(())
        })
    }
}

#[derive(Debug, Clone)]
struct RecordedHttpRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: String,
}

type MockHandler = Arc<dyn Fn(&RecordedHttpRequest) -> (u16, String) + Send + Sync + 'static>;

async fn spawn_mock_http(handler: MockHandler) -> (String, Arc<Mutex<Vec<RecordedHttpRequest>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = Arc::clone(&recorded);

    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let handler = Arc::clone(&handler);
            let recorded = Arc::clone(&recorded_clone);
            tokio::spawn(async move {
                let Some(req) = read_http_request(&mut socket).await else {
                    return;
                };
                {
                    let mut guard = recorded.lock().unwrap_or_else(PoisonError::into_inner);
                    guard.push(req.clone());
                }
                let (status, resp_body) = handler(&req);
                let reason = match status {
                    200 => "OK",
                    400 => "Bad Request",
                    401 => "Unauthorized",
                    403 => "Forbidden",
                    _ => "Error",
                };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            });
        }
    });

    (format!("http://{addr}"), recorded)
}

async fn read_http_request(socket: &mut tokio::net::TcpStream) -> Option<RecordedHttpRequest> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = socket.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }
    let header_text = String::from_utf8_lossy(&buf[..header_end - 4]);
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let target = parts.next()?.to_owned();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    while buf.len() - header_end < content_len {
        let n = socket.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = String::from_utf8_lossy(&buf[header_end..header_end + content_len]).to_string();

    Some(RecordedHttpRequest {
        method,
        target,
        headers,
        body,
    })
}

#[tokio::test]
async fn aws_sso_refreshes_expired_token_and_caches_per_caller() {
    let now = Utc::now();
    let exp_ms = (now + Duration::hours(1)).timestamp_millis();

    let handler: MockHandler = Arc::new(move |req| {
        if req.method == "POST" && req.target == "/token" {
            let body: serde_json::Value = serde_json::from_str(&req.body).unwrap();
            assert_eq!(body["grantType"], "refresh_token");
            assert_eq!(body["refreshToken"], "sso-refresh-initial");
            (
                200,
                serde_json::json!({
                    "accessToken": "sso-access-refreshed",
                    "expiresIn": 3600,
                    "refreshToken": "sso-refresh-rotated"
                })
                .to_string(),
            )
        } else if req.method == "GET" && req.target.starts_with("/federation/credentials") {
            assert_eq!(
                req.headers
                    .get("x-amz-sso_bearer_token")
                    .map(String::as_str),
                Some("sso-access-refreshed")
            );
            assert!(req.target.contains("account_id=123456789012"));
            assert!(req.target.contains("role_name=DeveloperReadOnly"));
            (
                200,
                serde_json::json!({
                    "roleCredentials": {
                        "accessKeyId": "ASIAEXAMPLEKEYID",
                        "secretAccessKey": "example-secret-key",
                        "sessionToken": "example-session-token",
                        "expiration": exp_ms
                    }
                })
                .to_string(),
            )
        } else {
            (404, "{}".to_owned())
        }
    });

    let (base_url, recorded) = spawn_mock_http(handler).await;
    let toml = format!(
        r#"
[broker]
cache_ttl_secs = 300

[profiles.aws-dev]
kind = "aws-sso"
cache_ref = "op://Private/aws-sso-example/cache_json"
region = "ap-northeast-1"
account_id = "123456789012"
role_name = "DeveloperReadOnly"
oidc_endpoint = "{base_url}"
sso_endpoint = "{base_url}"
"#
    );
    let config = Config::from_toml_str(&toml).unwrap();
    let op = Arc::new(FakeOpRunner::default());
    op.set(
        "op://Private/aws-sso-example/cache_json",
        serde_json::json!({
            "accessToken": "sso-access-expired",
            "expiresAt": (now - Duration::minutes(10)).to_rfc3339(),
            "refreshToken": "sso-refresh-initial",
            "clientId": "example-client-id",
            "clientSecret": "example-client-secret",
            "region": "ap-northeast-1"
        })
        .to_string(),
    );

    let broker = CredentialBroker::new(config, Arc::clone(&op)).unwrap();
    let caller_a = CallerContext::for_test("caller-a", Some("pct:List%20S3%20buckets"));

    let creds1 = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        broker.get_aws_credentials_at("aws-dev", &caller_a, now),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(creds1.access_key_id, "ASIAEXAMPLEKEYID");
    assert_eq!(op.read_count(), 1);
    assert!(op.last_read_reason().unwrap().contains("List S3 buckets"));

    let cp_json: serde_json::Value =
        serde_json::from_str(&creds1.to_credential_process_json().unwrap()).unwrap();
    assert_eq!(cp_json["Version"], 1);
    assert_eq!(cp_json["AccessKeyId"], "ASIAEXAMPLEKEYID");
    assert_eq!(cp_json["SecretAccessKey"], "example-secret-key");
    assert_eq!(cp_json["SessionToken"], "example-session-token");

    let creds2 = broker
        .get_aws_credentials_at("aws-dev", &caller_a, now + Duration::seconds(10))
        .await
        .unwrap();
    assert_eq!(creds2.access_key_id, "ASIAEXAMPLEKEYID");
    assert_eq!(op.read_count(), 1);
    assert_eq!(recorded.lock().unwrap().len(), 2);

    let caller_b = CallerContext::for_test("caller-b", Some("Inspect CloudWatch logs"));
    let _creds3 = broker
        .get_aws_credentials_at("aws-dev", &caller_b, now + Duration::seconds(20))
        .await
        .unwrap();
    assert_eq!(op.read_count(), 2);
    assert_eq!(recorded.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn aws_login_verifies_dpop_and_rotates_refresh_token_in_memory_without_1password_writeback() {
    let sk = SecretKey::from_slice(&[42u8; 32]).unwrap();
    let vk = VerifyingKey::from(sk.public_key());
    let dpop_pem = sk
        .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
        .unwrap()
        .to_string();

    let call_num = Arc::new(Mutex::new(0usize));
    let call_num_for_handler = Arc::clone(&call_num);

    let handler: MockHandler = Arc::new(move |req| {
        assert_eq!(req.method, "POST");
        assert_eq!(req.target, "/v1/token");

        let dpop = req.headers.get("dpop").expect("DPoP header required");
        let parts: Vec<&str> = dpop.split('.').collect();
        assert_eq!(parts.len(), 3);
        let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        let sig = Signature::from_slice(&sig_bytes).unwrap();
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        vk.verify(signing_input.as_bytes(), &sig)
            .expect("DPoP ES256 signature must verify");

        let body: serde_json::Value = serde_json::from_str(&req.body).unwrap();
        assert_eq!(body["grant_type"], "refresh_token");
        assert_eq!(body["client_id"], "arn:aws:signin:::devtools/same-device");

        let n = {
            let mut g = call_num_for_handler.lock().unwrap();
            *g += 1;
            *g
        };

        let expected_rt = match n {
            1 => "rt-initial-from-1password",
            2 => "rt-rotated-1",
            3 => "rt-fresh-after-relogin",
            _ => panic!("unexpected call {n}"),
        };
        assert_eq!(body["refresh_token"], expected_rt);

        let next_rt = format!("rt-rotated-{n}");
        (
            200,
            serde_json::json!({
                "access_token": {
                    "accessKeyId": format!("ASIAKEY{n}"),
                    "secretAccessKey": format!("secret-{n}"),
                    "sessionToken": format!("session-{n}")
                },
                "token_type": "aws_sigv4",
                "expires_in": 900,
                "refresh_token": next_rt
            })
            .to_string(),
        )
    });

    let (base_url, _) = spawn_mock_http(handler).await;
    let toml = format!(
        r#"
[broker]
cache_ttl_secs = 300

[profiles.aws-root]
kind = "aws-login"
cache_ref = "op://Private/aws-login-example/cache_json"
region = "us-east-1"
session_max_lifetime_secs = 43200
signin_endpoint = "{base_url}/v1/token"
"#
    );
    let config = Config::from_toml_str(&toml).unwrap();
    let op = Arc::new(FakeOpRunner::default());
    op.set(
        "op://Private/aws-login-example/cache_json",
        serde_json::json!({
            "refreshToken": "rt-initial-from-1password",
            "dpopKey": dpop_pem,
            "clientId": "arn:aws:signin:::devtools/same-device",
            "region": "us-east-1"
        })
        .to_string(),
    );

    let broker = CredentialBroker::new(config, Arc::clone(&op)).unwrap();
    let t0 = Utc::now();

    let c1 = broker
        .get_aws_credentials_at("aws-root", &CallerContext::for_test("caller-1", None), t0)
        .await
        .unwrap();
    assert_eq!(c1.access_key_id, "ASIAKEY1");
    assert_eq!(op.read_count(), 1);
    assert_eq!(op.write_count(), 0);
    assert_eq!(broker.status().active_aws_login_sessions, 1);

    let c2 = broker
        .get_aws_credentials_at(
            "aws-root",
            &CallerContext::for_test("caller-2", None),
            t0 + Duration::minutes(20),
        )
        .await
        .unwrap();
    assert_eq!(c2.access_key_id, "ASIAKEY2");
    assert_eq!(op.read_count(), 2);
    assert_eq!(op.write_count(), 0);

    op.set(
        "op://Private/aws-login-example/cache_json",
        serde_json::json!({
            "refreshToken": "rt-fresh-after-relogin",
            "dpopKey": dpop_pem,
            "clientId": "arn:aws:signin:::devtools/same-device",
            "region": "us-east-1"
        })
        .to_string(),
    );

    let c3 = broker
        .get_aws_credentials_at(
            "aws-root",
            &CallerContext::for_test("caller-3", None),
            t0 + Duration::minutes(25),
        )
        .await
        .unwrap();
    assert_eq!(c3.access_key_id, "ASIAKEY3");
    assert_eq!(op.write_count(), 0);

    op.set(
        "op://Private/aws-login-example/cache_json",
        "not-json-TOP-SECRET-LEAK-CHECK-9999",
    );
    let err = broker
        .get_aws_credentials_at(
            "aws-root",
            &CallerContext::for_test("caller-4", None),
            t0 + Duration::hours(13),
        )
        .await
        .unwrap_err();
    assert!(!err.to_string().contains("TOP-SECRET-LEAK-CHECK-9999"));

    let _ = aws_login::resolve_signin_endpoint(
        match broker.config().profile("aws-root").unwrap() {
            op_reason_cloud_core::ProfileConfig::AwsLogin(p) => p,
            _ => unreachable!(),
        },
        None,
    );
}

#[tokio::test]
async fn aws_login_expires_memory_rotation_after_session_max_lifetime() {
    let sk = SecretKey::from_slice(&[99u8; 32]).unwrap();
    let dpop_pem = sk
        .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
        .unwrap()
        .to_string();

    let seen_tokens = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_for_handler = Arc::clone(&seen_tokens);

    let handler: MockHandler = Arc::new(move |req| {
        let body: serde_json::Value = serde_json::from_str(&req.body).unwrap();
        let rt = body["refresh_token"].as_str().unwrap().to_owned();
        seen_for_handler.lock().unwrap().push(rt);
        (
            200,
            serde_json::json!({
                "access_token": {
                    "accessKeyId": "ASIAEXPTEST",
                    "secretAccessKey": "sec-exp",
                    "sessionToken": "tok-exp"
                },
                "expires_in": 900,
                "refresh_token": "rt-rotated-mem"
            })
            .to_string(),
        )
    });

    let (base_url, _) = spawn_mock_http(handler).await;
    let toml = format!(
        r#"
[profiles.aws-root]
kind = "aws-login"
cache_ref = "op://Private/aws-login-exp/cache_json"
region = "us-east-1"
session_max_lifetime_secs = 3600
signin_endpoint = "{base_url}/v1/token"
"#
    );
    let config = Config::from_toml_str(&toml).unwrap();
    let op = Arc::new(FakeOpRunner::default());
    op.set(
        "op://Private/aws-login-exp/cache_json",
        serde_json::json!({
            "refreshToken": "rt-seed",
            "dpopKey": dpop_pem,
            "clientId": "arn:aws:signin:::devtools/same-device"
        })
        .to_string(),
    );

    let broker = CredentialBroker::new(config, op).unwrap();
    let t0 = Utc::now();

    broker
        .get_aws_credentials_at("aws-root", &CallerContext::for_test("c1", None), t0)
        .await
        .unwrap();
    broker
        .get_aws_credentials_at(
            "aws-root",
            &CallerContext::for_test("c2", None),
            t0 + Duration::minutes(30),
        )
        .await
        .unwrap();
    broker
        .get_aws_credentials_at(
            "aws-root",
            &CallerContext::for_test("c3", None),
            t0 + Duration::minutes(61),
        )
        .await
        .unwrap();

    let recorded = seen_tokens.lock().unwrap().clone();
    assert_eq!(recorded, vec!["rt-seed", "rt-rotated-mem", "rt-seed"]);
}
