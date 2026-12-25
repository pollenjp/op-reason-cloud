# op-reason-cloud Design Specification

Date: 2026-12-26
Status: Approved (Initial Implementation — v0.1)
Repository: `https://github.com/pollenjp/op-reason-cloud`

## 1. Problem Statement & Threat Model

Standard cloud CLI authentication flows write long-lived, reusable credentials in plaintext under the user's home directory:

- `aws sso login` writes `~/.aws/sso/cache/*.json` containing `accessToken`, `refreshToken`, `clientId`, and `clientSecret`.
- `aws login` writes `~/.aws/login/cache/*.json` containing short-lived `accessToken` credentials alongside the reusable `refreshToken` and the P-256 `dpopKey` private key PEM, rewriting the file on every 15-minute refresh.
- `gcloud auth login` writes SQLite databases (`credentials.db`, `access_tokens.db`) containing OAuth refresh tokens.
- `gcloud auth application-default login` writes `~/.config/gcloud/application_default_credentials.json` containing the user's OAuth `refresh_token`.

When AI coding agents, build scripts, or third-party tools run in the same user session, any process with standard user privileges can silently read those files and exfiltrate reusable refresh tokens or invoke cloud APIs without human visibility.

### Security Goals

1. **No plaintext long-lived credentials on disk**: Long-lived source credentials (`refreshToken`, `dpopKey`, `clientSecret`, OAuth `refresh_token`) live only in 1Password. Configuration files (`config.toml`) store only `op://` secret references and non-secret metadata.
2. **Explicit, reason-bearing user approval via `op-reason`**: Every new caller invocation requires approval through `op-reason`, showing the reason (`OPREASON_CLOUD_REASON`), source (`OPREASON_CLOUD_REASON_SOURCE`), and caller context.
3. **Never expose source keys to target processes**: The broker performs token refresh, DPoP signing, and service-account impersonation inside the broker process. Target CLIs (`aws`, `gcloud`, `terraform`) receive only short-lived access tokens or temporary STS credentials.
4. **Least-privilege GCP tokens**: When `impersonate_service_account` is configured, the user's broader OAuth access token is exchanged inside the broker for a short-lived Service Account access token and immediately zeroized/dropped; child processes never see the user's own OAuth token.
5. **Cross-platform by default**: Works on Linux/WSL and Windows without kernel drivers.
6. **Zero secret leakage in logs/errors/argv**: All secret material is wrapped in `SecretString` (`ZeroizeOnDrop`, redacted `Debug`, no `Display`). Secret values are never passed in command-line arguments or printed to stderr/logs.

### Non-Goals for v0.1

- `.env` secret injection (already covered by `op inject` / `op run` workflows).
- Generic Application Default Credentials (ADC) for arbitrary SDKs without explicit wrapper (deferred to future `GCE_METADATA_HOST` per-process proxy frontend).
- Virtual filesystem mounting (Option B: FUSE / WinFsp) for legacy zero-config file interception (deferred to future frontend; core architecture keeps a clean extension boundary).

## 2. Companion Contract with `op-reason`

`op-reason-cloud` is a standalone repository designed to integrate seamlessly with `op-reason` (installer guidance, settings screen detection, and coding-agent `PreToolUse` hook reason injection):

| Contract Item | Value |
| --- | --- |
| Repository URL | `https://github.com/pollenjp/op-reason-cloud` |
| Binary name | `op-reason-cloud` (Windows: `op-reason-cloud.exe`) |
| Default Windows install path | `%LOCALAPPDATA%\Programs\op-reason-cloud\op-reason-cloud.exe` |
| Reason env var | `OPREASON_CLOUD_REASON` (supports `pct:` percent-encoded UTF-8 prefix, identical to `op-reason`'s `OPREASON_SSH_REASON`) |
| Reason source env var | `OPREASON_CLOUD_REASON_SOURCE` (e.g., `bash-description`, `powershell-description`) |
| Version probe | `op-reason-cloud --version` prints `op-reason-cloud <semver>` |

## 3. High-Level Architecture & Layer Separation

The workspace is split into two crates to enforce a strict boundary between the **token-exchange & approval core** and **credential delivery frontends**:

```text
+-------------------------------------------------------------------------+
| Delivery Frontends (crates/op-reason-cloud)                             |
|                                                                         |
|  [v0.1 Active Frontends]                                                |
|  - aws-credential-process   (AWS ~/.aws/config credential_process JSON) |
|  - gcp-env                  (env injection for gcloud / Terraform)      |
|  - login                    (import local cache -> 1Password + shred)   |
|  - daemon                   (Unix Socket 0600 / Windows Named Pipe)     |
|                                                                         |
|  [Future Frontends — plug into CredentialBroker without core changes]   |
|  - Option B: Virtual FS     (FUSE / WinFsp transparent file provider)   |
|  - Generic GCP ADC          (per-process GCE_METADATA_HOST HTTP proxy)  |
+------------------------------------+------------------------------------+
                                     | CredentialRequest / CredentialResponse
                                     v
+-------------------------------------------------------------------------+
| Core Library (crates/op-reason-cloud-core)                              |
|                                                                         |
|  - config:    config.toml parser, strict op:// validation               |
|  - reason:    OPREASON_CLOUD_REASON (pct: decode), CallerContext        |
|  - secret:    SecretString (zeroize on drop, redacted Debug)            |
|  - op_runner: OpRunner trait + CommandOpRunner (op / op-reason)         |
|  - aws_sso:   SSO OIDC CreateToken + sso:GetRoleCredentials             |
|  - aws_login: RFC 9449 DPoP ES256 JWT + Sign-In CreateOAuth2Token       |
|  - gcp:       OAuth2 token refresh + IAM Credentials SA impersonation   |
|  - broker:    CredentialBroker, per-call cache, in-memory rotation,     |
|               CredentialFrontend trait boundary                         |
+-------------------------------------------------------------------------+
```

### Future Extension Boundary (`CredentialFrontend`)

`crates/op-reason-cloud-core::broker` defines:

- `CredentialRequest`: `{ profile, reason_override, caller: CallerContext, kind }`
- `CredentialResponse`: `Aws(AwsCredentials)` | `Gcp(GcpAccessToken)`
- `CredentialFrontend` trait: abstraction for any delivery mechanism that translates a client protocol (CLI stdout, child process env, future FUSE/WinFsp read callback, or future `GCE_METADATA_HOST` HTTP request) into `CredentialRequest` and renders `CredentialResponse`.

Because token exchange, 1Password access, `op-reason` gating, per-call caching, and rotation state all live inside `CredentialBroker`, adding Option B (Virtual FS) or a per-process `GCE_METADATA_HOST` proxy requires **zero changes to `op-reason-cloud-core`**.

## 4. Configuration Schema (`config.toml`)

Default locations:

- Override: `OPREASON_CLOUD_CONFIG` environment variable
- Linux / macOS: `${XDG_CONFIG_HOME:-$HOME/.config}/op-reason-cloud/config.toml`
- Windows: `%LOCALAPPDATA%\op-reason-cloud\config.toml`

Validation rules:

- Every secret-referencing field (`cache_ref`, `credentials_ref`) MUST start with `op://` and contain at least `vault/item/field` (3 non-empty path segments). Any non-`op://` string fails config loading with a clear error message, preventing accidental plaintext storage.
- Non-secret metadata (`region`, `account_id`, `role_name`, `start_url`, `impersonate_service_account`, `scopes`, `token_lifetime_secs`, `quota_project_id`) is validated for basic sanity.

Example `config.toml`:

```toml
[op]
# Optional explicit binary path; defaults to `op-reason` on Windows and auto-detected `op`/`op-reason` on Linux/WSL
timeout_secs = 600

[broker]
# Max TTL for per-call approval cache (always capped by actual token expiry minus safety margin)
cache_ttl_secs = 300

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
session_max_lifetime_secs = 43200

[profiles.gcp-dev]
kind = "gcp"
credentials_ref = "op://Private/gcp-oauth-example/credentials_json"
impersonate_service_account = "deployer@example-project.iam.gserviceaccount.com"
scopes = ["https://www.googleapis.com/auth/cloud-platform"]
token_lifetime_secs = 3600
```

## 5. Reason Propagation & Caller Context

1. Read `OPREASON_CLOUD_REASON` (or explicit `--reason` CLI flag, which takes precedence when given).
2. If the value starts with `pct:`, decode percent-encoded UTF-8 bytes (`%XX`). If the decoded byte sequence is not valid UTF-8, fall back to the raw string verbatim — matching `op-reason-core`'s `decode_reason`.
3. Read `OPREASON_CLOUD_REASON_SOURCE` (e.g., `bash-description`, `powershell-description`).
4. Collect `CallerContext`:
   - `pid` / `ppid`
   - Ancestor process summary (on Linux via `/proc/<pid>/stat` and `/proc/<pid>/cmdline`; on Windows via PID/parent context)
   - Stable `caller_root_id`: identifies the root caller invocation (e.g., parent shell/tool process PID + start time on Linux, or explicit `OPREASON_CLOUD_CALLER_ID` if set) used to scope the per-call approval cache.
5. Sanitize control characters and Unicode bidi overrides before formatting the final reason passed to `op-reason --reason <formatted>`.

## 6. Cloud Token Exchange Protocols

### 6.1 AWS SSO (`kind = "aws-sso"`, Primary)

1. Load SSO cache JSON from 1Password via `OpRunner::read_secret(cache_ref, reason)`:
   - Expected fields: `accessToken` (optional), `expiresAt` (optional RFC3339), `refreshToken` (optional), `clientId` (optional), `clientSecret` (optional), `region` (optional), `startUrl` (optional).
2. Check whether a valid SSO `accessToken` exists (either in broker memory for this seed fingerprint or in the 1Password cache JSON) with at least 300 seconds remaining.
3. If expired or absent, call AWS SSO OIDC `CreateToken`:
   - `POST https://oidc.{region}.amazonaws.com/token`
   - JSON body: `{"clientId": "...", "clientSecret": "...", "grantType": "refresh_token", "refreshToken": "..."}`
   - Store the new `accessToken` (and any rotated `refreshToken`) in broker memory, keyed by profile and initial seed SHA-256 fingerprint.
4. Call AWS SSO Portal `GetRoleCredentials`:
   - `GET https://portal.sso.{region}.amazonaws.com/federation/credentials?account_id={account_id}&role_name={role_name}`
   - Header: `x-amz-sso_bearer_token: <accessToken>`
5. Return temporary STS credentials (`AccessKeyId`, `SecretAccessKey`, `SessionToken`, `Expiration`) in AWS `credential_process` Version 1 JSON format.

### 6.2 AWS Login (`kind = "aws-login"`, e.g. Root / IAM User Console Sign-In)

1. Load login cache JSON from 1Password via `OpRunner::read_secret(cache_ref, reason)`:
   - Expected fields: `refreshToken`, `dpopKey` (PEM-encoded NIST P-256 private key, PKCS#8 or SEC1), `clientId`, optional `accessToken` + `expiresAt`, optional `region`.
   - Note: Reading from 1Password on every new caller root guarantees that `op-reason` approval is always enforced per caller root!
2. Compute a SHA-256 fingerprint of the initial `refreshToken` from 1Password.
   - If the daemon holds an active in-memory session (`AwsLoginSession`) whose `initial_seed_hash` matches and whose `session_expires_at` (default max 12 hours) has not passed, use the in-memory **rotated** `refreshToken` instead of the stale initial one from 1Password.
   - If the fingerprint changed (user re-logged in and updated 1Password), discard the old session and start fresh with the new 1Password `refreshToken`.
3. Construct an RFC 9449 DPoP Proof JWT signed with ES256 (ECDSA P-256 SHA-256, IEEE P1363 raw 64-byte `r || s`):
   - Header: `{"typ": "dpop+jwt", "alg": "ES256", "jwk": {"kty": "EC", "crv": "P-256", "x": "...", "y": "..."}}`
   - Payload: `{"jti": "<uuid-v4>", "htm": "POST", "htu": "<endpoint without query/fragment>", "iat": <unix-secs>}`
4. Call AWS Sign-In `CreateOAuth2Token`:
   - `POST https://{region}.signin.aws.amazon.com/v1/token`
   - Header: `DPoP: <proof-jwt>`
   - JSON body: `{"client_id": "<clientId>", "grant_type": "refresh_token", "refresh_token": "<activeRefreshToken>"}`
5. Extract the 15-minute temporary STS credentials from the response (`access_token` / `accessToken`: `accessKeyId`, `secretAccessKey`, `sessionToken`, `expires_in`).
6. If the response includes a rotated `refresh_token`, update `AwsLoginSession` in daemon memory only (never write back to 1Password). When the daemon restarts or the 12-hour session expires, the user re-runs `op-reason-cloud login aws --profile <name>`.

### 6.3 GCP OAuth + Service Account Impersonation (`kind = "gcp"`)

1. Load authorized-user OAuth JSON from 1Password via `OpRunner::read_secret(credentials_ref, reason)`:
   - Expected fields: `refresh_token`, `client_id`, `client_secret` (same schema as GCP `authorized_user` credentials).
2. Exchange for a short-lived user OAuth access token:
   - `POST https://oauth2.googleapis.com/token` (`application/x-www-form-urlencoded`)
   - Body: `grant_type=refresh_token&client_id=...&client_secret=...&refresh_token=...`
3. If `impersonate_service_account` is set:
   - Call IAM Credentials API:
     - `POST https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{sa}:generateAccessToken`
     - Header: `Authorization: Bearer <user_access_token>`
     - JSON body: `{"scope": [...], "lifetime": "<token_lifetime_secs>s"}`
   - Immediately drop (and zeroize) `<user_access_token>`.
   - Return only the Service Account's short-lived access token and `expireTime`.
4. If `impersonate_service_account` is not set, return the short-lived user OAuth access token directly.
5. `gcp-env` frontend injects `CLOUDSDK_AUTH_ACCESS_TOKEN` and `GOOGLE_OAUTH_ACCESS_TOKEN` (and optional `CLOUDSDK_BILLING_QUOTA_PROJECT` / `GOOGLE_CLOUD_QUOTA_PROJECT`) directly into the spawned child process via `Command::new(prog).args(rest).env(...)` without invoking any shell.

## 7. Daemon IPC, Per-Call Cache & Concurrency Safety

### Local IPC Transport

- **Linux / Unix**: Unix Domain Socket at `${XDG_RUNTIME_DIR:-/tmp}/op-reason-cloud-<uid>/broker.sock`. Directory mode `0700`, socket mode `0600`. On Linux, each accepted connection is verified via `SO_PEERCRED` (`cred.uid == geteuid()`).
- **Windows**: Named Pipe `\\.\pipe\op-reason-cloud-<username>` created with `reject_remote_clients(true)` and restricted to the local interactive user.
- **On-demand fallback**: If the daemon is not running, `aws-credential-process` and `gcp-env` automatically fall back to in-process execution unless `--require-daemon` is specified. For `aws-login`, a warning is printed to stderr when running without the daemon, since rotated refresh tokens cannot persist in memory across separate CLI processes.

### Per-Call Approval Cache

- Key: `(caller_root_id, profile_name)`
- Value: short-lived `CachedCredential` with `expires_at` capped at `min(token_expires_at - 60s, now + cache_ttl_secs)`.
- Different caller roots never share cached approvals, preserving `op-reason`'s per-call security boundary while avoiding repeated prompts when a single tool invocation (e.g., `terraform plan` or `aws` chained SDK calls) requests credentials multiple times within the same root call.

### Concurrency & Deadlock Prevention

- All shared state in `BrokerState` is protected by a single `std::sync::Mutex<BrokerInner>`.
- Locks are **never** held across `.await` points, HTTP requests, `OpRunner` subprocess invocations, or trait callbacks. Every operation locks briefly to read/clone or insert/update, drops the guard immediately, and performs all I/O lock-free.
- All secret-containing structures implement `Zeroize` / `ZeroizeOnDrop` so memory is cleared on eviction, replacement, or shutdown.
