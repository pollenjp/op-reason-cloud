# op-reason-cloud

日本語版は [README.ja.md](README.ja.md) にあります。

> **Unofficial.** op-reason-cloud is an independent project. It is not made, endorsed, or supported by 1Password (AgileBits Inc.), Amazon Web Services, or Google Cloud. 1Password is a trademark of AgileBits Inc. AWS and Amazon Web Services are trademarks of Amazon.com, Inc. Google Cloud is a trademark of Google LLC.

`op-reason-cloud` is an on-demand short-lived credential broker for **AWS** and **GCP** written in Rust, backed by **1Password** and **[op-reason](https://github.com/pollenjp/op-reason)**.

Standard cloud CLI logins (`aws sso login`, `aws login`, `gcloud auth login`, `gcloud auth application-default login`) write long-lived refresh tokens and signing keys in plaintext under your home directory. In an era of AI coding agents and automated tooling running in the same user session, any local process can silently read those files and exfiltrate reusable credentials.

`op-reason-cloud` keeps all long-lived credentials in 1Password, requires a reason-bearing `op-reason` approval prompt on every new caller invocation, performs token refresh / DPoP signing / Service Account impersonation **inside the broker**, and hands target processes only short-lived access tokens or temporary STS credentials.

## Key Features

- **Zero plaintext cloud secrets on disk**: `config.toml` accepts only `op://vault/item/field` secret references and non-secret metadata; plaintext secrets are rejected at parse time.
- **Reason-bearing per-call approval via `op-reason`**: Reads `OPREASON_CLOUD_REASON` (including `pct:` percent-encoded UTF-8 injected by `op-reason`'s coding-agent hooks) and `OPREASON_CLOUD_REASON_SOURCE`, plus caller process context.
- **AWS SSO (primary) + AWS Login**:
  - `aws-sso`: Refreshes expired SSO OIDC tokens (`CreateToken`) and exchanges them for temporary STS credentials (`sso:GetRoleCredentials`), emitting `credential_process` Version 1 JSON.
  - `aws-login`: Generates RFC 9449 ES256 DPoP proofs from a P-256 `dpopKey` in 1Password and exchanges `refreshToken` via AWS Sign-In `CreateOAuth2Token` for 15-minute STS credentials. Rotated refresh tokens stay in daemon memory (up to 12 hours, zeroized on drop) and are never written back to 1Password.
- **GCP OAuth + Service Account Impersonation**:
  - Exchanges the user's OAuth `refresh_token` from 1Password inside the broker.
  - When `impersonate_service_account` is set, calls IAM Credentials `:generateAccessToken` inside the broker and immediately zeroizes/drops the user's broader OAuth token so child processes (`gcloud`, `terraform`) only ever see the short-lived Service Account token.
- **Cross-platform local daemon with on-demand fallback**:
  - Linux/macOS: Unix Domain Socket (`0700` dir, `0600` socket, `SO_PEERCRED` same-UID check on Linux).
  - Windows: Named Pipe (`\\.\pipe\op-reason-cloud-<user>`, `reject_remote_clients(true)`).
  - Automatically falls back to in-process execution when the daemon is not running (daemon mode is recommended for `aws-login` rotation memory and per-call caching).
- **Layered architecture ready for future frontends**: Token exchange and approval live in `op-reason-cloud-core`, cleanly separated from delivery frontends (`CredentialFrontend`).

## Architecture

```text
aws / gcloud / terraform (or AI coding agent)
        |  OPREASON_CLOUD_REASON (plain or pct:...)
        v
+-------------------------------------------------------------+
| op-reason-cloud (CLI & local daemon frontends)              |
|  - aws-credential-process  (AWS credential_process JSON)    |
|  - gcp-env                 (CLOUDSDK_AUTH_ACCESS_TOKEN /    |
|                             GOOGLE_OAUTH_ACCESS_TOKEN)      |
|  - login                   (import cache -> 1Password+shred)|
|  - daemon                  (Unix socket 0600 / Named Pipe)  |
+-----------------------------+-------------------------------+
                              |
                              v
+-------------------------------------------------------------+
| op-reason-cloud-core                                        |
|  - config.toml (op:// refs only) + per-call approval cache  |
|  - OpRunner -> op / op-reason --reason "<reason>"           |
|  - AWS SSO (OIDC + GetRoleCredentials)                      |
|  - AWS Login (RFC 9449 DPoP ES256 + in-memory rotation)     |
|  - GCP OAuth + IAM Credentials SA Impersonation             |
+-------------------------------------------------------------+
```

## Installation

### From a Release (Linux / WSL)

Each GitHub Release provides static Linux executables (`op-reason-cloud-x86_64-linux` and
`op-reason-cloud-aarch64-linux`) and a matching `.sha256` checksum file. Verify the checksum before installing:

```sh
arch=$(uname -m)   # x86_64 or aarch64
base=https://github.com/pollenjp/op-reason-cloud/releases/latest/download
curl -fLO "${base}/op-reason-cloud-${arch}-linux"
curl -fLO "${base}/op-reason-cloud-${arch}-linux.sha256"
sha256sum -c "op-reason-cloud-${arch}-linux.sha256"
install -m 755 "op-reason-cloud-${arch}-linux" ~/.local/bin/op-reason-cloud
```

### From a Release (Windows)

Each GitHub Release provides `op-reason-cloud-x86_64-windows.zip` (containing `op-reason-cloud.exe`, `skill/SKILL.md`,
the READMEs, and the licenses) and `op-reason-cloud-x86_64-windows.zip.sha256`. Download, verify the SHA-256 hash, and
extract into `%LOCALAPPDATA%\Programs\op-reason-cloud` (the default install path detected by `op-reason --settings`):

```powershell
$base = 'https://github.com/pollenjp/op-reason-cloud/releases/latest/download'
$zip = "$env:TEMP\op-reason-cloud-x86_64-windows.zip"
Invoke-WebRequest "$base/op-reason-cloud-x86_64-windows.zip" -OutFile $zip -UseBasicParsing
Invoke-WebRequest "$base/op-reason-cloud-x86_64-windows.zip.sha256" -OutFile "$zip.sha256" -UseBasicParsing
$want = (Get-Content "$zip.sha256").Split(' ')[0]
if ((Get-FileHash $zip -Algorithm SHA256).Hash -ne $want) { throw 'the SHA-256 does not match' }
$dest = "$env:LOCALAPPDATA\Programs\op-reason-cloud"
$stage = "$env:TEMP\op-reason-cloud-extract"
Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue
Expand-Archive -Path $zip -DestinationPath $stage -Force
New-Item -ItemType Directory -Path $dest -Force | Out-Null
Copy-Item "$stage\op-reason-cloud-x86_64-windows\*" -Destination $dest -Recurse -Force
```

Add `%LOCALAPPDATA%\Programs\op-reason-cloud` to your user `PATH` so `op-reason-cloud.exe` is available in new
terminals.

### Build from Source

```sh
cargo install --path crates/op-reason-cloud
```

Or with Nix (Linux / macOS):

```sh
nix develop path:./nix --command cargo build --release --locked
```

Verify installation:

```sh
op-reason-cloud --version
```

## Configuration (`config.toml`)

Default path (overridable via `OPREASON_CLOUD_CONFIG` or `--config`):

- **Linux / macOS**: `${XDG_CONFIG_HOME:-~/.config}/op-reason-cloud/config.toml`
- **Windows**: `%LOCALAPPDATA%\op-reason-cloud\config.toml`

Example `config.toml`:

```toml
[op]
# Optional explicit binary; defaults to `op-reason` on Windows and auto-detected `op` / `op-reason` on Linux/WSL
timeout_secs = 600

[broker]
# Max per-call cache TTL in seconds (always bounded by token expiry minus 60s)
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
quota_project_id = "example-project"
```

## Importing Initial Login Caches into 1Password

After authenticating with your cloud CLI, import the temporary local cache file into 1Password via `op-reason` and immediately zero-overwrite and delete the plaintext file:

```sh
# AWS SSO
aws sso login --profile bootstrap-sso
op-reason-cloud login aws-sso --profile aws-dev

# AWS Login (console sign-in)
aws login
op-reason-cloud login aws --profile aws-root

# GCP OAuth
gcloud auth application-default login
op-reason-cloud login gcp --profile gcp-dev
```

Pass `--from-cache <path>` to target a specific JSON file, or `--instructions` to print the steps without touching any files.

## Usage Examples

### Running the Local Daemon (Recommended)

```sh
op-reason-cloud daemon
```

Keeping the daemon running enables:
1. Per-call credential caching within the same calling root process.
2. In-memory retention of rotated `aws login` refresh tokens for up to 12 hours without writing back to 1Password.

### AWS CLI (`~/.aws/config`)

Configure `~/.aws/config` to delegate credential retrieval to `op-reason-cloud`:

```ini
[profile aws-dev]
region = ap-northeast-1
credential_process = op-reason-cloud aws-credential-process --profile aws-dev

[profile aws-root]
region = us-east-1
credential_process = op-reason-cloud aws-credential-process --profile aws-root
```

Then use the AWS CLI or any AWS SDK normally:

```sh
OPREASON_CLOUD_REASON="Check current AWS caller identity" \
  aws --profile aws-dev sts get-caller-identity
```

### gcloud CLI

`gcp-env` injects `CLOUDSDK_AUTH_ACCESS_TOKEN` and `GOOGLE_OAUTH_ACCESS_TOKEN` directly into the child process (without a shell):

```sh
OPREASON_CLOUD_REASON="List GCS buckets in example-project" \
  op-reason-cloud gcp-env --profile gcp-dev -- gcloud storage ls --project example-project
```

### Terraform (GCP & AWS)

For Terraform with the Google provider, `GOOGLE_OAUTH_ACCESS_TOKEN` is picked up automatically by the provider:

```sh
OPREASON_CLOUD_REASON="Run Terraform plan for staging network" \
  op-reason-cloud gcp-env --profile gcp-dev -- terraform plan
```

For Terraform with the AWS provider, simply set `profile = "aws-dev"` in your provider block (or `AWS_PROFILE=aws-dev`) so Terraform invokes `credential_process` from `~/.aws/config`.

### Integration with `op-reason` Hooks

When paired with `op-reason`'s coding-agent `PreToolUse` hook, `OPREASON_CLOUD_REASON` (percent-encoded with `pct:` prefix) and `OPREASON_CLOUD_REASON_SOURCE` are automatically injected for cloud CLI commands.

Check status (non-secret summary) or print the embedded agent guide:

```sh
op-reason-cloud status
op-reason-cloud skill
```

## Roadmap (Future Frontends)

`op-reason-cloud` v0.1 focuses on the **Credential Broker** approach (Option A), where long-lived source keys never leave the broker. Because `op-reason-cloud-core` isolates token exchange behind the `CredentialFrontend` trait, the following future frontends are planned without changing core logic:

- **Option B — Virtual FS Frontend (FUSE / WinFsp)**: Transparent on-demand virtual credential files for legacy tools that cannot use `credential_process` or env-var injection, with read interception and approval prompts.
- **Generic GCP ADC Frontend (`GCE_METADATA_HOST` per-process proxy)**: Local per-process HTTP metadata server proxy so arbitrary GCP SDKs (Go, Python, Node.js, Java) can obtain short-lived impersonated tokens via standard Application Default Credentials without reading any plaintext JSON file.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
