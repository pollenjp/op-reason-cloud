# Changelog

## 0.1.0 — 2026-12-26

Initial release of `op-reason-cloud`, an on-demand short-lived AWS and GCP credential broker backed by 1Password and
`op-reason`.

- **AWS SSO and AWS Login credential brokering (`aws-credential-process`).** Refreshes expired AWS SSO OIDC tokens
  (`CreateToken`) and exchanges them for temporary STS credentials (`sso:GetRoleCredentials`), and supports `aws login`
  sessions with RFC 9449 ES256 DPoP proof signing (`CreateOAuth2Token`) while keeping rotated `refreshToken` values only
  in daemon memory (up to 12 hours, zeroized on drop, never written back to 1Password). Emits AWS CLI/SDK
  `credential_process` Version 1 JSON.
- **GCP OAuth and Service Account impersonation (`gcp-env`).** Exchanges the authorized-user `refresh_token` stored in
  1Password inside the broker, calls IAM Credentials `:generateAccessToken` when `impersonate_service_account` is
  configured, immediately zeroizes and drops the user's broader OAuth token, and injects `CLOUDSDK_AUTH_ACCESS_TOKEN`
  and `GOOGLE_OAUTH_ACCESS_TOKEN` directly into child processes (`gcloud`, `terraform`, etc.) without a shell.
- **Cross-platform local broker daemon with on-demand fallback (`daemon`).** Listens on a private Unix Domain Socket
  (`0700` directory, `0600` socket, Linux `SO_PEERCRED` same-UID verification) on Linux/macOS and a local-only Named
  Pipe (`\\.\pipe\op-reason-cloud-<user>`, `reject_remote_clients(true)`) on Windows, providing per-call approval
  caching and in-memory token rotation state. CLI commands automatically fall back to in-process execution when the
  daemon is not running.
- **Login cache import with zero-overwrite deletion (`login`).** Validates temporary AWS SSO, AWS Login, and GCP login
  caches, writes them to 1Password via `op-reason` stdin JSON templates (never via argv), and immediately overwrites the
  plaintext local file with zeroes before deleting it.
- **Reason-bearing `op-reason` integration and diagnostics (`status`, `skill`).** Reads `OPREASON_CLOUD_REASON`
  (including `pct:` percent-encoded UTF-8 injected by `op-reason`'s coding-agent hooks) and
  `OPREASON_CLOUD_REASON_SOURCE`, sanitizes control and Unicode bidi characters, and forwards caller context to
  `op-reason --reason`. `config.toml` accepts only `op://` secret references and rejects plaintext secrets at parse
  time.
