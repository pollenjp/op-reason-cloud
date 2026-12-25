# op-reason-cloud v0.1 Implementation Plan

Date: 2026-12-26
Spec: `docs/superpowers/specs/2026-12-26-op-reason-cloud-design.md`

## Milestone 1: Workspace Scaffold & Nix Flake

- Create root `Cargo.toml` workspace with members:
  - `crates/op-reason-cloud-core`
  - `crates/op-reason-cloud`
- Pin dependencies using crate versions published at least 7 days before 2026-12-26, using `reqwest` with `rustls` (no OpenSSL dependency).
- Add `.gitignore`, `.editorconfig`, `.gitattributes`, `LICENSE-MIT`, `LICENSE-APACHE`.
- Add minimal `nix/flake.nix` + `nix/flake.lock` (Rust toolchain + clippy + rustfmt) pinned via `flake-lock-age` (>= 7 days release age).

## Milestone 2: `crates/op-reason-cloud-core`

1. `error.rs`: `BrokerError` enum (`thiserror`) with guaranteed non-secret error formatting.
2. `secret.rs`: `SecretString` wrapping `String` with `Zeroize` + `ZeroizeOnDrop`, redacted `Debug`, explicit `expose_secret()` accessor, and `sha256_fingerprint()`.
3. `config.rs`:
   - `Config`, `OpConfig`, `BrokerConfig`, `ProfileConfig` (`AwsSso`, `AwsLogin`, `Gcp`).
   - `OpRef` validated newtype requiring `op://<vault>/<item>/<field>` (rejects plaintext secrets).
   - Default config path resolution (`OPREASON_CLOUD_CONFIG` -> XDG on Linux/macOS, `%LOCALAPPDATA%` on Windows).
4. `reason.rs`:
   - `OPREASON_CLOUD_REASON` & `OPREASON_CLOUD_REASON_SOURCE` constants and parsing.
   - `encode_reason` / `decode_reason` (`pct:` UTF-8 percent-decoding with fallback).
   - Control/bidi character sanitization and `CallerContext` collection (Linux `/proc` traversal + cross-platform fallback).
5. `op_runner.rs`:
   - `OpRunner` trait (`read_secret`, `write_secret`) for testability.
   - `CommandOpRunner`: invokes `op` / `op-reason` via argv array (never shell), passes secret writes via stdin (never argv), enforces timeout, and never echoes secrets in errors.
6. `aws_sso.rs`:
   - SSO cache JSON parser (`AwsSsoCache`).
   - OIDC `CreateToken` refresh (`POST /token`) and SSO Portal `GetRoleCredentials` (`GET /federation/credentials`).
   - `AwsCredentials` with `credential_process` v1 JSON serialization.
7. `aws_login.rs`:
   - Login cache JSON parser (`AwsLoginCache`).
   - RFC 9449 DPoP proof JWT builder (`p256` ES256 signing, PKCS#8 & SEC1 PEM parsing, JWK header, raw P1363 signature).
   - AWS Sign-In `CreateOAuth2Token` (`POST /v1/token` with `DPoP` header) and rotation extraction.
8. `gcp.rs`:
   - Authorized-user OAuth JSON parser (`GcpAuthorizedUser`).
   - OAuth2 `refresh_token` exchange (`POST /token`).
   - IAM Credentials `:generateAccessToken` SA impersonation with immediate zeroization/drop of user OAuth token.
9. `broker.rs`:
   - `CredentialBroker<R: OpRunner>` orchestrating config lookup, per-call approval cache, `aws-sso` / `aws-login` / `gcp` token exchange, and in-memory rotation state (`AwsLoginSession`, `AwsSsoSession`).
   - `CredentialFrontend` trait boundary for future frontends (Virtual FS, `GCE_METADATA_HOST` proxy).
   - Strict lock discipline (single `Mutex`, never held across `.await` or I/O).

## Milestone 3: `crates/op-reason-cloud` (CLI & Daemon)

1. `cli.rs`: `clap` derive CLI with subcommands:
   - `aws-credential-process --profile <name> [--reason <text>] [--no-daemon]`
   - `gcp-env --profile <name> [--reason <text>] [--no-daemon] -- <cmd...>`
   - `login <aws-sso|aws|gcp> --profile <name> [--from-cache <path>] [--keep-cache] [--reason <text>]`
   - `daemon [--socket <path>]` (Linux/Unix) / `[--pipe <name>]` (Windows)
   - `status`
   - `skill` (prints embedded `skill/SKILL.md`)
   - `--version`
2. `ipc.rs`:
   - JSON-line IPC framing (`DaemonRequest` / `DaemonResponse`).
   - Unix Domain Socket server/client (`0700` dir, `0600` socket, Linux `SO_PEERCRED` UID verification).
   - Windows Named Pipe server/client (`tokio::net::windows::named_pipe`, `reject_remote_clients(true)`).
3. `login.rs`:
   - Cache discovery / reading, validation, `op-reason` write into 1Password, and secure zero-overwrite + deletion of local plaintext cache file.
4. `skill/SKILL.md`: Agent-oriented usage reference.

## Milestone 4: Automated Test Suite

- Unit & integration tests using an in-process mock HTTP server (`tokio::net::TcpListener`) and fake `OpRunner`:
  - Config validation (rejects plaintext, accepts `op://`, default paths).
  - `pct:` reason encoding/decoding (UTF-8, invalid UTF-8 fallback, control/bidi sanitization).
  - `SecretString` redaction (`Debug` never contains secret value).
  - AWS SSO: cached token path, expired token refresh via `CreateToken`, `GetRoleCredentials`, `credential_process` JSON format.
  - AWS Login: P-256 DPoP JWT signature verification (header `typ`, `alg`, `jwk`, payload `htm`, `htu`, `iat`, `jti`, ECDSA signature), `CreateOAuth2Token` request, in-memory `refreshToken` rotation across multiple refreshes without writing back to 1Password, session reset when 1Password seed changes, 12h session expiry.
  - GCP: OAuth refresh-only path, SA impersonation path (verifying user token is NOT returned and only SA token reaches caller), scope & lifetime propagation.
  - Per-call cache: cache hit for same `caller_root_id`, cache miss (new `op-reason` call) for different `caller_root_id`, expiry eviction.
  - End-to-end Unix Domain Socket daemon IPC round-trip test (with `with_timeout` deadlock guard).
  - Login cache import & secure file deletion test.

## Milestone 5: Docs, CI & Verification

- `README.md` (English) and `README.ja.md` (Japanese) with unofficial disclaimer, architecture overview, AWS CLI / gcloud CLI / Terraform configuration examples, `op-reason` integration details, and future roadmap (Option B Virtual FS & generic ADC).
- `.github/workflows/ci.yml`: Ubuntu + Windows matrix running `cargo fmt --all --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked --workspace`, and `flake-lock-age` check; all GitHub Actions pinned by commit SHA.
- Local verification: `cargo fmt --all --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --workspace`, public vocabulary check, push branch, and open PR.
