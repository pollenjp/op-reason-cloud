---
name: op-reason-cloud
description: >-
  Use op-reason-cloud to obtain short-lived AWS and GCP credentials backed by
  1Password and op-reason without leaving plaintext cloud refresh tokens on disk.
---

# op-reason-cloud (Agent Guide)

`op-reason-cloud` is a short-lived credential broker for AWS and GCP. Long-lived
refresh tokens and keys live only in 1Password and are unlocked per call through
`op-reason`.

## Passing a Reason

Always set `OPREASON_CLOUD_REASON` (and optionally `OPREASON_CLOUD_REASON_SOURCE`)
when running cloud commands, or let `op-reason`'s `PreToolUse` hook inject them
automatically:

- `OPREASON_CLOUD_REASON`: One sentence explaining why cloud access is needed.
  Values starting with `pct:` are decoded as percent-encoded UTF-8.
- `OPREASON_CLOUD_REASON_SOURCE`: Origin of the reason (for example,
  `bash-description` or `powershell-description`).

## Common Commands

- AWS (configured via `credential_process` in `~/.aws/config`):
  ```sh
  aws --profile aws-dev sts get-caller-identity
  ```
- Direct AWS credential_process invocation:
  ```sh
  op-reason-cloud aws-credential-process --profile aws-dev
  ```
- GCP (`gcloud` or `terraform` with injected short-lived access token):
  ```sh
  op-reason-cloud gcp-env --profile gcp-dev -- gcloud storage ls
  op-reason-cloud gcp-env --profile gcp-dev -- terraform plan
  ```
- Check configured profiles and daemon state (never prints secret values):
  ```sh
  op-reason-cloud status
  ```
- Import a temporary login cache into 1Password and shred the local file:
  ```sh
  op-reason-cloud login aws-sso --profile aws-dev
  op-reason-cloud login aws --profile aws-root
  op-reason-cloud login gcp --profile gcp-dev
  ```
- Start the local broker daemon (recommended for `aws login` refresh-token rotation
  in memory and per-call caching):
  ```sh
  op-reason-cloud daemon
  ```

## Rules for Agents

- Never read or print raw 1Password items or cloud credentials directly.
- Never put plaintext secrets in `config.toml`; only `op://vault/item/field`
  references are accepted.
- If an `op-reason` approval prompt is denied or times out, stop and ask the user
  instead of retrying in a loop.
