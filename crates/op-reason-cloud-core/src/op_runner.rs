use crate::config::{OpConfig, OpRef};
use crate::error::BrokerError;
use crate::secret::SecretString;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use zeroize::Zeroize;

/// Environment variable override for the `op` / `op-reason` executable path.
pub const ENV_OP_BIN: &str = "OPREASON_CLOUD_OP_BIN";

/// Boxed future type returned by [`OpRunner`] trait methods.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Abstraction for reading and writing secrets via 1Password / `op-reason`.
///
/// Production code uses [`CommandOpRunner`], while tests supply an in-memory fake.
pub trait OpRunner: Send + Sync {
    /// Read a secret value referenced by `op_ref`, passing `reason` to `op-reason`.
    fn read_secret<'a>(
        &'a self,
        op_ref: &'a OpRef,
        reason: &'a str,
    ) -> BoxFuture<'a, Result<SecretString, BrokerError>>;

    /// Write a secret value to `op_ref`, passing `reason` to `op-reason`.
    ///
    /// Implementations must NEVER place the secret value in command-line arguments.
    fn write_secret<'a>(
        &'a self,
        op_ref: &'a OpRef,
        value: &'a SecretString,
        reason: &'a str,
    ) -> BoxFuture<'a, Result<(), BrokerError>>;
}

impl<T: OpRunner + ?Sized> OpRunner for std::sync::Arc<T> {
    fn read_secret<'a>(
        &'a self,
        op_ref: &'a OpRef,
        reason: &'a str,
    ) -> BoxFuture<'a, Result<SecretString, BrokerError>> {
        (**self).read_secret(op_ref, reason)
    }

    fn write_secret<'a>(
        &'a self,
        op_ref: &'a OpRef,
        value: &'a SecretString,
        reason: &'a str,
    ) -> BoxFuture<'a, Result<(), BrokerError>> {
        (**self).write_secret(op_ref, value, reason)
    }
}

/// Production [`OpRunner`] executing `op` or `op-reason` as a direct child process
/// (never via a shell).
#[derive(Debug, Clone)]
pub struct CommandOpRunner {
    binary: String,
    timeout: Duration,
}

impl CommandOpRunner {
    /// Construct a runner from `OpConfig`, resolving the platform default binary.
    pub fn from_config(config: &OpConfig) -> Self {
        let binary = resolve_op_binary(config.binary.as_deref());
        Self {
            binary,
            timeout: Duration::from_secs(config.timeout_secs),
        }
    }

    /// Construct a runner with an explicit binary and timeout.
    pub fn new(binary: impl Into<String>, timeout: Duration) -> Self {
        Self {
            binary: binary.into(),
            timeout,
        }
    }

    /// Return the resolved binary name/path.
    pub fn binary(&self) -> &str {
        &self.binary
    }
}

/// Determine which binary to invoke (`op-reason` or `op`).
///
/// - Explicit config or `OPREASON_CLOUD_OP_BIN` wins.
/// - On Windows, defaults to `op-reason` (never bare `op` / `op.exe`).
/// - On Linux/Unix, prefers `op-reason` if present on `PATH`, falling back to `op`.
pub fn resolve_op_binary(configured: Option<&str>) -> String {
    if let Some(bin) = configured
        && !bin.trim().is_empty()
    {
        return bin.trim().to_owned();
    }
    if let Ok(env_bin) = std::env::var(ENV_OP_BIN)
        && !env_bin.trim().is_empty()
    {
        return env_bin.trim().to_owned();
    }

    #[cfg(windows)]
    {
        "op-reason".to_owned()
    }

    #[cfg(not(windows))]
    {
        if binary_exists_on_path("op-reason") {
            return "op-reason".to_owned();
        }
        "op".to_owned()
    }
}

#[cfg(not(windows))]
fn binary_exists_on_path(name: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| {
        let candidate = dir.join(name);
        candidate.is_file()
    })
}

impl OpRunner for CommandOpRunner {
    fn read_secret<'a>(
        &'a self,
        op_ref: &'a OpRef,
        reason: &'a str,
    ) -> BoxFuture<'a, Result<SecretString, BrokerError>> {
        Box::pin(async move {
            let mut cmd = Command::new(&self.binary);
            cmd.args(["--reason", reason, "read", "--no-newline", op_ref.as_str()])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true);

            let mut output = tokio::time::timeout(self.timeout, cmd.output())
                .await
                .map_err(|_| BrokerError::OpTimeout(self.timeout.as_secs()))?
                .map_err(|e| {
                    BrokerError::OpRunner(format!("failed to spawn '{}': {e}", self.binary))
                })?;

            if !output.status.success() {
                output.stdout.zeroize();
                let code = output
                    .status
                    .code()
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "signal".to_owned());
                let stderr_summary = summarize_stderr_without_secrets(&output.stderr);
                output.stderr.zeroize();
                return Err(BrokerError::OpRunner(format!(
                    "'{}' exited with status {code}: {stderr_summary}",
                    self.binary
                )));
            }

            let stdout_str =
                String::from_utf8(std::mem::take(&mut output.stdout)).map_err(|e| {
                    // Zeroize raw bytes inside FromUtf8Error before returning.
                    let mut raw = e.into_bytes();
                    raw.zeroize();
                    BrokerError::OpRunner("op returned non-UTF-8 secret output".to_owned())
                })?;
            output.stderr.zeroize();
            Ok(SecretString::new(stdout_str))
        })
    }

    fn write_secret<'a>(
        &'a self,
        op_ref: &'a OpRef,
        value: &'a SecretString,
        reason: &'a str,
    ) -> BoxFuture<'a, Result<(), BrokerError>> {
        Box::pin(async move {
            // Pass the secret strictly via stdin JSON template (never in argv).
            let mut payload = build_item_template_json(op_ref, value);
            let edit_res = self
                .run_write_command(
                    &[
                        "--reason",
                        reason,
                        "item",
                        "edit",
                        op_ref.item(),
                        "--vault",
                        op_ref.vault(),
                    ],
                    payload.as_bytes(),
                )
                .await;

            match edit_res {
                Ok(()) => {
                    payload.zeroize();
                    Ok(())
                }
                Err(edit_err) => {
                    // Fall back to `item create` when the item does not yet exist.
                    let create_res = self
                        .run_write_command(
                            &[
                                "--reason",
                                reason,
                                "item",
                                "create",
                                "--vault",
                                op_ref.vault(),
                                "-",
                            ],
                            payload.as_bytes(),
                        )
                        .await;
                    payload.zeroize();
                    create_res.map_err(|create_err| {
                        BrokerError::OpRunner(format!(
                            "item edit failed ({edit_err}); item create fallback also failed ({create_err})"
                        ))
                    })
                }
            }
        })
    }
}

impl CommandOpRunner {
    async fn run_write_command(&self, args: &[&str], stdin_bytes: &[u8]) -> Result<(), String> {
        let mut child = Command::new(&self.binary)
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("failed to spawn '{}': {e}", self.binary))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(stdin_bytes)
                .await
                .map_err(|e| format!("failed to write stdin to '{}': {e}", self.binary))?;
            stdin
                .shutdown()
                .await
                .map_err(|e| format!("failed to close stdin of '{}': {e}", self.binary))?;
        }

        let mut output = tokio::time::timeout(self.timeout, child.wait_with_output())
            .await
            .map_err(|_| format!("timed out after {}s", self.timeout.as_secs()))?
            .map_err(|e| format!("failed waiting on '{}': {e}", self.binary))?;

        if !output.status.success() {
            let code = output
                .status
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "signal".to_owned());
            let stderr_summary = summarize_stderr_without_secrets(&output.stderr);
            output.stderr.zeroize();
            return Err(format!("status {code}: {stderr_summary}"));
        }
        output.stderr.zeroize();
        Ok(())
    }
}

fn build_item_template_json(op_ref: &OpRef, value: &SecretString) -> String {
    let mut field = serde_json::json!({
        "id": op_ref.field(),
        "label": op_ref.field(),
        "type": "CONCEALED",
        "value": value.expose_secret(),
    });
    if let Some(section) = op_ref.section() {
        field["section"] = serde_json::json!({ "id": section, "label": section });
    }
    let mut doc = serde_json::json!({
        "title": op_ref.item(),
        "category": "API_CREDENTIAL",
        "fields": [field],
    });
    if let Some(section) = op_ref.section() {
        doc["sections"] = serde_json::json!([{ "id": section, "label": section }]);
    }
    doc.to_string()
}

fn summarize_stderr_without_secrets(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let first_line = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("no error message");
    // Cap length and strip control chars to keep errors concise and safe.
    first_line
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_configured_binary_takes_precedence() {
        assert_eq!(
            resolve_op_binary(Some("/custom/op-reason")),
            "/custom/op-reason"
        );
    }

    #[test]
    fn item_template_contains_title_field_and_optional_section() {
        let r = OpRef::parse("op://Private/aws-sso-example/cache_json").unwrap();
        let s = SecretString::from("{\"test\":true}");
        let json: serde_json::Value =
            serde_json::from_str(&build_item_template_json(&r, &s)).unwrap();
        assert_eq!(json["title"], "aws-sso-example");
        assert_eq!(json["fields"][0]["label"], "cache_json");
        assert_eq!(json["fields"][0]["type"], "CONCEALED");
    }
}
