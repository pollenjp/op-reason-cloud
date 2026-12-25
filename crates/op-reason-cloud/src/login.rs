use clap::ValueEnum;
use op_reason_cloud_core::aws_login::AwsLoginCache;
use op_reason_cloud_core::aws_sso::AwsSsoCache;
use op_reason_cloud_core::gcp::GcpAuthorizedUser;
use op_reason_cloud_core::{
    BrokerError, CallerContext, Config, OpRunner, ProfileConfig, ProfileKind, SecretString,
};
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LoginKind {
    #[value(name = "aws-sso")]
    AwsSso,
    #[value(name = "aws")]
    AwsLogin,
    #[value(name = "gcp")]
    Gcp,
}

impl LoginKind {
    fn expected_profile_kind(self) -> ProfileKind {
        match self {
            Self::AwsSso => ProfileKind::AwsSso,
            Self::AwsLogin => ProfileKind::AwsLogin,
            Self::Gcp => ProfileKind::Gcp,
        }
    }
}

/// Print step-by-step login and import instructions for a profile.
pub fn print_instructions(kind: LoginKind, profile_name: &str, profile: &ProfileConfig) {
    match kind {
        LoginKind::AwsSso => {
            println!("1. Run `aws sso login` (using a temporary profile or `--sso-session`).");
            println!(
                "2. Immediately import the generated cache into 1Password and shred the local file:"
            );
            println!("   op-reason-cloud login aws-sso --profile {profile_name}");
            println!("   Target 1Password reference: {}", profile.secret_ref());
        }
        LoginKind::AwsLogin => {
            println!("1. Run `aws login` in your browser to create a temporary login cache.");
            println!(
                "2. Immediately import the generated cache into 1Password and shred the local file:"
            );
            println!("   op-reason-cloud login aws --profile {profile_name}");
            println!("   Target 1Password reference: {}", profile.secret_ref());
            println!(
                "3. Keep `op-reason-cloud daemon` running so 15-minute refreshToken rotations stay in memory."
            );
        }
        LoginKind::Gcp => {
            println!(
                "1. Run `gcloud auth application-default login` to obtain an OAuth refresh token."
            );
            println!(
                "2. Immediately import the generated JSON into 1Password and shred the local file:"
            );
            println!("   op-reason-cloud login gcp --profile {profile_name}");
            println!("   Target 1Password reference: {}", profile.secret_ref());
        }
    }
}

/// Read a local cloud login cache file, validate its schema, store it in 1Password
/// via `OpRunner` (`op-reason`), and securely overwrite+delete the local file unless
/// `keep_cache` is true.
pub async fn import_cache<R: OpRunner>(
    config: &Config,
    runner: &R,
    kind: LoginKind,
    profile_name: &str,
    explicit_cache_path: Option<&Path>,
    keep_cache: bool,
    caller: &CallerContext,
) -> Result<PathBuf, BrokerError> {
    let profile = config.profile(profile_name)?;
    let expected = kind.expected_profile_kind();
    if profile.kind() != expected {
        return Err(BrokerError::ProfileKindMismatch {
            profile: profile_name.to_owned(),
            expected: expected.as_str(),
            actual: profile.kind().as_str(),
        });
    }

    let cache_path = match explicit_cache_path {
        Some(p) => p.to_path_buf(),
        None => discover_default_cache_file(kind)?,
    };

    let raw_content = std::fs::read_to_string(&cache_path).map_err(|e| {
        BrokerError::Io(format!(
            "failed to read local login cache '{}': {e}",
            cache_path.display()
        ))
    })?;
    let secret_payload = SecretString::new(raw_content);

    // Validate payload schema before sending to 1Password (never logs secret values).
    match kind {
        LoginKind::AwsSso => {
            let _ = AwsSsoCache::from_secret_json(&secret_payload)?;
        }
        LoginKind::AwsLogin => {
            let _ = AwsLoginCache::from_secret_json(&secret_payload)?;
        }
        LoginKind::Gcp => {
            let _ = GcpAuthorizedUser::from_secret_json(&secret_payload)?;
        }
    }

    let reason =
        caller.format_op_reason(&format!("import-{}-cache", expected.as_str()), profile_name);
    runner
        .write_secret(profile.secret_ref(), &secret_payload, &reason)
        .await?;

    if !keep_cache {
        secure_delete_file(&cache_path)?;
        eprintln!(
            "Imported cache into {} and securely deleted local file '{}'.",
            profile.secret_ref(),
            cache_path.display()
        );
    } else {
        eprintln!(
            "Imported cache into {} (kept local file '{}' as requested).",
            profile.secret_ref(),
            cache_path.display()
        );
    }

    Ok(cache_path)
}

/// Overwrite a plaintext cache file with zeroes, flush to disk, and remove it.
pub fn secure_delete_file(path: &Path) -> Result<(), BrokerError> {
    let len = std::fs::metadata(path)?.len() as usize;
    if len > 0 {
        let mut zeros = vec![0u8; len];
        {
            let mut file = std::fs::OpenOptions::new().write(true).open(path)?;
            file.write_all(&zeros)?;
            file.sync_all()?;
        }
        zeros.zeroize();
    }
    std::fs::remove_file(path)?;
    Ok(())
}

fn discover_default_cache_file(kind: LoginKind) -> Result<PathBuf, BrokerError> {
    let home = dirs::home_dir()
        .ok_or_else(|| BrokerError::Config("could not determine home directory".to_owned()))?;

    match kind {
        LoginKind::AwsSso => {
            let dir = home.join(".aws").join("sso").join("cache");
            newest_json_in_dir(&dir).ok_or_else(|| {
                BrokerError::Config(format!(
                    "no AWS SSO cache JSON found in '{}'; run `aws sso login` first or pass `--from-cache <path>`",
                    dir.display()
                ))
            })
        }
        LoginKind::AwsLogin => {
            let dir = home.join(".aws").join("login").join("cache");
            newest_json_in_dir(&dir).ok_or_else(|| {
                BrokerError::Config(format!(
                    "no AWS Login cache JSON found in '{}'; run `aws login` first or pass `--from-cache <path>`",
                    dir.display()
                ))
            })
        }
        LoginKind::Gcp => {
            let candidate = default_gcp_adc_path(&home);
            if candidate.is_file() {
                Ok(candidate)
            } else {
                Err(BrokerError::Config(format!(
                    "no GCP credentials JSON found at '{}'; run `gcloud auth application-default login` first or pass `--from-cache <path>`",
                    candidate.display()
                )))
            }
        }
    }
}

fn default_gcp_adc_path(home: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(appdata) = dirs::config_dir() {
            return appdata
                .join("gcloud")
                .join("application_default_credentials.json");
        }
    }
    if let Some(cfg_dir) = std::env::var_os("CLOUDSDK_CONFIG")
        && !cfg_dir.is_empty()
    {
        return PathBuf::from(cfg_dir).join("application_default_credentials.json");
    }
    home.join(".config")
        .join("gcloud")
        .join("application_default_credentials.json")
}

fn newest_json_in_dir(dir: &Path) -> Option<PathBuf> {
    let entries = std::fs::read_dir(dir).ok()?;
    let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let modified = entry
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .unwrap_or(std::time::UNIX_EPOCH);
        if best.as_ref().is_none_or(|(t, _)| modified > *t) {
            best = Some((modified, path));
        }
    }
    best.map(|(_, p)| p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use op_reason_cloud_core::OpRef;
    use op_reason_cloud_core::op_runner::BoxFuture;
    use std::sync::{Arc, Mutex, PoisonError};

    #[derive(Default)]
    struct RecordingOpRunner {
        written: Mutex<Vec<(String, String, String)>>,
    }

    impl OpRunner for RecordingOpRunner {
        fn read_secret<'a>(
            &'a self,
            _op_ref: &'a OpRef,
            _reason: &'a str,
        ) -> BoxFuture<'a, Result<SecretString, BrokerError>> {
            Box::pin(async { Err(BrokerError::OpRunner("not used".to_owned())) })
        }

        fn write_secret<'a>(
            &'a self,
            op_ref: &'a OpRef,
            value: &'a SecretString,
            reason: &'a str,
        ) -> BoxFuture<'a, Result<(), BrokerError>> {
            Box::pin(async move {
                let mut g = self.written.lock().unwrap_or_else(PoisonError::into_inner);
                g.push((
                    op_ref.as_str().to_owned(),
                    value.expose_secret().to_owned(),
                    reason.to_owned(),
                ));
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn import_cache_writes_to_1password_and_deletes_local_file() {
        let dir = tempfile::tempdir().unwrap();
        let cache_file = dir.path().join("adc.json");
        std::fs::write(
            &cache_file,
            r#"{"refresh_token":"rt-test","client_id":"cid","client_secret":"csec"}"#,
        )
        .unwrap();

        let cfg = Config::from_toml_str(
            r#"
[profiles.gcp-dev]
kind = "gcp"
credentials_ref = "op://Private/gcp-oauth-example/credentials_json"
"#,
        )
        .unwrap();

        let runner = Arc::new(RecordingOpRunner::default());
        let caller = CallerContext::for_test("login-test", Some("Import GCP login"));

        import_cache(
            &cfg,
            &runner,
            LoginKind::Gcp,
            "gcp-dev",
            Some(&cache_file),
            false,
            &caller,
        )
        .await
        .unwrap();

        assert!(
            !cache_file.exists(),
            "local plaintext cache file must be deleted"
        );
        let written = runner.written.lock().unwrap();
        assert_eq!(written.len(), 1);
        assert_eq!(
            written[0].0,
            "op://Private/gcp-oauth-example/credentials_json"
        );
        assert!(written[0].1.contains("rt-test"));
        assert!(written[0].2.contains("Import GCP login"));
    }
}
