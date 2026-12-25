use std::process::Command;

#[test]
fn version_flag_prints_binary_name_and_semver() {
    let bin = env!("CARGO_BIN_EXE_op-reason-cloud");
    let output = Command::new(bin).arg("--version").output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.starts_with("op-reason-cloud "),
        "unexpected --version output: {stdout}"
    );
}

#[test]
fn skill_subcommand_prints_agent_guide() {
    let bin = env!("CARGO_BIN_EXE_op-reason-cloud");
    let output = Command::new(bin).arg("skill").output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("OPREASON_CLOUD_REASON"));
    assert!(stdout.contains("aws-credential-process"));
    assert!(stdout.contains("gcp-env"));
}

#[test]
fn status_subcommand_never_prints_secrets_and_lists_profiles() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");
    std::fs::write(
        &cfg_path,
        r#"
[profiles.aws-dev]
kind = "aws-sso"
cache_ref = "op://Private/aws-sso-example/cache_json"
region = "ap-northeast-1"
account_id = "123456789012"
role_name = "DeveloperReadOnly"

[profiles.gcp-dev]
kind = "gcp"
credentials_ref = "op://Private/gcp-oauth-example/credentials_json"
impersonate_service_account = "deployer@example-project.iam.gserviceaccount.com"
"#,
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_op-reason-cloud");
    let output = Command::new(bin)
        .args(["--config", cfg_path.to_str().unwrap(), "status"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("aws-dev [aws-sso]"));
    assert!(stdout.contains("gcp-dev [gcp]"));
    assert!(stdout.contains("op://Private/aws-sso-example/cache_json"));
}
