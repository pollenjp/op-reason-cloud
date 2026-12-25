use clap::{Parser, Subcommand};
use op_reason_cloud_core::{
    BrokerError, CallerContext, CommandOpRunner, Config, CredentialBroker, ProfileConfig,
};
use std::path::PathBuf;
use std::process::{Command, ExitCode};

#[derive(Debug, Parser)]
#[command(
    name = "op-reason-cloud",
    version,
    about = "On-demand AWS and GCP short-lived credential broker backed by 1Password and op-reason"
)]
pub struct Cli {
    /// Path to config.toml (defaults to OS config path or OPREASON_CLOUD_CONFIG).
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Emit AWS `credential_process` Version 1 JSON to stdout.
    AwsCredentialProcess {
        /// Profile name defined in config.toml (`aws-sso` or `aws-login`).
        #[arg(long)]
        profile: String,

        /// Explicit reason override (otherwise reads OPREASON_CLOUD_REASON).
        #[arg(long)]
        reason: Option<String>,
    },

    /// Inject short-lived GCP access token env vars into a child process (`gcloud`, `terraform`, etc.).
    GcpEnv {
        /// Profile name defined in config.toml (`gcp`).
        #[arg(long)]
        profile: String,

        /// Explicit reason override (otherwise reads OPREASON_CLOUD_REASON).
        #[arg(long)]
        reason: Option<String>,

        /// Command and arguments to run with CLOUDSDK_AUTH_ACCESS_TOKEN and GOOGLE_OAUTH_ACCESS_TOKEN.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },

    /// Show non-secret status of configuration and profiles.
    Status,
}

pub async fn run() -> Result<ExitCode, BrokerError> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Status => {
            run_status(cli.config.as_deref())?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::AwsCredentialProcess { profile, reason } => {
            let config = load_config(cli.config.as_deref())?;
            let caller = CallerContext::from_current_process(reason.as_deref());
            let runner = CommandOpRunner::from_config(&config.op);
            let broker = CredentialBroker::new(config, runner)?;
            let creds = broker.get_aws_credentials(&profile, &caller).await?;
            let json = creds.to_credential_process_json()?;
            println!("{json}");
            Ok(ExitCode::SUCCESS)
        }
        Commands::GcpEnv {
            profile,
            reason,
            cmd,
        } => {
            let config = load_config(cli.config.as_deref())?;
            let caller = CallerContext::from_current_process(reason.as_deref());
            let runner = CommandOpRunner::from_config(&config.op);
            let broker = CredentialBroker::new(config, runner)?;
            let token = broker.get_gcp_access_token(&profile, &caller).await?;
            run_gcp_child(&cmd, &token)
        }
    }
}

fn load_config(explicit: Option<&std::path::Path>) -> Result<Config, BrokerError> {
    match explicit {
        Some(path) => Config::load_from_path(path),
        None => Config::load_default(),
    }
}

fn run_gcp_child(
    cmd: &[String],
    token: &op_reason_cloud_core::gcp::GcpAccessToken,
) -> Result<ExitCode, BrokerError> {
    let (program, args) = cmd
        .split_first()
        .ok_or_else(|| BrokerError::Config("gcp-env requires a command after `--`".to_owned()))?;

    let mut child = Command::new(program);
    child
        .args(args)
        .env(
            "CLOUDSDK_AUTH_ACCESS_TOKEN",
            token.access_token.expose_secret(),
        )
        .env(
            "GOOGLE_OAUTH_ACCESS_TOKEN",
            token.access_token.expose_secret(),
        );

    if let Some(qp) = &token.quota_project_id {
        child
            .env("CLOUDSDK_BILLING_QUOTA_PROJECT", qp)
            .env("GOOGLE_CLOUD_QUOTA_PROJECT", qp);
    }

    let status = child
        .status()
        .map_err(|e| BrokerError::Io(format!("failed to execute '{program}': {e}")))?;

    Ok(exit_code_from_status(status))
}

fn exit_code_from_status(status: std::process::ExitStatus) -> ExitCode {
    if let Some(code) = status.code() {
        ExitCode::from((code & 0xFF) as u8)
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            let sig = status.signal().unwrap_or(1);
            ExitCode::from(((128 + sig) & 0xFF) as u8)
        }
        #[cfg(not(unix))]
        {
            ExitCode::FAILURE
        }
    }
}

fn run_status(explicit_config: Option<&std::path::Path>) -> Result<(), BrokerError> {
    println!("op-reason-cloud {}", env!("CARGO_PKG_VERSION"));
    let cfg_path = match explicit_config {
        Some(p) => p.to_path_buf(),
        None => Config::default_path()?,
    };
    println!("config: {}", cfg_path.display());

    let config = match Config::load_from_path(&cfg_path) {
        Ok(c) => c,
        Err(e) => {
            println!("config status: unavailable ({e})");
            return Ok(());
        }
    };

    let runner = CommandOpRunner::from_config(&config.op);
    println!("op binary: {}", runner.binary());
    println!("profiles ({}):", config.profiles.len());
    for (name, profile) in &config.profiles {
        match profile {
            ProfileConfig::AwsSso(p) => {
                println!(
                    "  - {name} [aws-sso] ref={} region={} account={} role={}",
                    p.cache_ref, p.region, p.account_id, p.role_name
                );
            }
            ProfileConfig::AwsLogin(p) => {
                println!(
                    "  - {name} [aws-login] ref={} region={} session_max={}s",
                    p.cache_ref, p.region, p.session_max_lifetime_secs
                );
            }
            ProfileConfig::Gcp(p) => {
                let sa = p
                    .impersonate_service_account
                    .as_deref()
                    .unwrap_or("(direct user token)");
                println!(
                    "  - {name} [gcp] ref={} impersonate={sa} lifetime={}s",
                    p.credentials_ref, p.token_lifetime_secs
                );
            }
        }
    }
    Ok(())
}
