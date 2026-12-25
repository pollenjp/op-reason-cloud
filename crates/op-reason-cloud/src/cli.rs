use crate::ipc::{self, DaemonRequest, DaemonResponse};
use crate::login::{self, LoginKind};
use clap::{Parser, Subcommand};
use op_reason_cloud_core::{
    BrokerError, CallerContext, CommandOpRunner, Config, CredentialBroker, ProfileConfig,
};
use std::path::PathBuf;
use std::process::{Command, ExitCode};

const SKILL_MD: &str = include_str!("../../../skill/SKILL.md");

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

        /// Bypass the local daemon and execute on-demand in this process.
        #[arg(long)]
        no_daemon: bool,
    },

    /// Inject short-lived GCP access token env vars into a child process (`gcloud`, `terraform`, etc.).
    GcpEnv {
        /// Profile name defined in config.toml (`gcp`).
        #[arg(long)]
        profile: String,

        /// Explicit reason override (otherwise reads OPREASON_CLOUD_REASON).
        #[arg(long)]
        reason: Option<String>,

        /// Bypass the local daemon and execute on-demand in this process.
        #[arg(long)]
        no_daemon: bool,

        /// Command and arguments to run with CLOUDSDK_AUTH_ACCESS_TOKEN and GOOGLE_OAUTH_ACCESS_TOKEN.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },

    /// Import a local cloud login cache into 1Password via op-reason and securely delete the local file.
    Login {
        /// Provider login kind (`aws-sso`, `aws`, or `gcp`).
        #[arg(value_enum)]
        kind: LoginKind,

        /// Profile name defined in config.toml.
        #[arg(long)]
        profile: String,

        /// Explicit path to the local cache JSON file to import.
        #[arg(long)]
        from_cache: Option<PathBuf>,

        /// Do not delete the local plaintext cache file after importing.
        #[arg(long)]
        keep_cache: bool,

        /// Print login and import instructions without reading or writing secrets.
        #[arg(long)]
        instructions: bool,

        /// Explicit reason override for the 1Password write approval.
        #[arg(long)]
        reason: Option<String>,
    },

    /// Run the local credential broker daemon (Unix socket 0600 on Linux/macOS, Named Pipe on Windows).
    Daemon {
        /// Custom Unix socket path (Linux/macOS) or Named Pipe name (Windows).
        #[arg(long)]
        endpoint: Option<String>,
    },

    /// Show non-secret status of configuration, profiles, and local broker daemon.
    Status,

    /// Print the embedded agent usage guide (SKILL.md).
    Skill,
}

pub async fn run() -> Result<ExitCode, BrokerError> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Skill => {
            print!("{SKILL_MD}");
            Ok(ExitCode::SUCCESS)
        }
        Commands::Status => {
            run_status(cli.config.as_deref()).await?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Daemon { endpoint } => {
            let config = load_config(cli.config.as_deref())?;
            let runner = CommandOpRunner::from_config(&config.op);
            let broker = CredentialBroker::new(config.clone(), runner)?;
            let ipc_endpoint = ipc::resolve_endpoint(&config, endpoint.as_deref())?;
            eprintln!(
                "op-reason-cloud daemon listening on {}",
                ipc_endpoint.display()
            );
            ipc::serve_daemon(broker, &ipc_endpoint).await?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::AwsCredentialProcess {
            profile,
            reason,
            no_daemon,
        } => {
            let config = load_config(cli.config.as_deref())?;
            let caller = CallerContext::from_current_process(reason.as_deref());
            let creds = fetch_aws_credentials(&config, &profile, caller, no_daemon).await?;
            let json = creds.to_credential_process_json()?;
            println!("{json}");
            Ok(ExitCode::SUCCESS)
        }
        Commands::GcpEnv {
            profile,
            reason,
            no_daemon,
            cmd,
        } => {
            let config = load_config(cli.config.as_deref())?;
            let caller = CallerContext::from_current_process(reason.as_deref());
            let token = fetch_gcp_token(&config, &profile, caller, no_daemon).await?;
            run_gcp_child(&cmd, &token)
        }
        Commands::Login {
            kind,
            profile,
            from_cache,
            keep_cache,
            instructions,
            reason,
        } => {
            let config = load_config(cli.config.as_deref())?;
            let caller = CallerContext::from_current_process(reason.as_deref());
            if instructions {
                login::print_instructions(kind, &profile, config.profile(&profile)?);
                return Ok(ExitCode::SUCCESS);
            }
            let runner = CommandOpRunner::from_config(&config.op);
            login::import_cache(
                &config,
                &runner,
                kind,
                &profile,
                from_cache.as_deref(),
                keep_cache,
                &caller,
            )
            .await?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn load_config(explicit: Option<&std::path::Path>) -> Result<Config, BrokerError> {
    match explicit {
        Some(path) => Config::load_from_path(path),
        None => Config::load_default(),
    }
}

async fn fetch_aws_credentials(
    config: &Config,
    profile: &str,
    caller: CallerContext,
    no_daemon: bool,
) -> Result<op_reason_cloud_core::aws_sso::AwsCredentials, BrokerError> {
    if !no_daemon
        && let Ok(endpoint) = ipc::resolve_endpoint(config, None)
        && let Some(resp) = ipc::try_request(
            &endpoint,
            &DaemonRequest::AwsCredentials {
                profile: profile.to_owned(),
                caller: caller.clone(),
            },
        )
        .await?
    {
        return match resp {
            DaemonResponse::AwsCredentials(creds) => Ok(creds.into_core()),
            DaemonResponse::Error { message } => Err(BrokerError::AwsSso(message)),
            _ => Err(BrokerError::Io(
                "unexpected daemon response for AWS credential request".to_owned(),
            )),
        };
    }

    if matches!(config.profile(profile), Ok(ProfileConfig::AwsLogin(_))) {
        eprintln!(
            "warning: op-reason-cloud daemon is not running; rotated aws-login refresh tokens will not persist across separate invocations. Start `op-reason-cloud daemon` to keep rotation state in memory."
        );
    }

    let runner = CommandOpRunner::from_config(&config.op);
    let broker = CredentialBroker::new(config.clone(), runner)?;
    broker.get_aws_credentials(profile, &caller).await
}

async fn fetch_gcp_token(
    config: &Config,
    profile: &str,
    caller: CallerContext,
    no_daemon: bool,
) -> Result<op_reason_cloud_core::gcp::GcpAccessToken, BrokerError> {
    if !no_daemon
        && let Ok(endpoint) = ipc::resolve_endpoint(config, None)
        && let Some(resp) = ipc::try_request(
            &endpoint,
            &DaemonRequest::GcpAccessToken {
                profile: profile.to_owned(),
                caller: caller.clone(),
            },
        )
        .await?
    {
        return match resp {
            DaemonResponse::GcpAccessToken(tok) => Ok(tok.into_core()),
            DaemonResponse::Error { message } => Err(BrokerError::Gcp(message)),
            _ => Err(BrokerError::Io(
                "unexpected daemon response for GCP token request".to_owned(),
            )),
        };
    }

    let runner = CommandOpRunner::from_config(&config.op);
    let broker = CredentialBroker::new(config.clone(), runner)?;
    broker.get_gcp_access_token(profile, &caller).await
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

async fn run_status(explicit_config: Option<&std::path::Path>) -> Result<(), BrokerError> {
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

    match ipc::resolve_endpoint(&config, None) {
        Ok(endpoint) => {
            println!("daemon endpoint: {}", endpoint.display());
            match ipc::try_request(&endpoint, &DaemonRequest::Status).await {
                Ok(Some(DaemonResponse::Status(st))) => {
                    println!(
                        "daemon: running (per_call_cache={}, aws_login_sessions={}, aws_sso_sessions={})",
                        st.cached_per_call_entries,
                        st.active_aws_login_sessions,
                        st.active_aws_sso_sessions
                    );
                }
                Ok(Some(DaemonResponse::Error { message })) => {
                    println!("daemon: error ({message})");
                }
                Ok(_) | Err(_) => {
                    println!("daemon: not running (CLI will fall back to on-demand mode)");
                }
            }
        }
        Err(e) => println!("daemon endpoint: unavailable ({e})"),
    }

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
