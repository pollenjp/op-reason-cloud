use clap::{Parser, Subcommand};
use op_reason_cloud_core::{BrokerError, CommandOpRunner, Config, ProfileConfig};
use std::path::PathBuf;
use std::process::ExitCode;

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
    /// Show non-secret status of configuration and profiles.
    Status,
}

pub fn run() -> Result<ExitCode, BrokerError> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Status => {
            run_status(cli.config.as_deref())?;
            Ok(ExitCode::SUCCESS)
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
