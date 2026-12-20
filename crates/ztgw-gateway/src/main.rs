//! Binary entry point: parse arguments, load configuration, run the gateway.

use std::path::Path;
use std::process::ExitCode;

use clap::Parser;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use ztgw_config::Config;
use ztgw_gateway::audit::Auditor;
use ztgw_gateway::{Error, Result};

#[derive(Debug, Parser)]
#[command(name = "ztgw", about = "Zero Trust reverse proxy gateway", version)]
struct Cli {
    /// Path to the TOML configuration file.
    #[arg(short, long, default_value = "ztgw.toml")]
    config: std::path::PathBuf,

    /// Append the audit trail to this file. Defaults to stdout.
    #[arg(long)]
    audit_log: Option<std::path::PathBuf>,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    // Logs go to stderr so that stdout can stay a clean audit stream.
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr))
        .init();

    match run(&cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "fatal error");
            ExitCode::FAILURE
        }
    }
}

/// Load configuration, open the audit log, and serve.
async fn run(cli: &Cli) -> Result<()> {
    let config = Config::load(&cli.config)?;
    let auditor = Auditor::new(open_audit_log(cli.audit_log.as_deref())?);
    // The path is handed to the gateway so admin-plane edits can be written
    // back to it. Losing it would mean every edit vanishing on restart.
    ztgw_gateway::server::serve(config, Some(cli.config.clone()), auditor).await
}

/// Open the audit log file, or `None` to write to stdout.
fn open_audit_log(path: Option<&Path>) -> Result<Box<dyn std::io::Write + Send>> {
    match path {
        Some(path) => {
            let file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map_err(|source| Error::AuditLog {
                    path: path.display().to_string(),
                    source,
                })?;
            Ok(Box::new(file))
        }
        None => Ok(Box::new(std::io::stdout())),
    }
}
