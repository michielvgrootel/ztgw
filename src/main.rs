//! Binary entry point: parse arguments, load configuration, run the gateway.

use std::path::Path;
use std::process::ExitCode;

use clap::Parser;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use ztgw::audit::Auditor;
use ztgw::config::Config;
use ztgw::{Error, Result};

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
    ztgw::server::serve(config, auditor).await
}

/// Open the audit log file, or `None` to write to stdout.
fn open_audit_log(path: Option<&Path>) -> Result<Box<dyn std::io::Write + Send>> {
    match path {
        Some(path) => {
            let file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map_err(|e| {
                    Error::Config(format!("cannot open audit log `{}`: {e}", path.display()))
                })?;
            Ok(Box::new(file))
        }
        None => Ok(Box::new(std::io::stdout())),
    }
}
