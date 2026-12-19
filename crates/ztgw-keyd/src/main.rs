//! Binary entry point: load configuration, issue or renew, then serve.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use ztgw_keyd::{account, issue};

#[derive(Debug, Parser)]
#[command(
    name = "ztgw-keyd",
    about = "Issue and renew certificates for the ztgw gateway",
    version
)]
struct Cli {
    /// Domains to issue certificates for, comma separated.
    #[arg(long, value_delimiter = ',')]
    domains: Vec<String>,

    /// Where the gateway reads certificates from.
    #[arg(long, default_value = "/etc/ztgw/certs")]
    cert_dir: PathBuf,

    /// Where challenge tokens are written for the gateway to serve.
    #[arg(long, default_value = "/run/ztgw/acme-challenge")]
    challenge_dir: PathBuf,

    /// Where the ACME account key is kept.
    #[arg(long, default_value = "/var/lib/ztgw/keyd")]
    state_dir: PathBuf,

    /// ACME directory URL. Defaults to Let's Encrypt production.
    #[arg(long, default_value = "https://acme-v02.api.letsencrypt.org/directory")]
    directory: String,

    /// Contact email sent to the CA for expiry and revocation notices.
    #[arg(long, default_value = "")]
    contact: String,

    /// Issue once and exit, rather than looping to renew.
    #[arg(long)]
    once: bool,

    /// Renew when less than this many seconds remain. Default 30 days.
    #[arg(long, default_value_t = 30 * 24 * 3600)]
    renew_window_secs: i64,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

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
            tracing::error!(error = %e, "keyd failed");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: &Cli) -> ztgw_keyd::Result<()> {
    if cli.domains.is_empty() {
        return Err(ztgw_keyd::Error::Domain {
            domain: "<none>".to_string(),
            reason: "at least one --domain is required".to_string(),
        });
    }

    let account = account::load_or_create(&cli.state_dir, &cli.directory, &cli.contact).await?;
    let paths = issue::Paths {
        cert_dir: cli.cert_dir.clone(),
        challenge_dir: cli.challenge_dir.clone(),
    };

    loop {
        for domain in &cli.domains {
            // An existing certificate that is not close to expiry is left
            // alone: re-issuing on every start would burn rate limits.
            if !cli.once && certificate_is_fresh(&paths, domain, cli.renew_window_secs) {
                tracing::debug!(domain, "certificate is fresh; skipping");
                continue;
            }
            if let Err(e) = issue::issue(&account, domain, &paths).await {
                // One bad domain must not stop the others from being renewed.
                tracing::error!(domain, error = %e, "issuance failed");
            }
        }

        if cli.once {
            return Ok(());
        }
        // Check hourly: frequent enough to renew promptly, cheap enough to
        // ignore. The gateway reloads certificates independently.
        tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
    }
}

/// Whether a certificate for `domain` already exists and is not due.
fn certificate_is_fresh(paths: &issue::Paths, domain: &str, window: i64) -> bool {
    let stem = domain.replace('*', "_");
    let cert_path = paths.cert_dir.join(format!("{stem}.pem"));
    let Ok(pem) = std::fs::read_to_string(&cert_path) else {
        return false;
    };
    // Only the certificate is read; the private key is not needed to decide.
    let Ok(not_after) = ztgw_tls::read_expiry(pem.as_bytes()) else {
        return false;
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    !issue::needs_renewal(not_after, window, now)
}
