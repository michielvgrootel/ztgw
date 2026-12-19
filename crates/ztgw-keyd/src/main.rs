//! Binary entry point: load configuration, issue or renew, then serve.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, ValueEnum};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use ztgw_keyd::{account, ari, dns, issue};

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

    /// How the CA should validate each domain.
    #[arg(long, value_enum, default_value_t = Challenge::Http01)]
    challenge: Challenge,

    /// Program that publishes DNS records. Required for `--challenge dns-01`.
    ///
    /// It is run as `<program> present` or `<program> absent`, with the record
    /// name in `ZTG_ACME_RECORD` and the value to publish in `ZTG_ACME_VALUE`.
    /// See the crate's `dns` module for the full contract.
    #[arg(long)]
    dns_hook: Option<PathBuf>,

    /// Issue once and exit, rather than looping to renew.
    #[arg(long)]
    once: bool,

    /// Renew when less than this many seconds remain. Default 30 days.
    ///
    /// This is the floor when the CA supports ACME Renewal Information and the
    /// whole story when it does not: a certificate this close to expiry is
    /// always renewed, whatever the CA suggests.
    #[arg(long, default_value_t = 30 * 24 * 3600)]
    renew_window_secs: i64,
}

/// The challenge types this binary can answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Challenge {
    /// Serve a token file over HTTP on port 80.
    Http01,
    /// Publish a TXT record through `--dns-hook`.
    Dns01,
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

    let method = match cli.challenge {
        Challenge::Http01 => issue::ChallengeMethod::Http01,
        Challenge::Dns01 => issue::ChallengeMethod::Dns01,
    };
    if method == issue::ChallengeMethod::Dns01 && cli.dns_hook.is_none() {
        return Err(ztgw_keyd::Error::Domain {
            domain: "<none>".to_string(),
            reason: "--challenge dns-01 requires --dns-hook".to_string(),
        });
    }
    // Built once: a provider holds no per-request state.
    let provider = cli
        .dns_hook
        .as_ref()
        .map(|program| dns::CommandProvider::new(program.clone()));

    let account = account::load_or_create(&cli.state_dir, &cli.directory, &cli.contact).await?;
    let paths = issue::Paths {
        cert_dir: cli.cert_dir.clone(),
        challenge_dir: cli.challenge_dir.clone(),
    };

    loop {
        for domain in &cli.domains {
            let cert_pem = std::fs::read(cert_path(&paths, domain)).ok();

            // `--once` means "issue now", whatever is already on disk.
            let plan = if cli.once {
                ari::Plan {
                    renew: true,
                    replaces: None,
                }
            } else {
                ari::plan(
                    &account,
                    cert_pem.as_deref(),
                    cli.renew_window_secs,
                    unix_now(),
                )
                .await
            };

            // An existing certificate that is not due is left alone:
            // re-issuing on every start would burn rate limits.
            if !plan.renew {
                tracing::debug!(domain, "certificate is fresh; skipping");
                continue;
            }

            let request = issue::Request {
                domain,
                method,
                dns: provider.as_ref().map(|p| p as &dyn dns::DnsProvider),
                replaces: plan.replaces,
            };
            if let Err(e) = issue::issue(&account, request, &paths).await {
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

/// Where the certificate for `domain` is kept.
///
/// The `*` of a wildcard becomes `_`, so `*.example.com` and `example.com`
/// cannot collide on one filename.
fn cert_path(paths: &issue::Paths, domain: &str) -> PathBuf {
    let stem = domain.replace('*', "_");
    paths.cert_dir.join(format!("{stem}.pem"))
}

/// Current Unix time in seconds.
fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
