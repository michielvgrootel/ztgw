//! Answering DNS-01 challenges.
//!
//! # Why the provider lives here rather than in `instant-acme`
//!
//! `instant-acme` will hand you a key authorization and then wait for the CA to
//! fetch it, but it has no opinion about *how* to publish one. For HTTP-01 that
//! is a file the gateway already serves. For DNS-01 it is a TXT record in
//! whichever zone the domain lives in, which means talking to a DNS provider.
//!
//! Pulling a dozen provider SDKs — and their credentials — into the one process
//! that holds the ACME account key would widen that process's blast radius
//! considerably. The integration point is therefore an interface:
//! [`DnsProvider`], with [`CommandProvider`] as the default implementation. It
//! runs a command the operator supplies and is given nothing but the record
//! name and the value.
//!
//! # The hook contract
//!
//! The hook runs once per authorization, as `<program> <present|absent>`, with:
//!
//! | variable          | contents                                              |
//! | ----------------- | ----------------------------------------------------- |
//! | `ZTG_ACME_ACTION` | `present` or `absent`                                 |
//! | `ZTG_ACME_RECORD` | the full TXT name, e.g. `_acme-challenge.example.com` |
//! | `ZTG_ACME_VALUE`  | the digest to publish (unset for `absent`)            |
//!
//! The name and value travel through the environment rather than the command
//! line so that they never appear in `ps` output.
//!
//! **A `present` hook must not return until the record is queryable.** The CA
//! fetches the moment the challenge is marked ready, so a hook that returns as
//! soon as the API call is accepted will race propagation and fail validation.
//! Waiting is the hook's job, exactly as it is in certbot and lego.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::Stdio;
use std::time::Duration;

use tracing::debug;

use crate::error::{Error, Result};

/// The label every DNS-01 challenge record is published under.
///
/// RFC 8555 §8.4 fixes this name, so it is not configurable.
pub const CHALLENGE_LABEL: &str = "_acme-challenge";

/// The TXT record name that answers a challenge for `domain`.
///
/// A wildcard certificate is validated against the base domain, so `*.example.com`
/// is answered at `_acme-challenge.example.com`. Leaving the `*` in place would
/// produce a label no CA ever looks up, and validation would fail obscurely.
pub fn record_name(domain: &str) -> String {
    let base = domain.strip_prefix("*.").unwrap_or(domain);
    format!("{CHALLENGE_LABEL}.{base}")
}

/// How long a DNS hook may run before it is killed.
///
/// Generous on purpose. A hook that waits for a zone to propagate between
/// continents is doing its job, and cutting it off would turn a slow success
/// into a hard failure.
const HOOK_TIMEOUT: Duration = Duration::from_secs(300);

/// How much of a hook's output is kept for an error message.
const OUTPUT_LIMIT: usize = 512;

/// Publishes and removes the TXT records a DNS-01 challenge needs.
pub trait DnsProvider: Send + Sync {
    /// Make `name` resolve to `value` as a TXT record.
    ///
    /// Must not return until the record is queryable: the CA fetches as soon as
    /// the challenge is marked ready.
    fn upsert_txt<'a>(
        &'a self,
        name: &'a str,
        value: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>;

    /// Remove the TXT record at `name`.
    ///
    /// Called once issuance succeeds. A failure here is logged rather than
    /// propagated: the certificate is already in hand, and a stale record is a
    /// tidiness problem, not an outage.
    fn delete_txt<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>;
}

/// A [`DnsProvider`] that runs an external command.
///
/// This is the certbot and lego model: the operator supplies a program that
/// knows how to talk to their DNS service, and `ztgw-keyd` stays free of
/// provider SDKs and the credentials they need.
#[derive(Debug, Clone)]
pub struct CommandProvider {
    program: PathBuf,
}

impl CommandProvider {
    /// Build a provider that runs `program`.
    ///
    /// The value is an executable path, not a shell line. Nothing is passed
    /// through a shell, so a record name can never be interpreted as syntax.
    /// Operators who need arguments should write a wrapper script.
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
        }
    }

    /// Run the hook for one action.
    async fn run(&self, action: &str, record: &str, value: Option<&str>) -> Result<()> {
        let mut command = tokio::process::Command::new(&self.program);
        command
            .arg(action)
            .env("ZTG_ACME_ACTION", action)
            .env("ZTG_ACME_RECORD", record)
            .stdin(Stdio::null())
            // A hook that hangs would otherwise wedge the renewal loop forever.
            .kill_on_drop(true);
        if let Some(value) = value {
            command.env("ZTG_ACME_VALUE", value);
        }

        debug!(action, record, hook = %self.program.display(), "running DNS hook");

        let output = tokio::time::timeout(HOOK_TIMEOUT, command.output())
            .await
            .map_err(|_| Error::Dns {
                hook: self.program.display().to_string(),
                record: record.to_string(),
                reason: format!("did not finish within {}s", HOOK_TIMEOUT.as_secs()),
            })?
            .map_err(|e| Error::Dns {
                hook: self.program.display().to_string(),
                record: record.to_string(),
                reason: format!("cannot run: {e}"),
            })?;

        if output.status.success() {
            return Ok(());
        }

        let detail = summarize(&output.stderr, OUTPUT_LIMIT);
        Err(Error::Dns {
            hook: self.program.display().to_string(),
            record: record.to_string(),
            reason: if detail.is_empty() {
                format!("exited with {}", output.status)
            } else {
                format!("exited with {}: {detail}", output.status)
            },
        })
    }
}

impl DnsProvider for CommandProvider {
    fn upsert_txt<'a>(
        &'a self,
        name: &'a str,
        value: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(self.run("present", name, Some(value)))
    }

    fn delete_txt<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(self.run("absent", name, None))
    }
}

/// Render command output for an error message, bounded so a noisy hook cannot
/// bloat the log.
///
/// Bounded by `chars` rather than bytes so the result is always valid UTF-8 and
/// no slice index has to be computed.
fn summarize(bytes: &[u8], limit: usize) -> String {
    String::from_utf8_lossy(bytes).chars().take(limit).collect()
}
