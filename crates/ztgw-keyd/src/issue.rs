//! Issuing a certificate.
//!
//! # The flow
//!
//! 1. Place an order for the domain.
//! 2. For every authorization, answer its challenge. Over HTTP-01 that means
//!    writing the key authorization to a file the gateway serves at
//!    `/.well-known/acme-challenge/<token>`. Over DNS-01 it means publishing a
//!    TXT record through a [`dns::DnsProvider`].
//! 3. Tell the CA every challenge is ready, then wait for validation.
//! 4. Generate a CSR, finalise, and download the certificate.
//! 5. Write the certificate and key to the gateway's certificate directory.
//!
//! # Why the response is published before `set_ready`
//!
//! The CA fetches the moment it is told the challenge is ready. If the file were
//! written afterwards, validation would race the write and fail. The same
//! reasoning covers a DNS record, with one extra hazard: propagation takes
//! seconds rather than nanoseconds, which is why a [`dns::DnsProvider`] must not
//! return from `upsert_txt` until the record is queryable.
//!
//! # Renewal under ARI
//!
//! When [`crate::ari`] has established that the CA supports ACME Renewal
//! Information, the order carries a `replaces` field naming the certificate it
//! supersedes. That lets the CA apply preferential rate limits and track which
//! certificates are still live. It is left off entirely when ARI is unavailable,
//! because sending it to a CA that does not understand it fails the order.

use std::path::{Path, PathBuf};

use instant_acme::{
    Account, CertificateIdentifier, ChallengeType, Identifier, NewOrder, RetryPolicy,
};
use tracing::{info, warn};

use crate::dns::{self, DnsProvider};
use crate::error::{Error, Result};

/// Where certificates and challenge tokens are written.
#[derive(Debug, Clone)]
pub struct Paths {
    /// Directory holding `<domain>.pem` / `<domain>.key`.
    pub cert_dir: PathBuf,
    /// Directory the gateway serves challenge tokens from.
    pub challenge_dir: PathBuf,
}

/// A certificate that has been issued and published.
#[derive(Debug, Clone)]
pub struct Issued {
    /// The domain it covers.
    pub domain: String,
    /// Where the gateway will read it from.
    pub cert_path: PathBuf,
    /// Where the matching private key is.
    pub key_path: PathBuf,
}

/// How the CA should be told to validate a domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChallengeMethod {
    /// Serve a token file over HTTP on port 80.
    ///
    /// The default: it needs no credentials beyond the ACME account itself, and
    /// the gateway already serves the well-known path.
    #[default]
    Http01,
    /// Publish a TXT record through DNS.
    ///
    /// The only option when the gateway is not reachable on port 80, and the
    /// one a wildcard certificate requires.
    Dns01,
}

/// Everything an issuance needs beyond the account.
pub struct Request<'a> {
    /// The domain to issue for.
    pub domain: &'a str,
    /// How to answer the CA's challenge.
    pub method: ChallengeMethod,
    /// The DNS provider, required when `method` is [`ChallengeMethod::Dns01`].
    pub dns: Option<&'a dyn DnsProvider>,
    /// The certificate this order supersedes, when renewing under ARI.
    ///
    /// Omitted when the CA does not support ACME Renewal Information; sending
    /// it to a CA that does not understand it makes `new_order` fail.
    pub replaces: Option<CertificateIdentifier<'a>>,
}

impl std::fmt::Debug for Request<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("domain", &self.domain)
            .field("method", &self.method)
            // Whether a provider is configured, not which one: the provider's
            // own contents are none of this log's business.
            .field("dns", &self.dns.is_some())
            .field("replaces", &self.replaces)
            .finish()
    }
}

/// Issue a certificate for `domain`.
pub async fn issue(account: &Account, request: Request<'_>, paths: &Paths) -> Result<Issued> {
    let Request {
        domain,
        method,
        dns,
        replaces,
    } = request;

    ensure_dir(&paths.cert_dir)?;
    if method == ChallengeMethod::Http01 {
        ensure_dir(&paths.challenge_dir)?;
    }

    // 1. Place the order. The identifiers are bound to a local so the `replaces`
    //    link can share their lifetime.
    let identifiers = [Identifier::Dns(domain.to_string())];
    let mut new_order = NewOrder::new(&identifiers);
    if let Some(replaces) = replaces {
        new_order = new_order.replaces(replaces);
    }
    let mut order = account
        .new_order(&new_order)
        .await
        .map_err(|e| domain_err(domain, format!("cannot place order: {e}")))?;

    // 2. Answer every challenge. Responses are collected so they can be removed
    //    once issuance succeeds.
    let mut tokens = Vec::new();
    let mut records = Vec::new();
    let mut authorizations = order.authorizations();
    while let Some(auth) = authorizations.next().await {
        let mut auth =
            auth.map_err(|e| domain_err(domain, format!("cannot read authorization: {e}")))?;

        let Some(mut challenge) = auth.challenge(challenge_type(method)) else {
            // An authorization that is already valid offers no challenges.
            continue;
        };

        match method {
            ChallengeMethod::Http01 => {
                let token = challenge.token.clone();
                let value = challenge.key_authorization().as_str().to_string();
                write_token(&paths.challenge_dir, &token, &value)?;
                tokens.push(token);
            }
            ChallengeMethod::Dns01 => {
                let Some(provider) = dns else {
                    return Err(domain_err(
                        domain,
                        "DNS-01 was selected but no provider was configured".to_string(),
                    ));
                };
                let record = dns::record_name(domain);
                let value = challenge.key_authorization().dns_value();
                provider.upsert_txt(&record, &value).await?;
                records.push(record);
            }
        }

        challenge
            .set_ready()
            .await
            .map_err(|e| domain_err(domain, format!("the CA rejected a challenge: {e}")))?;
    }

    // 3. Wait for the CA to finish validating.
    order
        .poll_ready(&RetryPolicy::new())
        .await
        .map_err(|e| domain_err(domain, format!("validation did not complete: {e}")))?;

    // 4. Generate a CSR and finalise. The private key is created here and
    //    leaves this process only as the certificate's own key.
    let (key_pem, csr_der) = generate_csr(domain)?;
    order
        .finalize_csr(&csr_der)
        .await
        .map_err(|e| domain_err(domain, format!("finalise failed: {e}")))?;

    let cert_pem = order
        .poll_certificate(&RetryPolicy::new())
        .await
        .map_err(|e| domain_err(domain, format!("certificate was not issued: {e}")))?;
    if cert_pem.trim().is_empty() {
        return Err(Error::NoCertificate);
    }

    // 5. Publish to the gateway.
    let stem = domain.replace('*', "_");
    let cert_path = paths.cert_dir.join(format!("{stem}.pem"));
    let key_path = paths.cert_dir.join(format!("{stem}.key"));
    write_private(&cert_path, cert_pem.as_bytes())?;
    write_private(&key_path, key_pem.as_bytes())?;

    // The challenge responses have done their job. Leaving a token on a public
    // endpoint, or a stale TXT record in a live zone, would be pointless
    // exposure, so remove them now that issuance succeeded.
    for token in &tokens {
        let _ = std::fs::remove_file(paths.challenge_dir.join(token));
    }
    if let Some(provider) = dns {
        for record in &records {
            if let Err(e) = provider.delete_txt(record).await {
                // The certificate is already in hand. A record left behind is
                // clutter rather than an outage, so it must not fail issuance.
                warn!(domain, record, error = %e, "could not remove DNS challenge record");
            }
        }
    }

    info!(domain, path = %cert_path.display(), "certificate issued");
    Ok(Issued {
        domain: domain.to_string(),
        cert_path,
        key_path,
    })
}

/// Build a directory, reporting which one failed.
fn ensure_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).map_err(|source| Error::Io {
        action: "create",
        path: dir.display().to_string(),
        source,
    })
}

/// The challenge type the CA should offer for `method`.
///
/// Built per authorization because `ChallengeType` is not `Copy`.
fn challenge_type(method: ChallengeMethod) -> ChallengeType {
    match method {
        ChallengeMethod::Http01 => ChallengeType::Http01,
        ChallengeMethod::Dns01 => ChallengeType::Dns01,
    }
}

/// Write a challenge token for the gateway to serve.
///
/// The token comes from the CA, but treating it as untrusted costs nothing:
/// only the base64url alphabet is accepted, so it can never escape `dir`.
fn write_token(dir: &Path, token: &str, value: &str) -> Result<()> {
    if token.is_empty()
        || token.contains('/')
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(Error::Domain {
            domain: "<token>".to_string(),
            reason: "challenge token is not a safe filename".to_string(),
        });
    }
    let path = dir.join(token);
    std::fs::write(&path, value).map_err(|source| Error::Io {
        action: "write",
        path: path.display().to_string(),
        source,
    })
}

/// Generate a private key and a CSR for `domain`.
fn generate_csr(domain: &str) -> Result<(String, Vec<u8>)> {
    let kp = rcgen::KeyPair::generate().map_err(|e| Error::Keygen(e.to_string()))?;
    let mut params = rcgen::CertificateParams::new(vec![domain.to_string()])
        .map_err(|e| Error::Keygen(e.to_string()))?;
    // A CSR for a leaf certificate must not claim to be a CA.
    params.is_ca = rcgen::IsCa::NoCa;
    let request = params
        .serialize_request(&kp)
        .map_err(|e| Error::Keygen(e.to_string()))?;
    Ok((kp.serialize_pem(), request.der().to_vec()))
}

/// Write a file with owner-only permissions, atomically.
///
/// The temporary name is renamed into place, so a crash mid-write cannot leave
/// a half-written certificate that the gateway would then try to serve.
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes).map_err(|source| Error::Io {
        action: "write",
        path: tmp.display().to_string(),
        source,
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).map_err(
            |source| Error::Io {
                action: "chmod",
                path: tmp.display().to_string(),
                source,
            },
        )?;
    }

    std::fs::rename(&tmp, path).map_err(|source| Error::Io {
        action: "rename",
        path: path.display().to_string(),
        source,
    })
}

/// Build a domain-scoped error.
fn domain_err(domain: &str, reason: String) -> Error {
    Error::Domain {
        domain: domain.to_string(),
        reason,
    }
}

/// Whether a certificate should be renewed now.
///
/// True when it expires within `window_secs`. Renewing early rather than late
/// is deliberate: an expired certificate is an outage, while an early renewal
/// is merely wasted work.
pub fn needs_renewal(not_after: i64, window_secs: i64, now: i64) -> bool {
    not_after.saturating_sub(now) < window_secs
}
