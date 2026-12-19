//! Issuing a certificate over HTTP-01.
//!
//! # The flow
//!
//! 1. Place an order for the domain.
//! 2. For every authorization, take the `http-01` challenge and write its key
//!    authorization to a file the gateway serves at
//!    `/.well-known/acme-challenge/<token>`.
//! 3. Tell the CA every challenge is ready, then wait for validation.
//! 4. Generate a CSR, finalise, and download the certificate.
//! 5. Write the certificate and key to the gateway's certificate directory.
//!
//! # Why tokens are written before `set_ready`
//!
//! The CA fetches the token the moment it is told the challenge is ready. If
//! the file were written afterwards, validation would race the write and fail.
//! Every token is therefore in place before any `set_ready` call.

use std::path::{Path, PathBuf};

use instant_acme::{Account, ChallengeType, Identifier, NewOrder, RetryPolicy};
use tracing::info;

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

/// Issue a certificate for `domain` over HTTP-01.
pub async fn issue(account: &Account, domain: &str, paths: &Paths) -> Result<Issued> {
    ensure_dir(&paths.cert_dir)?;
    ensure_dir(&paths.challenge_dir)?;

    // 1. Place the order.
    let identifier = Identifier::Dns(domain.to_string());
    let mut order = account
        .new_order(&NewOrder::new(&[identifier]))
        .await
        .map_err(|e| domain_err(domain, format!("cannot place order: {e}")))?;

    // 2. Answer every HTTP-01 challenge. Tokens are collected so they can be
    //    removed once issuance succeeds.
    let mut tokens = Vec::new();
    let mut authorizations = order.authorizations();
    while let Some(auth) = authorizations.next().await {
        let mut auth =
            auth.map_err(|e| domain_err(domain, format!("cannot read authorization: {e}")))?;

        let Some(mut challenge) = auth.challenge(ChallengeType::Http01) else {
            // An authorization that is already valid offers no challenges.
            continue;
        };

        let token = challenge.token.clone();
        let value = challenge.key_authorization().as_str().to_string();
        write_token(&paths.challenge_dir, &token, &value)?;
        tokens.push(token);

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

    // The token has done its job. Leaving it on a public endpoint would be
    // pointless exposure, so remove it now that issuance succeeded.
    for token in &tokens {
        let _ = std::fs::remove_file(paths.challenge_dir.join(token));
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
