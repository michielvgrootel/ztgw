//! ACME Renewal Information (ARI, RFC 9773).
//!
//! # What it changes
//!
//! Before ARI, a client picked a renewal window and stuck to it: "renew when
//! less than 30 days remain". That is a guess, and wrong in both directions.
//! Renew too early and you burn rate limits churning certificates nobody needs
//! replaced; renew too late and a slow CA turns a routine renewal into an
//! outage.
//!
//! ARI moves the decision to the party that actually knows. The CA publishes a
//! `suggested_window` for each certificate it issued, saying when replacement is
//! wanted — because a key is being deprecated, an intermediate is rotating, or a
//! compliance incident needs the old certificate gone.
//!
//! # How it combines with the local window
//!
//! ARI refines the local expiry check; it does not replace it. A certificate
//! that expires within the configured window is renewed *regardless* of what
//! the CA says, because an ACME server that is unreachable must not be able to
//! let a certificate lapse. ARI can therefore only ever make renewal happen
//! earlier, never later.
//!
//! # Degradation
//!
//! Most CAs do not implement ARI yet, and the directory simply has no
//! `renewal_info` URL — `instant-acme` reports that as `Error::Unsupported`.
//! Every path through this module treats that as "no opinion", and renewal
//! proceeds exactly as it did before ARI existed.

use instant_acme::{Account, CertificateIdentifier, Error as AcmeError};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use tracing::{debug, warn};

/// Whether to issue a replacement, and what to link it to.
#[derive(Debug, Clone)]
pub struct Plan {
    /// Whether to issue now.
    pub renew: bool,
    /// The certificate this order replaces, per RFC 9773 §4.1.
    ///
    /// Only set when the CA answered an ARI query: passing `replaces` to a CA
    /// that does not implement ARI makes `new_order` fail outright.
    pub replaces: Option<CertificateIdentifier<'static>>,
}

/// The ARI identifier for a certificate, derived from its own contents.
///
/// `None` when the PEM cannot be parsed or the certificate carries no Authority
/// Key Identifier — in which case there is nothing to query the CA with.
pub fn identifier_from_pem(cert_pem: &[u8]) -> Option<CertificateIdentifier<'static>> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .ok()?;
    let leaf = certs.first()?;
    // `try_from` borrows the DER, which is about to go out of scope. `into_owned`
    // copies the two base64 strings out so the identifier outlives the parse.
    CertificateIdentifier::try_from(leaf)
        .ok()
        .map(CertificateIdentifier::into_owned)
}

/// Whether a certificate should be replaced now.
///
/// `suggested` is the CA's window in Unix seconds, or `None` when the CA had no
/// opinion. The window is inclusive at both ends: before `start` the CA does not
/// want a renewal yet, and after `end` it has stopped asking. Missing a window
/// is not an error — the expiry check above still catches it.
pub fn should_replace(
    not_after: i64,
    window_secs: i64,
    now: i64,
    suggested: Option<(i64, i64)>,
) -> bool {
    if crate::issue::needs_renewal(not_after, window_secs, now) {
        return true;
    }
    match suggested {
        Some((start, end)) => now >= start && now <= end,
        None => false,
    }
}

/// Decide what to do about the certificate on disk for one domain.
///
/// `cert_pem` is `None` when no certificate exists yet.
pub async fn plan(account: &Account, cert_pem: Option<&[u8]>, window_secs: i64, now: i64) -> Plan {
    let Some(pem) = cert_pem else {
        // Nothing on disk: issue a fresh certificate with no predecessor.
        return Plan {
            renew: true,
            replaces: None,
        };
    };

    let identifier = identifier_from_pem(pem);
    let suggested = match &identifier {
        Some(id) => suggested_window(account, id).await,
        None => None,
    };

    // A certificate we cannot read is treated as expired. Re-issuing costs a
    // rate limit; serving a certificate we cannot parse costs availability.
    let not_after = ztgw_tls::read_expiry(pem).unwrap_or(0);

    Plan {
        renew: should_replace(not_after, window_secs, now, suggested),
        // Only link the order when the CA proved it speaks ARI. See `Plan`.
        replaces: if suggested.is_some() {
            identifier
        } else {
            None
        },
    }
}

/// Ask the CA when it wants this certificate replaced.
///
/// `None` means "no opinion": the CA does not implement ARI, the request failed,
/// or the response was unusable. Each of those falls back to the local window
/// rather than failing the renewal.
pub async fn suggested_window(
    account: &Account,
    identifier: &CertificateIdentifier<'_>,
) -> Option<(i64, i64)> {
    match account.renewal_info(identifier).await {
        Ok((info, retry_after)) => {
            let start = info.suggested_window.start.unix_timestamp();
            let end = info.suggested_window.end.unix_timestamp();
            debug!(
                start,
                end,
                retry_after_secs = retry_after.as_secs(),
                "CA suggested a renewal window"
            );
            Some((start, end))
        }
        // The normal answer from a CA that has not adopted ARI. Not an error:
        // renewal proceeds on the local window, exactly as before.
        Err(AcmeError::Unsupported(_)) => None,
        Err(e) => {
            warn!(
                error = %e,
                "could not read renewal information; using the local window"
            );
            None
        }
    }
}
