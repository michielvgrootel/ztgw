//! Typed error definitions for certificate issuance.

use thiserror::Error;

/// Errors surfaced while issuing or renewing certificates.
#[derive(Debug, Error)]
pub enum Error {
    /// The ACME server returned an error.
    #[error("ACME error: {0}")]
    Acme(#[from] instant_acme::Error),

    /// A file could not be read or written.
    #[error("cannot {action} `{path}`: {source}")]
    Io {
        action: &'static str,
        path: String,
        #[source]
        source: std::io::Error,
    },

    /// A certificate or key could not be parsed.
    #[error("cannot parse `{path}`: {reason}")]
    Parse { path: String, reason: String },

    /// The CA issued no certificate for the order.
    #[error("the CA did not issue a certificate")]
    NoCertificate,

    /// A domain was rejected or could not be validated.
    #[error("cannot issue for `{domain}`: {reason}")]
    Domain { domain: String, reason: String },

    /// The ACME directory could not be reached.
    #[error("cannot reach the ACME directory at `{url}`: {reason}")]
    Directory { url: String, reason: String },

    /// A private key could not be generated.
    #[error("cannot generate a private key: {0}")]
    Keygen(String),

    /// A DNS hook could not publish or remove a challenge record.
    #[error("DNS hook `{hook}` failed for `{record}`: {reason}")]
    Dns {
        hook: String,
        record: String,
        reason: String,
    },
}

/// Convenience alias used throughout the crate.
pub type Result<T> = std::result::Result<T, Error>;
