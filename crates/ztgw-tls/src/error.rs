//! Typed error definitions for TLS material handling.

use thiserror::Error;

/// Errors surfaced while loading or selecting certificates.
#[derive(Debug, Error)]
pub enum Error {
    /// A certificate or key file could not be read.
    #[error("cannot read `{path}`: {source}")]
    Read {
        path: String,
        #[source]
        source: std::io::Error,
    },

    /// The directory holding certificates could not be scanned.
    #[error("cannot scan certificate directory `{path}`: {source}")]
    Dir {
        path: String,
        #[source]
        source: std::io::Error,
    },

    /// The file contained no PEM certificates.
    #[error("`{path}` contains no PEM certificates")]
    EmptyChain { path: String },

    /// The file contained no usable private key.
    #[error("`{path}` contains no usable private key")]
    MissingKey { path: String },

    /// PEM or DER could not be parsed.
    #[error("cannot parse `{path}`: {reason}")]
    Parse { path: String, reason: String },

    /// The key algorithm is not supported by the configured provider.
    #[error("private key `{path}` is not supported: {reason}")]
    Key { path: String, reason: String },

    /// The certificate covers no DNS name, so SNI cannot select it.
    #[error("`{path}` covers no DNS names")]
    NoNames { path: String },

    /// No certificate files were found at all.
    #[error("no certificates found in `{path}`")]
    NoneFound { path: String },

    /// A certificate and its key do not belong together.
    #[error("certificate `{path}` does not match its private key")]
    Mismatch { path: String },
}

/// Convenience alias used throughout the crate.
pub type Result<T> = std::result::Result<T, Error>;
