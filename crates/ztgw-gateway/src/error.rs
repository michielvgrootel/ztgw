//! Typed error definitions for the gateway.

use thiserror::Error;

/// Errors surfaced by the gateway.
#[derive(Debug, Error)]
pub enum Error {
    /// The configuration could not be loaded or is invalid.
    #[error(transparent)]
    Config(#[from] ztgw_config::Error),

    /// A request could not be authenticated.
    #[error(transparent)]
    Authentication(#[from] ztgw_identity::Error),

    /// The audit log could not be opened.
    #[error("cannot open audit log `{path}`: {source}")]
    AuditLog {
        path: String,
        #[source]
        source: std::io::Error,
    },

    /// The request was refused by the policy engine.
    #[error("access denied: {0}")]
    Denied(String),

    /// The upstream transport failed.
    #[error("upstream error: {0}")]
    Upstream(String),

    /// TLS material could not be loaded.
    #[error(transparent)]
    Tls(#[from] ztgw_tls::Error),

    /// Underlying IO failure.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or parsing failure.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Convenience alias used throughout the crate.
pub type Result<T> = std::result::Result<T, Error>;
