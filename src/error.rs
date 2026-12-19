//! Typed error definitions for the gateway.

use thiserror::Error;

/// Errors surfaced by the gateway.
#[derive(Debug, Error)]
pub enum Error {
    /// The TOML configuration file could not be read.
    #[error("failed to read config `{path}`: {source}")]
    ConfigRead {
        path: String,
        #[source]
        source: std::io::Error,
    },

    /// The configuration is malformed or semantically invalid.
    #[error("invalid config: {0}")]
    Config(String),

    /// A request could not be authenticated.
    #[error("authentication failed: {0}")]
    Authentication(String),

    /// The request was refused by the policy engine.
    #[error("access denied: {0}")]
    Denied(String),

    /// The upstream transport failed.
    #[error("upstream error: {0}")]
    Upstream(String),

    /// Underlying IO failure.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or parsing failure.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Convenience alias used throughout the crate.
pub type Result<T> = std::result::Result<T, Error>;
