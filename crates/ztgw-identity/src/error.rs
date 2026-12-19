//! Typed error definitions for authentication.

use thiserror::Error;

/// Errors surfaced while verifying credentials.
#[derive(Debug, Error)]
pub enum Error {
    /// A request could not be authenticated.
    #[error("authentication failed: {0}")]
    Authentication(String),

    /// The identity section cannot produce a working verifier.
    #[error("invalid identity configuration: {0}")]
    Config(String),

    /// A problem inherited from the configuration layer.
    #[error(transparent)]
    ConfigLoad(#[from] ztgw_config::Error),
}

/// Convenience alias used throughout the crate.
pub type Result<T> = std::result::Result<T, Error>;
