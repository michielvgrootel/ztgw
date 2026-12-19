//! Typed error definitions for configuration loading.

use thiserror::Error;

/// Errors surfaced while loading or validating configuration.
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
}

/// Convenience alias used throughout the crate.
pub type Result<T> = std::result::Result<T, Error>;
