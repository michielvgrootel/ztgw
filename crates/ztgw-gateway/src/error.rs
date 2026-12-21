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

    /// A competing configuration change is already in progress.
    #[error("another configuration change is in progress; retry")]
    Busy,

    /// A write arrived without the `If-Match` header naming its revision.
    #[error("a write must send If-Match with the revision from GET /api/config")]
    IfMatchRequired,

    /// A write's `If-Match` header was not a revision this plane can compare.
    #[error("If-Match must name a revision, for example \"3\"")]
    BadIfMatch,

    /// A write was based on a revision that is no longer current.
    #[error("the configuration changed since revision {expected}; reload and re-apply")]
    Stale { expected: u64, current: u64 },

    /// A mutation was attempted on a read-only admin plane.
    #[error("this admin plane is read-only: set server.admin_token to enable writes")]
    ReadOnly,

    /// An admin request body exceeded the size the plane will read.
    #[error("request body too large")]
    BodyTooLarge,

    /// No configuration file is known, so changes cannot be persisted.
    #[error("cannot persist: the gateway was not started with a configuration file")]
    NotPersistable,
}

/// Convenience alias used throughout the crate.
pub type Result<T> = std::result::Result<T, Error>;
