//! `ztgw` — a Zero Trust gateway.
//!
//! The crate is organised around the four questions every request must
//! answer before it reaches an upstream service:
//!
//! 1. **Which route is this?** ([`config`])
//! 2. **Who is calling?** ([`identity`])
//! 3. **Are they allowed?** ([`policy`])
//! 4. **What happened?** ([`audit`] and [`metrics`])
//!
//! Access is default-deny: a request that matches no explicit `allow` rule is
//! refused, and any matching `deny` rule overrides an `allow`.
//!
//! The first three concerns live in their own crates. They are re-exported here
//! so the gateway still reads as a single coherent API.

// Unit tests may unwrap freely: a broken fixture should fail loudly with the
// clearest possible message. The workspace restriction lints exist to keep
// panics out of *shipped* code, where they are remotely reachable.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod admin;
pub mod audit;
pub mod error;
pub mod metrics;
pub mod proxy;
pub mod ratelimit;
pub mod server;
pub mod tls;

pub use ztgw_config as config;
pub use ztgw_identity as identity;
pub use ztgw_policy as policy;

pub use error::{Error, Result};
pub use ztgw_config::Config;
