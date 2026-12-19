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

pub mod audit;
pub mod error;
pub mod metrics;
pub mod proxy;
pub mod server;

pub use ztgw_config as config;
pub use ztgw_identity as identity;
pub use ztgw_policy as policy;

pub use error::{Error, Result};
pub use ztgw_config::Config;
