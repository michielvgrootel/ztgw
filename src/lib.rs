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

pub mod audit;
pub mod config;
pub mod error;
pub mod identity;
pub mod metrics;
pub mod policy;
pub mod proxy;
pub mod server;

pub use config::Config;
pub use error::{Error, Result};
