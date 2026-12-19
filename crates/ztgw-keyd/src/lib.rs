//! `ztgw-keyd` — the only process that talks to a certificate authority.
//!
//! # Why this is a separate binary
//!
//! The gateway is internet-facing and therefore the component most likely to be
//! attacked. Giving it an ACME account key, a DNS provider token or a
//! renewal timer would widen that blast radius for no benefit. `ztgw-keyd`
//! holds the credentials, obtains certificates, and writes them to a directory
//! the gateway reads. If the gateway is compromised, the CA account is not.
//!
//! # What it does
//!
//! 1. Load or create an ACME account, persisting its key.
//! 2. For each domain, place an order and answer its challenge, either over
//!    HTTP-01 (a token file the gateway serves on port 80) or DNS-01 (a TXT
//!    record published through a [`dns`] provider).
//! 3. Finalise the order and write the certificate and key to the gateway's
//!    certificate directory.
//! 4. Repeat on a timer, renewing on the schedule the CA suggests when it
//!    supports ACME Renewal Information, and falling back to a fixed window
//!    before expiry when it does not.
//!
//! The gateway never learns that any of this happened.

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

pub mod account;
pub mod ari;
pub mod dns;
pub mod error;
pub mod issue;

pub use error::{Error, Result};
