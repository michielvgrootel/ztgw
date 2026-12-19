//! TLS material: certificate loading, SNI resolution and server configuration.
//!
//! The gateway terminates TLS itself. Certificates are read from a directory
//! written by `ztgw-keyd`, which is the only process that talks to an ACME
//! server — the internet-facing process never holds ACME or DNS credentials.
//!
//! # Hot reload
//!
//! [`CertSource`] is shared behind an `Arc` and swapped in place, so a renewed
//! certificate is picked up without restarting the listener. Connections already
//! in flight keep the certificate they negotiated; new handshakes see the new
//! one. That matters because a certificate that cannot be reloaded without a
//! restart eventually *does* require one, at an unpredictable hour.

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

pub mod cert;
pub mod error;
pub mod server;
pub mod store;

pub use cert::{Certificate, PrivateKey, parse_pem, read_expiry};
pub use error::{Error, Result};
pub use server::build_server_config;
pub use store::{CertSource, CertStore};
