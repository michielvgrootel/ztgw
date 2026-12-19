//! Tests for the ARI renewal decision.
//!
//! The CA-facing half of `ari` cannot be exercised without a live ARI server,
//! but the decision it feeds is pure arithmetic, and that is where a mistake
//! would be silent: renewing too late is an outage, renewing too early burns
//! rate limits.

// Tests unwrap freely: a broken fixture should fail loudly with the clearest
// possible message.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use ztgw_keyd::ari::{identifier_from_pem, should_replace};

const DAY: i64 = 24 * 3600;
const NOW: i64 = 1_800_000_000;

#[test]
fn the_local_window_overrides_a_ca_that_waits() {
    // The certificate expires inside the configured window. It is renewed even
    // though the CA's suggested window is far in the future: an unreachable ACME
    // server must not be able to let a certificate lapse.
    assert!(should_replace(
        NOW + 10 * DAY,
        30 * DAY,
        NOW,
        Some((NOW + 365 * DAY, NOW + 400 * DAY)),
    ));
}

#[test]
fn a_certificate_inside_the_suggested_window_is_replaced() {
    // Expiry is a year out, but the CA has asked for a replacement now — a key
    // deprecation or an intermediate rotation, which the local window cannot
    // know about.
    assert!(should_replace(
        NOW + 365 * DAY,
        30 * DAY,
        NOW,
        Some((NOW - DAY, NOW + DAY)),
    ));
}

#[test]
fn a_certificate_outside_the_suggested_window_is_left_alone() {
    // Before the window opens the CA does not want a renewal yet.
    assert!(!should_replace(
        NOW + 365 * DAY,
        30 * DAY,
        NOW,
        Some((NOW + DAY, NOW + 10 * DAY)),
    ));
    // After it closes the CA has stopped asking. Missing a window is not an
    // error; the expiry check still catches the certificate later.
    assert!(!should_replace(
        NOW + 365 * DAY,
        30 * DAY,
        NOW,
        Some((NOW - 10 * DAY, NOW - DAY)),
    ));
}

#[test]
fn the_suggested_window_is_inclusive_at_both_ends() {
    assert!(should_replace(
        NOW + 365 * DAY,
        30 * DAY,
        NOW,
        Some((NOW, NOW + DAY))
    ));
    assert!(should_replace(
        NOW + 365 * DAY,
        30 * DAY,
        NOW,
        Some((NOW - DAY, NOW))
    ));
}

#[test]
fn a_ca_with_no_opinion_falls_back_to_the_local_window() {
    // `None` is what every CA that has not adopted ARI answers with.
    assert!(!should_replace(NOW + 365 * DAY, 30 * DAY, NOW, None));
    assert!(should_replace(NOW + 10 * DAY, 30 * DAY, NOW, None));
}

#[test]
fn an_unparseable_certificate_yields_no_identifier() {
    // Nothing on disk, or something that is not a certificate: there is nothing
    // to query the CA with, and the caller falls back to issuing fresh.
    assert!(identifier_from_pem(b"").is_none());
    assert!(identifier_from_pem(b"not a certificate").is_none());
}

#[test]
fn an_issued_certificate_yields_an_identifier() {
    // ARI identifies a certificate by its Authority Key Identifier, so the
    // fixture has to carry one. `generate_simple_self_signed` leaves the
    // extension off, which is why this is built by hand.
    let kp = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["example.com".to_string()]).unwrap();
    params.is_ca = rcgen::IsCa::NoCa;
    params.use_authority_key_identifier_extension = true;
    let pem = params.self_signed(&kp).unwrap().pem();

    let identifier = identifier_from_pem(pem.as_bytes());
    assert!(
        identifier.is_some(),
        "a generated certificate should carry an AKI"
    );
    // The identifier is derived from the certificate itself, so the same input
    // always produces the same answer.
    let again = identifier_from_pem(pem.as_bytes());
    assert_eq!(
        identifier.map(|i| i.to_string()),
        again.map(|i| i.to_string())
    );
}
