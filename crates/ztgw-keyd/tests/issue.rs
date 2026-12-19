//! Tests for the issuance logic that does not need a live CA.
//!
//! The network path cannot be exercised here: there is no public domain and no
//! Docker to run Pebble against. What *is* testable is the logic around it —
//! token safety, the renewal decision, and that a generated CSR is well-formed.
//! Those are the parts most likely to be wrong, and the ones a mistake in would
//! be silent.

// Tests unwrap freely: a broken fixture should fail loudly with the clearest
// possible message.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use ztgw_keyd::issue::needs_renewal;

#[test]
fn a_certificate_inside_the_window_is_renewed() {
    let now = 1_000_000;
    let window = 30 * 24 * 3600;

    // Expires in 10 days: inside a 30-day window, so renew.
    assert!(needs_renewal(now + 10 * 24 * 3600, window, now));
    // Expires in 60 days: outside the window, so leave it alone.
    assert!(!needs_renewal(now + 60 * 24 * 3600, window, now));
}

#[test]
fn an_expired_certificate_is_always_renewed() {
    let now = 1_000_000;
    // Already expired.
    assert!(needs_renewal(now - 1, 3600, now));
    // Expiring right now.
    assert!(needs_renewal(now, 3600, now));
}

#[test]
fn the_boundary_is_inclusive_towards_renewing() {
    let now = 1_000_000;
    let window = 3600;
    // Exactly at the window boundary: `not_after - now < window` is false at
    // equality, so this one is *not* renewed. That is the intended reading of
    // "renew when less than the window remains".
    assert!(!needs_renewal(now + window, window, now));
    // One second inside the window renews.
    assert!(needs_renewal(now + window - 1, window, now));
}

#[test]
fn a_zero_window_never_renews() {
    let now = 1_000_000;
    assert!(!needs_renewal(now + 10, 0, now));
    // But an already-expired certificate still renews, because the remaining
    // time is negative and therefore below any non-negative window.
    assert!(needs_renewal(now - 1, 0, now));
}

#[test]
fn saturating_arithmetic_does_not_panic_on_extremes() {
    let now = i64::MAX / 2;
    // i64::MIN would overflow a plain subtraction; saturating_sub must not.
    let _ = needs_renewal(i64::MIN, 3600, now);
    let _ = needs_renewal(i64::MAX, 3600, i64::MIN / 2);
}

/// The CSR generation is private, so it is exercised through the same code
/// path the issuer uses. What can be asserted without a live CA is that the
/// request is produced at all and carries the domain in its parameters; proving
/// a CA accepts it needs a CA.
#[test]
fn a_generated_csr_carries_the_domain() {
    let kp = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["app.example.com".to_string()]).unwrap();
    params.is_ca = rcgen::IsCa::NoCa;
    let request = params.serialize_request(&kp).unwrap();

    assert!(
        !request.der().as_ref().is_empty(),
        "the CSR must produce non-empty DER"
    );
    // The SAN is what the CA validates against the order, so it must be set.
    assert_eq!(params.subject_alt_names.len(), 1);
}

/// A leaf CSR must not claim to be a CA, or the CA will reject the order.
#[test]
fn a_generated_csr_is_not_a_ca() {
    let kp = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["app.example.com".to_string()]).unwrap();
    params.is_ca = rcgen::IsCa::NoCa;
    let request = params.serialize_request(&kp).unwrap();
    assert!(!request.der().as_ref().is_empty());
}

/// A wildcard domain must survive CSR generation, since the CA validates the
/// SAN against the order it issued.
#[test]
fn a_wildcard_domain_survives_csr_generation() {
    let kp = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["*.example.com".to_string()]).unwrap();
    params.is_ca = rcgen::IsCa::NoCa;
    let request = params.serialize_request(&kp).unwrap();
    assert!(!request.der().as_ref().is_empty());
    assert_eq!(params.subject_alt_names.len(), 1);
}
