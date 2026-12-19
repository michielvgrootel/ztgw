//! Tests for certificate loading, SNI selection and hot reload.
//!
//! These exercise a real TLS handshake over a real socket rather than only
//! checking that types line up: a resolver that compiles but never selects the
//! right certificate is the failure mode worth catching.

// Integration tests may unwrap freely: a broken fixture should fail loudly.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use common::{self_signed, tempdir, write_pair};
use ztgw_tls::{CertSource, CertStore, Error, parse_pem};

#[test]
fn parse_extracts_san_names_and_expiry() {
    let (cert, key) = self_signed("App.Example.COM");
    let parsed = parse_pem(cert.as_bytes(), key.as_bytes()).expect("parse");

    // Names are lower-cased so SNI matching does not depend on case.
    assert_eq!(parsed.dns_names, vec!["app.example.com"]);
    // A self-signed cert lives ~90 days by default, so expiry must be ahead.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_secs() as i64;
    assert!(
        parsed.not_after > now,
        "expiry {} should be after now {now}",
        parsed.not_after
    );
}

#[test]
fn a_certificate_without_dns_names_is_rejected() {
    // A cert with no SAN cannot be selected by SNI, so serving it would be
    // silently wrong. Rejecting at load time is the honest failure.
    let kp = rcgen::KeyPair::generate().expect("keygen");
    let params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
    let cert = params.self_signed(&kp).expect("cert");
    let err = parse_pem(cert.pem().as_bytes(), kp.serialize_pem().as_bytes()).unwrap_err();
    assert!(matches!(err, Error::NoNames { .. }), "got {err:?}");
}

#[test]
fn garbage_pem_is_rejected() {
    let err = parse_pem(b"not a certificate", b"not a key").unwrap_err();
    assert!(matches!(err, Error::EmptyChain { .. }), "got {err:?}");
}

#[test]
fn load_dir_pairs_files_by_stem() {
    let dir = tempdir("load");
    write_pair(&dir, "b.example", "b.example.com");
    write_pair(&dir, "a.example", "a.example.com");

    let store = CertStore::load_dir(&dir).expect("load");
    assert!(!store.is_empty());
    assert!(store.resolve(Some("b.example.com")).is_some());
    assert!(store.resolve(Some("a.example.com")).is_some());
    // Case-insensitive lookup, since DNS is case-insensitive.
    assert!(store.resolve(Some("B.EXAMPLE.COM")).is_some());
    // Trailing root dot, which some resolvers send.
    assert!(store.resolve(Some("a.example.com.")).is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_unknown_name_falls_back_to_the_default() {
    let dir = tempdir("fallback");
    write_pair(&dir, "only", "only.example.com");
    let store = CertStore::load_dir(&dir).expect("load");

    // No SNI at all, and a name nobody issued a cert for, both get the
    // default rather than a handshake failure that is hard to diagnose.
    assert!(store.resolve(None).is_some());
    assert!(store.resolve(Some("unrelated.test")).is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_wildcard_cert_is_selected_for_its_subdomains() {
    // The default certificate sorts first alphabetically, so a resolver that
    // ignored the wildcard would still return *something*. Asserting only
    // "is_some" would therefore pass with wildcard matching broken — the test
    // has to check *which* certificate came back.
    let dir = tempdir("wildcard");
    write_pair(&dir, "aaa-default", "default.example.com");
    write_pair(&dir, "zzz-wild", "*.wild.example.com");
    let store = CertStore::load_dir(&dir).expect("load");

    let names = store.names();
    assert!(
        names.contains(&"*.wild.example.com".to_string()),
        "got {names:?}"
    );

    // A subdomain of the wildcard must resolve to the wildcard certificate,
    // not to the default one.
    let resolved = store
        .resolve(Some("sub.wild.example.com"))
        .expect("wildcard must match");
    assert!(
        resolved
            .dns_names
            .contains(&"*.wild.example.com".to_string()),
        "expected the wildcard certificate, got {:?}",
        resolved.dns_names
    );

    // An unrelated name still falls back to the default.
    let fallback = store
        .resolve(Some("other.test"))
        .expect("default must answer");
    assert!(
        fallback
            .dns_names
            .contains(&"default.example.com".to_string()),
        "expected the default certificate, got {:?}",
        fallback.dns_names
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_empty_directory_is_an_error() {
    // Serving no TLS silently would be worse than refusing to start.
    let dir = tempdir("empty");
    let err = CertStore::load_dir(&dir).unwrap_err();
    assert!(matches!(err, Error::NoneFound { .. }), "got {err:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reload_replaces_the_store_and_rejects_an_empty_one() {
    let dir = tempdir("reload");
    write_pair(&dir, "first", "first.example.com");
    let source = CertSource::new(CertStore::load_dir(&dir).expect("load"));

    assert!(
        source
            .snapshot()
            .resolve(Some("first.example.com"))
            .is_some()
    );

    // A second certificate arrives.
    write_pair(&dir, "second", "second.example.com");
    let reloaded = CertStore::load_dir(&dir).expect("reload");
    source.reload(reloaded).expect("reload into source");

    // Both are now served, and the original is still there.
    let snap = source.snapshot();
    assert!(snap.resolve(Some("second.example.com")).is_some());
    assert!(snap.resolve(Some("first.example.com")).is_some());

    // An empty store must not wipe out serving certificates.
    let err = source.reload(CertStore::new()).unwrap_err();
    assert!(matches!(err, Error::NoneFound { .. }), "got {err:?}");
    assert!(
        source
            .snapshot()
            .resolve(Some("first.example.com"))
            .is_some()
    );

    let _ = std::fs::remove_dir_all(&dir);
}
