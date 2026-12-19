//! Helpers shared by the integration tests.
//!
//! A directory per test, cleaned up by the caller: the tests run in parallel
//! within one process, so a fixed path would let them clobber each other.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::path::Path;

/// Generate a self-signed certificate for `host`.
pub fn self_signed(host: &str) -> (String, String) {
    let kp = rcgen::KeyPair::generate().expect("keygen");
    let params = rcgen::CertificateParams::new(vec![host.to_string()]).expect("params");
    let cert = params.self_signed(&kp).expect("self-signed");
    (cert.pem(), kp.serialize_pem())
}

/// Write a cert/key pair into a directory.
pub fn write_pair(dir: &Path, stem: &str, host: &str) {
    let (cert, key) = self_signed(host);
    std::fs::write(dir.join(format!("{stem}.pem")), cert).expect("write cert");
    std::fs::write(dir.join(format!("{stem}.key")), key).expect("write key");
}

/// A unique temp directory, cleaned up by the caller.
pub fn tempdir(name: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "ztgw-tls-test-{name}-{}-{nanos}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create dir");
    dir
}
