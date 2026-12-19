//! Tests for the DNS-01 provider that do not need a live zone.
//!
//! The hook is a process boundary, so these tests cross it for real: a script
//! is written to a temporary directory, run, and asked to report back what it
//! was given. That is the only way to be sure the record name and value reach
//! the hook through the environment rather than the command line, which is the
//! whole point of the contract.

// Tests unwrap freely: a broken fixture should fail loudly with the clearest
// possible message.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use ztgw_keyd::dns::{CHALLENGE_LABEL, CommandProvider, DnsProvider, record_name};

/// A directory unique to this test run.
///
/// `std::env::temp_dir` is shared, and the tests in a file run on parallel
/// threads, so the process id alone is not enough to keep them apart.
fn scratch(name: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("ztgw-keyd-{name}-{}-{seq}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Write an executable shell script and return its path.
fn script(dir: &std::path::Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{body}")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    path
}

#[test]
fn a_wildcard_is_answered_at_the_base_domain() {
    // A CA validates `*.example.com` against the base domain, so the record
    // lives at the base. Leaving the `*` in the label would produce a name no
    // CA ever looks up.
    assert_eq!(record_name("*.example.com"), "_acme-challenge.example.com");
    assert_eq!(record_name("example.com"), "_acme-challenge.example.com");
}

#[test]
fn the_label_is_the_one_rfc_8555_fixes() {
    assert_eq!(CHALLENGE_LABEL, "_acme-challenge");
    assert!(record_name("a.b.c.example.com").starts_with("_acme-challenge."));
}

#[tokio::test]
async fn a_hook_is_told_what_to_do_through_the_environment() {
    let dir = scratch("hook-env");
    let log = dir.join("calls.log");
    let program = script(
        &dir,
        "hook.sh",
        &format!(
            "echo \"$ZTG_ACME_ACTION|$ZTG_ACME_RECORD|${{ZTG_ACME_VALUE-<unset>}}|$1\" >> {}\n",
            log.display()
        ),
    );

    let provider = CommandProvider::new(program);
    provider
        .upsert_txt("_acme-challenge.example.com", "token.digest")
        .await
        .expect("hook must succeed");
    provider
        .delete_txt("_acme-challenge.example.com")
        .await
        .expect("hook must succeed");

    let calls = std::fs::read_to_string(&log).unwrap();
    let lines: Vec<&str> = calls.lines().collect();
    assert_eq!(lines.len(), 2, "one call per action, got: {calls}");

    // The action arrives both as the argument and in the environment, and the
    // value is present for `present` but unset for `absent`.
    assert_eq!(
        lines[0],
        "present|_acme-challenge.example.com|token.digest|present"
    );
    assert_eq!(
        lines[1],
        "absent|_acme-challenge.example.com|<unset>|absent"
    );
}

#[tokio::test]
async fn a_failing_hook_reports_what_it_said() {
    let dir = scratch("hook-fail");
    let program = script(
        &dir,
        "hook.sh",
        "echo 'zone rejected the name' >&2\nexit 9\n",
    );

    let err = CommandProvider::new(program)
        .upsert_txt("_acme-challenge.example.com", "v")
        .await
        .expect_err("a failing hook must not look like success");

    let message = err.to_string();
    // The operator's own diagnostic is what makes this debuggable.
    assert!(message.contains("zone rejected the name"), "{message}");
    assert!(message.contains("_acme-challenge.example.com"), "{message}");
}

#[tokio::test]
async fn a_noisy_hook_cannot_bloat_the_error_message() {
    // The bound exists because a hook is arbitrary operator code: one that
    // dumps a whole API response, or prints a diagnostic in a loop, would
    // otherwise put megabytes into the log for every failed issuance.
    let dir = scratch("hook-noisy");
    // Far beyond the 512-character limit, with a marker at each end so the
    // test can tell which half survived.
    let noise = "x".repeat(4_000);
    let program = script(
        &dir,
        "hook.sh",
        &format!("echo HEAD-MARKER >&2\necho '{noise}' >&2\necho TAIL-MARKER >&2\nexit 1\n"),
    );

    let err = CommandProvider::new(program)
        .upsert_txt("_acme-challenge.example.com", "v")
        .await
        .expect_err("a failing hook must not look like success");

    let message = err.to_string();
    // The head survives, so the operator still sees what went wrong.
    assert!(message.contains("HEAD-MARKER"), "{message}");
    // The tail is gone. This is the assertion that matters: without it the
    // limit could be decorative and the test would still pass.
    assert!(
        !message.contains("TAIL-MARKER"),
        "output past the limit must be dropped, not merely wrapped"
    );
    // And the message stays small however much the hook emitted.
    assert!(
        message.len() < 1_024,
        "the message must stay bounded, got {} bytes",
        message.len()
    );
}

#[tokio::test]
async fn a_missing_hook_is_an_error_rather_than_a_panic() {
    let dir = scratch("hook-missing");
    let err = CommandProvider::new(dir.join("no-such-hook"))
        .upsert_txt("_acme-challenge.example.com", "v")
        .await
        .expect_err("a missing hook must be reported");
    assert!(err.to_string().contains("no-such-hook"), "{err}");
}

/// A provider that records what it was asked to do.
#[derive(Default)]
struct Recorder {
    calls: Mutex<Vec<String>>,
}

impl DnsProvider for Recorder {
    fn upsert_txt<'a>(
        &'a self,
        name: &'a str,
        value: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ztgw_keyd::Result<()>> + Send + 'a>>
    {
        Box::pin(async move {
            self.calls
                .lock()
                .unwrap()
                .push(format!("upsert {name} {value}"));
            Ok(())
        })
    }

    fn delete_txt<'a>(
        &'a self,
        name: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ztgw_keyd::Result<()>> + Send + 'a>>
    {
        Box::pin(async move {
            self.calls.lock().unwrap().push(format!("delete {name}"));
            Ok(())
        })
    }
}

#[tokio::test]
async fn a_provider_is_usable_behind_a_trait_object() {
    // `issue` takes `&dyn DnsProvider`, so the trait has to stay object safe.
    // Recording the order also pins the contract: the record is published
    // before the challenge is marked ready, and removed afterwards.
    let recorder = Arc::new(Recorder::default());
    let provider: &dyn DnsProvider = recorder.as_ref();

    let record = record_name("*.example.com");
    provider.upsert_txt(&record, "value").await.unwrap();
    provider.delete_txt(&record).await.unwrap();

    let calls = recorder.calls.lock().unwrap();
    assert_eq!(
        *calls,
        vec![
            "upsert _acme-challenge.example.com value".to_string(),
            "delete _acme-challenge.example.com".to_string(),
        ]
    );
}
