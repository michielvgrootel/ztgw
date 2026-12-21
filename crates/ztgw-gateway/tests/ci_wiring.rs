//! That the dashboard checks still run.
//!
//! `dashboard.mjs` checks the client-side logic of the page embedded in
//! `admin.rs`, which `cargo test` cannot see: to the compiler the JavaScript is
//! inert bytes. It runs as its own CI job, so the Rust suite has no idea
//! whether that job still exists. Delete it and everything stays green while
//! client-side coverage quietly drops to nothing — the same silent-loss shape
//! as the bugs this crate keeps finding, one level up.
//!
//! So these assert the wiring rather than the behaviour: that the workflow
//! names the harness, that the path it names exists, that the runtime is
//! pinned rather than inherited from the runner image, and that the command is
//! discoverable in the README, since `cargo test` will never run it.

// Tests unwrap freely: a missing file should fail loudly with the clearest
// possible message rather than propagate an `io::Error` nobody reads.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;

const WORKFLOW: &str = ".github/workflows/ci.yml";
const HARNESS: &str = "crates/ztgw-gateway/tests/dashboard.mjs";

/// The repository root, resolved from this crate's manifest directory so the
/// tests pass regardless of where the workspace is checked out.
fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|root| root.parent())
        .expect("CARGO_MANIFEST_DIR points at crates/ztgw-gateway")
        .to_path_buf()
}

fn read(relative: &str) -> String {
    let path = repo_root().join(relative);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{} is unreadable: {e}", path.display()))
}

/// The script the workflow hands to `node`, extracted rather than matched as a
/// substring so a stale path fails here instead of in CI.
fn node_script(workflow: &str) -> String {
    let line = workflow
        .lines()
        .find(|l| l.trim_start().starts_with("run:") && l.contains("node "))
        .unwrap_or_else(|| panic!("{WORKFLOW} has no step that runs node"));
    line.split("node ")
        .nth(1)
        .unwrap_or_else(|| panic!("no script after `node ` in: {line}"))
        .split_whitespace()
        .next()
        .unwrap_or_else(|| panic!("`node` with no script in: {line}"))
        .to_string()
}

#[test]
fn the_dashboard_checks_are_wired_into_ci() {
    let script = node_script(&read(WORKFLOW));
    assert_eq!(
        script, HARNESS,
        "the CI node step runs a different script than the one this crate ships"
    );
    assert!(
        repo_root().join(&script).is_file(),
        "CI invokes {script}, which does not exist"
    );
}

#[test]
fn the_dashboard_runtime_is_pinned_not_inherited() {
    // ubuntu-latest carries node, but its version changes whenever GitHub
    // updates the image, which is not a decision anyone made. Unlike Rust there
    // is no version file in this repo, so the pin has to live in the workflow.
    assert!(
        read(WORKFLOW).contains("actions/setup-node@"),
        "the dashboard job does not pin node, so it would inherit whatever \
         the runner image happens to ship"
    );
}

#[test]
fn the_readme_documents_how_to_run_the_dashboard_checks() {
    // `cargo test` does not run these, so a contributor who is not told the
    // command never runs them and the gate is CI-only in practice.
    assert!(
        read("README.md").contains(HARNESS),
        "README does not say how to run the dashboard checks"
    );
}
