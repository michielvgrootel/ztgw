# 3. No `unsafe` in first-party code, enforced by lint

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Michiel van Grootel

## Context

The gateway terminates TLS and parses untrusted HTTP from the internet. The
usual argument for `unsafe` is performance, but the actual hot path here is
cryptographic verification and I/O, and the libraries underneath already
contain the hand-tuned code that needs to exist.

More importantly, a memory-safety claim is only as strong as its weakest
block. One `unsafe` fn in a proxy means the audit has to reason about aliasing
and invariants at that site, and reviewers will not re-derive that argument on
every change.

## Decision

- `unsafe_code = "deny"` in `[workspace.lints.rust]`, inherited by every
  member through `[lints] workspace = true`.
- Clippy restriction lints deny `unwrap_used`, `expect_used`, `panic` and
  `indexing_slicing` in shipped code.
- Both are declared once in the workspace root so a new crate cannot opt out
  by forgetting to configure them.

The panic lints are a security control, not a style preference: in a proxy an
`unwrap` on attacker-influenced input is a remotely reachable denial of
service, and a panic in the data plane takes down every request in flight.

## Consequences

- Indexing and slicing must go through `get`, `first` or iterators, which
  returns `Option` and fails closed instead of panicking.
- Two real violations were fixed when the lints landed: `algorithms[0]` in
  `ztgw-identity` (now `first()` with an explicit error) and two `&host[..]`
  slices in `ztgw-config`'s `strip_port` (now `get` and `split_once`).
- Tests are exempt, via `#![cfg_attr(test, allow(...))]` in each crate root and
  a file-level allow in each integration test. A test that cannot fail loudly
  is not a test.
- `std::env::set_var` is `unsafe` in edition 2024, so one test file carries a
  scoped `#![allow(unsafe_code)]` with a reason attached.

## Current implementation

Enforced and verified. Injecting `x.unwrap()` into `ztgw-policy` and an
`unsafe` block into `ztgw-config` each fail the build, and both were reverted
byte-for-byte.