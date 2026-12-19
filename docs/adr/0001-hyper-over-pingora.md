# 1. hyper and hyper-util for the HTTP stack, not Pingora

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Michiel van Grootel

## Context

The gateway is the only component that faces the internet. Its HTTP handling
is where request smuggling, path traversal and header injection land, so the
choice of stack is a security decision, not a performance one.

Pingora is proven at Cloudflare scale and handles connection management,
load shedding and graceful reload for you. Its README still marks the rustls
backend as experimental, which means the supported configurations pull in
OpenSSL, BoringSSL or s2n — C code in the internet-facing process.

The design already commits to memory safety as a property
(`#![forbid(unsafe_code)]`, rustls rather than OpenSSL). Taking a C TLS stack
into the data plane would void that commitment and make the rest of the
argument cosmetic.

## Decision

Build on `hyper` 1.x with `hyper-util` and `http-body-util`. Accept the cost
of implementing proxy behaviour — connection pooling, upgrades, timeouts,
body streaming — that Pingora would provide.

## Consequences

- More code to write and maintain, but every line is auditable Rust.
- The `unsafe`-free property holds end to end, including the TLS stack.
- Request parsing edge cases become our responsibility, which is why the plan
  calls for differential fuzzing against HTTP Garden rather than assuming
  hyper is correct.
- Losing Pingora's built-in load shedding means implementing rate limiting
  separately (the plan names `governor`).

## Current implementation

`hyper` 1.x and `hyper-util` are the HTTP stack in `ztgw-gateway`. TLS is
**not** yet wired up: the listener currently serves plain HTTP on a loopback
address, and `rustls` is not yet a dependency. The decision above governs what
the TLS layer will be built on when it lands.