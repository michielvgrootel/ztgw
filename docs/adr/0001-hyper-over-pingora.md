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

`hyper` 1.x and `hyper-util` are the HTTP stack in `ztgw-gateway`. TLS is built
on `rustls` 0.23 with the `aws_lc_rs` provider, reached through `tokio-rustls`,
as decided above.

The data plane serves HTTPS when a `[server.tls]` block is present and plain
HTTP when it is not, so the decision is additive rather than a break. Certificates
are selected per `ClientHello` by an implementation of `ResolvesServerCert` that
matches on SNI, reading the names from each certificate's own subject alternative
names rather than from filenames.

Issuance lives in `ztgw-keyd`, a separate binary, for the reason given in the
"split by blast radius" principle: the internet-facing process must not hold ACME
or DNS credentials. The two communicate through a certificate directory, not the
gRPC channel sketched above, because that channel does not exist yet — see
ADR 0005.

ALPN advertises `h2` and `http/1.1`. Rate limiting is still hand-rolled and not
yet implemented.