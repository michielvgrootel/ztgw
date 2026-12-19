# 0005. Certificates are handed to the gateway through a directory

Date: 2026-12-19

## Status

Accepted

## Context

The development plan places ACME in `ztgw-keyd` and describes the handoff to the
gateway as a gRPC channel with mTLS, sealed key bundles and a `ztgw-sync` service
that fans configuration out to every instance. That design is for a fleet: many
gateways, one issuer, keys that must not exist in plaintext on disk.

What exists today is a single gateway and a single host. Building the control
plane first would mean shipping gRPC, mTLS, certificate signing, a database and a
sync protocol before a single HTTPS request could be served.

There is also a constraint the plan does not soften: the internet-facing gateway
must not hold ACME credentials. That is the property worth protecting, and it
does not depend on *how* the certificates arrive.

## Decision

`ztgw-keyd` writes issued certificates and keys to a directory, and the gateway
reads that directory.

- Files are paired by stem: `app.pem` holds the chain, `app.key` the private key.
- Both are written `0600` and moved into place with a rename, so a crash
  mid-write cannot leave a half-written certificate for the gateway to serve.
- The gateway re-reads the directory every five minutes and swaps the whole
  store atomically.
- A reload that would leave the gateway with no certificates is refused. Serving
  a stale certificate is recoverable; dropping every connection is not.

The gateway still never sees an ACME account key, a DNS token or a renewal
timer. Only the transport of the *result* differs from the plan.

## Consequences

**Good**

- HTTPS works end to end without the control plane existing.
- The security property the plan actually cares about is preserved: the
  internet-facing process holds no CA credentials.
- The directory is a natural seam. Replacing it with the gRPC channel later
  changes one component, not the gateway's certificate handling.

**Bad**

- The private key exists in plaintext on disk, which the plan's sealed bundles
  were designed to avoid. On a single host this is the same exposure as any
  other key material the gateway needs, but it is a real regression against the
  target design and must be closed before multi-host deployment.
- Renewal is coordinated by polling rather than pushed, so a renewal is noticed
  within five minutes rather than immediately.
- Nothing prevents two issuers writing to the same directory. That is a
  deployment mistake rather than a vulnerability, but it is unguarded.

## When to revisit

When a second gateway instance exists, or when the plan's `ztgw-sync` is built.
At that point the directory handoff should become the sealed-bundle channel and
this ADR should be superseded.