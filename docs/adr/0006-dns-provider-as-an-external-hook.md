# 0006. The DNS-01 provider is an external command hook

Date: 2026-12-19

## Status

Accepted

## Context

DNS-01 requires publishing a TXT record at `_acme-challenge.<domain>` and
removing it once validation succeeds. Every DNS provider does this differently:
Route 53 wants a signed API call, Cloudflare a bearer token, a BIND zone a
`nsupdate` with a TSIG key, a home router a web form nobody has automated.

The obvious implementation is to link a provider SDK. That runs straight into
the constraint ADR 0005 exists to protect: `ztgw-keyd` is the one process that
holds ACME account credentials. Adding a dozen provider SDKs — and the DNS
credentials each one needs — would widen that process from "holds an ACME
account key" to "holds keys to your DNS zone", in the same address space, with
the same bug surface. A memory-safety issue in an AWS SDK would then be a DNS
takeover.

There is also a practical argument. Provider support is a long tail that
never finishes, and every addition is a dependency to keep patched. Meanwhile
the thing the operator actually has is a way to change their own zone.

## Decision

`ztgw-keyd` knows nothing about DNS providers. It defines a `DnsProvider`
trait with two operations and ships one implementation, `CommandProvider`,
which runs a program the operator supplies.

The hook contract:

- Invoked as `<program> present` or `<program> absent`, once per authorization.
- `ZTG_ACME_RECORD` carries the full TXT name; `ZTG_ACME_VALUE` carries the
  digest to publish and is **unset** for `absent`.
- Name and value travel through the **environment**, not argv, so neither
  appears in `ps` output. A challenge value is short-lived but the record name
  is not secret, and keeping both off the command line costs nothing.
- A `present` hook **must not return until the record is queryable**. The CA
  fetches the moment the challenge is marked ready, so returning as soon as the
  provider's API accepts the change races propagation and fails validation.
  Waiting is the hook's job, exactly as in certbot's and lego's hooks.
- A hook is killed after five minutes, and its stderr is captured (bounded) for
  the error message.

The trait stays public and object-safe so an embedder can supply a native
provider without forking the binary.

## Consequences

**Good**

- `ztgw-keyd` holds no DNS credentials and links no provider SDK. The blast
  radius of a keyd compromise is unchanged from ADR 0005.
- Every provider that already has a certbot or lego hook works, because the
  contract is the same shape. Providers without one need a fifteen-line script.
- Provider support is the operator's to add, not a release cycle.
- The boundary is testable: the tests in `crates/ztgw-keyd/tests/dns.rs` run a
  real script and assert on what it received.

**Bad**

- Propagation waiting is the hook's responsibility, and a hook that gets this
  wrong fails in a confusing way — a validation timeout with no obvious cause.
  The documentation states it, but nothing enforces it.
- A five-minute cap is a guess. A zone that legitimately takes longer to
  propagate across continents cannot be accommodated without a code change.
- Errors cross a process boundary, so a hook's diagnosis arrives as captured
  stderr rather than a typed error. Bounded to 512 characters — counted in chars
  so the result is always valid UTF-8 — and truncated output can lose the useful
  part.
- Two processes must agree on the environment variable names. A rename would be
  a breaking change for every hook in the wild.

## When to revisit

If a demand emerges for a provider that cannot be expressed as a script — one
needing an interactive login, or a long-running session — a native
`DnsProvider` implementation can be added without touching the hook. Revisit
this record only if the hook contract itself has to change.