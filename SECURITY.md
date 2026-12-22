# Security policy

## Reporting a vulnerability

Email michiel@vangrootel.net. Please do not open a public issue for a
vulnerability that is not yet patched.

GitHub private vulnerability reporting keeps a report between you and the
maintainer until it is fixed, which is strictly better than email. It is not
switched on for this repository at the moment. If the *Security* tab offers
"Report a vulnerability", use that instead; if it does not, email is the
reliable channel.

## What makes a report easy to act on

- the affected version or commit;
- the impact, and what an attacker would need to be able to do to reach it;
- a minimal reproducing request or configuration;
- a suggested fix, if you have one.

## Scope

ztgw sits in front of an upstream, so the findings that matter most are the
ones in the stages a request passes through before it is forwarded:

- **Authentication.** The token is verified on every request, not cached.
  Anything that lets a request reach authorisation without a verified token is
  a vulnerability.
- **Authorisation.** Access is default-deny, and a matching `deny` overrides an
  `allow` regardless of ordering. A route reachable without a matching `allow`,
  or a `deny` that ordering can bypass, is a vulnerability.
- **Header scrubbing.** The upstream must not receive credentials or
  hop-by-hop headers that were intended for the edge.
- **The admin plane.** `admin_bind` serves an API and a dashboard that rewrite
  the route table at runtime. Once `server.admin_token` is set, reads are gated
  too; with it unset the plane is read-only and every write is a 403. What a
  report here would look like: a write that succeeds without the credential, a
  read that leaks the route table without it, a way to change `bind`,
  `[identity]`, `[server.tls]` or the rate limit through the API, a body that
  is buffered past the plane's limit, or a write that widens a route's `host`
  matcher as a side effect of editing some other field. The last of those has a
  second route in: a write accepted at a revision the caller never read. The
  `If-Match` requirement is what stops a client holding an old view from
  silently reverting a `deny` policy or a tightened `host` matcher and reporting
  success, so a way around it is a security regression rather than a usability
  bug. Note the plane is plain HTTP with no TLS of its own, so it is expected to
  be bound to a private interface — that is a documented deployment requirement
  rather than a vulnerability in itself. Configuration changes made through the
  plane are recorded in the audit stream as `config_change` lines, applied or
  refused, naming the action, the target, the revision and the peer address. A
  change that lands without leaving a line, or a line that misreports what
  happened, is a report here too. Writes refused before authentication are
  deliberately not recorded: the admin plane has no rate limiter, so a line per
  refused request would be a way to fill the log.

Test only against a deployment you own or have explicit permission to test.

## Supported versions

This is a pre-1.0 project. Only the latest commit on `main` is supported, and
there are no backported fixes for earlier versions.