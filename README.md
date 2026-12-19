# ztgw

[![CI](https://github.com/michielvgrootel/ztgw/actions/workflows/ci.yml/badge.svg)](https://github.com/michielvgrootel/ztgw/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A Zero Trust reverse proxy: every request is routed, authenticated, authorized,
audited, and only then forwarded. Access is **default-deny** — a request that
matches no explicit `allow` rule is refused.

```
                    ┌─────────────── ztgw ────────────────┐
client ──JWT──►     │ route ─► authenticate ─► authorize  │
                    │   │                        │        │
                    │   404                  deny/allow   │
                    │                        │            │
                    │                    audit + metrics  │
                    │                        │            │
                    │                    scrub ─► upstream│
                    └─────────────────────────────────────┘
```

Nothing reaches an upstream before the policy engine has said yes.

## Why it exists

Conventional proxies authenticate once, at the edge, and then trust the identity
for the rest of the request's life. ztgw assumes nothing is trusted:

- **Per-request verification.** The JWT is verified on every single request, not
  cached and not inherited from a previous hop.
- **Default deny.** There is no "public by default" path. Unruled means refused.
- **Deny beats allow.** A matching `deny` is final and cannot be overridden by
  ordering or by a later `allow`.
- **The credential stops at the edge.** `authorization` is stripped before the
  request leaves the gateway; the upstream receives a verified identity instead.
- **Everything is recorded.** One JSON audit line per request, with the subject,
  the decision, the policy that decided it, and the reason.

## Quick start

```sh
cargo build --release

export ZTG_JWT_SECRET='a-long-random-shared-secret-at-least-32-bytes-long'
cp ztgw.toml.example ztgw.toml
# edit ztgw.toml: point the routes at your services

./target/release/ztgw --config ztgw.toml
```

```
ztgw [OPTIONS] --config <CONFIG>

  -c, --config <CONFIG>  Path to the TOML configuration file [default: ztgw.toml]
      --audit-log <FILE> Append the audit trail to this file. Defaults to stdout
```

Application logs go to **stderr** so that stdout stays a clean audit stream.
Set `RUST_LOG` to adjust verbosity (default `info`).

## Request lifecycle

For each request on the data plane:

1. **Route** — the first `[[routes]]` whose `host` and `path_prefix` both match
   wins. No match → **404**, and nothing else happens.
2. **Authenticate** — extract the token from the configured header
   (`authorization: Bearer …` by default) and verify signature, `exp`/`nbf`
   (with leeway), and optionally `iss`/`aud`. Failure → **401**.
3. **Authorize** — evaluate policies against the verified subject, its groups,
   and its device posture claims. No matching `allow` → **403**.
4. **Audit** — write one JSON line recording the decision.
5. **Forward** — scrub hop-by-hop and credential headers, inject the verified
   identity, apply `X-Forwarded-*`, rewrite the path if `strip_prefix` is set,
   and proxy to the upstream under `request_timeout_secs`.

The admin plane (`/healthz`, `/metrics`) bypasses all of this and must be bound
to a private interface.

## Configuration

Any value may be written as `"env:VAR_NAME"` to read it from the environment —
this is how signing keys stay out of the config file. **Every section rejects
unknown keys**, so a typo fails at startup instead of silently doing nothing.

### `[server]`

| Key | Default | Meaning |
| --- | --- | --- |
| `bind` | *(required)* | Data plane address, e.g. `"127.0.0.1:8080"`. |
| `admin_bind` | *unset* | Admin plane address. Omit to disable `/healthz` and `/metrics`. |
| `request_timeout_secs` | `30` | Per-request upstream timeout. |

### `[identity]`

| Key | Default | Meaning |
| --- | --- | --- |
| `mode` | *(required)* | `"jwt"` or `"disabled"`. `disabled` is for tests only — there is no caller identity to authorize against. |
| `secret` | — | HMAC shared secret, or `"env:…"`. Exactly one of this or `public_key_pem`. |
| `public_key_pem` | — | PEM public key for RS256/ES256, or `"env:…"`. |
| `algorithms` | `[HS256]` | Allowed algorithms. Pin this to your issuer's. |
| `issuer` | *unset* | Require a matching `iss` claim. |
| `audience` | `[]` | Require one of these `aud` values. Empty skips the check. |
| `header` | `authorization` | Header to read the token from. |
| `prefix` | `Bearer` | Expected scheme, matched case-insensitively. A token with no scheme is rejected. |
| `leeway_secs` | `30` | Clock skew tolerated on `exp`/`nbf`. |
| `groups_claim` | `groups` | Claim carrying group membership. |

### `[[routes]]`

| Key | Meaning |
| --- | --- |
| `name` | Identifier used by policies to target this route. |
| `match.path_prefix` | Optional path prefix. |
| `match.host` | Optional exact `Host` value. |
| `upstream` | Base URL to proxy to. |
| `strip_prefix` | Drop the matched prefix from the path before forwarding. |

`strip_prefix` only strips on a **segment boundary**: a prefix of `/api` never
rewrites `/apiv2/x`, and a path that does not carry the prefix is forwarded
unchanged rather than being mangled into `/`.

> **TOML gotcha:** `upstream` and `strip_prefix` are fields of the route, so
> they must appear **before** the `[routes.match]` sub-table header — otherwise
> they land inside the sub-table and the route fails to parse.

### `[[policies]]`

| Key | Default | Meaning |
| --- | --- | --- |
| `name` | *(required)* | Cited in the audit trail and `x-ztgw-policy`. |
| `effect` | *(required)* | `"allow"` or `"deny"`. |
| `route` | *unset* | Restrict to one route. Unset applies to all routes. |
| `subjects` | `[]` | Allowed subject values. **Empty means any.** |
| `groups` | `[]` | Allowed groups. **Empty means any.** |
| `require` | all `false` | Device posture requirements (below). |

## Policy model

Evaluation happens in two passes:

1. **Deny pass.** If any `deny` rule's route, subject, and group selectors all
   match, the request is refused — immediately, regardless of ordering.
2. **Allow pass.** If any `allow` rule's selectors match *and* the caller's
   posture satisfies its `require`, access is granted by that rule.
3. Otherwise **default deny**.

Two subtleties worth stating explicitly:

- **Posture is a condition on being allowed, never an independent reason to
  block.** A `deny` rule's `require` block is ignored. Write
  `effect = "deny", groups = ["contractors"]` to bar contractors; do not expect
  posture to contribute to a denial.
- **A posture failure does not end the allow pass.** If one `allow` rule's
  posture is unmet, a later, laxer rule can still admit the caller. The posture
  refusal is only reported if *no* allow rule succeeds.

### Device posture

Posture comes from claims in the verified token. Each required property must be
present **and** `true`; a missing claim is treated as `false`.

```toml
[policies.require]
managed_device = true
disk_encrypted = true
mfa = true
compliant = true
```

## What the upstream sees

| Header | Value |
| --- | --- |
| `authorization` | **removed** — the caller's credential never leaves the gateway |
| `x-ztgw-subject` | verified subject (`sub` claim) |
| `x-ztgw-groups` | verified groups, comma separated |
| `x-ztgw-policy` | name of the policy that granted access |
| `x-forwarded-for` | client IP, appended to any existing chain |
| `x-forwarded-host` | the original `Host` |

Hop-by-hop headers (`connection`, `proxy-connection`, `keep-alive`,
`host`, `te`, `trailer`, `upgrade`, `proxy-authenticate`, `proxy-authorization`)
are stripped — `host` because it describes the edge, not the upstream, and is
let hyper set it from the upstream address instead.

Because `x-ztgw-*` headers are injected *after* scrubbing, a client cannot spoof
them by sending its own.

## Control plane

```sh
curl http://127.0.0.1:9090/healthz   # ok
curl http://127.0.0.1:9090/metrics
```

```text
ztgw_requests_total 6
ztgw_allowed_total 1
ztgw_denied_total 2
ztgw_auth_failed_total 2
ztgw_no_route_total 1
ztgw_upstream_errors_total 0
```

`ztgw_requests_total` counts requests that reached the data plane; the admin
plane is not counted.

> **Bind `admin_bind` to a private interface.** It is unauthenticated.

## Audit trail

One JSON line per request, written to stdout or `--audit-log`:

```json
{"ts_ms":1797678112239,"request_id":"1a28df71def-3","route":"api","method":"GET","path":"/api/anything","subject":"alice","decision":"denied","policy":null,"reason":"explicitly denied by policy `block-contractors`","remote_addr":"127.0.0.1:51136","duration_ms":0}
```

`decision` is one of:

| Value | Meaning |
| --- | --- |
| `allowed` | Authorized and forwarded. |
| `denied` | Refused by policy, or by authentication failure. |
| `error` | Upstream connection or response failure. |

Audit writes are serialized through a mutex so concurrent requests cannot
interleave partial lines, and **write failures are swallowed** — auditing must
never take the gateway down, and by then the decision is already made.

## Example requests

Mint a token and exercise the gateway (see `ztgw.toml.example` for the routes):

```sh
TOKEN=$(python3 - <<'PY'
import hmac, hashlib, base64, json, time
def b64(x): return base64.urlsafe_b64encode(x).rstrip(b"=")
h = b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
p = b64(json.dumps({"sub": "alice", "groups": ["admins"],
                    "exp": int(time.time()) + 300}, separators=(",", ":")).encode())
s = b64(hmac.new(b"a-long-random-shared-secret-at-least-32-bytes-long",
                 h + b"." + p, hashlib.sha256).digest())
print((h + b"." + p + b"." + s).decode())
PY
)

curl -i -H "authorization: Bearer $TOKEN" http://127.0.0.1:8080/api/anything  # 200
curl -i          http://127.0.0.1:8080/api/anything                           # 401
curl -i -H "authorization: Bearer not.a.token" http://127.0.0.1:8080/api/x    # 401
curl -i -H "authorization: Bearer $TOKEN" http://127.0.0.1:8080/nowhere       # 404
```

## Development

The workspace is split into four crates, each depending only on the ones to its
left, so a change to routing cannot force a recompile of the policy engine:

```
ztgw-config  ->  ztgw-identity  ->  ztgw-policy  ->  ztgw-gateway
```

| Crate | Responsibility |
| --- | --- |
| `ztgw-config` | TOML schema, loading, validation, `env:VAR` resolution |
| `ztgw-identity` | JWT verification, `Principal` and `DevicePosture` extraction |
| `ztgw-policy` | The default-deny authorization engine |
| `ztgw-gateway` | Routing, the data/admin planes, proxying, audit, metrics |

`ztgw-gateway` re-exports the other three as modules (`ztgw_gateway::config`,
`::identity`, `::policy`), so downstream code that only depends on the gateway
does not need to name the sub-crates directly.

```sh
cargo test                                  # 78 tests: unit, integration, e2e
cargo clippy --all-targets -- -D warnings   # must stay clean
cargo fmt
cargo doc --no-deps                         # broken doc links are errors in CI
```

Tests live beside the code they describe: `#[cfg(test)]` modules inside each
crate cover internals that an integration test cannot reach, while the
`tests/` directories drive the crates the way a downstream user would.

The end-to-end suite in `crates/ztgw-gateway/tests/gateway.rs` runs a real hyper
upstream on `127.0.0.1:0` and drives `Gateway::handle` directly, so it exercises
the full route → authenticate → authorize → scrub → proxy path in-process.

CI runs the same four commands on every push, using the toolchain pinned in
`rust-toolchain.toml`.

## Limitations

- **TLS terminates at the gateway, but only one certificate per name.** SNI
  selects between certificates by the subject alternative names the CA issued;
  there is no per-name configuration beyond that.
- **No DNS-01.** Only HTTP-01 issuance is implemented, so wildcards need a
  challenge served on port 80 for every name, which does not work for
  private or internal hosts. DNS-01 is the right answer there and is not built.
- **No ARI.** Renewal is driven by reading the certificate's own expiry rather
  than by ACME's renewal information extension, so a renewal always places a
  fresh order instead of reusing an existing certificate.
- **Single process.** Counters are in-memory and reset on restart; there is no
  shared state across instances.
- **No request body inspection.** The body is streamed through, not buffered.
- **No config reload.** Only certificates are re-read at runtime; a config
  change still requires a restart.

## HTTPS with Let's Encrypt

TLS is optional. Without a `[server.tls]` block the gateway speaks plain HTTP
exactly as before, which keeps existing deployments untouched.

Certificate issuance is deliberately split from termination. `ztgw-keyd` is the
only process that talks to a CA; the gateway reads certificates from a directory
and never holds an ACME account key or DNS credentials. Compromising the
internet-facing process therefore does not compromise the CA account.

```sh
# Issue and renew. Writes to the gateway's certificate directory.
ztgw-keyd --domains app.example.com \
          --cert-dir /etc/ztgw/certs \
          --challenge-dir /run/ztgw/acme-challenge \
          --contact you@example.com

# Then point the gateway at the same directory.
[server.tls]
cert_dir = "/etc/ztgw/certs"
redirect_bind = "0.0.0.0:80"
challenge_dir = "/run/ztgw/acme-challenge"
```

HTTP-01 requires the CA to reach `http://app.example.com/.well-known/acme-challenge/<token>`
on port 80. The gateway serves that path from `challenge_dir` on its redirect
listener and sends everything else to HTTPS, so one listener handles both.

Certificates are re-read every five minutes, so a renewal takes effect without
a restart. A reload that would leave the gateway with no certificates is
refused rather than applied, because dropping every connection is worse than
serving a stale certificate.

## License

MIT — see [LICENSE](LICENSE).

## Supply chain

The build is gated, not just checked:

| Gate | What it enforces |
| --- | --- |
| `cargo fmt --check` | Formatting |
| `cargo clippy -D warnings` | Plus `unwrap_used`, `expect_used`, `panic`, `indexing_slicing` in shipped code |
| `cargo test --locked` | 99 tests; `--locked` fails if `Cargo.lock` drifted |
| `cargo doc -D warnings` | Broken intra-doc links |
| `cargo deny check` | Advisories, licences, banned crates, sources |
| `cargo audit` | RustSec advisories against the locked tree |
| gitleaks | Secrets across full history |

`unsafe_code` is denied workspace-wide, so first-party code cannot contain an
`unsafe` block. The rationale and the two violations it surfaced are recorded
in [ADR 0003](docs/adr/0003-memory-safety-and-restriction-lints.md).