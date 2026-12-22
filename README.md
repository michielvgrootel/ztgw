# ztgw

[![CI](https://github.com/michielvgrootel/ztgw/actions/workflows/ci.yml/badge.svg)](https://github.com/michielvgrootel/ztgw/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A Zero Trust reverse proxy: every request is routed, authenticated, authorized,
audited, and only then forwarded. Access is **default-deny** — a request that
matches no explicit `allow` rule is refused.

```
                    ┌─────────────── ztgw ────────────────┐
client ──JWT──►     │ limit ─► route ─► authenticate      │
                    │   │        │           │            │
                    │  429      404         401           │
                    │                  │                  │
                    │              authorize              │
                    │                  │                  │
                    │             deny/allow              │
                    │                  │                  │
                    │           audit + metrics           │
                    │                  │                  │
                    │           scrub ─► upstream         │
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
- **Flood traffic is refused first.** A per-client rate limit is checked before
  routing, authentication or auditing, so a flood cannot spend a signature
  verification, an audit line, or an upstream connection.
- **Everything is recorded.** One JSON audit line per request, with the subject,
  the decision, the policy that decided it, and the reason — and one per route or
  policy change made through the admin plane.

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

0. **Rate limit** — if `[server.rate_limit]` is configured and the request
   carries a peer address, a client that has spent its allowance is refused with
   **429** before anything else happens. See [Rate limiting](#rate-limiting).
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

## Rate limiting

Off unless `[server.rate_limit]` is present. When on, each client address gets a
fixed window of `requests` per `period_secs`; exceeding it is a **429**.

The check sits **first**, ahead of routing, authentication and auditing. That
placement is the point: flood traffic is refused before it can consume a policy
evaluation, a signature verification, an audit line, or an upstream connection.
A refused request still increments `ztgw_requests_total` and
`ztgw_rate_limited_total`, and nothing else.

```toml
[server.rate_limit]
requests = 120     # per client per window; also the burst size. Default 600.
period_secs = 30   # window length. Default 60.
```

Two deliberate limits on what this does:

- **The key is the peer address**, not `X-Forwarded-For`. A client chooses the
  latter, so keying on it would let any client reset its own counter by sending
  a different header. Behind a proxy that terminates the TCP connection, every
  request looks like it came from the proxy — put the limiter where the real
  address is visible, or make the proxy preserve it.
- **A request with no peer address is not limited.** Tests that drive
  `Gateway::handle` directly, and any caller without a connection, fall through
  rather than sharing one anonymous bucket.

State is in-process and per-shard, and idle buckets are swept, so memory stays
bounded no matter how many distinct addresses are seen. Counters reset on
restart, like the rest of the metrics.

## Configuration

Any value may be written as `"env:VAR_NAME"` to read it from the environment —
this is how signing keys stay out of the config file. **Every section rejects
unknown keys**, so a typo fails at startup instead of silently doing nothing.

### `[server]`

| Key | Default | Meaning |
| --- | --- | --- |
| `bind` | *(required)* | Data plane address, e.g. `"127.0.0.1:8080"`. |
| `admin_bind` | *unset* | Admin plane address. Omit to disable `/healthz`, `/metrics` and the dashboard. |
| `admin_token` | *unset* | Bearer token that unlocks the dashboard's write API. Unset means read-only. May be `env:VAR`. |
| `request_timeout_secs` | `30` | Per-request upstream timeout. |
| `rate_limit` | *unset* | Per-client request allowance. Omit for no limit. |

### `[server.rate_limit]`

| Key | Default | Meaning |
| --- | --- | --- |
| `requests` | `600` | Requests one client may make per window. Also the burst size. Must be greater than 0. |
| `period_secs` | `60` | Window length in seconds. Must be greater than 0. |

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
ztgw_rate_limited_total 0
ztgw_upstream_errors_total 0
```

`ztgw_requests_total` counts requests that reached the data plane; the admin
plane is not counted. `ztgw_rate_limited_total` counts those refused by the
limiter, which are counted as requests but never reach routing or authentication.

> **Bind `admin_bind` to a private interface.** Once `admin_token` is set the
> API is authenticated, but `/healthz` and `/metrics` never are, and the
> dashboard itself is plain HTTP.

### Managing connections

`admin_bind` also serves a dashboard at `/` for editing routes and policies
without a restart:

```sh
# The shell is public and carries no configuration.
curl -s http://127.0.0.1:9090/ | head -1

# The route table is not, once a token is configured.
curl -s http://127.0.0.1:9090/api/config
curl -s -H "Authorization: Bearer $ZTGW_ADMIN_TOKEN" \
     http://127.0.0.1:9090/api/config

# A write names the revision it is based on, so read one first.
REV=$(curl -s -H "Authorization: Bearer $ZTGW_ADMIN_TOKEN" \
          http://127.0.0.1:9090/api/config \
      | sed -n 's/.*"revision":\([0-9]*\).*/\1/p')

curl -s -X PUT \
     -H "Authorization: Bearer $ZTGW_ADMIN_TOKEN" \
     -H "If-Match: \"$REV\"" \
     -d '{"route":{"name":"internal","upstream":"http://127.0.0.1:3000",
          "match":{"path_prefix":"/internal"}}}' \
     http://127.0.0.1:9090/api/routes
```

Only `[[routes]]` and `[[policies]]` are editable. `bind`, `[server.tls]`,
`[identity]` and `[server.rate_limit]` are compiled into the gateway at startup
— the authenticator, rate limiter and TLS acceptor are built once — so the API
accepts routes and policies and nothing else. Changing a listener or a key
still requires a restart.

Each edit is validated against the same rules the gateway enforces at boot, so
the dashboard cannot install a configuration the gateway would refuse to start
with: deleting the last route, or a route a policy still references, is rejected
with `400` and leaves the running configuration untouched.

A write **replaces** the whole entry; it does not merge into it. A payload that
omits `host` or `strip_prefix` clears them, so the example above is only safe
for a route that does not exist yet — sent against an existing one it would drop
those fields. Dropping `host` is the costly direction: a route pinned to one host
becomes host-agnostic and starts answering for every `Host` header. The
dashboard's form asks for every field the table shows and pre-fills it from the
entry being edited, so accepting the defaults preserves what is already there.

A change is written to the configuration file *before* it is installed in
memory, and the write is a temporary file plus a rename. If the write fails the
running configuration is unchanged, so memory and disk cannot diverge. The
file's permissions are carried across the rename, so a `chmod 600` config stays
`600` rather than falling back to the umask default. Note that saving rewrites
the whole document from its parsed form, which **discards comments** and reorders
keys — keep a copy under version control if the file is hand-maintained.

Edits apply to new requests only; a request already in flight keeps the
configuration it started with.

Every write that proves it can change something leaves a `config_change` line in
the audit stream, applied or refused, naming the action, the target, the revision
and the peer address it arrived on — see [Audit trail](#audit-trail). Writes
refused at the door leave nothing: with no rate limiter on this plane, a line per
refused request would be a line per request anybody who can reach the port can
send.

> **A write must say which revision it is based on.** `GET /api/config` returns a
> `revision`, and every successful response also carries it as an `ETag`. Send it
> back as `If-Match: "<n>"` and the change is applied only if nothing moved since
> you read. A write with no header is refused with `428`; one naming a spent
> revision with `409`; neither touches the running configuration. This is what
> stops a dashboard left open from reverting a field the operator never meant to
> edit — including a route's `host` matcher — after somebody else has saved. On a
> `409` the dashboard reloads on its own and the operator re-enters the change
> against what is actually live.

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

A request refused by the rate limiter produces **no audit line** — it is turned
away before the audit stage, and writing one per flooded request would put the
flood straight into the audit log. It is visible in `ztgw_rate_limited_total`
instead.

The stream carries one other shape, split off by its `event` field: one line per
configuration change made through the admin plane, applied or refused.

```json
{"event":"config_change","ts_ms":1797678112239,"request_id":"1a28df71def-4","action":"put_route","target":"internal","outcome":"applied","reason":null,"revision":3,"remote_addr":"127.0.0.1:51136"}
```

| Field | Meaning |
| --- | --- |
| `action` | `put_route`, `delete_route`, `put_policy` or `delete_policy`. |
| `target` | The route or policy the write named — or the endpoint, when the body was unreadable and there was nothing else to name. |
| `outcome` | `applied`, or `refused`. |
| `revision` | The revision the change produced. A refusal reports the revision the plane is *at*, so a stale write shows how far behind its caller was. |
| `reason` | `null` when applied; the reason otherwise. |
| `remote_addr` | Where the write came from. The plane has one shared bearer token, so this is the only identity available. |

A change that did not land is a refusal whatever the reason — a spent `If-Match`,
a body that will not parse, a save that failed. Writes refused *at the door* (no
credential, or a read-only plane) produce no line, for the reason above: this
plane has no rate limiter. [ADR 0008](docs/adr/0008-configuration-changes-are-recorded-in-the-audit-stream.md)
records why the two shapes share a stream.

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

The workspace is split into six crates. The first five form a chain, each
depending only on the ones to its left, so a change to routing cannot force a
recompile of the policy engine; `ztgw-tls` is standalone and `ztgw-keyd` sits
beside the gateway rather than in front of it:

```
ztgw-config ─► ztgw-identity ─► ztgw-policy ─┐
                                              ├─► ztgw-gateway
ztgw-tls ─────────────────────────────────────┘

ztgw-tls ─► ztgw-keyd
```

| Crate | Responsibility |
| --- | --- |
| `ztgw-config` | TOML schema, loading, validation, `env:VAR` resolution |
| `ztgw-identity` | JWT verification, `Principal` and `DevicePosture` extraction |
| `ztgw-policy` | The default-deny authorization engine |
| `ztgw-tls` | Certificate store, SNI selection, the directory watcher |
| `ztgw-gateway` | Routing, rate limiting, the data/admin planes, proxying, audit, metrics |
| `ztgw-keyd` | ACME issuance and renewal: the only process that talks to a CA |

`ztgw-gateway` re-exports the first three as modules (`ztgw_gateway::config`,
`::identity`, `::policy`), so downstream code that only depends on the gateway
does not need to name the sub-crates directly.

```sh
cargo test                                  # 175 tests: unit, integration, e2e
cargo clippy --all-targets -- -D warnings   # must stay clean
cargo fmt
cargo doc --no-deps                         # broken doc links are errors in CI
```

Tests live beside the code they describe: `#[cfg(test)]` modules inside each
crate cover internals that an integration test cannot reach, while the
`tests/` directories drive the crates the way a downstream user would.

The end-to-end suite in `crates/ztgw-gateway/tests/gateway.rs` runs a real hyper
upstream on `127.0.0.1:0` and drives `Gateway::handle` directly, so it exercises
the full limit → route → authenticate → authorize → scrub → proxy path
in-process.

CI runs the same four commands on every push, using the toolchain pinned in
`rust-toolchain.toml`.

## Limitations

- **TLS terminates at the gateway, but only one certificate per name.** SNI
  selects between certificates by the subject alternative names the CA issued;
  there is no per-name configuration beyond that.
- **Rate limiting is per peer address and per process.** It cannot key on a
  header a client controls, and counters are not shared between instances, so
  the effective allowance is `requests` per instance per client.
- **Single process.** Counters are in-memory and reset on restart; there is no
  shared state across instances.
- **No request body inspection.** The body is streamed through, not buffered.
- **No general config reload.** `[[routes]]` and `[[policies]]` can be edited
  through the admin plane and take effect immediately, and certificates are
  re-read at runtime. Everything else — `bind`, `[server.tls]`, `[identity]`,
  `[server.rate_limit]` — is fixed at startup and still requires a restart.
- **ARI is only as good as the CA.** Renewal consults the ACME Renewal
  Information extension when the CA offers it, but a CA that does not implement
  RFC 9773 falls back to the local expiry window, and nothing verifies that a
  CA's suggestion is one it will actually honour.

## HTTPS with Let's Encrypt

TLS is optional. Without a `[server.tls]` block the gateway speaks plain HTTP
exactly as before, which keeps existing deployments untouched.

Certificate issuance is deliberately split from termination. `ztgw-keyd` is the
only process that talks to a CA; the gateway reads certificates from a directory
and never holds an ACME account key or DNS credentials. Compromising the
internet-facing process therefore does not compromise the CA account.

The order matters, and running `ztgw-keyd` first does not work over HTTP-01: the
CA validates while keyd is still running, so the gateway has to be up and
answering port 80 before issuance begins. Configure the gateway and start it. It
comes up with no certificates — TLS handshakes simply fail until one exists —
but the redirect listener is up, which is exactly what the CA needs to reach.

```toml
[server.tls]
cert_dir = "/etc/ztgw/certs"
redirect_bind = "0.0.0.0:80"
challenge_dir = "/run/ztgw/acme-challenge"
```

Then issue:

```sh
# Writes into the same directory. The gateway picks the certificate up within
# seconds of the write, with no restart.
ztgw-keyd --domains app.example.com \
          --cert-dir /etc/ztgw/certs \
          --challenge-dir /run/ztgw/acme-challenge \
          --contact you@example.com
```

DNS-01 is the exception: it needs no inbound port, so a gateway that is not yet
running is fine, and a certificate can be issued before the gateway is deployed.

### HTTP-01

Requires the CA to reach `http://app.example.com/.well-known/acme-challenge/<token>`
on port 80. The gateway serves that path from `challenge_dir` on its redirect
listener and sends everything else to HTTPS, so one listener handles both.

This is the default (`--challenge http-01`) and the only option for a host the
CA can reach on port 80. Because validation is inbound, `redirect_bind` must be
set and the gateway must already be listening when issuance starts.

### DNS-01

For a host the CA cannot reach — an internal name, a wildcard, or a machine
behind NAT — validation goes through DNS instead:

```sh
ztgw-keyd --domains '*.example.com' \
          --challenge dns-01 \
          --dns-hook /usr/local/bin/ztgw-dns-hook \
          --cert-dir /etc/ztgw/certs \
          --contact you@example.com
```

No port is involved, so `redirect_bind` and `challenge_dir` are irrelevant to
DNS-01 issuance. A wildcard requires DNS-01: HTTP-01 cannot answer `*.` at all.

The hook is your program, and `ztgw-keyd` deliberately knows nothing about your
DNS provider. It is run as `<program> present` or `<program> absent`, with:

| Variable | Contents |
| --- | --- |
| `ZTG_ACME_ACTION` | `present` or `absent` |
| `ZTG_ACME_RECORD` | the full TXT name, e.g. `_acme-challenge.example.com` |
| `ZTG_ACME_VALUE` | the digest to publish — **unset** for `absent` |

The name and value travel through the environment rather than the command line
so that they never appear in `ps` output. This is the certbot and lego model,
and [ADR 0006](docs/adr/0006-dns-provider-as-an-external-hook.md) records why.

**A `present` hook must not return until the record is queryable.** The CA
fetches the moment the challenge is marked ready, so a hook that returns as soon
as the API call is *accepted* will race propagation and fail validation. Waiting
is the hook's job. A hook that runs longer than five minutes is killed.

### Renewal

Certificates are re-read every five minutes, so a renewal takes effect without
a restart. A reload that would leave the gateway with no certificates is
refused rather than applied, because dropping every connection is worse than
serving a stale certificate.

`ztgw-keyd` decides when to renew from two signals. The certificate's own
expiry, against `--renew-window-secs` (default 30 days), is always authoritative.
On top of that it asks the CA for an [ACME Renewal
Information](https://www.rfc-editor.org/rfc/rfc9773.html) window, which lets a
CA bring a renewal forward — for a key deprecation or an intermediate rotation,
say — without waiting for the expiry to come close.

The CA's suggestion can only ever renew *earlier*, never later: an unreachable
ARI endpoint, or a CA that has not adopted the extension, cannot postpone a
renewal that the local window says is due.

## License

MIT — see [LICENSE](LICENSE).

## Supply chain

The build is gated, not just checked:

| Gate | What it enforces |
| --- | --- |
| `cargo fmt --check` | Formatting |
| `cargo clippy -D warnings` | Plus `unwrap_used`, `expect_used`, `panic`, `indexing_slicing` in shipped code |
| `cargo test --locked` | 175 tests; `--locked` fails if `Cargo.lock` drifted |
| `node crates/ztgw-gateway/tests/dashboard.mjs` | The embedded dashboard's client logic, which `cargo test` cannot see |
| `cargo doc -D warnings` | Broken intra-doc links |
| `cargo deny check` | Advisories, licences, banned crates, sources |
| `cargo audit` | RustSec advisories against the locked tree |
| gitleaks | Secrets across full history |

`unsafe_code` is denied workspace-wide, so first-party code cannot contain an
`unsafe` block. The rationale and the two violations it surfaced are recorded
in [ADR 0003](docs/adr/0003-memory-safety-and-restriction-lints.md).

## Dashboard checks

The dashboard is one `<script>` embedded in `admin.rs` as a raw string, so
`cargo test` cannot see it — to the compiler the JavaScript is inert bytes. Its
client-side logic had no test at all until this existed, and the two bugs that
hid there were both silent: a form that dropped a route's `host` matcher when
the operator edited an unrelated field, and a save that sent no `If-Match`,
which the plane now refuses outright.

```sh
node crates/ztgw-gateway/tests/dashboard.mjs
```

It extracts the script, runs it against a stubbed DOM and a stubbed `fetch`, and
drives it the way a browser would: the `If-Match` every write carries, what the
page does after a `409`, and every value the route and policy forms pre-fill.
Node builtins only — no dependencies, no `package.json`, nothing to install —
which is why it is a CI step rather than a cargo test.

That makes it a gate `cargo test` cannot see, which has its own failure mode:
delete the CI job and everything stays green while client-side coverage quietly
drops to zero. `tests/ci_wiring.rs` closes that gap without needing node — it
asserts the workflow still names the harness, that the path it names exists,
that node is pinned rather than inherited from the runner image, and that this
README still says how to run the checks.