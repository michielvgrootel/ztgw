# 0007. Routes and policies are editable at runtime; the rest of the config is not

Date: 2026-12-19

## Status

Accepted

## Context

The gateway reads its configuration once at startup and never again. That was a
deliberate simplification, but it left one operational pain: adding or removing a
route meant editing `ztgw.toml` and restarting, which drops every live connection
and, when TLS is terminating, forces a window of refused handshakes.

A dashboard that manages "connections" is therefore not only a UI request. It
implies three things the codebase did not have: a mutable configuration, a place
to persist it, and a credential — because the admin plane was, until now,
documented as unauthenticated and bound to a private interface.

The second constraint is the one that shapes the design. Parts of the
configuration are not swappable in principle: `Authenticator`, `RateLimiter` and
the TLS acceptor are constructed once in `Gateway::new`, and moving a listener
under live traffic would drop the connections it serves. Any design that let a
client edit arbitrary configuration would either fail confusingly or pretend to
succeed.

## Decision

The admin plane mutates `[[routes]]` and `[[policies]]` and nothing else.

- **The API accepts only those two sections.** `PUT /api/routes` takes a `Route`;
  there is no field for `bind`, `[server.tls]`, `[identity]` or
  `[server.rate_limit]`. Immutability is structural rather than checked, so a
  client cannot send a change and have it silently ignored.
- **A write replaces the whole entry.** `PUT /api/routes` with an existing name
  overwrites that route rather than merging into it, so a payload that omits a
  field clears it. This is deliberate — a merge would make "remove this matcher"
  inexpressible — but it puts the burden on the client to send a complete entry,
  and the dashboard's form asks for every field for that reason. Omitting `host`
  is the dangerous case: it widens a route that was pinned to one host.
- **Writes require `server.admin_token`.** Unset means the plane is read-only:
  health, metrics and the dashboard still work, every write is refused with 403.
  An unauthenticated endpoint that rewrites the route table of a Zero Trust
  gateway is worse than no endpoint. Once a token *is* set, reads are gated too,
  so the route table is private; only `/healthz`, `/metrics` and the HTML shell
  stay open, and the shell carries no configuration.
- **A write needs a credential *and* a configuration file.** Without a path there
  is nowhere to persist, so the plane reports itself read-only rather than
  accepting edits a restart would discard.
- **Validation reuses the startup rules.** Each edit is applied to a copy, run
  through `Config::validate`, written to disk, and only then installed. The
  dashboard cannot install a configuration the gateway would refuse to boot with:
  deleting the last route, or one a policy still references, is a 400.
- **Disk before memory.** If the write fails the running configuration is
  unchanged, so memory and disk cannot diverge. The write is a temporary file
  plus a rename, which is atomic within a directory.
- **The save preserves the file's mode.** A rename installs the temporary
  file's inode, and with it the temporary file's permissions, so the original
  mode is copied onto the temporary file first. Without that, the first save
  would replace a deliberately restrictive `0600` with the umask default and
  make a configuration file readable by every local account.

The token is compared without short-circuiting, since an early-exit `==` would
disclose the length of the common prefix and leak the secret over enough
attempts. Authentication is checked before writability, so the status code cannot
be used to probe whether a plane is writable.

## Consequences

`Gateway::config` is now an `Arc<Config>` behind a `RwLock`. Readers clone the
handle and drop the guard, so no `std::sync` guard is held across an `.await`.
`handle` takes one snapshot per request rather than reading the field per use,
which also removes a latent inconsistency: a reconfiguration landing mid-request
can no longer pair a route from one version with a policy list from another.

Persisting rewrites the document from its parsed form, so **comments and key
order are lost** on the first save. This is accepted because preserving them
would mean editing TOML textually, which is far more fragile than round-tripping
a parsed structure; the README tells operators to keep the file under version
control. Secrets are unaffected: `env:VAR` references are stored unresolved, so
a save writes back the reference rather than the value.

Saving is serialized by a lock, so two saves that overlap in time cannot
interleave: the second gets a 409. That is a narrower guarantee than it sounds.
The lock covers the write, not the read that preceded it, so it does nothing for
a dashboard loaded minutes or hours earlier. `apply` merges against the live
config rather than the editor's view, and a write replaces the whole entry, so a
save built from a stale view reverts every field the editor did not touch —
including a `host` matcher — and returns 200 without saying so. Nothing detects
it: the response carries no revision for a client to compare against, so there
is no basis on which the page could tell an operator their edit was based on
somebody else's older view. Treat a long-open dashboard as a stale one.

The dashboard is plain HTML and vanilla JavaScript with no build step and no
third-party assets, because the admin plane should work on an isolated
management network. It builds its DOM with `textContent` and never `innerHTML`,
so a route name containing markup is displayed rather than executed.

What this does *not* give: a change history, undo, or multi-instance
consistency. Edits are per-process and per-file, and two gateways sharing a
config file will still clobber each other. Those belong to the fleet control
plane described in ADR 0005, not here.
