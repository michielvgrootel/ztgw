# 0008. Configuration changes are recorded in the audit stream

Date: 2026-12-22

## Status

Accepted

## Context

The admin plane rewrites the route table at runtime (ADR 0007). Before this
change, the most consequential event in the system left the least trace of it: a
route write logged an `info!` to stderr and nothing else. An `info!` is not a
record. It goes to wherever application noise goes, its retention is whatever the
deployment's log shipping happens to keep, and it is not in the stream the
gateway already commits to writing durably.

The audit stream already existed and was already the right shape — one JSON line
per event, serialized through a mutex, append-only, on stdout or `--audit-log`.
What it had no notion of was that a configuration change was a thing worth
writing down.

## Decision

**A configuration change is its own record shape, in the same stream.**
`ConfigAuditRecord` is a distinct type from `AuditRecord`, and `event` is what
tells a consumer which shape a line is. Reusing `AuditRecord` would have meant
either filling fields that mean nothing here — `subject`, `decision`, `policy`,
`duration_ms` — or teaching the request record to describe a request that never
happened. Both make the stream harder to parse for everyone. One stream, one
writer, two shapes, split on `event`.

**Both outcomes are recorded, and a refusal says why.** `outcome` is `applied`
or `refused`. A refusal carries the error string and the revision the plane is
*at* rather than the one the write asked for, so a stale write shows how far
behind its caller was — the difference between "the dashboard has a bug" and
"somebody is driving an old automation". An applied record carries the revision
the write produced and `reason: null`. Recording only successes would leave a
gap exactly where the attempt was, and on this plane the refusal is usually the
more interesting of the two.

**A change that does not land is a refusal, whatever the reason.** Persistence
failure and `Busy` both record `refused`. The line describes what happened to
the configuration, and in both cases nothing happened to it: the caller was
authenticated and the request was well-formed, but the running configuration is
unchanged. `applied` is reserved for a write that changed something.

**Writes refused at the door are not recorded.** A request with no credential,
or any write against a read-only plane, produces no line. The data plane can
afford to record the denials it does log because the rate limiter sits upstream
of its audit stage and bounds what a flood can put in the stream. The admin
plane has no limiter, so a line per refused-at-the-door write would be a line
per request anybody who can reach the port can send. A log an attacker can fill
is a log that no longer says anything, and they would be filling it while
holding no credential. The record is therefore of *attempted change by somebody
who proved they could change things*, and nothing else.

**The peer address is the identity.** One shared bearer token means there is no
per-operator name to record, so `remote_addr` is the only attribution available.
It is the address the connection arrived on and never `X-Forwarded-For`, for the
same reason the rate limiter keys on the peer: a client chooses the header.

## Consequences

The stream now carries two shapes. A consumer that assumed every line is a
request record will meet lines with no `decision`, and that is a change to a
contract only downstream consumers hold — nothing in this repository parses the
stream. Splitting on `event` is the whole of the migration.

`Auditor::emit` is generic over `Serialize`, so both shapes share one writer,
one mutex and one stream; a third shape later is a type, not a new writer.

Audit emission happens *after* `apply` returns, so the configuration lock is
already released: a slow disk cannot hold up the next writer, and an audit
failure cannot affect the configuration. Audit write failures stay swallowed, as
they are for request records. By then the change has already landed on disk and
been installed, so failing the response would tell the caller their change did
not apply when it did — the gap in the record is the lesser evil.

What this does *not* give: undo, a queryable history, or multi-instance
consistency. ADR 0007's closing note that there is no change history is now half
true — there is a record of every change, but no way to ask for one or to revert
to an earlier state. Those still belong to the fleet control plane.