# Architecture decision records

Each record captures one decision that would be expensive to reverse, the
reasoning behind it, and what it cost. They are written once and not edited
afterwards; a decision that changes gets a new record that supersedes the old.

| # | Decision | Status |
| --- | --- | --- |
| [0001](0001-hyper-over-pingora.md) | hyper and hyper-util for the HTTP stack, not Pingora | Accepted |
| [0002](0002-default-deny-authorization.md) | Authorization denies by default; `deny` always beats `allow` | Accepted |
| [0003](0003-memory-safety-and-restriction-lints.md) | No `unsafe` in first-party code, enforced by lint | Accepted |
| [0004](0004-configuration-and-secret-handling.md) | Strict config parsing, secrets referenced by environment | Accepted |
| [0005](0005-certificate-handoff-through-a-directory.md) | Certificates reach the gateway through a directory, not gRPC | Accepted |
| [0006](0006-dns-provider-as-an-external-hook.md) | DNS-01 is answered by an operator-supplied command hook, not a provider SDK | Accepted |
| [0007](0007-runtime-route-management-through-the-admin-plane.md) | Routes and policies are editable at runtime; the rest of the config is not | Accepted |
| [0008](0008-configuration-changes-are-recorded-in-the-audit-stream.md) | Configuration changes get their own record shape in the audit stream | Accepted |

## Writing a new record

Copy the shape of the existing ones: **Context**, **Decision**,
**Consequences**, and — where the code does not yet reflect the decision —
an explicit **Current implementation** note saying so. A record that implies
something is built when it is not is worse than no record.