# 4. Strict config parsing, secrets referenced by environment

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Michiel van Grootel

## Context

A gateway config file is the highest-privilege input the operator supplies. A
typo'd or misspelled key that is silently ignored means the operator believes
they set something — a timeout, an audience, a policy scope — and the gateway
runs with the default instead. In a security product, a silently ignored
`audience` is an authentication bug.

Separately, signing keys must not live in the config file, because that file
gets committed, copied into images, and pasted into issue trackers.

## Decision

- Every config struct carries `#[serde(deny_unknown_fields)]`. An unrecognised
  key is a hard error at startup, not a silent default.
- Secrets are referenced as `env:VAR` and resolved at load time by
  `resolve_secret`. A missing variable is an error that names the variable.
- Validation is explicit (`Config::validate`) rather than relying on types
  alone: empty route names, duplicate names, missing upstreams, path prefixes
  that do not start with `/`, and policies referencing unknown routes are all
  rejected.
- Algorithm names are parsed through `jsonwebtoken::Algorithm::from_str`
  rather than a hand-maintained list, so the accepted set can never drift from
  what the verification library actually supports.

## Consequences

- Startup fails loudly on a bad config, which is the correct time to find out.
- Adding a field is a breaking change for anyone with the old key present —
  deliberate, because the alternative is a key that does nothing.
- Secrets never touch disk in plaintext, and the error message tells the
  operator exactly which variable to set.
- The cost is more validation code, and config changes require care.

## Current implementation

Implemented in `ztgw-config`. `deny_unknown_fields` is present on all seven
config structs. The `env:` resolution is covered by tests, including the
missing-variable case asserting the variable name appears in the error.

Note that this covers the bearer-token identity path that exists today. The
plan's OIDC relying party — `private_key_jwt` client credentials, PKCE, JWKS
caching — is not implemented yet, and will need the same treatment for its
client key.