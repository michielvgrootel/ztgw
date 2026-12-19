# 2. Authorization denies by default; `deny` always beats `allow`

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Michiel van Grootel

## Context

A rule engine that grants access unless something blocks it fails open. Every
gap in the rules — a new route, a typo, an empty policy list — becomes an
open door. For a Zero Trust gateway the failure mode has to be the opposite:
an unrecognised request is refused, and the operator has to say yes
explicitly.

There is a second, subtler trap. If rules are evaluated in order and the first
match wins, then listing a broad `allow` before a narrow `deny` silently
disables the deny. Rule ordering is exactly the kind of thing an operator gets
wrong under pressure.

## Decision

`ztgw-policy::evaluate` implements three rules:

1. **Default deny.** No matching `allow` means refusal. An empty policy list
   refuses everything.
2. **`deny` is checked first, across all policies.** An explicit deny is final
   and cannot be overridden by any `allow`, regardless of ordering.
3. **Selectors and posture are separate.** An empty `subjects` or `groups`
   list means "any", which keeps group-only rules short. Posture requirements
   are a condition on being *allowed*, never an independent reason to block.

## Consequences

- Misconfiguration fails closed. A missing rule locks people out rather than
  letting them in, which is the correct direction for this failure mode.
- Ordering never matters, so the classic "broad allow above narrow deny"
  mistake cannot occur.
- The engine is pure functions with no I/O, which is what makes property-based
  testing of the whole decision table practical.
- The cost is that operators must write explicit allow rules for everything
  they want reachable.

## Current implementation

Implemented in `ztgw-policy`. Both ordering traps have regression tests:
`deny_beats_allow_regardless_of_order` covers deny listed first *and* last,
and `group_scoped_deny_spares_everyone_else` covers a real bug where a
group-scoped deny matched every principal because the deny path checked
`subjects` but not `groups`.