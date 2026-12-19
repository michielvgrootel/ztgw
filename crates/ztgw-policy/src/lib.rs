//! Authorization: decide whether a principal may reach a route.
//!
//! The engine is **default deny**. An explicit `allow` is required, and any
//! matching `deny` always wins regardless of ordering.

// Unit tests may unwrap freely: a broken fixture should fail loudly with the
// clearest possible message. The workspace restriction lints exist to keep
// panics out of *shipped* code, where they are remotely reachable.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

use ztgw_config::{PolicyConfig, PolicyEffect};
use ztgw_identity::Principal;

/// Why a request was allowed or refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Allowed by the named policy.
    Allow { policy: String },
    /// Refused; the string explains which rule or absence thereof caused it.
    Deny { reason: String },
}

impl Decision {
    pub fn is_allow(&self) -> bool {
        matches!(self, Decision::Allow { .. })
    }
}

/// Evaluate every policy against a request.
///
/// Deny rules are checked first so an explicit denial can never be overridden
/// by a later allow, which is the classic misconfiguration in rule engines.
pub fn evaluate(principal: &Principal, route_name: &str, policies: &[PolicyConfig]) -> Decision {
    // 1. Any matching deny is final.
    for policy in policies {
        if policy.effect == PolicyEffect::Deny && applies(policy, principal, route_name) {
            return Decision::Deny {
                reason: format!("explicitly denied by policy `{}`", policy.name),
            };
        }
    }

    // 2. Then look for an allow whose selectors and posture all hold.
    let mut posture_failure: Option<String> = None;
    for policy in policies {
        if policy.effect != PolicyEffect::Allow || !applies(policy, principal, route_name) {
            continue;
        }
        if principal.posture.satisfies(&policy.require) {
            return Decision::Allow {
                policy: policy.name.clone(),
            };
        }
        // Record it but keep looking: a later, laxer rule may still admit them.
        posture_failure.get_or_insert(format!(
            "device posture does not satisfy policy `{}`",
            policy.name
        ));
    }

    // 3. Default deny — or the posture refusal, if one was seen.
    match posture_failure {
        Some(reason) => Decision::Deny { reason },
        None => Decision::Deny {
            reason: format!(
                "no policy allows subject `{}` on route `{route_name}`",
                principal.subject
            ),
        },
    }
}

/// Whether a policy's *selectors* admit this principal on this route.
///
/// An empty `subjects` or `groups` list means "any", which keeps group-only
/// rules concise. Posture is deliberately **not** part of this predicate: it
/// is a condition on being allowed, never an independent reason to block, so
/// a `deny` rule expresses "these subjects/groups are barred" and nothing more.
fn applies(policy: &PolicyConfig, principal: &Principal, route_name: &str) -> bool {
    if let Some(route) = &policy.route
        && route != route_name
    {
        return false;
    }
    if !policy.subjects.is_empty() && !policy.subjects.iter().any(|s| s == &principal.subject) {
        return false;
    }
    principal.in_any_group(&policy.groups)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ztgw_config::{PolicyConfig, PolicyEffect, PostureRequirement};
    use ztgw_identity::{DevicePosture, Principal};

    fn principal(subject: &str, groups: &[&str]) -> Principal {
        Principal {
            subject: subject.to_string(),
            groups: groups.iter().map(|g| g.to_string()).collect(),
            posture: DevicePosture::default(),
        }
    }

    fn pol(name: &str, effect: PolicyEffect, groups: &[&str]) -> PolicyConfig {
        PolicyConfig {
            name: name.to_string(),
            effect,
            route: None,
            subjects: Vec::new(),
            groups: groups.iter().map(|g| g.to_string()).collect(),
            require: PostureRequirement::default(),
        }
    }

    #[test]
    fn default_denies_when_no_policy_matches() {
        let policies = vec![pol("admins", PolicyEffect::Allow, &["admins"])];
        let decision = evaluate(&principal("bob", &["users"]), "api", &policies);

        assert!(!decision.is_allow());
        assert!(matches!(decision, Decision::Deny { .. }));
    }

    #[test]
    fn default_denies_with_no_policies_at_all() {
        let decision = evaluate(&principal("bob", &[]), "api", &[]);
        assert!(!decision.is_allow());
    }

    #[test]
    fn allows_member_of_required_group() {
        let policies = vec![pol("admins", PolicyEffect::Allow, &["admins"])];
        let decision = evaluate(&principal("bob", &["admins", "users"]), "api", &policies);

        assert_eq!(
            decision,
            Decision::Allow {
                policy: "admins".into()
            }
        );
    }

    #[test]
    fn deny_beats_allow_regardless_of_order() {
        // Deny listed first...
        let first = vec![
            pol("block-contractors", PolicyEffect::Deny, &["contractors"]),
            pol("allow-all", PolicyEffect::Allow, &[]),
        ];
        // ...and listed last. Both must refuse the contractor.
        let last = vec![
            pol("allow-all", PolicyEffect::Allow, &[]),
            pol("block-contractors", PolicyEffect::Deny, &["contractors"]),
        ];

        let bob = principal("bob", &["contractors"]);
        for policies in [first, last] {
            let decision = evaluate(&bob, "api", &policies);
            assert!(!decision.is_allow(), "deny must win: {decision:?}");
        }
    }

    #[test]
    fn deny_does_not_affect_other_subjects() {
        let policies = vec![pol(
            "block-contractors",
            PolicyEffect::Deny,
            &["contractors"],
        )];
        let decision = evaluate(&principal("bob", &["staff"]), "api", &policies);
        // No allow exists either, so this is still a deny — but by the
        // default-deny path, not the explicit one.
        assert!(!decision.is_allow());
        assert!(
            matches!(&decision, Decision::Deny { reason } if reason.contains("no policy allows")),
            "an unrelated group must not trip the deny: {decision:?}"
        );
    }

    /// Regression: a group-scoped `deny` once matched *every* principal,
    /// because the deny path checked `subjects` but never `groups`.
    #[test]
    fn group_scoped_deny_spares_everyone_else() {
        let policies = vec![
            pol("block-contractors", PolicyEffect::Deny, &["contractors"]),
            pol("allow-staff", PolicyEffect::Allow, &["staff"]),
        ];

        // Staff are covered by the allow and untouched by the deny.
        assert!(evaluate(&principal("bob", &["staff"]), "api", &policies).is_allow());

        // Contractors are still blocked, by the explicit rule.
        let contractor = evaluate(&principal("carl", &["contractors"]), "api", &policies);
        assert!(!contractor.is_allow());
        assert!(
            matches!(&contractor, Decision::Deny { reason } if reason.contains("block-contractors")),
            "got: {contractor:?}"
        );
    }

    #[test]
    fn a_laxer_allow_still_admits_when_a_stricter_one_fails_posture() {
        let mut strict = pol("mfa-only", PolicyEffect::Allow, &[]);
        strict.require = PostureRequirement {
            mfa: true,
            ..PostureRequirement::default()
        };
        let policies = vec![strict, pol("open", PolicyEffect::Allow, &[])];

        // No posture claims at all: the strict rule fails, the open one admits.
        assert!(evaluate(&principal("bob", &[]), "api", &policies).is_allow());
    }

    #[test]
    fn policy_scoped_to_another_route_is_ignored() {
        let mut scoped = pol("api-only", PolicyEffect::Allow, &[]);
        scoped.route = Some("other".to_string());
        let policies = vec![scoped];

        let decision = evaluate(&principal("bob", &[]), "api", &policies);
        assert!(!decision.is_allow());

        // The same policy does fire on its own route.
        let decision = evaluate(&principal("bob", &[]), "other", &policies);
        assert!(decision.is_allow());
    }

    #[test]
    fn subject_restriction_is_enforced() {
        let mut scoped = pol("alice-only", PolicyEffect::Allow, &[]);
        scoped.subjects = vec!["alice".to_string()];
        let policies = vec![scoped];

        assert!(evaluate(&principal("alice", &[]), "api", &policies).is_allow());
        assert!(!evaluate(&principal("bob", &[]), "api", &policies).is_allow());
    }

    #[test]
    fn posture_requirement_denies_untrusted_device() {
        let mut strict = pol("managed", PolicyEffect::Allow, &[]);
        strict.require = PostureRequirement {
            managed_device: true,
            ..PostureRequirement::default()
        };
        let policies = vec![strict];

        // A token that never mentions device posture must not satisfy the rule.
        let bare = principal("bob", &[]);
        assert!(!evaluate(&bare, "api", &policies).is_allow());

        let managed = Principal {
            posture: DevicePosture {
                managed_device: Some(true),
                ..DevicePosture::default()
            },
            ..bare
        };
        assert!(evaluate(&managed, "api", &policies).is_allow());
    }

    #[test]
    fn explicit_false_posture_denies() {
        let mut strict = pol("managed", PolicyEffect::Allow, &[]);
        strict.require = PostureRequirement {
            mfa: true,
            ..PostureRequirement::default()
        };
        let mut p = principal("bob", &[]);
        p.posture.mfa = Some(false);

        assert!(!evaluate(&p, "api", &[strict]).is_allow());
    }
}
