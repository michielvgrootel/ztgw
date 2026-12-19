//! Authentication: turn a bearer token into a verified [`Principal`].
//!
//! Every request is verified independently. Nothing is cached between
//! requests, which is what makes "never trust, always verify" real.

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

pub mod error;

pub use error::{Error, Result};

use http::HeaderMap;
use jsonwebtoken::{Algorithm, DecodingKey, TokenData, Validation, decode};
use serde::Deserialize;

use ztgw_config::{IdentityConfig, resolve_secret};

/// The verified caller behind a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    /// Stable unique identifier of the caller (`sub`).
    pub subject: String,
    /// Group memberships drawn from the configured groups claim.
    pub groups: Vec<String>,
    /// Device trust signals asserted by the identity provider.
    pub posture: DevicePosture,
}

impl Principal {
    /// Whether the caller belongs to any of `candidates`.
    pub fn in_any_group(&self, candidates: &[String]) -> bool {
        candidates.is_empty()
            || self
                .groups
                .iter()
                .any(|g| candidates.iter().any(|c| c == g))
    }
}

/// Device trust signals carried in the token.
///
/// A missing claim stays `None` rather than becoming `false`, so a policy that
/// demands a property the token never mentions will deny.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DevicePosture {
    pub managed_device: Option<bool>,
    pub disk_encrypted: Option<bool>,
    pub mfa: Option<bool>,
    pub compliant: Option<bool>,
}

impl DevicePosture {
    /// Whether every requested property is present and true.
    pub fn satisfies(&self, req: &ztgw_config::PostureRequirement) -> bool {
        let ok = |v: Option<bool>| v == Some(true);
        (!req.managed_device || ok(self.managed_device))
            && (!req.disk_encrypted || ok(self.disk_encrypted))
            && (!req.mfa || ok(self.mfa))
            && (!req.compliant || ok(self.compliant))
    }
}

/// Raw claims as they appear in the token.
///
/// Anything not modelled explicitly is retained in `extra` so the configured
/// groups claim can be read without recompiling the gateway.
#[derive(Debug, Deserialize)]
struct Claims {
    sub: Option<String>,
    #[serde(default)]
    device: Option<DeviceClaims>,
    #[serde(default)]
    managed: Option<bool>,
    #[serde(default)]
    disk_encrypted: Option<bool>,
    #[serde(default)]
    mfa: Option<bool>,
    #[serde(default)]
    compliant: Option<bool>,
    #[serde(flatten)]
    extra: std::collections::HashMap<String, serde_json::Value>,
}

/// Device block as nested in the token.
#[derive(Debug, Default, Deserialize)]
struct DeviceClaims {
    #[serde(default)]
    managed_device: Option<bool>,
    #[serde(default)]
    disk_encrypted: Option<bool>,
    #[serde(default)]
    mfa: Option<bool>,
    #[serde(default)]
    compliant: Option<bool>,
}

/// Verifies tokens and produces [`Principal`]s.
#[derive(Debug, Clone)]
pub struct Authenticator {
    decoding_key: DecodingKey,
    validation: Validation,
    algorithms: Vec<Algorithm>,
    header: String,
    prefix: String,
    groups_claim: String,
}

impl Authenticator {
    /// Build an authenticator from configuration.
    pub fn new(cfg: &IdentityConfig) -> Result<Self> {
        let algorithms = cfg.algorithms()?;

        // Only the algorithms actually configured may be used, which prevents
        // an attacker from downgrading to a weaker scheme.
        //
        // `algorithms()` never returns an empty list, but reading the primary
        // through `first` means a future change there fails closed instead of
        // panicking at startup.
        let Some(&primary) = algorithms.first() else {
            return Err(Error::Config(
                "at least one signing algorithm is required".to_string(),
            ));
        };
        let mut validation = Validation::new(primary);
        validation.algorithms = algorithms.clone();
        validation.leeway = cfg.leeway_secs();
        validation.required_spec_claims = ["exp"].iter().map(|s| s.to_string()).collect();
        validation.validate_aud = !cfg.audience.is_empty();
        validation.validate_nbf = true;
        if !cfg.audience.is_empty() {
            validation.set_audience(&cfg.audience);
        }
        if let Some(iss) = &cfg.issuer {
            validation.set_issuer(std::slice::from_ref(iss));
        }

        let decoding_key = if let Some(secret) = &cfg.secret {
            let resolved = resolve_secret(secret)?;
            DecodingKey::from_secret(resolved.as_bytes())
                .map_err(|e| Error::Config(format!("invalid signing secret: {e}")))?
        } else {
            let pem = cfg
                .public_key_pem
                .as_deref()
                .ok_or_else(|| Error::Config("no verification key configured".to_string()))?;
            // A public key PEM is supplied inline or via env:VAR.
            let pem = resolve_secret(pem)?;
            DecodingKey::from_rsa_pem(pem.as_bytes())
                .or_else(|_| DecodingKey::from_ec_pem(pem.as_bytes()))
                .map_err(|e| Error::Config(format!("invalid public key PEM: {e}")))?
        };

        Ok(Self {
            decoding_key,
            validation,
            algorithms,
            header: cfg.header_name(),
            prefix: cfg.prefix(),
            groups_claim: cfg.groups_claim(),
        })
    }

    /// Extract the bearer token from the request headers.
    ///
    /// The returned slice borrows from `headers`, so both references share one
    /// lifetime.
    pub fn extract_token<'a>(&'a self, headers: &'a HeaderMap) -> Result<&'a str> {
        let raw = headers
            .get(&self.header)
            .ok_or_else(|| Error::Authentication("missing credential".to_string()))?
            .to_str()
            .map_err(|_| {
                Error::Authentication("credential header is not valid text".to_string())
            })?;

        let prefix = self.prefix.as_str();

        // RFC 7235 makes the authentication scheme case-insensitive, so compare
        // on bytes with ASCII-only folding rather than Unicode case mapping.
        // Splitting on the first separator also means a value with no scheme at
        // all (`Bearer` alone, or a bare token) is rejected instead of being
        // mistaken for a credential.
        let (scheme, rest) = raw.split_once(char::is_whitespace).ok_or_else(|| {
            Error::Authentication(format!("credential is not a `{prefix}` token"))
        })?;

        if !scheme.eq_ignore_ascii_case(prefix) {
            return Err(Error::Authentication(format!(
                "credential is not a `{prefix}` token"
            )));
        }

        let token = rest.trim();
        if token.is_empty() {
            return Err(Error::Authentication("empty credential".to_string()));
        }
        Ok(token)
    }

    /// Verify a token and return the principal it represents.
    pub fn authenticate(&self, token: &str) -> Result<Principal> {
        // Inspect the header first so the error is actionable, then verify.
        let header = jsonwebtoken::decode_header(token)
            .map_err(|e| Error::Authentication(format!("malformed token: {e}")))?;

        if !self.algorithms.contains(&header.alg) {
            return Err(Error::Authentication(format!(
                "algorithm {:?} is not accepted",
                header.alg
            )));
        }

        let TokenData { claims, .. } =
            decode::<Claims>(token, &self.decoding_key, &self.validation)
                .map_err(|e| Error::Authentication(format!("token rejected: {e}")))?;

        let subject = claims
            .sub
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::Authentication("token has no `sub` claim".to_string()))?;

        // Posture may be nested under `device` or flattened at the top level.
        let nested = claims.device.unwrap_or_default();
        let pick = |nested: Option<bool>, flat: Option<bool>| match (nested, flat) {
            (Some(v), _) => Some(v),
            (None, Some(v)) => Some(v),
            (None, None) => None,
        };

        Ok(Principal {
            subject,
            groups: string_array(claims.extra.get(&self.groups_claim)),
            posture: DevicePosture {
                managed_device: pick(nested.managed_device, claims.managed),
                disk_encrypted: pick(nested.disk_encrypted, claims.disk_encrypted),
                mfa: pick(nested.mfa, claims.mfa),
                compliant: pick(nested.compliant, claims.compliant),
            },
        })
    }
}

/// Read a claim as a list of strings, tolerating a missing or malformed claim.
fn string_array(value: Option<&serde_json::Value>) -> Vec<String> {
    value
        .and_then(serde_json::Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use ztgw_config::{IdentityMode, PostureRequirement};

    fn claims(value: serde_json::Value) -> Claims {
        serde_json::from_value(value).expect("claims must deserialize")
    }

    fn candidates(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn string_array_tolerates_a_missing_or_malformed_claim() {
        assert!(string_array(None).is_empty());
        // A scalar where an array was expected.
        assert!(string_array(Some(&json!("admins"))).is_empty());
        assert!(string_array(Some(&json!(42))).is_empty());
        // Non-string members are dropped rather than failing the request.
        let value = json!(["admins", 7, null, "users"]);
        assert_eq!(string_array(Some(&value)), candidates(&["admins", "users"]));
    }

    #[test]
    fn an_empty_candidate_set_accepts_any_subject() {
        let principal = Principal {
            subject: "alice".to_string(),
            groups: candidates(&["users"]),
            posture: DevicePosture::default(),
        };
        // An empty list means "unrestricted", not "nobody qualifies". This is
        // what lets a policy match on subject alone.
        assert!(principal.in_any_group(&[]));
        assert!(principal.in_any_group(&candidates(&["users"])));
        assert!(!principal.in_any_group(&candidates(&["admins"])));
    }

    #[test]
    fn an_unstated_posture_property_denies() {
        // The reason posture is Option<bool> and not bool: absent is not false.
        let requested = PostureRequirement {
            managed_device: true,
            ..Default::default()
        };

        // Absent entirely.
        assert!(!DevicePosture::default().satisfies(&requested));
        // Stated, but false.
        assert!(
            !DevicePosture {
                managed_device: Some(false),
                ..Default::default()
            }
            .satisfies(&requested)
        );
        // Only Some(true) satisfies a requirement.
        assert!(
            DevicePosture {
                managed_device: Some(true),
                ..Default::default()
            }
            .satisfies(&requested)
        );
    }

    #[test]
    fn an_empty_requirement_is_satisfied_by_anything() {
        assert!(DevicePosture::default().satisfies(&PostureRequirement::default()));
    }

    #[test]
    fn every_required_property_must_hold() {
        let requested = PostureRequirement {
            managed_device: true,
            disk_encrypted: true,
            mfa: true,
            compliant: true,
        };
        let posture = DevicePosture {
            managed_device: Some(true),
            disk_encrypted: Some(true),
            mfa: Some(true),
            // One failure is enough to fail the whole requirement.
            compliant: Some(false),
        };
        assert!(!posture.satisfies(&requested));
    }

    #[test]
    fn a_token_mentioning_no_posture_stays_unknown() {
        let parsed = claims(json!({ "sub": "alice" }));
        assert!(parsed.device.is_none());
        assert_eq!(parsed.managed, None);

        // The flattened block must stay empty rather than defaulting to false.
        let nested = parsed.device.unwrap_or_default();
        assert_eq!(nested.managed_device, None);
        assert_eq!(nested.compliant, None);
    }

    #[test]
    fn unmodelled_claims_are_retained_for_a_configured_groups_claim() {
        // `roles` is not a modelled field, so it lands in `extra`. This is what
        // lets `groups_claim` name an arbitrary claim without a rebuild.
        let parsed = claims(json!({ "sub": "alice", "roles": ["admins", "users"] }));
        assert_eq!(
            string_array(parsed.extra.get("roles")),
            candidates(&["admins", "users"])
        );

        // The default claim name is retained the same way.
        let parsed = claims(json!({ "groups": ["a"] }));
        assert_eq!(string_array(parsed.extra.get("groups")), candidates(&["a"]));
    }

    #[test]
    fn a_verifier_requires_a_signing_key() {
        // Disabled mode short-circuits config validation without requiring a
        // key, so the authenticator has to refuse rather than build a verifier
        // that would accept nothing.
        let text = "[identity]\nmode = \"disabled\"\n\n[[routes]]\nname = \"api\"\nupstream = \"http://x\"\n";
        let config = ztgw_config::Config::from_toml(text).expect("config must parse");
        assert_eq!(config.identity.mode, IdentityMode::Disabled);

        let err = Authenticator::new(&config.identity).unwrap_err();
        assert!(
            err.to_string().contains("no verification key"),
            "got: {err}"
        );
    }

    #[test]
    fn an_unparseable_public_key_is_rejected_when_building() {
        // Failing at startup beats failing on the first request.
        let text = "[identity]\npublic_key_pem = \"not-a-pem\"\n\n[[routes]]\nname = \"api\"\nupstream = \"http://x\"\n";
        let config = ztgw_config::Config::from_toml(text).expect("config must parse");

        let err = Authenticator::new(&config.identity).unwrap_err();
        assert!(
            err.to_string().contains("invalid public key PEM"),
            "got: {err}"
        );
    }

    #[test]
    fn a_missing_environment_secret_is_reported_by_name() {
        // The error has to name the variable, or the operator cannot fix it.
        let err = resolve_secret("env:ZTGW_DEFINITELY_UNSET_VARIABLE").unwrap_err();
        assert!(
            err.to_string().contains("ZTGW_DEFINITELY_UNSET_VARIABLE"),
            "got: {err}"
        );
    }
}
