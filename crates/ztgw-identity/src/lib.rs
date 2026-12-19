//! Authentication: turn a bearer token into a verified [`Principal`].
//!
//! Every request is verified independently. Nothing is cached between
//! requests, which is what makes "never trust, always verify" real.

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
        let mut validation = Validation::new(algorithms[0]);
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
