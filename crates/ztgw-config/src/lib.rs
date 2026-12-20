//! Configuration loading and validation for the gateway.
//!
//! Secrets may be referenced from the environment with an `env:VAR` prefix so
//! that signing keys never have to live in the configuration file itself.

pub mod error;

pub use error::{Error, Result};

use std::collections::HashSet;
use std::path::Path;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Top level configuration document.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub server: ServerConfig,
    pub identity: IdentityConfig,
    #[serde(default)]
    pub routes: Vec<Route>,
    #[serde(default)]
    pub policies: Vec<PolicyConfig>,
}

impl Config {
    /// Parse and validate a configuration document from a TOML string.
    pub fn from_toml(text: &str) -> Result<Self> {
        let config: Config = toml::from_str(text).map_err(|e| Error::Config(e.to_string()))?;
        config.validate()?;
        Ok(config)
    }

    /// Read and parse a configuration file from disk.
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).map_err(|source| Error::ConfigRead {
            path: path.display().to_string(),
            source,
        })?;
        Self::from_toml(&text)
    }

    /// Render the document back to TOML.
    ///
    /// Used by the admin plane to persist edits. Note that this rewrites the
    /// document from the parsed structure, so any comments and the original
    /// key ordering in the source file are lost — see the admin docs.
    pub fn to_toml(&self) -> Result<String> {
        toml::to_string(self).map_err(|e| Error::Config(e.to_string()))
    }

    /// Reject configurations that cannot express the operator's intent.
    pub fn validate(&self) -> Result<()> {
        if self.routes.is_empty() {
            return Err(Error::Config(
                "at least one [[routes]] entry is required".to_string(),
            ));
        }

        let mut names: HashSet<&str> = HashSet::new();
        for route in &self.routes {
            if route.name.trim().is_empty() {
                return Err(Error::Config("route name must not be empty".to_string()));
            }
            if !names.insert(route.name.as_str()) {
                return Err(Error::Config(format!(
                    "duplicate route name `{}`",
                    route.name
                )));
            }
            if route.upstream.trim().is_empty() {
                return Err(Error::Config(format!(
                    "route `{}` is missing an `upstream`",
                    route.name
                )));
            }
            if let Some(prefix) = &route.match_.path_prefix
                && !prefix.starts_with('/')
            {
                return Err(Error::Config(format!(
                    "route `{}` has a path_prefix that does not start with '/'",
                    route.name
                )));
            }
        }

        for policy in &self.policies {
            if policy.name.trim().is_empty() {
                return Err(Error::Config("policy name must not be empty".to_string()));
            }
            if let Some(route) = &policy.route
                && !self.routes.iter().any(|r| r.name == *route)
            {
                return Err(Error::Config(format!(
                    "policy `{}` references unknown route `{route}`",
                    policy.name
                )));
            }
        }

        self.identity.validate()?;
        self.server.validate_tls()?;
        self.server.validate_rate_limit()
    }

    /// First route whose host and path match accept the request.
    pub fn match_route(&self, host: Option<&str>, path: &str) -> Option<&Route> {
        self.routes.iter().find(|r| r.matches(host, path))
    }
}

fn default_bind() -> String {
    "127.0.0.1:8080".to_string()
}

fn default_timeout() -> u64 {
    30
}

fn default_rate_requests() -> u64 {
    600
}

fn default_rate_period() -> u64 {
    60
}

/// Listener configuration.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Address the data plane listens on.
    #[serde(default = "default_bind")]
    pub bind: String,
    /// Optional address for the admin plane (health and metrics).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_bind: Option<String>,
    /// Bearer token that unlocks the mutating admin API.
    ///
    /// Unset means the admin plane is read-only: health, metrics and the
    /// dashboard still work, but no request can change configuration. That is
    /// the deliberate default — a gateway whose admin port can rewrite routes
    /// must not be reachable without a credential, and the token is read
    /// through `resolve_secret` so it can live in the environment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_token: Option<String>,
    /// Per request upstream timeout, in seconds.
    #[serde(default = "default_timeout")]
    pub request_timeout_secs: u64,
    /// TLS termination. When present the data plane serves HTTPS on `bind`.
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    /// Per-client request rate limiting. Absent means unlimited.
    #[serde(default)]
    pub rate_limit: Option<RateLimitConfig>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: default_bind(),
            admin_bind: None,
            admin_token: None,
            request_timeout_secs: default_timeout(),
            tls: None,
            rate_limit: None,
        }
    }
}

impl ServerConfig {
    /// Validate the rate limiting block, if one is configured.
    pub fn validate_rate_limit(&self) -> Result<()> {
        match &self.rate_limit {
            Some(rate) => rate.validate(),
            None => Ok(()),
        }
    }

    /// Validate the TLS block, if one is configured.
    pub fn validate_tls(&self) -> Result<()> {
        let Some(tls) = &self.tls else {
            return Ok(());
        };
        if tls.cert_dir.trim().is_empty() {
            return Err(Error::Config(
                "server.tls.cert_dir must not be empty".to_string(),
            ));
        }
        if let Some(redirect) = &tls.redirect_bind
            && redirect.trim().is_empty()
        {
            return Err(Error::Config(
                "server.tls.redirect_bind must not be empty".to_string(),
            ));
        }
        Ok(())
    }
}

/// TLS termination settings.
///
/// Certificates are read from a directory written by `ztgw-keyd`, the process
/// that talks to the CA. The gateway therefore never holds ACME credentials.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// Directory holding `<name>.pem` / `<name>.key` pairs.
    pub cert_dir: String,
    /// Optional plain-HTTP address that redirects to HTTPS.
    ///
    /// Let's Encrypt HTTP-01 validation reaches the gateway on port 80, so this
    /// listener also has to exist for issuance to succeed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_bind: Option<String>,
    /// Directory `ztgw-keyd` writes HTTP-01 challenge tokens into.
    ///
    /// The gateway serves these on the redirect listener. Default
    /// `/run/ztgw/acme-challenge`.
    #[serde(default = "default_challenge_dir")]
    pub challenge_dir: String,
}

fn default_challenge_dir() -> String {
    "/run/ztgw/acme-challenge".to_string()
}

/// Request rate limiting, applied per client address.
///
/// A token bucket: `requests` is both the burst size and the number granted
/// per `period_secs`, so the sustained rate is `requests / period_secs` and a
/// client may burst to `requests` at once.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    /// Requests one client may make per window, and the burst size.
    #[serde(default = "default_rate_requests")]
    pub requests: u64,
    /// Length of the window, in seconds.
    #[serde(default = "default_rate_period")]
    pub period_secs: u64,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            requests: default_rate_requests(),
            period_secs: default_rate_period(),
        }
    }
}

impl RateLimitConfig {
    /// Reject settings that would either do nothing or block everyone.
    pub fn validate(&self) -> Result<()> {
        if self.period_secs == 0 {
            return Err(Error::Config(
                "server.rate_limit.period_secs must be greater than 0".to_string(),
            ));
        }
        if self.requests == 0 {
            return Err(Error::Config(
                "server.rate_limit.requests must be greater than 0".to_string(),
            ));
        }
        Ok(())
    }
}

/// How inbound identity is established.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum IdentityMode {
    /// Verify a signed token on every request.
    #[default]
    Jwt,
    /// Reject every request; useful for exercising the deny path.
    Disabled,
}

/// Identity provider settings.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityConfig {
    #[serde(default)]
    pub mode: IdentityMode,
    /// Required `iss` claim. When unset the claim is not checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Accepted `aud` values. When empty the claim is not checked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audience: Vec<String>,
    /// Signing algorithms that are accepted. Defaults to HS256.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub algorithms: Vec<String>,
    /// HMAC shared secret, either literal or `env:VAR`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    /// PEM encoded public key for the RS and ES families.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_pem: Option<String>,
    /// Header carrying the credential. Defaults to `authorization`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    /// Scheme that must precede the token. Defaults to `Bearer`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// Clock skew allowance for `exp` and `nbf`, in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leeway_secs: Option<u64>,
    /// Claim holding group membership. Defaults to `groups`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups_claim: Option<String>,
}

impl IdentityConfig {
    pub fn validate(&self) -> Result<()> {
        if self.mode == IdentityMode::Disabled {
            return Ok(());
        }
        if self.secret.is_none() && self.public_key_pem.is_none() {
            return Err(Error::Config(
                "identity.mode = \"jwt\" requires either `secret` or `public_key_pem`".to_string(),
            ));
        }
        // Delegate algorithm parsing so the accepted set always matches the
        // verification library exactly.
        for alg in &self.algorithms {
            jsonwebtoken::Algorithm::from_str(alg)
                .map_err(|_| Error::Config(format!("unknown algorithm `{alg}`")))?;
        }
        Ok(())
    }

    /// Header name the credential is read from.
    pub fn header_name(&self) -> String {
        self.header
            .clone()
            .unwrap_or_else(|| "authorization".to_string())
    }

    /// Scheme that must precede the token.
    pub fn prefix(&self) -> String {
        self.prefix.clone().unwrap_or_else(|| "Bearer".to_string())
    }

    /// Claim that carries group membership.
    pub fn groups_claim(&self) -> String {
        self.groups_claim
            .clone()
            .unwrap_or_else(|| "groups".to_string())
    }

    /// Clock skew allowance.
    pub fn leeway_secs(&self) -> u64 {
        self.leeway_secs.unwrap_or(30)
    }

    /// Algorithms to accept, defaulting to HS256.
    pub fn algorithms(&self) -> Result<Vec<jsonwebtoken::Algorithm>> {
        if self.algorithms.is_empty() {
            return Ok(vec![jsonwebtoken::Algorithm::HS256]);
        }
        self.algorithms
            .iter()
            .map(|a| {
                jsonwebtoken::Algorithm::from_str(a)
                    .map_err(|e| Error::Config(format!("invalid algorithm `{a}`: {e}")))
            })
            .collect()
    }
}

/// Whether a policy grants or refuses access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyEffect {
    #[default]
    Allow,
    Deny,
}

/// Device posture that a policy may demand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct PostureRequirement {
    pub managed_device: bool,
    pub disk_encrypted: bool,
    pub mfa: bool,
    pub compliant: bool,
}

/// One authorization rule.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    pub name: String,
    #[serde(default)]
    pub effect: PolicyEffect,
    /// Restrict the rule to one route. `None` applies it to every route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    /// Allowed subjects. Empty means any subject.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subjects: Vec<String>,
    /// Allowed groups. Empty means any group.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    #[serde(default)]
    pub require: PostureRequirement,
}

/// A proxied destination.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub name: String,
    #[serde(rename = "match", default)]
    pub match_: RouteMatch,
    /// Backing service, for example `http://127.0.0.1:3000`.
    pub upstream: String,
    /// Remove the matched path prefix before forwarding.
    #[serde(default)]
    pub strip_prefix: bool,
}

impl Route {
    /// Whether this route accepts the given host and path.
    pub fn matches(&self, host: Option<&str>, path: &str) -> bool {
        if let Some(expected) = &self.match_.host {
            let Some(got) = host else { return false };
            if !host_eq(got, expected) {
                return false;
            }
        }
        if let Some(prefix) = &self.match_.path_prefix
            && !path.starts_with(prefix.as_str())
        {
            return false;
        }
        true
    }
}

/// Host and path constraints for a route.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct RouteMatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
}

/// Compare two host names ignoring case and any port suffix.
fn host_eq(a: &str, b: &str) -> bool {
    strip_port(&a.trim().to_ascii_lowercase()) == strip_port(&b.trim().to_ascii_lowercase())
}

/// Remove the port from a `Host` header value, handling IPv6 literals.
///
/// Slices go through `get` and `split_once` rather than index ranges: an
/// out-of-band offset then yields `None` instead of panicking on attacker
/// controlled input.
fn strip_port(host: &str) -> &str {
    if host.starts_with('[') {
        // Keep the bracketed literal intact; any port follows the `]`.
        return match host.find(']') {
            Some(end) => host.get(..end + 1).unwrap_or(host),
            None => host,
        };
    }
    // A bare IPv6 literal contains several colons and carries no port.
    if host.matches(':').count() > 1 {
        return host;
    }
    match host.split_once(':') {
        Some((head, _)) => head,
        None => host,
    }
}

/// Resolve an `env:VAR` reference, otherwise return the literal value.
pub fn resolve_secret(value: &str) -> Result<String> {
    match value.strip_prefix("env:") {
        Some(var) => std::env::var(var)
            .map_err(|_| Error::Config(format!("environment variable `{var}` is not set"))),
        None => Ok(value.to_string()),
    }
}
