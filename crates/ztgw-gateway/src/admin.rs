//! The admin plane: health, metrics, and a browser UI for managing routes and
//! policies while the gateway runs.
//!
//! ## What may change, and what may not
//!
//! Only `routes` and `policies` are mutable. Everything else — `bind`, `tls`,
//! `identity`, `rate_limit` — is baked into the gateway at construction: the
//! authenticator, the rate limiter and the TLS acceptor are built once, and
//! swapping a listener or a key under live traffic would drop connections. The
//! API therefore accepts routes and policies and nothing else, so a client can
//! never believe it moved a port when it did not.
//!
//! ## Authentication
//!
//! Mutations require `Authorization: Bearer <token>` matching
//! `server.admin_token`. With that key unset the plane is **read-only**:
//! health, metrics and the dashboard still work, but every write is refused.
//! That is the deliberate default — an unauthenticated endpoint that rewrites
//! the route table of a Zero Trust gateway is worse than no endpoint at all.
//!
//! Once a token *is* configured, every `/api/*` read is gated behind it too.
//! Only the HTML shell, `/healthz` and `/metrics` stay open, so a scraper and a
//! platform health check need no credential while the route table stays
//! private.
//!
//! ## Persistence
//!
//! A mutation is validated, written to the configuration file, and only then
//! installed in memory. If the write fails the running configuration is left
//! untouched, so memory and disk cannot diverge. The write goes to a temporary
//! file and is then renamed, which is atomic within a directory.
//!
//! ## Auditing
//!
//! Every write that gets past authentication is recorded in the audit stream as
//! a `config_change` line, applied or refused — see [`ConfigAuditRecord`]. The
//! refusal is the more interesting half: an applied change says what the route
//! table now looks like, a refused one says somebody tried to change it and did
//! not.
//!
//! Writes refused *at the door* are deliberately absent. The data plane can
//! afford to log its denials because the rate limiter bounds what a flood
//! costs; this plane has no limiter, so a line per unauthenticated write would
//! be a line per request anybody who can reach the port can send, and a log an
//! attacker can fill is a log that no longer says anything.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use http::{Request, Response, StatusCode, header};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use tracing::{info, warn};

use ztgw_config::{Config, PolicyConfig, Route, resolve_secret};

use crate::audit::{CONFIG_CHANGE_EVENT, ConfigAuditRecord, now_ms};
use crate::error::{Error, Result};
use crate::proxy::{self, GatewayBody};
use crate::server::{Gateway, request_id};

/// Header the admin credential is presented in.
const AUTHORIZATION: &str = "authorization";

/// Scheme that must precede the admin token.
const BEARER: &str = "bearer ";

/// Largest request body the admin plane will read, in bytes.
///
/// A route or policy document is small; this exists so a client cannot make the
/// gateway buffer an unbounded body.
const MAX_BODY_BYTES: usize = 256 * 1024;

/// Everything the admin plane needs to answer a request.
pub struct AdminState {
    gateway: Arc<Gateway>,
    /// Resolved bearer token. `None` makes the plane read-only.
    token: Option<String>,
    /// File mutations are written back to. Without it nothing is applied,
    /// rather than silently accepting changes that vanish on restart.
    config_path: Option<PathBuf>,
    /// Serializes read-modify-write cycles, so two concurrent edits cannot
    /// interleave and silently drop one another's change.
    write_lock: tokio::sync::Mutex<()>,
    /// Bumped on every applied change. A write must name the revision it read,
    /// which is what stops a stale page from reverting a field it never meant
    /// to touch. See `apply`.
    revision: std::sync::atomic::AtomicU64,
}

impl AdminState {
    /// Build the admin plane state.
    ///
    /// `admin_token` may be an `env:VAR` reference, matching how every other
    /// secret in this codebase is supplied.
    pub fn new(gateway: Arc<Gateway>, config_path: Option<PathBuf>) -> Result<Self> {
        let token = match gateway.config().server.admin_token.as_deref() {
            Some(raw) => Some(resolve_secret(raw)?),
            None => None,
        };
        if token.is_none() {
            warn!(
                "admin plane has no server.admin_token configured; the dashboard is \
                 read-only and every write will be refused"
            );
        }
        Ok(Self {
            gateway,
            token,
            config_path,
            write_lock: tokio::sync::Mutex::new(()),
            revision: std::sync::atomic::AtomicU64::new(0),
        })
    }

    /// The revision a client must send back to write against this state.
    pub fn revision(&self) -> u64 {
        self.current_revision()
    }

    fn current_revision(&self) -> u64 {
        self.revision.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Whether a credential is configured.
    ///
    /// Gates *reads* of the API: with a token set, the route table is private.
    fn has_token(&self) -> bool {
        self.token.is_some()
    }

    /// Whether a write can actually be carried out.
    ///
    /// Both a credential *and* somewhere to persist to are required. Reporting
    /// writable on the strength of a token alone would let the dashboard offer
    /// an edit that fails on save with "cannot persist", which is a confusing
    /// way to learn the gateway was started without a config file.
    pub fn is_writable(&self) -> bool {
        self.token.is_some() && self.config_path.is_some()
    }
}

/// Compare two tokens without leaking their contents through timing.
///
/// A short-circuiting `==` would reveal the length of the common prefix, which
/// over enough attempts lets an attacker recover the token byte by byte. The
/// XOR-accumulate covers every byte of the shorter input; the length difference
/// is the only thing disclosed, and that is unavoidable.
fn tokens_match(expected: &str, provided: &str) -> bool {
    if expected.len() != provided.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in expected.bytes().zip(provided.bytes()) {
        diff |= a ^ b;
    }
    diff == 0
}

impl AdminState {
    /// Whether this request carries the configured credential.
    ///
    /// Always false when no token is set: an unset token means *no* writes, not
    /// writes for everyone.
    fn is_authenticated(&self, req: &http::request::Parts) -> bool {
        let Some(expected) = self.token.as_deref() else {
            return false;
        };
        let Some(presented) = req.headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
            return false;
        };
        // Compare the scheme case-insensitively, as RFC 7235 allows, but the
        // token itself byte for byte.
        let scheme = presented
            .get(..BEARER.len())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if scheme != BEARER {
            return false;
        }
        match presented.get(BEARER.len()..) {
            Some(token) => tokens_match(expected, token),
            None => false,
        }
    }

    /// Write `config` to the configuration file atomically.
    ///
    /// The bytes land in a sibling temporary file that is fsynced before the
    /// rename, so a crash mid-write leaves the previous configuration intact
    /// rather than a truncated one.
    fn persist(&self, config: &Config) -> Result<()> {
        let path = self.config_path.as_deref().ok_or(Error::NotPersistable)?;
        let text = config.to_toml()?;

        let mut tmp = path.as_os_str().to_os_string();
        tmp.push(".ztgw-tmp");
        let tmp = PathBuf::from(tmp);

        {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp)?;
            // `rename` installs the temporary file's inode, and with it the
            // temporary file's mode — not the mode of the file it replaces.
            // Carrying the original mode across is therefore load-bearing: an
            // operator who keeps a config holding literals at `0600` would
            // otherwise have the first save widen it to the umask default and
            // expose it to every local account.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(path)
                    .map(|m| m.permissions().mode() & 0o7777)
                    .unwrap_or(0o600);
                file.set_permissions(std::fs::Permissions::from_mode(mode))?;
            }
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
        }

        // A failed rename must not leave the temporary file behind looking like
        // a configuration.
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(Error::Io(e));
        }
        Ok(())
    }

    /// Read-modify-write the live configuration.
    ///
    /// The order is the whole point: `change` is applied to a *copy*, the copy
    /// is validated, the validated copy is written to disk, and only then is it
    /// installed. A change that does not validate, or that cannot be persisted,
    /// never reaches the running gateway.
    ///
    /// `expected` is the revision the caller read. The comparison happens *under
    /// the lock*, which is the part that matters: checking it beforehand would
    /// leave a window in which another writer could land between the check and
    /// the write, recreating exactly the lost update this exists to prevent. A
    /// mismatch is refused with [`Error::Stale`] and nothing is written, so a
    /// page built from an older view cannot revert a field it never mentioned.
    fn apply(&self, expected: u64, change: impl FnOnce(&mut Config)) -> Result<(Arc<Config>, u64)> {
        // Held across the whole cycle so two editors cannot interleave and lose
        // a write.
        let _guard = self.write_lock.try_lock().map_err(|_| Error::Busy)?;

        let current = self.current_revision();
        if current != expected {
            return Err(Error::Stale { expected, current });
        }

        let mut next = Arc::unwrap_or_clone(self.gateway.config());
        change(&mut next);

        // Reuse the startup validator: the admin plane must not be able to
        // install a configuration the gateway would refuse to boot with.
        next.validate()?;

        self.persist(&next)?;
        self.gateway.replace_config(next.clone());
        let next_revision = self
            .revision
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        info!(
            routes = next.routes.len(),
            policies = next.policies.len(),
            revision = next_revision,
            "configuration updated through the admin plane"
        );
        Ok((Arc::new(next), next_revision))
    }
}

/// A route submission. Wrapped so the JSON shape names what it carries.
#[derive(serde::Deserialize)]
pub struct RouteRequest {
    pub route: Route,
}

/// A policy submission.
#[derive(serde::Deserialize)]
pub struct PolicyRequest {
    pub policy: PolicyConfig,
}

/// Identifies a route or policy to remove by name.
#[derive(serde::Deserialize)]
pub struct NameRequest {
    pub name: String,
}

/// The admin plane's view of the live configuration.
#[derive(serde::Serialize)]
pub struct ConfigView {
    pub routes: Vec<Route>,
    pub policies: Vec<PolicyConfig>,
    /// Whether writes are possible at all. The UI disables its controls when
    /// this is false rather than letting an operator discover it on save.
    pub writable: bool,
    /// Whether edits are written to disk or held in memory only.
    pub persisted: bool,
    /// Which version of the configuration this is. A write sends it back as
    /// `If-Match`; a mismatch means something else changed first.
    pub revision: u64,
}

impl AdminState {
    /// The current configuration, shaped for the API.
    pub fn view(&self) -> ConfigView {
        let config = self.gateway.config();
        self.view_from(&config, self.current_revision())
    }

    /// Shape a configuration and a known revision for the API.
    ///
    /// Takes the revision explicitly so a write can report the version its own
    /// change produced, rather than re-reading a counter another thread may
    /// have already advanced.
    fn view_from(&self, config: &Config, revision: u64) -> ConfigView {
        ConfigView {
            routes: config.routes.clone(),
            policies: config.policies.clone(),
            writable: self.is_writable(),
            persisted: self.config_path.is_some(),
            revision,
        }
    }

    /// Append one line to the audit stream describing an attempted change.
    ///
    /// Every write that carries a valid credential lands here, applied or
    /// refused. The refusal is the more interesting of the two: an applied
    /// change says what the route table now looks like, a refused one says
    /// somebody — a stale dashboard, a misconfigured automation, or something
    /// holding the admin credential — tried to change it and did not.
    ///
    /// A write refused at the door is deliberately absent, and the reason is
    /// the missing rate limiter. The data plane can afford to record every
    /// denied request because its limiter bounds what a flood costs; the admin
    /// plane has no limiter at all, so recording a write from a caller that
    /// never proved it held the credential would let anyone who can reach the
    /// port fill the audit log and bury the changes that matter. A read-only
    /// plane refuses every write, which makes that caller everyone. Only
    /// somebody who passed authentication can write a line here.
    fn record(
        &self,
        action: &'static str,
        target: String,
        outcome: &'static str,
        reason: Option<String>,
        revision: u64,
        peer: Option<SocketAddr>,
    ) {
        self.gateway.auditor().emit(&ConfigAuditRecord {
            event: CONFIG_CHANGE_EVENT,
            ts_ms: now_ms(),
            request_id: request_id(),
            action,
            target,
            outcome,
            reason,
            revision,
            remote_addr: peer.map(|addr| addr.to_string()),
        });
    }

    /// Record a write that was refused before any change was attempted.
    ///
    /// The target is the endpoint that was written to rather than a route or
    /// policy name: a body that will not parse, or an `If-Match` naming no
    /// revision, is refused before the object it referred to has been read.
    fn record_refused(
        &self,
        action: &'static str,
        target: &str,
        reason: &Error,
        peer: Option<SocketAddr>,
    ) {
        self.record(
            action,
            target.to_string(),
            "refused",
            Some(reason.to_string()),
            self.current_revision(),
            peer,
        );
    }

    /// Apply a change and record the attempt, whether it landed or not.
    ///
    /// Recording happens after [`Self::apply`] has returned, so the write lock
    /// is already released and a slow audit writer cannot hold it. A refused
    /// change is reported against the revision the plane is at *now*: for a
    /// stale write that is the number showing how far behind the caller was,
    /// which is the first thing an operator debugging a conflict wants to see.
    fn apply_audited(
        &self,
        expected: u64,
        action: &'static str,
        target: String,
        peer: Option<SocketAddr>,
        change: impl FnOnce(&mut Config),
    ) -> Result<(Arc<Config>, u64)> {
        let outcome = self.apply(expected, change);
        match &outcome {
            Ok((_, revision)) => self.record(action, target, "applied", None, *revision, peer),
            Err(error) => self.record_refused(action, &target, error, peer),
        }
        outcome
    }

    /// Insert or replace a route by name.
    pub fn put_route(
        &self,
        expected: u64,
        route: Route,
        peer: Option<SocketAddr>,
    ) -> Result<ConfigView> {
        let target = route.name.clone();
        let (config, revision) =
            self.apply_audited(expected, "put_route", target, peer, |config| {
                match config.routes.iter_mut().position(|r| r.name == route.name) {
                    Some(_) => {
                        // `indexing_slicing` is denied, and a positional replace
                        // would need it; rebuilding the vec is cheaper to reason
                        // about than to get wrong.
                        let mut next = std::mem::take(&mut config.routes);
                        for slot in next.iter_mut() {
                            if slot.name == route.name {
                                *slot = route.clone();
                            }
                        }
                        config.routes = next;
                    }
                    None => config.routes.push(route.clone()),
                }
            })?;
        Ok(self.view_from(&config, revision))
    }

    /// Remove a route by name.
    pub fn delete_route(
        &self,
        expected: u64,
        name: &str,
        peer: Option<SocketAddr>,
    ) -> Result<ConfigView> {
        let target = name.to_string();
        let (config, revision) =
            self.apply_audited(expected, "delete_route", target, peer, |config| {
                config.routes.retain(|r| r.name != name);
            })?;
        Ok(self.view_from(&config, revision))
    }

    /// Insert or replace a policy by name.
    pub fn put_policy(
        &self,
        expected: u64,
        policy: PolicyConfig,
        peer: Option<SocketAddr>,
    ) -> Result<ConfigView> {
        let target = policy.name.clone();
        let (config, revision) =
            self.apply_audited(expected, "put_policy", target, peer, |config| {
                let existing = config.policies.iter().position(|p| p.name == policy.name);
                match existing {
                    Some(_) => {
                        let mut next = std::mem::take(&mut config.policies);
                        for slot in next.iter_mut() {
                            if slot.name == policy.name {
                                *slot = policy.clone();
                            }
                        }
                        config.policies = next;
                    }
                    None => config.policies.push(policy.clone()),
                }
            })?;
        Ok(self.view_from(&config, revision))
    }

    /// Remove a policy by name.
    pub fn delete_policy(
        &self,
        expected: u64,
        name: &str,
        peer: Option<SocketAddr>,
    ) -> Result<ConfigView> {
        let target = name.to_string();
        let (config, revision) =
            self.apply_audited(expected, "delete_policy", target, peer, |config| {
                config.policies.retain(|p| p.name != name);
            })?;
        Ok(self.view_from(&config, revision))
    }
}

/// Map an error to the status the admin plane should report.
///
/// A validation failure is the client's problem (400), an oversized body is
/// too (413), a read-only plane is a policy refusal (403), and an I/O failure
/// is ours (500).
fn status_for(error: &Error) -> StatusCode {
    match error {
        Error::ReadOnly => StatusCode::FORBIDDEN,
        Error::Busy | Error::Stale { .. } => StatusCode::CONFLICT,
        Error::IfMatchRequired => StatusCode::PRECONDITION_REQUIRED,
        Error::BadIfMatch => StatusCode::BAD_REQUEST,
        Error::BodyTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        Error::NotPersistable => StatusCode::INTERNAL_SERVER_ERROR,
        Error::Config(_) | Error::Json(_) => StatusCode::BAD_REQUEST,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

/// Read the revision a write claims to be based on.
///
/// Only a single strong or weak entity tag is accepted; `*` and tag lists are
/// rejected rather than honoured. `*` would mean "apply regardless", which is
/// the one thing this header exists to prevent, and a list would leave the
/// caller guessing which of several revisions the plane compared against.
fn parse_if_match(raw: &str) -> Option<u64> {
    let value = raw.trim();
    let value = value.strip_prefix("W/").unwrap_or(value);
    let value = value.trim();
    if value.len() < 2 || !value.starts_with('"') || !value.ends_with('"') {
        return None;
    }
    value[1..value.len() - 1].parse().ok()
}

/// The operation a write would perform, or `None` for anything that is not a
/// change to the configuration.
///
/// Derived from the method and path alone, so an attempt refused before its
/// body is read — a missing `If-Match`, a document that will not parse — can
/// still say what it was trying to do. An unknown path is `None`: a 404 is not
/// an attempted change and has nothing to name.
fn write_action(method: &str, path: &str) -> Option<&'static str> {
    match (method, path) {
        ("PUT", "/api/routes") => Some("put_route"),
        ("DELETE", "/api/routes") => Some("delete_route"),
        ("PUT", "/api/policies") => Some("put_policy"),
        ("DELETE", "/api/policies") => Some("delete_policy"),
        _ => None,
    }
}

/// Build a JSON response from any serializable value.
fn json_response(status: StatusCode, value: &serde_json::Value) -> Response<GatewayBody> {
    // These payloads are built from types that are always representable, so a
    // serialization failure here is a bug. An empty 500 is a safer answer than
    // a partially written document.
    match serde_json::to_string(value) {
        Ok(text) => Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "application/json")
            .body(proxy::text_body(&text))
            .unwrap_or_else(|_| {
                proxy::text_response(StatusCode::INTERNAL_SERVER_ERROR, "cannot build response")
            }),
        Err(_) => proxy::text_response(StatusCode::INTERNAL_SERVER_ERROR, "cannot encode body"),
    }
}

/// An error rendered as the JSON body the UI expects.
fn error_response(error: &Error) -> Response<GatewayBody> {
    let mut body = serde_json::Map::new();
    body.insert(
        "error".to_string(),
        serde_json::Value::String(error.to_string()),
    );
    json_response(status_for(error), &serde_json::Value::Object(body))
}

/// Read and parse a bounded request body.
///
/// The limit matters: this runs on the admin plane, which is reachable by
/// anyone who can reach the port, and an unbounded body is a memory exhaust.
async fn read_json<T: serde::de::DeserializeOwned>(
    req: Request<Incoming>,
) -> std::result::Result<T, Error> {
    // Refuse an oversized body from its declared length before reading a byte
    // of it, so the common case costs nothing at all.
    if let Some(declared) = req.headers().get(header::CONTENT_LENGTH)
        && declared
            .to_str()
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .is_some_and(|bytes| bytes > MAX_BODY_BYTES as u64)
    {
        return Err(Error::BodyTooLarge);
    }
    let limited = http_body_util::Limited::new(req.into_body(), MAX_BODY_BYTES);
    // `Limited` bounds a chunked request that declares no length, and although
    // it boxes its errors the length-limit error is still recoverable from the
    // box. So an over-long body answers 413 however it was framed, and only a
    // genuine transport failure is a 500.
    let collected = match limited.collect().await {
        Ok(collected) => collected,
        Err(e) => {
            if e.downcast_ref::<http_body_util::LengthLimitError>()
                .is_some()
            {
                return Err(Error::BodyTooLarge);
            }
            return Err(Error::Io(std::io::Error::other(e.to_string())));
        }
    };
    let bytes = collected.to_bytes();
    Ok(serde_json::from_slice(&bytes)?)
}

/// Read a write's body, recording the attempt when it does not parse.
///
/// A body that will not parse is a write that was attempted and refused, and
/// the stream should say so. It is the signature of a misconfigured automation
/// holding a valid credential — the kind of thing an operator wants to find out
/// about afterwards, from the audit trail, rather than from a dashboard that has
/// already forgotten the error.
async fn read_write_body<T: serde::de::DeserializeOwned>(
    state: &AdminState,
    action: &'static str,
    path: &str,
    req: Request<Incoming>,
    peer: Option<SocketAddr>,
) -> std::result::Result<T, Error> {
    match read_json(req).await {
        Ok(value) => Ok(value),
        Err(error) => {
            // The document is unreadable, so the endpoint is the only thing
            // this attempt can name.
            state.record_refused(action, path, &error, peer);
            Err(error)
        }
    }
}

/// Answer one admin plane request.
///
/// Reads never mutate; writes are refused unless the plane is writable *and*
/// the request carries the credential. The two checks are separate because a
/// misconfigured token must not silently turn into an open write endpoint.
///
/// `peer` is where the request came from. It is recorded against every write
/// that gets past authentication, because it is the only identity this plane
/// has: one shared bearer token means there is no per-operator name to put in
/// the line. The module documentation covers what is recorded and what is
/// deliberately not.
pub async fn handle(
    state: Arc<AdminState>,
    req: Request<Incoming>,
    peer: Option<SocketAddr>,
) -> Response<GatewayBody> {
    let (parts, body) = req.into_parts();
    let path = parts.uri.path().to_string();
    let method = parts.method.clone();

    // The shell and the unauthenticated probes are answered without touching
    // the lock or the credential.
    match (method.as_str(), path.as_str()) {
        ("GET", "/healthz") => return proxy::text_response(StatusCode::OK, "ok"),
        ("GET", "/metrics") => {
            return Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/plain; version=0.0.4")
                .body(proxy::text_body(&state.gateway.metrics().render()))
                .unwrap_or_else(|_| {
                    proxy::text_response(StatusCode::INTERNAL_SERVER_ERROR, "metrics unavailable")
                });
        }
        ("GET", "/") | ("GET", "/index.html") => return html_response(),
        _ => {}
    }

    let is_api = path.starts_with("/api/");
    let is_write = method == http::Method::PUT || method == http::Method::DELETE;

    // Authenticate before deciding anything else. Checking writability first
    // would let an unauthenticated caller tell a read-only plane from a
    // writable one by the status code, which is a free probe.
    if state.has_token() && is_api && !state.is_authenticated(&parts) {
        return proxy::text_response(StatusCode::UNAUTHORIZED, "authentication required");
    }
    // A write needs a credential *and* somewhere to persist to. Refusing on the
    // second condition here, rather than deep inside `persist`, means the
    // dashboard learns up front that it is read-only instead of discovering it
    // on save.
    if is_write && !state.is_writable() {
        return error_response(&Error::ReadOnly);
    }

    // A write must name the revision it is based on, and the header is required
    // rather than advisory. An optional guard is a guard that gets dropped, and
    // the failure it prevents is silent by definition: a page built from an old
    // view reverts every field the operator did not touch, including a `host`
    // matcher, and reports success. Requiring it makes the guarantee one the
    // server owns instead of one the client happens to remember.
    let expected = if is_write {
        match write_action(method.as_str(), path.as_str()) {
            // Not a change this plane implements. The 404 below is the whole
            // story: there is no object to name and nothing worth recording.
            None => 0,
            Some(action) => match parts
                .headers
                .get(header::IF_MATCH)
                .and_then(|v| v.to_str().ok())
            {
                None => {
                    state.record_refused(action, &path, &Error::IfMatchRequired, peer);
                    return error_response(&Error::IfMatchRequired);
                }
                Some(raw) => match parse_if_match(raw) {
                    Some(revision) => revision,
                    None => {
                        state.record_refused(action, &path, &Error::BadIfMatch, peer);
                        return error_response(&Error::BadIfMatch);
                    }
                },
            },
        }
    } else {
        0
    };

    let req = Request::from_parts(parts, body);

    let result = match (method.as_str(), path.as_str()) {
        ("GET", "/api/config") => Ok(state.view()),
        ("PUT", "/api/routes") => {
            match read_write_body::<RouteRequest>(&state, "put_route", &path, req, peer).await {
                Ok(body) => state.put_route(expected, body.route, peer),
                Err(e) => Err(e),
            }
        }
        ("DELETE", "/api/routes") => {
            match read_write_body::<NameRequest>(&state, "delete_route", &path, req, peer).await {
                Ok(body) => state.delete_route(expected, &body.name, peer),
                Err(e) => Err(e),
            }
        }
        ("PUT", "/api/policies") => {
            match read_write_body::<PolicyRequest>(&state, "put_policy", &path, req, peer).await {
                Ok(body) => state.put_policy(expected, body.policy, peer),
                Err(e) => Err(e),
            }
        }
        ("DELETE", "/api/policies") => {
            match read_write_body::<NameRequest>(&state, "delete_policy", &path, req, peer).await {
                Ok(body) => state.delete_policy(expected, &body.name, peer),
                Err(e) => Err(e),
            }
        }
        _ => return proxy::text_response(StatusCode::NOT_FOUND, "not found"),
    };

    match result {
        Ok(view) => {
            let mut response = json_response(
                StatusCode::OK,
                &serde_json::to_value(&view).unwrap_or_default(),
            );
            // Echo the revision so a client does not have to parse the body to
            // find the one its next write should send.
            if let Ok(tag) = header::HeaderValue::from_str(&format!("\"{}\"", view.revision)) {
                response.headers_mut().insert(header::ETAG, tag);
            }
            response
        }
        Err(e) => error_response(&e),
    }
}
/// The dashboard shell.
///
/// Static markup only. Every value the page renders comes from `/api/config`
/// and is inserted with `textContent`, never `innerHTML`, so a route name
/// containing `<script>` is displayed as text rather than executed. The page
/// holds no configuration of its own, which is why serving it unauthenticated
/// leaks nothing.
const INDEX_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ztgw — connections</title>
<style>
  :root { color-scheme: light dark; --line: #8884; --accent: #2563eb; }
  * { box-sizing: border-box; }
  body { margin: 0; font: 14px/1.5 ui-sans-serif, system-ui, sans-serif; padding: 2rem; }
  h1 { font-size: 1.3rem; margin: 0 0 .25rem; }
  h2 { font-size: 1rem; margin: 2rem 0 .5rem; }
  .muted { color: #888; }
  .bar { display: flex; gap: .5rem; align-items: center; flex-wrap: wrap; margin-bottom: 1rem; }
  input, select, button { font: inherit; padding: .35rem .5rem; border: 1px solid var(--line);
    border-radius: 6px; background: transparent; color: inherit; }
  button { cursor: pointer; }
  button:hover { border-color: var(--accent); }
  button.primary { background: var(--accent); color: #fff; border-color: var(--accent); }
  button.danger:hover { border-color: #dc2626; color: #dc2626; }
  table { width: 100%; border-collapse: collapse; }
  th, td { text-align: left; padding: .4rem .5rem; border-bottom: 1px solid var(--line);
    vertical-align: top; }
  th { font-weight: 600; font-size: .8rem; text-transform: uppercase; color: #888; }
  code { font-family: ui-monospace, monospace; font-size: .85rem; }
  .tag { border: 1px solid var(--line); border-radius: 999px; padding: 0 .45rem;
    font-size: .75rem; }
  .deny { color: #dc2626; }
  .allow { color: #16a34a; }
  #status { min-height: 1.2rem; }
  .err { color: #dc2626; }
  .ok { color: #16a34a; }
  fieldset { border: 1px solid var(--line); border-radius: 8px; margin: 1rem 0; padding: .75rem; }
  legend { padding: 0 .3rem; font-weight: 600; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: .5rem; }
  label { display: block; font-size: .8rem; color: #888; }
  [hidden] { display: none !important; }
</style>
</head>
<body>
<h1>ztgw connections</h1>
<p class="muted" id="subtitle">Loading…</p>

<div class="bar">
  <label for="token" style="margin:0">Admin token</label>
  <input id="token" type="password" placeholder="server.admin_token" size="28"
         autocomplete="off">
  <button id="reload">Reload</button>
  <button id="add-route">Add route…</button>
  <button id="add-policy">Add policy…</button>
  <span id="status" class="muted"></span>
</div>

<h2>Routes</h2>
<table>
  <thead><tr><th>Name</th><th>Host</th><th>Path prefix</th><th>Upstream</th><th>Strip</th><th></th></tr></thead>
  <tbody id="routes"></tbody>
</table>

<h2>Policies</h2>
<table>
  <thead><tr><th>Name</th><th>Effect</th><th>Route</th><th>Subjects</th><th>Groups</th><th>Requires</th><th></th></tr></thead>
  <tbody id="policies"></tbody>
</table>

<template id="row-template">
  <tr>
    <td class="c-name"></td><td class="c-host"></td><td class="c-prefix"></td>
    <td class="c-upstream"><code></code></td><td class="c-strip"></td>
    <td class="c-actions"></td>
  </tr>
</template>

<!-- The policy columns are not the route columns, so this row is separate.
     Sharing one row template rendered policy names with every other column
     absent, because `cell` skips a class that the row does not contain. -->
<template id="policy-row-template">
  <tr>
    <td class="c-name"></td><td class="c-effect"></td><td class="c-route"></td>
    <td class="c-subjects"></td><td class="c-groups"></td><td class="c-requires"></td>
    <td class="c-actions"></td>
  </tr>
</template>

<script>
"use strict";
// Everything below builds DOM nodes and assigns textContent. No innerHTML and
// no eval: configuration values are untrusted input to this page.
const $ = (id) => document.getElementById(id);
let writable = false;

function token() { return $("token").value.trim(); }

function headers() {
  const h = { "content-type": "application/json" };
  if (token()) h["authorization"] = "Bearer " + token();
  return h;
}

function status(message, cls) {
  const el = $("status");
  el.textContent = message;
  el.className = cls || "muted";
}

function cell(row, cls, text) {
  const el = row.querySelector("." + cls);
  // A missing cell is a bug in the row template, not a missing value. Skipping
  // it silently once rendered a policy table showing only names, with effect,
  // route, subjects, groups and posture all absent and no error to show for it.
  if (!el) throw new Error("row template has no ." + cls + " cell");
  el.textContent = text;
  return el;
}

function button(label, cls, onClick) {
  const b = document.createElement("button");
  b.textContent = label;
  if (cls) b.className = cls;
  b.addEventListener("click", onClick);
  return b;
}
// The posture keys, in the order `PostureRequirement` declares them. Both the
// table and the policy form read this one list, so the columns they show and
// the keys they accept cannot drift apart.
const POSTURE_KEYS = ["managed_device", "disk_encrypted", "mfa", "compliant"];

function postureText(require) {
  const on = POSTURE_KEYS.filter((k) => require && require[k]);
  return on.length ? on.join(", ") : "—";
}

function render(routes, policies) {
  const rt = $("routes");
  const pt = $("policies");
  rt.replaceChildren();
  pt.replaceChildren();

  for (const route of routes) {
    const row = $("row-template").content.firstElementChild.cloneNode(true);
    cell(row, "c-name", route.name);
    cell(row, "c-host", route.match && route.match.host ? route.match.host : "—");
    cell(row, "c-prefix", route.match && route.match.path_prefix ? route.match.path_prefix : "—");
    cell(row, "c-upstream", route.upstream);
    cell(row, "c-strip", route.strip_prefix ? "yes" : "no");
    const actions = row.querySelector(".c-actions");
    actions.append(button("Delete", "danger", () => removeRoute(route.name)));
    rt.append(row);
  }

  for (const policy of policies) {
    const row = $("policy-row-template").content.firstElementChild.cloneNode(true);
    cell(row, "c-name", policy.name);
    const effect = cell(row, "c-effect", policy.effect);
    effect.className = "c-effect " + (policy.effect === "deny" ? "deny" : "allow");
    cell(row, "c-route", policy.route ? policy.route : "any");
    cell(row, "c-subjects", policy.subjects && policy.subjects.length ? policy.subjects.join(", ") : "any");
    cell(row, "c-groups", policy.groups && policy.groups.length ? policy.groups.join(", ") : "any");
    cell(row, "c-requires", postureText(policy.require));
    const actions = row.querySelector(".c-actions");
    actions.append(button("Delete", "danger", () => removePolicy(policy.name)));
    pt.append(row);
  }

  $("subtitle").textContent =
    routes.length + " route(s), " + policies.length + " policy/policies. " +
    (writable
      ? "Writable: edits are validated, saved to the config file and applied."
      : "Read-only: set server.admin_token to enable edits.");
}

async function call(method, path, body) {
  const init = { method, headers: headers() };
  if (body !== undefined) init.body = JSON.stringify(body);
  // A write names the revision it is based on. The plane refuses one built from
  // an older view instead of silently reverting fields the operator never saw,
  // which is the whole reason this header is required rather than optional.
  if (method === "PUT" || method === "DELETE") {
    init.headers["if-match"] = '"' + (lastView.revision || 0) + '"';
  }
  const res = await fetch(path, init);
  const text = await res.text();
  let parsed = null;
  try { parsed = text ? JSON.parse(text) : null; } catch (_) { /* not JSON */ }
  if (!res.ok) {
    const message = parsed && parsed.error ? parsed.error : (text || res.status);
    const err = new Error(message);
    // Carried so `mutate` can tell a conflict from a validation failure and
    // reload after the former.
    err.status = res.status;
    throw err;
  }
  return parsed;
}

// The last view the page received. `promptRoute` and `promptPolicy` read it
// back to pre-fill their prompts, and that is what makes editing an existing
// entry safe: a write replaces the whole entry, so a form that started blank
// would delete every field the operator did not retype. Its `revision` is what
// the next write sends as `If-Match`.
let lastView = { routes: [], policies: [], revision: 0 };

function adopt(view) {
  lastView = view;
  writable = !!view.writable;
  render(view.routes || [], view.policies || []);
}

async function refresh() {
  try {
    adopt(await call("GET", "/api/config"));
    status("", "muted");
  } catch (e) {
    status(e.message, "err");
  }
}

async function mutate(fn, okMessage) {
  try {
    adopt(await fn());
    status(okMessage, "ok");
  } catch (e) {
    // A 409 means somebody saved first, so this edit never landed. Reload before
    // reporting it: the table then shows what is actually live, the next attempt
    // carries the current revision, and the operator can re-enter their change
    // against reality rather than against a view that is already wrong.
    if (e.status === 409) {
      try {
        adopt(await call("GET", "/api/config"));
      } catch (_) {
        /* the conflict message below is more useful than this failure */
      }
    }
    status(e.message, "err");
  }
}

function promptRoute() {
  const name = window.prompt("Route name");
  if (!name) return;
  // Pre-fill from the route being replaced. Every field the table shows has to
  // be asked for, because a write replaces the whole route rather than merging
  // into it: this form used to hardcode `strip_prefix: false` and never send
  // `host` at all, so saving an upstream change also deleted the host matcher.
  // That is the costly direction — a route pinned to one host becomes
  // host-agnostic and starts answering for every Host header.
  const current = lastView.routes.find((r) => r.name === name) || {};
  const currentMatch = current.match || {};
  const upstream = window.prompt(
    "Upstream URL, e.g. http://127.0.0.1:3000",
    current.upstream || ""
  );
  if (!upstream) return;
  const host = window.prompt("Host this matches (blank for any)", currentMatch.host || "");
  const prefix = window.prompt(
    "Path prefix (blank for none)",
    currentMatch.path_prefix || ""
  );
  const strip = window.prompt(
    "Strip the prefix before forwarding: yes or no",
    current.strip_prefix ? "yes" : "no"
  );
  if (host === null || prefix === null || strip === null) return;
  if (strip !== "yes" && strip !== "no") {
    status('Strip must be "yes" or "no", got: ' + strip, "err");
    return;
  }
  const match = {};
  if (host.trim()) match.host = host.trim();
  if (prefix.trim()) match.path_prefix = prefix.trim();
  mutate(
    () => call("PUT", "/api/routes", {
      route: {
        name: name,
        upstream: upstream,
        strip_prefix: strip === "yes",
        match: match,
      },
    }),
    "Route saved."
  );
}

async function removeRoute(name) {
  if (!window.confirm('Delete route "' + name + '"?')) return;
  mutate(() => call("DELETE", "/api/routes", { name: name }), "Route deleted.");
}

// The API has always accepted a policy; the page could previously delete one
// but not create one, so the only way to add a rule was to hand-edit the file.
function promptPolicy() {
  // `prompt` returns null when the operator cancels, and every field below is
  // dereferenced, so a cancel has to abort rather than fall through.
  const name = window.prompt("Policy name");
  if (!name) return;
  // Pre-filled for the same reason as the route form: a write replaces the
  // whole policy, so a blank form would clear the subjects, groups, route and
  // posture of the rule being edited.
  const current = lastView.policies.find((p) => p.name === name) || {};
  const currentRequire = current.require || {};
  const effect = window.prompt("Effect: allow or deny", current.effect || "allow");
  if (effect !== "allow" && effect !== "deny") {
    status('Effect must be "allow" or "deny", got: ' + effect, "err");
    return;
  }
  const route = window.prompt(
    "Route this applies to (blank for any)",
    current.route || ""
  );
  const subjects = window.prompt(
    "Subjects, comma separated (blank for any)",
    (current.subjects || []).join(", ")
  );
  const groups = window.prompt(
    "Groups, comma separated (blank for any)",
    (current.groups || []).join(", ")
  );
  const posture = window.prompt(
    "Require, comma separated (blank for none):\n" + POSTURE_KEYS.join(", "),
    POSTURE_KEYS.filter((key) => currentRequire[key]).join(", ")
  );
  if (route === null || subjects === null || groups === null || posture === null) {
    return;
  }
  // An empty list means "any", which is how the policy engine reads it.
  const list = (value) =>
    value.split(",").map((s) => s.trim()).filter((s) => s.length > 0);
  const wanted = list(posture);
  // Posture is the one field where a typo makes the rule *more* permissive, so
  // an unrecognised key is refused here rather than dropped. The plane refuses
  // it as well — `PostureRequirement` denies unknown fields — but catching it
  // in the form means the operator sees it before a round trip, not after.
  const unknown = wanted.filter((key) => POSTURE_KEYS.indexOf(key) === -1);
  if (unknown.length > 0) {
    status(
      "Unknown posture requirement: " + unknown.join(", ") +
        ". Valid: " + POSTURE_KEYS.join(", "),
      "err"
    );
    return;
  }
  mutate(
    () => call("PUT", "/api/policies", {
      policy: {
        name: name,
        effect: effect,
        route: route.trim() ? route.trim() : null,
        subjects: list(subjects),
        groups: list(groups),
        // Always sent, so clearing the field clears the posture rather than
        // leaving whatever the policy already had in place.
        require: postureFrom(wanted),
      },
    }),
    "Policy saved."
  );
}

// Turn the accepted keys into a `PostureRequirement`, in declaration order so
// the JSON reads the same as the config file.
function postureFrom(wanted) {
  const on = (key) => wanted.indexOf(key) !== -1;
  return {
    managed_device: on("managed_device"),
    disk_encrypted: on("disk_encrypted"),
    mfa: on("mfa"),
    compliant: on("compliant"),
  };
}

async function removePolicy(name) {
  if (!window.confirm('Delete policy "' + name + '"?')) return;
  mutate(() => call("DELETE", "/api/policies", { name: name }), "Policy deleted.");
}

$("reload").addEventListener("click", refresh);
$("token").addEventListener("change", refresh);
$("add-route").addEventListener("click", promptRoute);
$("add-policy").addEventListener("click", promptPolicy);
refresh();
</script>
</body>
</html>
"#;

/// Serve the dashboard shell.
fn html_response() -> Response<GatewayBody> {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        // The page is a shell with no secrets, but it is re-fetched constantly
        // while an operator works; caching it would hide a new deploy.
        .header(header::CACHE_CONTROL, "no-store")
        .body(proxy::text_body(INDEX_HTML))
        .unwrap_or_else(|_| {
            proxy::text_response(StatusCode::INTERNAL_SERVER_ERROR, "cannot build response")
        })
}
