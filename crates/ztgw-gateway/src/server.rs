//! The data plane and the admin plane.
//!
//! Every request is routed, authenticated, authorized, audited, and only then
//! forwarded. Nothing reaches an upstream before the policy engine has said
//! yes.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use http::header::HOST;
use http::{Request, Response, StatusCode, Uri};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use tracing::{debug, info, warn};

use ztgw_config::{Config, IdentityMode};
use ztgw_identity::{Authenticator, DevicePosture, Principal};
use ztgw_policy::{self as policy, Decision};

use crate::admin;
use crate::audit::{AuditRecord, Auditor, now_ms};
use crate::error::Result;
use crate::metrics::Metrics;
use crate::proxy::{self, GatewayBody};
use crate::ratelimit::RateLimiter;
use crate::tls;

/// Shared state for every request the gateway handles.
pub struct Gateway {
    /// Live configuration, swappable by the admin plane.
    ///
    /// An `Arc` behind the lock so readers clone the handle and drop the guard
    /// immediately: `handle` is async and must never hold a
    /// `std::sync` guard across an `.await`.
    config: std::sync::RwLock<Arc<Config>>,
    /// `None` only when `identity.mode = "disabled"`.
    authenticator: Option<Authenticator>,
    /// `None` only when no `[server.rate_limit]` block is configured.
    rate_limiter: Option<RateLimiter>,
    client: Client<HttpConnector, GatewayBody>,
    metrics: Arc<Metrics>,
    auditor: Arc<Auditor>,
}

impl Gateway {
    /// Build a gateway from validated configuration.
    pub fn new(config: Config, auditor: Auditor) -> Result<Self> {
        let authenticator = match config.identity.mode {
            IdentityMode::Jwt => Some(Authenticator::new(&config.identity)?),
            IdentityMode::Disabled => None,
        };

        let rate_limiter = config.server.rate_limit.as_ref().map(RateLimiter::new);

        let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());

        Ok(Self {
            config: std::sync::RwLock::new(Arc::new(config)),
            authenticator,
            rate_limiter,
            client,
            metrics: Arc::new(Metrics::default()),
            auditor: Arc::new(auditor),
        })
    }

    /// Snapshot of the configuration in effect.
    ///
    /// Cheap: one atomic reference count. Callers hold the snapshot for as long
    /// as they need it without touching the lock again, so a request that
    /// reconfigures mid-flight still routes and authorizes against a single
    /// coherent version.
    pub fn config(&self) -> Arc<Config> {
        // A poisoned lock still holds a sound `Arc<Config>` — poisoning means
        // some *other* thread panicked, not that this value is corrupt. Taking
        // the inner value is strictly better than failing every request.
        let guard = self
            .config
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Arc::clone(&guard)
    }

    /// Install a new configuration.
    ///
    /// Takes effect for the next request; in-flight requests keep the snapshot
    /// they started with.
    pub fn replace_config(&self, config: Config) {
        let mut guard = self
            .config
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = Arc::new(config);
    }

    /// Shared counters, for the admin plane's `/metrics` endpoint.
    pub fn metrics(&self) -> Arc<Metrics> {
        self.metrics.clone()
    }

    /// The audit trail, shared with the admin plane.
    ///
    /// Configuration changes go through the same writer as request decisions,
    /// so one stream and one `--audit-log` collect everything this gateway will
    /// commit to. Rewriting the route table is a more consequential event than
    /// any single request, and it was the only one that left no durable trace.
    pub fn auditor(&self) -> Arc<Auditor> {
        Arc::clone(&self.auditor)
    }

    /// Handle one inbound request end to end.
    ///
    /// The order matters. Routing happens before authentication so an
    /// unauthenticated client cannot use the gateway as an oracle for which
    /// routes exist, and policy is evaluated before any byte reaches an
    /// upstream.
    ///
    /// The body is already boxed so the request can be driven directly from
    /// tests without a transport.
    pub async fn handle(
        &self,
        req: Request<GatewayBody>,
        peer: Option<SocketAddr>,
    ) -> Response<GatewayBody> {
        let started = Instant::now();
        self.metrics.requests.fetch_add(1, Ordering::Relaxed);

        // One snapshot for the whole request. Taking it here rather than per use
        // means a reconfiguration landing mid-request cannot pair a route from
        // one version with a policy list from another.
        let config = self.config();

        let (parts, body) = req.into_parts();
        let method = parts.method.clone();
        let path = parts.uri.path().to_string();
        let query = parts.uri.query().map(str::to_owned);
        let host = parts
            .headers
            .get(HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let mut headers = parts.headers;
        let client_ip = peer.map(|a| a.ip());

        // Rate limit, before anything else. A flood is turned away without
        // routing, authenticating, or writing an audit record, so the cost of
        // an attack stays proportional to the socket it arrived on. Requests
        // with no peer address — a test driving `handle` directly — are not
        // limited, since there is no address to attribute them to.
        if let (Some(limiter), Some(ip)) = (&self.rate_limiter, client_ip)
            && !limiter.allow(ip)
        {
            self.metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
            debug!(%ip, "rate limited");
            return proxy::text_response(StatusCode::TOO_MANY_REQUESTS, "too many requests");
        }

        let ctx = AuditCtx {
            request_id: request_id(),
            method: method.to_string(),
            path: path.clone(),
            remote: peer,
            started,
        };

        // 1. Route. Default deny: no route means no access.
        let Some(route) = config.match_route(host.as_deref(), &path) else {
            self.metrics.no_route.fetch_add(1, Ordering::Relaxed);
            ctx.record(
                &self.auditor,
                "unknown",
                "anonymous",
                "denied",
                None,
                Some("no route matches this request".to_string()),
            );
            return proxy::text_response(StatusCode::NOT_FOUND, "not found");
        };

        // 2. Identity. Verified per request, never cached.
        let principal = match &self.authenticator {
            Some(auth) => {
                match auth
                    .extract_token(&headers)
                    .and_then(|t| auth.authenticate(t))
                {
                    Ok(principal) => principal,
                    Err(e) => {
                        self.metrics.auth_failed.fetch_add(1, Ordering::Relaxed);
                        warn!(error = %e, route = %route.name, "authentication failed");
                        ctx.record(
                            &self.auditor,
                            &route.name,
                            "anonymous",
                            "denied",
                            None,
                            Some(e.to_string()),
                        );
                        return proxy::text_response(StatusCode::UNAUTHORIZED, "unauthorized");
                    }
                }
            }
            None => Principal {
                subject: "anonymous".to_string(),
                groups: Vec::new(),
                posture: DevicePosture::default(),
            },
        };

        // 3. Policy. Deny rules win, and anything unruled is refused.
        let granted = match policy::evaluate(&principal, &route.name, &config.policies) {
            Decision::Allow { policy } => policy,
            Decision::Deny { reason } => {
                self.metrics.denied.fetch_add(1, Ordering::Relaxed);
                debug!(reason = %reason, route = %route.name, "access denied");
                ctx.record(
                    &self.auditor,
                    &route.name,
                    &principal.subject,
                    "denied",
                    None,
                    Some(reason),
                );
                return proxy::text_response(StatusCode::FORBIDDEN, "access denied");
            }
        };

        self.metrics.allowed.fetch_add(1, Ordering::Relaxed);
        // 4. Forward. The caller's credential is dropped and replaced with the
        //    verified identity, so the upstream trusts the gateway, not the token.
        let base = match route.upstream.parse::<Uri>() {
            Ok(uri) => uri,
            Err(e) => {
                self.metrics.upstream_errors.fetch_add(1, Ordering::Relaxed);
                ctx.record(
                    &self.auditor,
                    &route.name,
                    &principal.subject,
                    "error",
                    Some(granted),
                    Some(format!("invalid upstream URI: {e}")),
                );
                return proxy::text_response(
                    StatusCode::BAD_GATEWAY,
                    "upstream configuration error",
                );
            }
        };

        let uri = match proxy::build_upstream_uri(
            &base,
            route.match_.path_prefix.as_deref(),
            route.strip_prefix,
            &path,
            query.as_deref(),
        ) {
            Some(uri) => uri,
            None => {
                self.metrics.upstream_errors.fetch_add(1, Ordering::Relaxed);
                ctx.record(
                    &self.auditor,
                    &route.name,
                    &principal.subject,
                    "error",
                    Some(granted),
                    Some("cannot build upstream URI".to_string()),
                );
                return proxy::text_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "cannot build upstream request",
                );
            }
        };

        proxy::scrub_headers(&mut headers);
        proxy::add_forwarded_headers(&mut headers, client_ip, host.as_deref());
        proxy::add_identity_headers(
            &mut headers,
            &principal.subject,
            &principal.groups,
            &granted,
        );

        let built = Request::builder()
            .method(method)
            .uri(uri)
            .body(body.boxed());
        let mut outbound = match built {
            Ok(b) => b,
            Err(_) => {
                return proxy::text_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "cannot build upstream request",
                );
            }
        };
        *outbound.headers_mut() = headers;

        let timeout = Duration::from_secs(config.server.request_timeout_secs);
        match tokio::time::timeout(timeout, self.client.request(outbound)).await {
            Err(_elapsed) => {
                self.metrics.upstream_errors.fetch_add(1, Ordering::Relaxed);
                ctx.record(
                    &self.auditor,
                    &route.name,
                    &principal.subject,
                    "error",
                    Some(granted),
                    Some("upstream timed out".to_string()),
                );
                proxy::text_response(StatusCode::GATEWAY_TIMEOUT, "upstream timed out")
            }
            Ok(Err(e)) => {
                self.metrics.upstream_errors.fetch_add(1, Ordering::Relaxed);
                warn!(error = %e, route = %route.name, "upstream request failed");
                ctx.record(
                    &self.auditor,
                    &route.name,
                    &principal.subject,
                    "error",
                    Some(granted),
                    Some(e.to_string()),
                );
                proxy::text_response(StatusCode::BAD_GATEWAY, "upstream request failed")
            }
            Ok(Ok(response)) => {
                ctx.record(
                    &self.auditor,
                    &route.name,
                    &principal.subject,
                    "allowed",
                    Some(granted),
                    None,
                );
                // Box the upstream body so every response shares one type.
                response.map(|body| body.boxed())
            }
        }
    }
}

/// How often the certificate directory is re-read, in seconds.
///
/// Frequent enough that a renewal is picked up promptly, infrequent enough to
/// be free. `ztgw-keyd` renews well before expiry, so this is a backstop.
const RELOAD_INTERVAL_SECS: u64 = 300;

/// Serve the data plane and, if configured, the admin plane.
///
/// Returns once a shutdown signal arrives. In-flight connections are abandoned
/// rather than drained; a production deployment would want
/// `hyper_util::server::conn::auto::Builder::with_graceful_shutdown`.
pub async fn serve(config: Config, config_path: Option<PathBuf>, auditor: Auditor) -> Result<()> {
    let gateway = Arc::new(Gateway::new(config, auditor)?);

    // Listener setup reads the configuration once, at startup. Unlike the data
    // plane these bindings are *not* re-read after a reconfiguration: moving the
    // port or re-keying TLS under a running process would drop every connection,
    // so that still needs a restart.
    let config = gateway.config();

    // TLS is optional. Without a `[server.tls]` block the data plane speaks
    // plain HTTP exactly as before, so existing deployments are unaffected.
    let tls = match config.server.tls.clone() {
        Some(tls) => Some(Arc::new(tls::TlsTerminator::new(&tls)?)),
        None => None,
    };
    if let Some(tls) = &tls {
        info!(cert_dir = %tls.cert_dir().display(), "TLS enabled");
        tls.clone().spawn_reload_task(RELOAD_INTERVAL_SECS);
    }

    let bind = config.server.bind.clone();
    let listener = tokio::net::TcpListener::bind(&bind).await?;
    info!(%bind, tls = tls.is_some(), "data plane listening");

    let mut tasks = vec![tokio::spawn(run_data(
        gateway.clone(),
        listener,
        tls.clone(),
    ))];

    // A plain-HTTP listener that redirects to HTTPS. It also has to exist for
    // Let's Encrypt HTTP-01 validation, which reaches port 80.
    if let (Some(tls_config), Some(redirect_bind)) = (
        config.server.tls.as_ref(),
        config
            .server
            .tls
            .as_ref()
            .and_then(|t| t.redirect_bind.as_ref()),
    ) {
        let redirect_bind = redirect_bind.clone();
        let redirect_listener = tokio::net::TcpListener::bind(&redirect_bind).await?;
        let challenge_dir = std::path::PathBuf::from(&tls_config.challenge_dir);
        info!(%redirect_bind, "HTTP redirect listener started");
        tasks.push(tokio::spawn(async move {
            if let Err(e) = run_redirect(redirect_listener, challenge_dir).await {
                warn!(error = %e, "redirect listener failed");
            }
            // The other tasks yield `Result<()>`; keep the vector
            // homogeneous so a failure here is still observable.
            Ok::<_, crate::error::Error>(())
        }));
    } else if config.server.tls.is_some() {
        // Not fatal: DNS-01 and an internal CA need no inbound port. But an
        // unset `redirect_bind` is the most common reason HTTP-01 validation
        // times out, and nothing else in the logs hints at it.
        warn!(
            "TLS is enabled but server.tls.redirect_bind is unset; there is no \
             plain-HTTP listener, so HTTP-01 validation cannot reach this gateway"
        );
    }

    if let Some(admin_bind) = config.server.admin_bind.clone() {
        let admin_listener = tokio::net::TcpListener::bind(&admin_bind).await?;
        // Without a config path there is nowhere to persist an edit, so the
        // plane is built read-only rather than accepting changes that a restart
        // would silently discard.
        let state = Arc::new(admin::AdminState::new(gateway.clone(), config_path)?);
        info!(
            %admin_bind,
            writable = state.is_writable(),
            "admin plane listening"
        );
        tasks.push(tokio::spawn(run_admin(state, admin_listener)));
    }

    let _ = tokio::signal::ctrl_c().await;
    info!("shutdown signal received");

    for task in tasks {
        task.abort();
    }
    Ok(())
}

/// Accept data plane connections until the listener fails.
///
/// When `tls` is present every accepted connection is wrapped in a TLS
/// acceptor before being handed to hyper.
async fn run_data(
    gateway: Arc<Gateway>,
    listener: tokio::net::TcpListener,
    tls: Option<Arc<tls::TlsTerminator>>,
) -> Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let gateway = Arc::clone(&gateway);
        match tls.clone() {
            Some(tls) => {
                tokio::spawn(async move {
                    // A failed handshake is logged and the connection dropped.
                    // It is not an error worth retrying: the client either
                    // cannot validate us or is not speaking TLS at all.
                    match tls.accept(stream).await {
                        Ok(tls_stream) => {
                            serve_conn(
                                gateway,
                                Some(peer),
                                hyper_util::rt::TokioIo::new(tls_stream),
                            )
                            .await;
                        }
                        Err(e) => debug!(error = %e, "TLS handshake failed"),
                    }
                });
            }
            None => {
                tokio::spawn(async move {
                    serve_conn(gateway, Some(peer), hyper_util::rt::TokioIo::new(stream)).await;
                });
            }
        }
    }
}

/// Serve HTTP over one already-upgraded connection.
///
/// Generic over the IO so the same routing, authentication and policy path
/// runs whether the connection arrived in plain or encrypted.
async fn serve_conn<IO>(
    gateway: Arc<Gateway>,
    peer: Option<std::net::SocketAddr>,
    io: hyper_util::rt::TokioIo<IO>,
) where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
    let service = hyper::service::service_fn(move |req: Request<Incoming>| {
        let gateway = Arc::clone(&gateway);
        async move {
            let (parts, body) = req.into_parts();
            let req = Request::from_parts(parts, body.boxed());
            Ok::<_, Infallible>(gateway.handle(req, peer).await)
        }
    });
    if let Err(e) = builder.serve_connection(io, service).await {
        debug!(error = %e, "data plane connection error");
    }
}

/// Serve the plain-HTTP redirect listener.
///
/// ACME challenges are answered from disk; everything else is redirected to
/// HTTPS. The gateway does not route or authenticate on this listener.
async fn run_redirect(
    listener: tokio::net::TcpListener,
    challenge_dir: std::path::PathBuf,
) -> Result<()> {
    loop {
        let (stream, _peer) = listener.accept().await?;
        let dir = challenge_dir.clone();
        tokio::spawn(async move {
            let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
            let service = hyper::service::service_fn(move |req: Request<Incoming>| {
                let dir = dir.clone();
                async move { Ok::<_, Infallible>(tls::redirect_response(&req, &dir)) }
            });
            let io = hyper_util::rt::TokioIo::new(stream);
            if let Err(e) = builder.serve_connection(io, service).await {
                debug!(error = %e, "redirect connection error");
            }
        });
    }
}

/// Accept admin plane connections until the listener fails.
///
/// Public so an integration test can bind an ephemeral port and drive the plane
/// over a real socket, which is the only way to exercise the authentication
/// gating end to end.
pub async fn run_admin(
    state: Arc<admin::AdminState>,
    listener: tokio::net::TcpListener,
) -> Result<()> {
    loop {
        // The peer address is kept, unlike on a listener that only serves
        // static content: a configuration change is attributed to the
        // connection it arrived on, which is the only identity the admin plane
        // has. One shared bearer token means there is no per-operator name to
        // record.
        let (stream, peer) = listener.accept().await?;
        let state = state.clone();
        tokio::spawn(async move {
            let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
            let service = hyper::service::service_fn(move |req: Request<Incoming>| {
                let state = state.clone();
                async move {
                    let response = admin::handle(state, req, Some(peer)).await;
                    Ok::<_, Infallible>(response)
                }
            });
            let io = hyper_util::rt::TokioIo::new(stream);
            if let Err(e) = builder.serve_connection(io, service).await {
                debug!(error = %e, "admin plane connection error");
            }
        });
    }
}

/// Generate an identifier that is unique within the process.
///
/// Used by both planes, so a configuration change carries an identifier of the
/// same shape as a request decision's and the two kinds of line in one stream
/// are recognisably the same kind of thing.
pub(crate) fn request_id() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{:x}-{:x}", now_ms(), seq)
}

/// Everything the audit trail needs about one in-flight request.
struct AuditCtx {
    request_id: String,
    method: String,
    path: String,
    remote: Option<SocketAddr>,
    started: Instant,
}

impl AuditCtx {
    /// Emit one audit record for a decision.
    fn record(
        &self,
        auditor: &Auditor,
        route: &str,
        subject: &str,
        decision: &'static str,
        policy: Option<String>,
        reason: Option<String>,
    ) {
        auditor.emit(&AuditRecord {
            ts_ms: now_ms(),
            request_id: self.request_id.clone(),
            route: route.to_string(),
            method: self.method.clone(),
            path: self.path.clone(),
            subject: subject.to_string(),
            decision,
            policy,
            reason,
            remote_addr: self.remote.map(|a| a.to_string()),
            duration_ms: self.started.elapsed().as_millis(),
        });
    }
}
