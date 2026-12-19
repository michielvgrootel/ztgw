//! TLS termination for the data plane.
//!
//! Certificates are read from a directory written by `ztgw-keyd`. The gateway
//! never talks to an ACME server and never holds an account key or DNS
//! credentials, which is what keeps the internet-facing process small in blast
//! radius.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use tracing::{debug, info, warn};

use ztgw_config::TlsConfig;
use ztgw_tls::{CertSource, CertStore};

use crate::error::Result;

/// The path Let's Encrypt HTTP-01 validation requests.
pub const ACME_CHALLENGE_PREFIX: &str = "/.well-known/acme-challenge/";

/// Holds the TLS acceptor and reloads certificates when they change.
pub struct TlsTerminator {
    cert_dir: PathBuf,
    source: CertSource,
    acceptor: tokio_rustls::TlsAcceptor,
}

impl TlsTerminator {
    /// Load certificates from `config.cert_dir` and build an acceptor.
    ///
    /// Failing here at startup is deliberate: a gateway that cannot serve TLS
    /// should not start pretending to.
    pub fn new(config: &TlsConfig) -> Result<Self> {
        let cert_dir = PathBuf::from(&config.cert_dir);
        let store = CertStore::load_dir(&cert_dir)?;
        let names = store.names();
        info!(count = names.len(), "loaded certificates for SNI");

        let source = CertSource::new(store);
        let server_config = ztgw_tls::build_server_config(source.clone())?;
        Ok(Self {
            cert_dir,
            source,
            acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(server_config)),
        })
    }

    /// The directory certificates are read from.
    pub fn cert_dir(&self) -> &Path {
        &self.cert_dir
    }

    /// Complete a TLS handshake.
    pub async fn accept(
        &self,
        stream: tokio::net::TcpStream,
    ) -> std::io::Result<tokio_rustls::server::TlsStream<tokio::net::TcpStream>> {
        self.acceptor.accept(stream).await
    }

    /// Re-read certificates from disk.
    ///
    /// Called periodically so a renewal performed by `ztgw-keyd` takes effect
    /// without a restart. A failed reload leaves the previous certificates
    /// serving traffic rather than dropping every connection.
    pub fn reload(&self) {
        match CertStore::load_dir(&self.cert_dir) {
            Ok(store) => match self.source.reload(store) {
                Ok(()) => debug!("reloaded certificates"),
                Err(e) => warn!(error = %e, "certificate reload rejected"),
            },
            Err(e) => warn!(error = %e, "certificate reload failed; keeping current"),
        }
    }

    /// Spawn a background task that reloads certificates on an interval.
    pub fn spawn_reload_task(self: Arc<Self>, interval_secs: u64) {
        tokio::spawn(async move {
            let mut ticker =
                tokio::time::interval(std::time::Duration::from_secs(interval_secs.max(1)));
            // The first tick fires immediately; skip it so startup is not
            // followed by a redundant reload.
            ticker.tick().await;
            loop {
                ticker.tick().await;
                self.reload();
            }
        });
    }
}

/// Answer a plain-HTTP request on the redirect listener.
///
/// ACME challenges are served rather than redirected, because the CA must be
/// able to reach them over port 80. Everything else is sent to HTTPS.
///
/// Generic over the body: only the request line and headers are inspected, so
/// the body is never touched and tests can pass any body type.
pub fn redirect_response<B>(
    req: &http::Request<B>,
    challenge_dir: &Path,
) -> http::Response<crate::proxy::GatewayBody> {
    use http::{StatusCode, Uri};

    let path = req.uri().path();

    if path.starts_with(ACME_CHALLENGE_PREFIX) {
        return match read_challenge(challenge_dir, path) {
            Some(token) => http::Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "text/plain")
                .body(crate::proxy::text_body(&token))
                .unwrap_or_else(|_| {
                    crate::proxy::text_response(StatusCode::INTERNAL_SERVER_ERROR, "error")
                }),
            None => crate::proxy::text_response(StatusCode::NOT_FOUND, "not found"),
        };
    }

    // Redirect to the same host, path and query over HTTPS. 301 rather than
    // 302: the move is permanent and caches should learn it once.
    let host = req
        .headers()
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost");
    let query = req
        .uri()
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    let target = format!("https://{host}{path}{query}");

    match target.parse::<Uri>() {
        // A Location header takes the URI as text; a parsed Uri would be a
        // round trip through the same string.
        Ok(_) => http::Response::builder()
            .status(StatusCode::MOVED_PERMANENTLY)
            .header(http::header::LOCATION, target.as_str())
            .body(crate::proxy::text_body("redirecting to HTTPS"))
            .unwrap_or_else(|_| {
                crate::proxy::text_response(StatusCode::INTERNAL_SERVER_ERROR, "error")
            }),
        Err(_) => crate::proxy::text_response(StatusCode::BAD_REQUEST, "bad request"),
    }
}

/// Read an ACME challenge token from the challenge directory.
///
/// The token comes from the request path, so it is validated before being used
/// as a filename: only the ACME character set is allowed and the result must be
/// a single segment, which rules out traversal and any other surprise.
fn read_challenge(dir: &Path, path: &str) -> Option<String> {
    let token = path.strip_prefix(ACME_CHALLENGE_PREFIX)?;
    if token.is_empty() || token.contains('/') {
        return None;
    }
    // ACME tokens are base64url: letters, digits, `-` and `_`.
    let allowed = token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !allowed {
        return None;
    }
    std::fs::read_to_string(dir.join(token)).ok()
}
