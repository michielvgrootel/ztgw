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

/// How often to look for certificates while the store is still empty.
///
/// A gateway that started without one is waiting on `ztgw-keyd` to issue it.
/// Polling briskly matters here: the steady-state interval is a backstop for
/// renewals, but on a fresh deployment it is the only route by which a
/// certificate arrives, and waiting minutes for it looks exactly like a hang.
const BOOTSTRAP_POLL_SECS: u64 = 5;

/// Holds the TLS acceptor and reloads certificates when they change.
pub struct TlsTerminator {
    cert_dir: PathBuf,
    source: CertSource,
    acceptor: tokio_rustls::TlsAcceptor,
}

impl TlsTerminator {
    /// Load certificates from `config.cert_dir` and build an acceptor.
    ///
    /// A directory holding no certificates is **not** fatal here, even though
    /// [`CertStore::load_dir`] treats it as one, and the difference matters
    /// exactly once: on a fresh deployment. HTTP-01 validation reaches port 80,
    /// and the listener that answers it is set up after this. Had an empty
    /// directory stopped the gateway here, it would never come up to serve the
    /// challenge that was supposed to give it a certificate — first issuance
    /// would be impossible and only DNS-01 would work.
    ///
    /// So "nothing issued yet" starts an empty store instead. Handshakes fail
    /// until `ztgw-keyd` publishes something, which the reload task then picks
    /// up without a restart.
    ///
    /// Everything else stays fatal. A certificate that will not parse, or a key
    /// that does not match it, is a misconfiguration rather than a bootstrap
    /// state, and starting anyway would serve broken TLS while looking healthy.
    pub fn new(config: &TlsConfig) -> Result<Self> {
        let cert_dir = PathBuf::from(&config.cert_dir);
        let store = match CertStore::load_dir(&cert_dir) {
            Ok(store) => store,
            Err(e) if is_not_yet_issued(&e) => {
                warn!(
                    cert_dir = %cert_dir.display(),
                    "no certificates yet; serving TLS once ztgw-keyd issues one"
                );
                CertStore::new()
            }
            Err(e) => return Err(e.into()),
        };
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
    ///
    /// The interval is the steady-state one. While the store is empty the task
    /// looks far more often, because such a gateway is waiting on `ztgw-keyd`
    /// to issue the first certificate and the difference between five minutes
    /// and five seconds is the difference between a bootstrap that looks hung
    /// and one that clearly is not.
    pub fn spawn_reload_task(self: Arc<Self>, interval_secs: u64) {
        tokio::spawn(async move {
            let steady = std::time::Duration::from_secs(interval_secs.max(1));
            loop {
                let waiting = self.source.snapshot().is_empty();
                let delay = if waiting {
                    std::time::Duration::from_secs(BOOTSTRAP_POLL_SECS)
                } else {
                    steady
                };
                // Sleep before the first look, not after: a reload at startup
                // would only re-read the directory `new` has just read.
                tokio::time::sleep(delay).await;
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

/// Whether `err` means "nothing has been issued yet" rather than "something is
/// broken".
///
/// Only material that is genuinely absent qualifies: an empty directory, or one
/// that does not exist yet because `ztgw-keyd` has not created it. A directory
/// that exists but cannot be read is a permissions problem, and a file that is
/// there but will not parse is a broken certificate; both are misconfigurations
/// that must keep failing startup rather than hiding behind a listener that
/// looks healthy and serves nothing.
fn is_not_yet_issued(err: &ztgw_tls::Error) -> bool {
    match err {
        ztgw_tls::Error::NoneFound { .. } => true,
        ztgw_tls::Error::Dir { source, .. } => source.kind() == std::io::ErrorKind::NotFound,
        _ => false,
    }
}
