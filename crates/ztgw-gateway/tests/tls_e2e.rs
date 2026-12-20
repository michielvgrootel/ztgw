//! End-to-end HTTPS tests: a real gateway terminating real TLS.
//!
//! These drive a real HTTPS client through the gateway's own routing,
//! authentication and policy path. That is the difference between "the TLS code
//! compiles" and "requests are actually encrypted".

// Tests unwrap freely: a broken fixture should fail loudly with the clearest
// possible message. The workspace restriction lints keep panics out of
// *shipped* code, where an `unwrap` on attacker input is a denial of service.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use http::Request;
use http_body_util::BodyExt;
use hyper_util::rt::TokioExecutor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use ztgw_config::Config;
use ztgw_gateway::audit::Auditor;
use ztgw_gateway::tls::TlsTerminator;

/// A minimal upstream that answers every request with a fixed body.
async fn spawn_upstream() -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut buf = [0u8; 4096];
            if stream.read(&mut buf).await.is_err() {
                continue;
            }
            let body = "upstream-ok";
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\ncontent-type: text/plain\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    addr
}

/// Write a self-signed cert/key pair for `host` into a temp directory.
///
/// The name carries a process-wide counter as well as the clock. Tests run in
/// parallel, and two asking for a directory at the same instant can otherwise
/// be handed the same path, where one's `remove_dir_all` deletes the other's
/// certificate partway through its own test.
fn cert_dir(host: &str) -> std::path::PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("ztgw-gw-tls-{nanos}-{seq}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let kp = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec![host.to_string()]).unwrap();
    let cert = params.self_signed(&kp).unwrap();
    std::fs::write(dir.join("site.pem"), cert.pem()).unwrap();
    std::fs::write(dir.join("site.key"), kp.serialize_pem()).unwrap();
    dir
}

/// A config that terminates TLS and proxies `/api` to `upstream`.
fn config_for(cert_dir: &std::path::Path, upstream: std::net::SocketAddr) -> Config {
    let text = format!(
        r#"
[server]
bind = "127.0.0.1:0"
request_timeout_secs = 5
[server.tls]
cert_dir = "{}"

[identity]
mode = "disabled"

[[routes]]
name = "api"
upstream = "http://{upstream}"

[[policies]]
name = "allow-all"
route = "api"
effect = "allow"
"#,
        cert_dir.display()
    );
    Config::from_toml(&text).unwrap()
}

/// Run the gateway's data plane behind TLS and return its address.
async fn serve_tls(config: Config) -> std::net::SocketAddr {
    // Read the bind address before the config is moved into the gateway,
    // whose `config` field is private.
    let bind = config.server.bind.clone();
    let tls_config = config.server.tls.clone().unwrap();
    let terminator = Arc::new(TlsTerminator::new(&tls_config).unwrap());
    let gateway = Arc::new(
        ztgw_gateway::server::Gateway::new(config, Auditor::new(Box::new(std::io::sink())))
            .unwrap(),
    );

    let listener = tokio::net::TcpListener::bind(bind).await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                return;
            };
            // A client that cannot complete a handshake is dropped.
            let Ok(tls_stream) = terminator.accept(stream).await else {
                continue;
            };
            let gw = Arc::clone(&gateway);
            tokio::spawn(async move {
                let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                let service =
                    hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                        let gw = Arc::clone(&gw);
                        async move {
                            let (parts, body) = req.into_parts();
                            let req = Request::from_parts(parts, body.boxed());
                            Ok::<_, std::convert::Infallible>(gw.handle(req, Some(peer)).await)
                        }
                    });
                let io = hyper_util::rt::TokioIo::new(tls_stream);
                let _ = builder.serve_connection(io, service).await;
            });
        }
    });
    addr
}

/// A full HTTPS request: handshake, routing, policy, and proxying.
#[tokio::test]
async fn an_https_request_is_proxied_end_to_end() {
    let upstream = spawn_upstream().await;
    let dir = cert_dir("localhost");
    let config = config_for(&dir, upstream);
    let addr = serve_tls(config).await;

    // The client trusts exactly the certificate the gateway presents.
    let cert_pem = std::fs::read_to_string(dir.join("site.pem")).unwrap();
    use rustls_pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    let der = rustls::pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .next()
        .and_then(Result::ok)
        .unwrap();
    roots.add(der).unwrap();

    let client_cfg = rustls::client::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));

    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let tls = connector.connect(name, tcp).await.unwrap();

    // A real HTTP request, sent over the encrypted stream.
    let (mut reader, mut writer) = tokio::io::split(tls);
    let req = "GET /api HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n";
    writer.write_all(req.as_bytes()).await.unwrap();
    // Deliberately no `shutdown`: closing the write half of a TLS stream sends
    // close_notify, which can tear down the shared connection before the
    // response arrives. `connection: close` makes the server hang up instead.
    writer.flush().await.unwrap();

    let mut resp = Vec::new();
    // The gateway closes the connection once it has answered, and rustls
    // reports the absent close_notify as an error. The response bytes are
    // already read by that point, so only a genuinely empty read is fatal.
    let read = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        reader.read_to_end(&mut resp),
    )
    .await;
    assert!(read.is_ok(), "timed out waiting for the gateway response");
    assert!(!resp.is_empty(), "no response bytes were read at all");
    let resp = String::from_utf8_lossy(&resp).to_string();

    assert!(
        resp.starts_with("HTTP/1.1 200"),
        "expected 200, got: {resp}"
    );
    assert!(resp.contains("upstream-ok"), "body missing: {resp}");

    let _ = std::fs::remove_dir_all(&dir);
}

/// A TLS listener must not answer plaintext HTTP.
#[tokio::test]
async fn plain_http_on_a_tls_listener_fails() {
    let upstream = spawn_upstream().await;
    let dir = cert_dir("localhost");
    let config = config_for(&dir, upstream);
    let addr = serve_tls(config).await;

    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = "GET /api HTTP/1.1\r\nhost: localhost\r\n\r\n";
    stream.write_all(req.as_bytes()).await.unwrap();

    // The server waits for a TLS ClientHello. What it sends back must not be
    // an HTTP response; a TLS alert is the correct answer to plaintext on a
    // TLS port, so its presence is expected rather than a failure.
    let mut buf = vec![0u8; 64];
    let read =
        tokio::time::timeout(std::time::Duration::from_millis(500), stream.read(&mut buf)).await;
    match read {
        // Timed out, or the peer closed: both mean no plaintext was served.
        Err(_) | Ok(Err(_)) | Ok(Ok(0)) => {}
        Ok(Ok(_)) => {
            let head = String::from_utf8_lossy(&buf).to_string();
            assert!(
                !head.starts_with("HTTP/"),
                "a TLS listener must not answer plaintext HTTP, got: {head:?}"
            );
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// The ACME challenge path must be served on the redirect listener, and
/// everything else redirected to HTTPS.
#[tokio::test]
async fn the_redirect_listener_serves_challenges_and_redirects() {
    let dir = temp_challenge_dir();
    std::fs::write(dir.join("token123"), "key-authorization-value").unwrap();

    // A challenge request is served, not redirected.
    let req = Request::builder()
        .uri("/.well-known/acme-challenge/token123")
        .body(())
        .unwrap();
    let resp = ztgw_gateway::tls::redirect_response(&req, &dir);
    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(
        collect(resp).await,
        "key-authorization-value",
        "challenge body must be the token value"
    );

    // An unknown token is a 404, not a directory read.
    let req = Request::builder()
        .uri("/.well-known/acme-challenge/nope")
        .body(())
        .unwrap();
    let resp = ztgw_gateway::tls::redirect_response(&req, &dir);
    assert_eq!(resp.status(), http::StatusCode::NOT_FOUND);

    // Path traversal must not escape the challenge directory.
    for evil in [
        "/.well-known/acme-challenge/../../etc/passwd",
        "/.well-known/acme-challenge/..%2f..%2fetc",
    ] {
        let req = Request::builder().uri(evil).body(()).unwrap();
        let resp = ztgw_gateway::tls::redirect_response(&req, &dir);
        assert_ne!(
            resp.status(),
            http::StatusCode::OK,
            "traversal must not be served: {evil}"
        );
    }

    // Ordinary traffic is redirected to HTTPS, preserving path and query.
    let req = Request::builder()
        .uri("/api/users?page=2")
        .header(http::header::HOST, "app.example.com")
        .body(())
        .unwrap();
    let resp = ztgw_gateway::tls::redirect_response(&req, &dir);
    assert_eq!(resp.status(), http::StatusCode::MOVED_PERMANENTLY);
    assert_eq!(
        resp.headers().get(http::header::LOCATION).unwrap(),
        "https://app.example.com/api/users?page=2"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

async fn collect(resp: http::Response<ztgw_gateway::proxy::GatewayBody>) -> String {
    use http_body_util::BodyExt;
    resp.into_body()
        .collect()
        .await
        .map(|b| String::from_utf8_lossy(&b.to_bytes()).to_string())
        .unwrap_or_default()
}

fn temp_challenge_dir() -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("ztgw-challenge-{nanos}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

// --- Bootstrapping: starting with no certificate at all -------------------
//
// A fresh deployment has an empty certificate directory, and HTTP-01 issuance
// depends on the gateway being up to answer the CA on port 80. These pin the
// behaviour that makes first issuance possible, and the boundary that keeps it
// from degrading into "start up no matter what".

/// An empty certificate directory must not stop the gateway from starting.
///
/// This is the state every fresh deployment is in. Were it fatal, the gateway
/// would never come up to serve the ACME challenge on port 80 that was supposed
/// to give it a certificate, and HTTP-01 could never bootstrap.
#[test]
fn a_gateway_starts_with_an_empty_certificate_directory() {
    let dir = empty_dir("bootstrap-empty");
    let tls = tls_config_for(&dir);

    let terminator = TlsTerminator::new(&tls);
    assert!(
        terminator.is_ok(),
        "an empty cert dir must not stop startup, or port 80 never answers the CA: {:?}",
        terminator.err()
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// The same for a directory that does not exist yet.
///
/// `ztgw-keyd` creates it, but it may not have run yet, and the gateway must
/// not care.
#[test]
fn a_gateway_starts_when_the_certificate_directory_does_not_exist() {
    let dir = empty_dir("bootstrap-missing");
    let _ = std::fs::remove_dir_all(&dir);
    let tls = tls_config_for(&dir);

    let terminator = TlsTerminator::new(&tls);
    assert!(
        terminator.is_ok(),
        "a missing cert dir must not stop startup: {:?}",
        terminator.err()
    );
}

/// Tolerating "nothing issued yet" must not become tolerating "broken".
///
/// A certificate that is present but unusable is a misconfiguration. Starting
/// anyway would serve no TLS behind a listener that looks perfectly healthy.
#[test]
fn a_corrupt_certificate_still_stops_startup() {
    let dir = empty_dir("bootstrap-corrupt");
    std::fs::write(dir.join("site.pem"), "not a certificate\n").unwrap();
    std::fs::write(dir.join("site.key"), "not a key\n").unwrap();
    let tls = tls_config_for(&dir);

    assert!(
        TlsTerminator::new(&tls).is_err(),
        "a certificate that cannot be parsed must still fail startup"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Starting empty is only half the fix; the bootstrap has to *complete*.
///
/// A certificate written after startup must be served without a restart,
/// because on a fresh deployment there is nothing to restart into.
#[tokio::test]
async fn a_certificate_issued_after_startup_is_served_without_a_restart() {
    let dir = empty_dir("bootstrap-late");

    // Built up front so the client can be told to trust it, but deliberately
    // left off disk: the gateway has to start without it.
    let kp = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    let cert = params.self_signed(&kp).unwrap();

    let terminator = Arc::new(TlsTerminator::new(&tls_config_for(&dir)).unwrap());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let term = Arc::clone(&terminator);
    tokio::spawn(async move {
        // One handshake before the certificate exists, one after.
        for _ in 0..2 {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let _ = term.accept(stream).await;
        }
    });

    let client = client_trusting(&cert.pem());

    // Nothing on disk: there is no certificate to present, so the handshake
    // cannot complete.
    assert!(
        handshake(addr, &client, "localhost").await.is_err(),
        "a gateway holding no certificates must not complete a handshake"
    );

    // ztgw-keyd issues the certificate.
    std::fs::write(dir.join("site.pem"), cert.pem()).unwrap();
    std::fs::write(dir.join("site.key"), kp.serialize_pem()).unwrap();
    // The reload task does this on its own within its poll interval; calling it
    // here keeps the test off the timer.
    terminator.reload();

    assert!(
        handshake(addr, &client, "localhost").await.is_ok(),
        "a certificate issued after startup must be served without a restart"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// An empty, uniquely named temporary directory.
fn empty_dir(label: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("ztgw-{label}-{nanos}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A TLS configuration pointing at `dir`.
fn tls_config_for(dir: &std::path::Path) -> ztgw_config::TlsConfig {
    ztgw_config::TlsConfig {
        cert_dir: dir.display().to_string(),
        redirect_bind: None,
        challenge_dir: "/tmp/ztgw-test-challenge".to_string(),
    }
}

/// A client configuration that trusts exactly `cert_pem`.
fn client_trusting(cert_pem: &str) -> tokio_rustls::TlsConnector {
    use rustls_pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    let der = rustls::pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .next()
        .and_then(Result::ok)
        .unwrap();
    roots.add(der).unwrap();

    let cfg = rustls::client::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}

/// Attempt one TLS handshake to `addr`, reporting whether it completed.
async fn handshake(
    addr: std::net::SocketAddr,
    client: &tokio_rustls::TlsConnector,
    name: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let tcp = tokio::net::TcpStream::connect(addr).await?;
    // Owned rather than borrowed: `timeout` requires a `'static` future, and a
    // `ServerName` parsed from `&str` would borrow the parameter.
    let name = rustls::pki_types::ServerName::try_from(name.to_string())?;
    // Bounded so a server that never answers fails the test rather than
    // hanging it.
    let _tls = tokio::time::timeout(std::time::Duration::from_secs(5), client.connect(name, tcp))
        .await
        .map_err(|_| "handshake timed out")??;
    Ok(())
}
