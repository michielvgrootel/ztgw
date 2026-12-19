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
fn cert_dir(host: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("ztgw-gw-tls-{nanos}"));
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
