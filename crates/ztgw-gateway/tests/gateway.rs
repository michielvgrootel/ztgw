//! End-to-end tests: a real upstream behind a real gateway.

// Tests unwrap freely: a broken fixture should fail loudly with the clearest
// possible message. The workspace restriction lints keep panics out of
// *shipped* code, where an `unwrap` on attacker input is a denial of service.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use bytes::Bytes;
use http::{Request, Response, StatusCode, header::CONTENT_TYPE};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::{Value, json};
use std::net::SocketAddr;

use ztgw_config::{Config, RateLimitConfig};
use ztgw_gateway::audit::Auditor;
use ztgw_gateway::proxy;
use ztgw_gateway::server::Gateway;

const SECRET: &str = "e2e-secret-that-is-long-enough";

/// An echo upstream that reports what it actually received.
async fn spawn_upstream() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let service = service_fn(|req: Request<Incoming>| async move {
                    let (parts, body) = req.into_parts();
                    let bytes = body.collect().await.unwrap().to_bytes();
                    let hdr = |name: &str| {
                        parts
                            .headers
                            .get(name)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned)
                    };
                    let payload = json!({
                        "path": parts.uri.path(),
                        "query": parts.uri.query(),
                        "subject": hdr("x-ztgw-subject"),
                        "groups": hdr("x-ztgw-groups"),
                        "policy": hdr("x-ztgw-policy"),
                        "authorization": hdr("authorization"),
                        "body": String::from_utf8_lossy(&bytes),
                    });
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(CONTENT_TYPE, "application/json")
                            .body(Full::new(Bytes::from(payload.to_string())))
                            .unwrap(),
                    )
                });
                let _ = http1::Builder::new().serve_connection(io, service).await;
            });
        }
    });

    format!("http://{addr}")
}

fn config_for(upstream: &str) -> Config {
    Config::from_toml(&format!(
        r#"
[identity]
secret = "{SECRET}"

[[routes]]
name = "api"
upstream = "{upstream}"
[routes.match]
path_prefix = "/api"

[[routes]]
name = "assets"
upstream = "{upstream}"
strip_prefix = true
[routes.match]
path_prefix = "/assets"

[[policies]]
name = "admins-only"
route = "api"
effect = "allow"
groups = ["admins"]

[[policies]]
name = "staff-allow"
route = "api"
effect = "allow"
groups = ["staff"]

[[policies]]
name = "contractor-deny"
route = "api"
effect = "deny"
groups = ["contractors"]

# Without an explicit allow this route would default-deny, which is correct
# but would hide the path-rewrite behaviour under test.
[[policies]]
name = "assets-open"
route = "assets"
effect = "allow"
"#
    ))
    .expect("config must parse")
}

fn gateway(upstream: &str) -> Gateway {
    Gateway::new(
        config_for(upstream),
        Auditor::new(Box::new(std::io::sink())),
    )
    .expect("gateway must build")
}

fn jwt(groups: &[&str]) -> String {
    let claims = json!({
        "sub": "alice",
        "exp": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() + 300,
        "groups": groups,
    });
    encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(SECRET.as_bytes()).unwrap(),
    )
    .unwrap()
}

fn request(method: &str, uri: &str, token: Option<&str>) -> Request<proxy::GatewayBody> {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    builder.body(proxy::text_body("")).unwrap()
}

/// Drain the response body to JSON.
async fn json_of(response: Response<proxy::GatewayBody>) -> Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).expect("upstream must return JSON")
}

#[tokio::test]
async fn missing_credential_is_unauthorized() {
    let upstream = spawn_upstream().await;
    let gw = gateway(&upstream);

    let response = gw.handle(request("GET", "/api/users", None), None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn bad_signature_is_unauthorized() {
    let upstream = spawn_upstream().await;
    let gw = gateway(&upstream);

    let token = encode(
        &Header::new(Algorithm::HS256),
        &json!({ "sub": "alice", "exp": 4_000_000_000i64 }),
        &EncodingKey::from_secret(b"wrong-secret-values-here").unwrap(),
    )
    .unwrap();

    let response = gw
        .handle(request("GET", "/api/users", Some(&token)), None)
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}
#[tokio::test]
async fn allowed_request_reaches_the_upstream() {
    let upstream = spawn_upstream().await;
    let gw = gateway(&upstream);

    let response = gw
        .handle(
            request("GET", "/api/users?page=2", Some(&jwt(&["admins", "users"]))),
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);

    let body = json_of(response).await;
    // The caller's credential never reaches the upstream.
    assert_eq!(body["authorization"], Value::Null);
    // The verified identity is forwarded instead.
    assert_eq!(body["subject"], "alice");
    assert_eq!(body["groups"], "admins,users");
    assert_eq!(body["policy"], "admins-only");
    // Path and query are preserved.
    assert_eq!(body["path"], "/api/users");
    assert_eq!(body["query"], "page=2");
}

#[tokio::test]
async fn strip_prefix_rewrites_the_upstream_path() {
    let upstream = spawn_upstream().await;
    let gw = gateway(&upstream);

    // The `assets` route strips "/assets" before forwarding.
    let response = gw
        .handle(
            request("GET", "/assets/img/logo.png", Some(&jwt(&["admins"]))),
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);

    let body = json_of(response).await;
    assert_eq!(body["path"], "/img/logo.png");
}

#[tokio::test]
async fn group_scoped_deny_does_not_block_an_allowed_group() {
    let upstream = spawn_upstream().await;
    let gw = gateway(&upstream);

    // Staff are covered by `staff-allow` and must not be caught by the
    // contractor deny — a group-scoped deny once matched everybody.
    let response = gw
        .handle(request("GET", "/api/x", Some(&jwt(&["staff"]))), None)
        .await;
    assert_eq!(response.status(), StatusCode::OK);

    // Contractors are still refused, by the explicit rule.
    let response = gw
        .handle(request("GET", "/api/x", Some(&jwt(&["contractors"]))), None)
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn unmatched_path_is_not_found() {
    let upstream = spawn_upstream().await;
    let gw = gateway(&upstream);

    let response = gw
        .handle(request("GET", "/nowhere", Some(&jwt(&["admins"]))), None)
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn metrics_count_each_outcome() {
    let upstream = spawn_upstream().await;
    let gw = gateway(&upstream);

    gw.handle(request("GET", "/api/x", None), None).await; // 401
    gw.handle(request("GET", "/api/x", Some(&jwt(&["users"]))), None)
        .await; // 403
    gw.handle(request("GET", "/nowhere", None), None).await; // 404
    gw.handle(request("GET", "/api/x", Some(&jwt(&["admins"]))), None)
        .await; // 200

    let rendered = gw.metrics().render();
    assert!(rendered.contains("ztgw_requests_total 4"), "{rendered}");
    assert!(rendered.contains("ztgw_allowed_total 1"), "{rendered}");
    assert!(rendered.contains("ztgw_denied_total 1"), "{rendered}");
    assert!(rendered.contains("ztgw_auth_failed_total 1"), "{rendered}");
    assert!(rendered.contains("ztgw_no_route_total 1"), "{rendered}");
}

#[tokio::test]
async fn upstream_failure_is_a_bad_gateway() {
    // Nothing is listening here, so the connection will be refused.
    let gw = gateway("http://127.0.0.1:1");

    let response = gw
        .handle(request("GET", "/api/x", Some(&jwt(&["admins"]))), None)
        .await;
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn authenticated_but_unruled_is_forbidden() {
    let upstream = spawn_upstream().await;
    let gw = gateway(&upstream);

    // Authenticated, but not in the `admins` group the only allow rule wants.
    let response = gw
        .handle(request("GET", "/api/users", Some(&jwt(&["users"]))), None)
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

/// A gateway with a tight per-client allowance, for exercising the limiter.
fn limited_gateway(upstream: &str, requests: u64, period_secs: u64) -> Gateway {
    let mut config = config_for(upstream);
    config.server.rate_limit = Some(RateLimitConfig {
        requests,
        period_secs,
    });
    Gateway::new(config, Auditor::new(Box::new(std::io::sink()))).expect("gateway must build")
}

#[tokio::test]
async fn a_flood_past_the_allowance_is_refused_with_too_many_requests() {
    let upstream = spawn_upstream().await;
    let gw = limited_gateway(&upstream, 3, 60);
    let peer: SocketAddr = "203.0.113.9:51234".parse().unwrap();

    // Three are inside the allowance. Each is unauthenticated, so each earns a
    // 401 — but each one is *processed*, which is the point.
    for _ in 0..3 {
        let response = gw.handle(request("GET", "/api/x", None), Some(peer)).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    // The fourth is refused before routing, so it never reaches authentication.
    let response = gw.handle(request("GET", "/api/x", None), Some(peer)).await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);

    let rendered = gw.metrics().render();
    assert!(
        rendered.contains("ztgw_rate_limited_total 1\n"),
        "{rendered}"
    );
    // Only the three requests that were let through reached authentication.
    // The refused one is counted as a request but never becomes an auth
    // failure, which is what "before routing" is supposed to mean.
    assert!(
        rendered.contains("ztgw_auth_failed_total 3\n"),
        "{rendered}"
    );
    assert!(rendered.contains("ztgw_requests_total 4\n"), "{rendered}");
}

#[tokio::test]
async fn the_allowance_is_per_client_address() {
    let upstream = spawn_upstream().await;
    let gw = limited_gateway(&upstream, 1, 60);

    let flooded: SocketAddr = "203.0.113.9:51234".parse().unwrap();
    gw.handle(request("GET", "/api/x", None), Some(flooded))
        .await;
    let response = gw
        .handle(request("GET", "/api/x", None), Some(flooded))
        .await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);

    // A different client is untouched by somebody else's flood.
    let bystander: SocketAddr = "203.0.113.10:51234".parse().unwrap();
    let response = gw
        .handle(request("GET", "/api/x", None), Some(bystander))
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_request_with_no_peer_address_is_not_limited() {
    let upstream = spawn_upstream().await;
    let gw = limited_gateway(&upstream, 1, 60);

    // There is no address to attribute the request to, so limiting it would
    // mean refusing traffic for want of information rather than for cause.
    for _ in 0..5 {
        let response = gw.handle(request("GET", "/api/x", None), None).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    assert!(
        gw.metrics()
            .render()
            .contains("ztgw_rate_limited_total 0\n"),
        "{}",
        gw.metrics().render()
    );
}
