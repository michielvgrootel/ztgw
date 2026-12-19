//! Request rewriting and header handling.

// Tests unwrap freely: a broken fixture should fail loudly with the clearest
// possible message. The workspace restriction lints keep panics out of
// *shipped* code, where an `unwrap` on attacker input is a denial of service.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::task::Waker;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, StatusCode, Uri};
use http_body::Body as _;
use http_body_util::BodyExt;

use ztgw_gateway::proxy::{
    AUTHORIZATION, FORWARD_GROUPS, FORWARD_POLICY, FORWARD_SUBJECT, HOP_BY_HOP, StaticBody,
    add_forwarded_headers, add_identity_headers, build_upstream_uri, rewrite_path, scrub_headers,
    text_response,
};

/// A waker that never fires; the bodies under test never park.
fn waker() -> &'static Waker {
    Waker::noop()
}

#[test]
fn scrub_removes_hop_by_hop_and_credential_headers() {
    let mut headers = HeaderMap::new();
    headers.insert("connection", HeaderValue::from_static("keep-alive"));
    headers.insert("host", HeaderValue::from_static("public.example"));
    headers.insert("te", HeaderValue::from_static("trailers"));
    headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer secret"));
    headers.insert("content-type", HeaderValue::from_static("text/plain"));

    scrub_headers(&mut headers);

    for name in HOP_BY_HOP.iter() {
        assert!(
            headers.get(*name).is_none(),
            "{name} should have been stripped"
        );
    }
    assert!(
        headers.get(AUTHORIZATION).is_none(),
        "credential must not leak"
    );
    // Ordinary headers survive.
    assert!(headers.get("content-type").is_some());
}

#[test]
fn forwarded_for_appends_rather_than_overwrites() {
    let mut headers = HeaderMap::new();
    headers.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.7"));
    add_forwarded_headers(&mut headers, Some("198.51.100.1".parse().unwrap()), None);

    assert_eq!(
        headers.get("x-forwarded-for").unwrap().to_str().unwrap(),
        "203.0.113.7, 198.51.100.1"
    );
}

#[test]
fn forwarded_for_is_set_when_absent() {
    let mut headers = HeaderMap::new();
    add_forwarded_headers(&mut headers, Some("198.51.100.1".parse().unwrap()), None);
    assert_eq!(
        headers.get("x-forwarded-for").unwrap().to_str().unwrap(),
        "198.51.100.1"
    );
}

#[test]
fn forwarded_host_records_the_original_host() {
    let mut headers = HeaderMap::new();
    add_forwarded_headers(&mut headers, None, Some("public.example"));
    assert_eq!(
        headers.get("x-forwarded-host").unwrap().to_str().unwrap(),
        "public.example"
    );
}

#[test]
fn identity_headers_describe_the_verified_caller() {
    let mut headers = HeaderMap::new();
    let groups = vec!["admins".to_string(), "users".to_string()];
    add_identity_headers(&mut headers, "alice", &groups, "api-admin");

    assert_eq!(
        headers.get(FORWARD_SUBJECT).unwrap().to_str().unwrap(),
        "alice"
    );
    assert_eq!(
        headers.get(FORWARD_GROUPS).unwrap().to_str().unwrap(),
        "admins,users"
    );
    assert_eq!(
        headers.get(FORWARD_POLICY).unwrap().to_str().unwrap(),
        "api-admin"
    );
}

#[test]
fn rewrite_path_passes_through_without_a_prefix() {
    assert_eq!(rewrite_path(None, true, "/api/x"), "/api/x");
    assert_eq!(rewrite_path(Some("/api"), false, "/api/x"), "/api/x");
    // "/" is not a meaningful prefix to strip.
    assert_eq!(rewrite_path(Some("/"), true, "/x"), "/x");
}

#[test]
fn rewrite_path_strips_the_matched_prefix() {
    assert_eq!(rewrite_path(Some("/api"), true, "/api/users"), "/users");
    // Stripping the whole path still leaves a valid path.
    assert_eq!(rewrite_path(Some("/api"), true, "/api"), "/");
    // A prefix that does not match is left alone.
    assert_eq!(rewrite_path(Some("/api"), true, "/other"), "/other");
    // A partial-segment match must NOT strip: "/api" must not touch "/apiv2/x".
    assert_eq!(rewrite_path(Some("/api"), true, "/apiv2/x"), "/apiv2/x");
    // A deeper prefix still strips correctly.
    assert_eq!(
        rewrite_path(Some("/api/v2"), true, "/api/v2/users"),
        "/users"
    );
}

#[test]
fn upstream_uri_replaces_authority_and_keeps_path() {
    let base: Uri = "http://127.0.0.1:3000".parse().unwrap();
    let uri = build_upstream_uri(&base, None, false, "/api/users", None).unwrap();

    assert_eq!(uri.scheme(), Some(&http::uri::Scheme::HTTP));
    assert_eq!(uri.authority().unwrap().as_str(), "127.0.0.1:3000");
    assert_eq!(uri.path(), "/api/users");
    assert_eq!(uri.query(), None);
}

#[test]
fn upstream_uri_applies_prefix_and_strip() {
    let base: Uri = "http://127.0.0.1:3000".parse().unwrap();

    let kept = build_upstream_uri(&base, Some("/api"), false, "/api/users", None).unwrap();
    assert_eq!(kept.path(), "/api/users");

    let stripped = build_upstream_uri(&base, Some("/api"), true, "/api/users", None).unwrap();
    assert_eq!(stripped.path(), "/users");
}

#[test]
fn upstream_uri_preserves_the_query_string() {
    let base: Uri = "http://127.0.0.1:3000".parse().unwrap();
    let uri = build_upstream_uri(&base, None, false, "/api/x", Some("a=1&b=2")).unwrap();
    assert_eq!(uri.query(), Some("a=1&b=2"));
}

#[test]
fn upstream_uri_rejects_a_base_without_authority() {
    let base: Uri = "/relative".parse().unwrap();
    assert!(build_upstream_uri(&base, None, false, "/x", None).is_none());
}

#[tokio::test]
async fn text_response_body_round_trips() {
    let response = text_response(StatusCode::FORBIDDEN, "access denied");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let collected = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(collected, Bytes::from_static(b"access denied"));
}

#[tokio::test]
async fn static_body_reports_its_size_and_ends_once() {
    let mut body = StaticBody::new("hello");
    assert_eq!(body.size_hint().exact(), Some(5));
    assert!(!body.is_end_stream());

    let mut cx = std::task::Context::from_waker(waker());
    let frame = std::pin::Pin::new(&mut body).poll_frame(&mut cx);
    assert!(
        matches!(frame, std::task::Poll::Ready(Some(Ok(_)))),
        "first poll must yield the frame"
    );
    assert!(body.is_end_stream());

    // A second poll must end the stream rather than repeat the frame.
    let again = std::pin::Pin::new(&mut body).poll_frame(&mut cx);
    assert!(
        matches!(again, std::task::Poll::Ready(None)),
        "body must not repeat its frame"
    );
}
