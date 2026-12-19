//! Forwarding an authenticated request to its upstream service.
//!
//! The gateway never leaks the caller's credential onward. It strips the
//! inbound `Authorization` header and replaces it with headers describing the
//! verified identity, so upstreams trust the gateway rather than the token.

use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, StatusCode, Uri};
use http_body_util::BodyExt;

/// Headers that describe a single transport hop and must not be forwarded.
pub const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "host",
    "upgrade",
];

/// The credential header, removed before forwarding.
pub const AUTHORIZATION: &str = "authorization";

/// Header carrying the verified subject to the upstream.
pub const FORWARD_SUBJECT: &str = "x-ztgw-subject";

/// Header carrying the verified groups as a comma separated list.
pub const FORWARD_GROUPS: &str = "x-ztgw-groups";

/// Header carrying the policy that granted access.
pub const FORWARD_POLICY: &str = "x-ztgw-policy";

/// Remove hop-by-hop headers and the caller's credential.
pub fn scrub_headers(headers: &mut HeaderMap) {
    for name in HOP_BY_HOP.iter().copied().chain([AUTHORIZATION]) {
        if let Ok(name) = HeaderName::from_bytes(name.as_bytes()) {
            headers.remove(name);
        }
    }
}

/// Insert a header, ignoring values the HTTP model would reject.
fn insert(headers: &mut HeaderMap, name: &'static str, value: String) {
    if let Ok(value) = HeaderValue::from_str(&value) {
        headers.insert(name, value);
    }
}

/// Record the original client and host for the upstream.
pub fn add_forwarded_headers(
    headers: &mut HeaderMap,
    client_ip: Option<std::net::IpAddr>,
    original_host: Option<&str>,
) {
    if let Some(ip) = client_ip {
        // Append rather than overwrite so a chain of proxies stays intact.
        match headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            Some(existing) => insert(headers, "x-forwarded-for", format!("{existing}, {ip}")),
            None => insert(headers, "x-forwarded-for", ip.to_string()),
        }
    }
    if let Some(host) = original_host {
        insert(headers, "x-forwarded-host", host.to_string());
    }
}

/// Attach the verified identity to the outbound request.
pub fn add_identity_headers(
    headers: &mut HeaderMap,
    subject: &str,
    groups: &[String],
    policy: &str,
) {
    insert(headers, FORWARD_SUBJECT, subject.to_string());
    insert(headers, FORWARD_GROUPS, groups.join(","));
    insert(headers, FORWARD_POLICY, policy.to_string());
}

/// Rebuild the request path, optionally removing the matched route prefix.
pub fn rewrite_path(prefix: Option<&str>, strip: bool, path: &str) -> String {
    let Some(prefix) = prefix else {
        return path.to_string();
    };
    if !strip || prefix == "/" {
        return path.to_string();
    }
    // Only strip on a segment boundary: "/api" must never rewrite "/apiv2/x",
    // and a path that does not carry the prefix must be forwarded unchanged.
    match path.strip_prefix(prefix) {
        // "/api" out of "/api/users" -> "/users"
        Some(rest) if rest.starts_with('/') => rest.to_string(),
        // "/api" out of "/api" -> "/" is still a valid path.
        Some("") => "/".to_string(),
        // No match, or a partial-segment match: leave the path alone.
        _ => path.to_string(),
    }
}

/// Build the absolute URI for the upstream.
///
/// Returns `None` when the base has no authority or the rewritten path cannot
/// be represented as a URI. Configuration validation rejects the first case at
/// startup, so `None` here means the inbound request was malformed.
pub fn build_upstream_uri(
    base: &Uri,
    prefix: Option<&str>,
    strip: bool,
    path: &str,
    query: Option<&str>,
) -> Option<Uri> {
    let path = rewrite_path(prefix, strip, path);
    let suffix = match query {
        Some(q) => format!("?{q}"),
        None => String::new(),
    };
    let authority = base.authority()?;
    let scheme = base
        .scheme()
        .map(http::uri::Scheme::as_str)
        .unwrap_or("http");

    // Re-parsing the assembled string is the only public way to combine a
    // known authority with a path that came from a different request.
    format!("{scheme}://{authority}{path}{suffix}").parse().ok()
}

/// The boxed body used for every gateway response.
pub type GatewayBody = http_body_util::combinators::BoxBody<Bytes, hyper::Error>;

/// A fixed body that never fails, used for gateway generated responses.
#[derive(Debug, Clone)]
pub struct StaticBody {
    bytes: Bytes,
    sent: bool,
}

impl StaticBody {
    /// Create a body from a string.
    pub fn new(message: &str) -> Self {
        Self {
            bytes: Bytes::from(message.to_string()),
            sent: false,
        }
    }
}

impl http_body::Body for StaticBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, hyper::Error>>> {
        if self.sent {
            return std::task::Poll::Ready(None);
        }
        self.sent = true;
        std::task::Poll::Ready(Some(Ok(http_body::Frame::data(std::mem::take(
            &mut self.bytes,
        )))))
    }

    fn is_end_stream(&self) -> bool {
        self.sent
    }

    fn size_hint(&self) -> http_body::SizeHint {
        if self.sent {
            http_body::SizeHint::new()
        } else {
            http_body::SizeHint::with_exact(self.bytes.len() as u64)
        }
    }
}

/// Build a plain text body for gateway generated responses.
pub fn text_body(message: &str) -> GatewayBody {
    StaticBody::new(message).boxed()
}

/// Build a response with a plain text body and the given status.
pub fn text_response(status: StatusCode, message: &str) -> http::Response<GatewayBody> {
    http::Response::builder()
        .status(status)
        .body(text_body(message))
        .unwrap_or_else(|_| http::Response::new(text_body(message)))
}
