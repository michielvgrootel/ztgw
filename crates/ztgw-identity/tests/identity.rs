//! JWT verification and principal extraction.

// Tests unwrap freely: a broken fixture should fail loudly with the clearest
// possible message. The workspace restriction lints keep panics out of
// *shipped* code, where an `unwrap` on attacker input is a denial of service.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use http::HeaderMap;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::{Value, json};

use ztgw_config::Config;
use ztgw_identity::Authenticator;

const SECRET: &str = "test-secret-that-is-long-enough";

/// Seconds from the epoch 300s from now, for a token that is not expired.
fn soon() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 300
}

/// Build an authenticator from an inline identity section.
fn authenticator(identity: &str) -> Authenticator {
    let text =
        format!("[identity]\n{identity}\n\n[[routes]]\nname = \"api\"\nupstream = \"http://x\"\n");
    let config = Config::from_toml(&text).expect("identity config must parse");
    Authenticator::new(&config.identity).expect("authenticator must build")
}

fn jwt(claims: Value) -> String {
    encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(SECRET.as_bytes()).unwrap(),
    )
    .expect("token must encode")
}

fn valid_claims() -> Value {
    json!({ "sub": "alice", "exp": soon(), "groups": ["admins", "users"] })
}

fn headers_with(value: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("authorization", value.parse().expect("valid header value"));
    headers
}

#[test]
fn verifies_a_valid_token_into_a_principal() {
    let auth = authenticator(&format!("secret = \"{SECRET}\""));
    let principal = auth
        .authenticate(&jwt(valid_claims()))
        .expect("must verify");

    assert_eq!(principal.subject, "alice");
    assert_eq!(
        principal.groups,
        vec!["admins".to_string(), "users".to_string()]
    );
}

#[test]
fn rejects_an_expired_token() {
    let auth = authenticator(&format!("secret = \"{SECRET}\""));
    let err = auth
        .authenticate(&jwt(json!({ "sub": "alice", "exp": 1_000_000 })))
        .unwrap_err();
    assert!(err.to_string().contains("ExpiredSignature"), "got: {err}");
}

#[test]
fn rejects_a_token_missing_required_claims() {
    let auth = authenticator(&format!("secret = \"{SECRET}\""));

    // `exp` is a required spec claim.
    let err = auth
        .authenticate(&jwt(json!({ "sub": "alice" })))
        .unwrap_err();
    assert!(
        err.to_string().contains("Missing required claim"),
        "got: {err}"
    );

    // `sub` is required by the gateway itself.
    let err = auth
        .authenticate(&jwt(json!({ "exp": soon() })))
        .unwrap_err();
    assert!(err.to_string().contains("no `sub` claim"), "got: {err}");
}

#[test]
fn rejects_a_token_signed_with_the_wrong_key() {
    let auth = authenticator(&format!("secret = \"{SECRET}\""));
    let token = encode(
        &Header::new(Algorithm::HS256),
        &valid_claims(),
        &EncodingKey::from_secret(b"a-completely-different-secret").unwrap(),
    )
    .unwrap();

    assert!(auth.authenticate(&token).is_err());
}

#[test]
fn rejects_an_algorithm_outside_the_accepted_set() {
    // With only HS512 configured, an HS256 token must be refused even though
    // it is structurally valid. This is the algorithm-confusion defence.
    let auth = authenticator("secret = \"unused\"\nalgorithms = [\"HS512\"]\n");
    let err = auth.authenticate(&jwt(valid_claims())).unwrap_err();
    assert!(err.to_string().contains("not accepted"), "got: {err}");

    // The same token verifies once HS256 is accepted.
    let auth = authenticator(&format!(
        "secret = \"{SECRET}\"\nalgorithms = [\"HS256\"]\n"
    ));
    assert!(auth.authenticate(&jwt(valid_claims())).is_ok());
}

#[test]
fn reads_groups_from_a_configured_claim() {
    let auth = authenticator(&format!("secret = \"{SECRET}\"\ngroups_claim = \"roles\""));
    let claims = json!({
        "sub": "bob",
        "exp": soon(),
        "groups": ["ignored"],
        "roles": ["platform-admins"],
    });

    let principal = auth.authenticate(&jwt(claims)).unwrap();
    assert_eq!(principal.groups, vec!["platform-admins".to_string()]);
}

#[test]
fn reads_nested_device_posture() {
    let auth = authenticator(&format!("secret = \"{SECRET}\""));
    let claims = json!({
        "sub": "alice",
        "exp": soon(),
        "device": { "managed_device": true, "disk_encrypted": true, "mfa": false },
    });

    let principal = auth.authenticate(&jwt(claims)).unwrap();
    assert_eq!(principal.posture.managed_device, Some(true));
    assert_eq!(principal.posture.disk_encrypted, Some(true));
    assert_eq!(principal.posture.mfa, Some(false));
    // Unmentioned posture stays unknown rather than becoming false.
    assert_eq!(principal.posture.compliant, None);
}

#[test]
fn extract_token_requires_the_configured_scheme() {
    let auth = authenticator(&format!("secret = \"{SECRET}\""));

    // Missing header.
    assert!(auth.extract_token(&HeaderMap::new()).is_err());
    // Wrong scheme.
    assert!(auth.extract_token(&headers_with("Basic abc")).is_err());
    // A bare token with no scheme.
    assert!(auth.extract_token(&headers_with("abc.def.ghi")).is_err());

    // Case-insensitive scheme, and surrounding whitespace is tolerated.
    let headers = headers_with("bearer   abc.def.ghi  ");
    assert_eq!(auth.extract_token(&headers).unwrap(), "abc.def.ghi");

    // An empty credential is not a token.
    assert!(auth.extract_token(&headers_with("Bearer")).is_err());
}

#[test]
fn honours_a_custom_header_and_prefix() {
    let auth = authenticator(&format!(
        "secret = \"{SECRET}\"\nheader = \"x-api-key\"\nprefix = \"Token\""
    ));

    assert!(
        auth.extract_token(&headers_with("Token abc.def.ghi"))
            .is_err()
    );

    let mut headers = HeaderMap::new();
    headers.insert("x-api-key", "Token abc.def.ghi".parse().unwrap());
    assert_eq!(auth.extract_token(&headers).unwrap(), "abc.def.ghi");
}
