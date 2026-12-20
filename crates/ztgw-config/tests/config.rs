//! Configuration parsing and validation.

// Tests unwrap freely: a broken fixture should fail loudly with the clearest
// possible message. The workspace restriction lints keep panics out of
// *shipped* code, where an `unwrap` on attacker input is a denial of service.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
// `std::env::set_var` is `unsafe` in edition 2024 because it races with other
// threads. A test process owns its environment and runs these serially, so
// this is the one place `unsafe` is acceptable. Production code forbids it.
#![allow(unsafe_code)]

use ztgw_config::Config;

/// A minimal but complete configuration used as a base for mutations.
fn base() -> String {
    r#"
[server]
bind = "127.0.0.1:8080"

[identity]
secret = "super-secret-value"

[[routes]]
name = "api"
upstream = "http://127.0.0.1:3000"
[routes.match]
path_prefix = "/api"
"#
    .to_string()
}

#[test]
fn parses_a_minimal_valid_config() {
    let config = Config::from_toml(&base()).expect("base config must parse");
    assert_eq!(config.routes.len(), 1);
    assert_eq!(config.routes[0].name, "api");
    assert_eq!(config.identity.header_name(), "authorization");
    assert_eq!(config.identity.prefix(), "Bearer");
    assert_eq!(config.identity.groups_claim(), "groups");
    assert_eq!(config.identity.leeway_secs(), 30);
}

#[test]
fn defaults_algorithm_to_hs256() {
    let config = Config::from_toml(&base()).unwrap();
    let algs = config.identity.algorithms().unwrap();
    assert_eq!(algs, vec![jsonwebtoken::Algorithm::HS256]);
}

#[test]
fn rejects_empty_routes() {
    let err = Config::from_toml("[identity]\nsecret = \"s\"\n").unwrap_err();
    assert!(err.to_string().contains("at least one"), "got: {err}");
}

#[test]
fn rejects_duplicate_route_names() {
    let text = format!(
        "{}\n[[routes]]\nname = \"api\"\nupstream = \"http://x\"\n",
        base()
    );
    let err = Config::from_toml(&text).unwrap_err();
    assert!(
        err.to_string().contains("duplicate route name"),
        "got: {err}"
    );
}

#[test]
fn rejects_blank_upstream() {
    let text = "[identity]\nsecret = \"s\"\n\n[[routes]]\nname = \"api\"\nupstream = \"   \"\n";
    let err = Config::from_toml(text).unwrap_err();
    assert!(
        err.to_string().contains("missing an `upstream`"),
        "got: {err}"
    );
}

#[test]
fn rejects_path_prefix_without_leading_slash() {
    let text = "[identity]\nsecret = \"s\"\n\n[[routes]]\nname = \"api\"\n\
                upstream = \"http://x\"\n[routes.match]\npath_prefix = \"api\"\n";
    let err = Config::from_toml(text).unwrap_err();
    assert!(
        err.to_string().contains("does not start with '/'"),
        "got: {err}"
    );
}

#[test]
fn rejects_policy_referencing_unknown_route() {
    let text = format!("{}\n[[policies]]\nname = \"p\"\nroute = \"nope\"\n", base());
    let err = Config::from_toml(&text).unwrap_err();
    assert!(err.to_string().contains("unknown route"), "got: {err}");
}

#[test]
fn rejects_unknown_top_level_field() {
    let text = format!("{}\nunexpected = true\n", base());
    assert!(Config::from_toml(&text).is_err());
}

#[test]
fn rejects_unknown_route_field() {
    let text = format!(
        "{}\n[[routes]]\nname = \"b\"\nupstream = \"http://x\"\nbogus = 1\n",
        base()
    );
    let err = Config::from_toml(&text).unwrap_err();
    assert!(err.to_string().contains("bogus"), "got: {err}");
}

#[test]
fn jwt_mode_requires_a_key() {
    // An explicit jwt mode with no key material must be refused, not defaulted.
    let text =
        "[identity]\nmode = \"jwt\"\n\n[[routes]]\nname = \"api\"\nupstream = \"http://x\"\n";
    let err = Config::from_toml(text).unwrap_err();
    assert!(err.to_string().contains("requires either"), "got: {err}");
}

#[test]
fn identity_section_is_mandatory() {
    let text = "[[routes]]\nname = \"api\"\nupstream = \"http://x\"\n";
    let err = Config::from_toml(text).unwrap_err();
    assert!(err.to_string().contains("identity"), "got: {err}");
}

#[test]
fn disabled_mode_needs_no_key() {
    let text =
        "[identity]\nmode = \"disabled\"\n\n[[routes]]\nname = \"api\"\nupstream = \"http://x\"\n";
    assert!(Config::from_toml(text).is_ok());
}

#[test]
fn rejects_unknown_algorithm() {
    let text = "[identity]\nsecret = \"s\"\nalgorithms = [\"ROT13\"]\n\n\
                [[routes]]\nname = \"api\"\nupstream = \"http://x\"\n";
    let err = Config::from_toml(text).unwrap_err();
    assert!(err.to_string().contains("unknown algorithm"), "got: {err}");
}

#[test]
fn match_route_prefers_the_first_match() {
    let text = "[identity]\nsecret = \"s\"\n\n\
                [[routes]]\nname = \"specific\"\nupstream = \"http://a\"\n\
                [routes.match]\npath_prefix = \"/api/admin\"\n\n\
                [[routes]]\nname = \"general\"\nupstream = \"http://b\"\n\
                [routes.match]\npath_prefix = \"/api\"\n";
    let config = Config::from_toml(text).unwrap();

    assert_eq!(
        config.match_route(None, "/api/admin/users").unwrap().name,
        "specific"
    );
    assert_eq!(
        config.match_route(None, "/api/other").unwrap().name,
        "general"
    );
    assert!(config.match_route(None, "/elsewhere").is_none());
}

#[test]
fn route_host_matching_ignores_case_and_port() {
    let text = "[identity]\nsecret = \"s\"\n\n\
                [[routes]]\nname = \"scoped\"\nupstream = \"http://x\"\n\
                [routes.match]\nhost = \"Example.COM\"\n";
    let config = Config::from_toml(text).unwrap();
    let route = &config.routes[0];

    assert!(route.matches(Some("example.com:8443"), "/"));
    assert!(route.matches(Some("EXAMPLE.COM"), "/"));
    // A different host, or no host at all, must not match.
    assert!(!route.matches(Some("other.com"), "/"));
    assert!(!route.matches(None, "/"));
}

#[test]
fn resolve_secret_reads_the_environment() {
    // Rust 2024 marks process-global mutation unsafe; tests own the process.
    unsafe { std::env::set_var("ZTG_TEST_SECRET", "from-env") };
    assert_eq!(
        ztgw_config::resolve_secret("env:ZTG_TEST_SECRET").unwrap(),
        "from-env"
    );
    assert!(ztgw_config::resolve_secret("env:ZTG_TEST_SECRET_ABSENT").is_err());
    // A literal passes through untouched.
    assert_eq!(ztgw_config::resolve_secret("plain").unwrap(), "plain");
}

/// The shipped example must stay valid as the schema evolves.
#[test]
fn example_config_parses() {
    // The example lives at the workspace root, two levels above this crate.
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ztgw.toml.example");
    let text = std::fs::read_to_string(&path).expect("example config must exist");
    // The example reads its secret from the environment, so set it for the parse.
    unsafe { std::env::set_var("ZTG_JWT_SECRET", "example-secret-value") };
    let config = Config::from_toml(&text).expect("example config must parse");
    assert_eq!(config.routes.len(), 2);
    assert_eq!(config.policies.len(), 4);
}

#[test]
fn tls_is_optional_and_defaults_to_plain_http() {
    // Omitting the section must leave the gateway speaking plain HTTP, so
    // existing deployments are unaffected by the feature.
    let text =
        "[identity]\nmode = \"disabled\"\n\n[[routes]]\nname = \"api\"\nupstream = \"http://x\"\n";
    let config = Config::from_toml(text).expect("config must parse");
    assert!(config.server.tls.is_none());
}

#[test]
fn a_tls_block_requires_a_certificate_directory() {
    let text = "[identity]\nmode = \"disabled\"\n\n[server.tls]\ncert_dir = \"\"\n\n[[routes]]\nname = \"api\"\nupstream = \"http://x\"\n";
    let err = Config::from_toml(text).unwrap_err();
    assert!(
        err.to_string().contains("cert_dir"),
        "the error must name the field, got: {err}"
    );
}

#[test]
fn a_tls_block_accepts_a_full_configuration() {
    let text = r#"
[identity]
mode = "disabled"

[server.tls]
cert_dir = "/etc/ztgw/certs"
redirect_bind = "0.0.0.0:80"
challenge_dir = "/run/ztgw/acme-challenge"

[[routes]]
name = "api"
upstream = "http://x"
"#;
    let config = Config::from_toml(text).expect("config must parse");
    let tls = config.server.tls.as_ref().expect("tls must be present");
    assert_eq!(tls.cert_dir, "/etc/ztgw/certs");
    assert_eq!(tls.redirect_bind.as_deref(), Some("0.0.0.0:80"));
}

#[test]
fn the_challenge_directory_defaults_when_omitted() {
    let text = "[identity]\nmode = \"disabled\"\n\n[server.tls]\ncert_dir = \"/etc/ztgw/certs\"\n\n[[routes]]\nname = \"api\"\nupstream = \"http://x\"\n";
    let config = Config::from_toml(text).expect("config must parse");
    let tls = config.server.tls.as_ref().expect("tls must be present");
    // A default exists so the common case does not need spelling out.
    assert!(tls.challenge_dir.contains("acme-challenge"));
    // The redirect listener is genuinely optional.
    assert!(tls.redirect_bind.is_none());
}
#[test]
fn rate_limiting_is_unlimited_when_the_block_is_omitted() {
    let config = Config::from_toml(&base()).expect("base config must parse");
    // No block means no limiter at all rather than a default one: an operator
    // who has not asked for limiting must not silently get it.
    assert!(config.server.rate_limit.is_none());
}

#[test]
fn a_rate_limit_block_is_parsed() {
    let text = r#"
[server]
bind = "127.0.0.1:8080"

[server.rate_limit]
requests = 120
period_secs = 30

[identity]
secret = "super-secret-value"

[[routes]]
name = "api"
upstream = "http://127.0.0.1:3000"
[routes.match]
path_prefix = "/api"
"#;
    let config = Config::from_toml(text).expect("config must parse");
    let rate = config.server.rate_limit.as_ref().expect("must be present");
    assert_eq!(rate.requests, 120);
    assert_eq!(rate.period_secs, 30);
}

#[test]
fn rate_limit_fields_fall_back_to_their_defaults() {
    // An empty block is legal. The defaults are a sane policy rather than a
    // zero allowance, which would reject everybody.
    let text = r#"
[server]
bind = "127.0.0.1:8080"

[server.rate_limit]

[identity]
secret = "super-secret-value"

[[routes]]
name = "api"
upstream = "http://127.0.0.1:3000"
[routes.match]
path_prefix = "/api"
"#;
    let config = Config::from_toml(text).expect("config must parse");
    let rate = config.server.rate_limit.as_ref().expect("must be present");
    assert_eq!(rate.requests, 600);
    assert_eq!(rate.period_secs, 60);
}

#[test]
fn an_unknown_rate_limit_field_is_rejected() {
    // Every section denies unknown fields, so a misspelled policy key fails at
    // load time rather than being silently ignored.
    let text = r#"
[server]
bind = "127.0.0.1:8080"

[server.rate_limit]
requests = 10
period_secs = 60
burst = 5

[identity]
secret = "super-secret-value"

[[routes]]
name = "api"
upstream = "http://127.0.0.1:3000"
[routes.match]
path_prefix = "/api"
"#;
    let err = Config::from_toml(text).unwrap_err();
    assert!(err.to_string().contains("burst"), "got: {err}");
}

#[test]
fn a_zero_request_allowance_is_rejected() {
    // `requests = 0` would admit the first request and then refuse every one
    // forever, which is an outage dressed up as a policy.
    let text = r#"
[server]
bind = "127.0.0.1:8080"

[server.rate_limit]
requests = 0

[identity]
secret = "super-secret-value"

[[routes]]
name = "api"
upstream = "http://127.0.0.1:3000"
[routes.match]
path_prefix = "/api"
"#;
    let err = Config::from_toml(text).unwrap_err();
    assert!(
        err.to_string().contains("requests must be greater than 0"),
        "got: {err}"
    );
}

#[test]
fn a_zero_period_is_rejected() {
    // A zero period would divide by zero when the refill rate is computed.
    let text = r#"
[server]
bind = "127.0.0.1:8080"

[server.rate_limit]
period_secs = 0

[identity]
secret = "super-secret-value"

[[routes]]
name = "api"
upstream = "http://127.0.0.1:3000"
[routes.match]
path_prefix = "/api"
"#;
    let err = Config::from_toml(text).unwrap_err();
    assert!(
        err.to_string()
            .contains("period_secs must be greater than 0"),
        "got: {err}"
    );
}

#[test]
fn a_document_survives_a_toml_round_trip() {
    // The admin plane persists edits by re-serializing the parsed document, so
    // anything it can express must come back unchanged. A nested `match` table
    // sitting alongside scalar fields is the shape most likely to break TOML
    // key ordering, so this fixture exercises it deliberately.
    let text = r#"
[server]
bind = "127.0.0.1:8080"
request_timeout_secs = 15

[identity]
mode = "disabled"

[[routes]]
name = "api"
upstream = "http://127.0.0.1:3000"
strip_prefix = true

[routes.match]
host = "api.example.com"
path_prefix = "/api"

[[policies]]
name = "staff"
effect = "allow"
route = "api"
groups = ["staff"]

[policies.require]
mfa = true
"#;

    let first = Config::from_toml(text).expect("must parse");
    let rendered = first.to_toml().expect("must serialize");
    let second = Config::from_toml(&rendered)
        .unwrap_or_else(|e| panic!("round-tripped document must parse: {e}\n---\n{rendered}"));

    // Field by field, since `Config` does not derive `PartialEq`.
    assert_eq!(second.routes.len(), 1);
    assert_eq!(second.routes[0].name, "api");
    assert_eq!(second.routes[0].upstream, "http://127.0.0.1:3000");
    assert!(second.routes[0].strip_prefix);
    assert_eq!(second.routes[0].match_.path_prefix.as_deref(), Some("/api"));
    assert_eq!(
        second.routes[0].match_.host.as_deref(),
        Some("api.example.com")
    );
    assert_eq!(second.policies.len(), 1);
    assert_eq!(second.policies[0].name, "staff");
    assert_eq!(second.policies[0].route.as_deref(), Some("api"));
    assert!(second.policies[0].require.mfa);
    assert_eq!(second.server.request_timeout_secs, 15);
    assert!(second.server.admin_token.is_none());

    // Serializing again must be a fixed point, so a restart does not churn the
    // file every time the UI saves.
    assert_eq!(second.to_toml().expect("must serialize"), rendered);
}
