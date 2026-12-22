//! The admin plane: authentication, validation and persistence of edits.
//!
//! These tests drive a real listener over a real socket. That is deliberate:
//! the properties worth protecting — an unauthenticated caller cannot rewrite
//! the route table — live in the HTTP layer, and a unit test that called
//! `AdminState` directly would skip exactly the code under suspicion.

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

use http::{Request, StatusCode};
use http_body_util::{BodyExt, Full};
use serde_json::Value;

use ztgw_config::Config;
use ztgw_gateway::audit::Auditor;
use ztgw_gateway::server::{Gateway, run_admin};

const TOKEN: &str = "a-token-long-enough-to-be-credible";

/// A minimal configuration with an admin plane on an ephemeral port.
///
/// `admin_token` is `None` unless `token` is supplied, which is what makes the
/// read-only default testable.
fn config_for(token: Option<&str>) -> Config {
    let admin_token = match token {
        Some(t) => format!("admin_token = \"{t}\"\n"),
        None => String::new(),
    };
    let text = format!(
        r#"
[server]
bind = "127.0.0.1:0"
admin_bind = "127.0.0.1:0"
{admin_token}
[identity]
mode = "disabled"

[[routes]]
name = "api"
upstream = "http://127.0.0.1:9"

[routes.match]
path_prefix = "/api"

[[policies]]
name = "open"
effect = "allow"
"#
    );
    Config::from_toml(&text).expect("config must parse")
}

/// A writer that appends into a buffer the test can read back.
///
/// The plane it stands in for writes its audit stream to `--audit-log`; these
/// tests want the same bytes without a file on disk. `Auditor` owns its writer,
/// so the buffer is shared rather than borrowed.
#[derive(Clone)]
struct RecordingSink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for RecordingSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The audit stream of a recorded plane, read back after the fact.
struct AuditLog(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl AuditLog {
    /// Every line written, parsed.
    ///
    /// A line that does not parse fails the test rather than being skipped: the
    /// stream is JSON lines by contract, and a torn or malformed line is
    /// exactly the defect worth catching here.
    fn lines(&self) -> Vec<Value> {
        let text = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
        text.lines()
            .map(|line| serde_json::from_str(line).expect("every audit line is JSON"))
            .collect()
    }

    /// The configuration-change lines, which are what these tests are about.
    fn changes(&self) -> Vec<Value> {
        self.lines()
            .into_iter()
            .filter(|line| line["event"] == "config_change")
            .collect()
    }

    /// The raw stream, for an assertion message that has to explain an empty one.
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).to_string()
    }
}

/// Start an admin plane on an ephemeral port and return its address plus the
/// gateway it is backed by.
async fn spawn_admin(
    config: Config,
    config_path: Option<std::path::PathBuf>,
) -> (std::net::SocketAddr, Arc<Gateway>) {
    spawn_with(config, config_path, Auditor::new(Box::new(std::io::sink()))).await
}

/// The same plane, with its audit stream kept where the test can read it.
///
/// Separate from [`spawn_admin`] because most of this suite is not about the
/// audit trail and should not have to carry a buffer around; the tests that are
/// take this one instead.
async fn spawn_admin_recording(
    config: Config,
    config_path: Option<std::path::PathBuf>,
) -> (std::net::SocketAddr, Arc<Gateway>, AuditLog) {
    let buffer = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = RecordingSink(std::sync::Arc::clone(&buffer));
    let (addr, gateway) = spawn_with(config, config_path, Auditor::new(Box::new(sink))).await;
    (addr, gateway, AuditLog(buffer))
}

/// Bind a listener, wire it to `config` and an audit `auditor`, and serve it.
async fn spawn_with(
    config: Config,
    config_path: Option<std::path::PathBuf>,
    auditor: Auditor,
) -> (std::net::SocketAddr, Arc<Gateway>) {
    let gateway = Arc::new(Gateway::new(config, auditor).unwrap());
    let state =
        Arc::new(ztgw_gateway::admin::AdminState::new(gateway.clone(), config_path).unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = run_admin(state, listener).await;
    });
    (addr, gateway)
}

/// Issue one request against the admin plane and return status plus body.
///
/// A write must carry `If-Match`. Fetching the current revision here keeps the
/// rest of the suite about what it is testing rather than about that header;
/// the tests that exercise the guard itself pass an explicit revision through
/// [`send`].
async fn call(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (StatusCode, String) {
    let if_match = if method == "PUT" || method == "DELETE" {
        Some(format!("\"{}\"", current_revision(addr, token).await))
    } else {
        None
    };
    send(addr, method, path, token, body, if_match.as_deref()).await
}

/// The revision the plane is at, read the way a client reads it.
///
/// Falls back to `0` when the read is itself refused — an unauthenticated or
/// wrong-token caller gets no view to read a revision from, and the write that
/// follows will be refused by the same credential check regardless.
async fn current_revision(addr: std::net::SocketAddr, token: Option<&str>) -> u64 {
    let (_, body) = send(addr, "GET", "/api/config", token, None, None).await;
    serde_json::from_str::<Value>(&body)
        .ok()
        .and_then(|view| view["revision"].as_u64())
        .unwrap_or(0)
}

/// Issue one request, supplying an explicit `If-Match` or deliberately none.
async fn send(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
    if_match: Option<&str>,
) -> (StatusCode, String) {
    let mut builder = Request::builder()
        .method(method)
        .uri(format!("http://{addr}{path}"));
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    if let Some(if_match) = if_match {
        builder = builder.header("if-match", if_match);
    }
    let req = builder
        .body(Full::new(bytes::Bytes::copy_from_slice(
            body.unwrap_or("").as_bytes(),
        )))
        .unwrap();
    // Drive the request through a real hyper connection rather than calling
    // `admin::handle` directly: header parsing and body handling are part of
    // what is being tested.
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let io = hyper_util::rt::TokioIo::new(stream);
    let (mut sender, connection) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let response = sender.send_request(req).await.unwrap();
    let status = response.status();
    let body = response.collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).to_string())
}

/// Write a configuration file to a unique temporary path.
///
/// The counter keeps concurrent tests from colliding on the same name; a clock
/// reading alone is not enough because two tests can start in the same nanosecond.
fn temp_config(config: &Config) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut path = std::env::temp_dir();
    path.push(format!("ztgw-admin-{}-{seq}.toml", std::process::id()));
    std::fs::write(&path, config.to_toml().unwrap()).unwrap();
    path
}

fn routes_of(value: &Value) -> Vec<String> {
    value["routes"]
        .as_array()
        .map(|r| {
            r.iter()
                .map(|route| route["name"].as_str().unwrap_or("").to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// Each render loop must clone a row template that has every cell it writes.
///
/// This is the assertion that was missing when the policy table regressed to
/// showing names only: the page shared one row template between routes and
/// policies, and the policy columns were never in it. `cell` skipped the
/// missing classes silently, so the page rendered confidently and wrongly.
///
/// The binding matters as much as the classes. An earlier version of this test
/// checked that each class existed in *some* template, and passed even with the
/// shared template restored, because both templates were still present. So the
/// loop that renders a policy is tied to the template it must clone, and that
/// template alone is checked.
///
/// Checking the markup here rather than in a browser is deliberate. The whole
/// page is one static string, so the coupling can be checked directly — and the
/// script cannot be imported, so this is the only place it can be pinned.
#[tokio::test]
async fn each_render_loop_clones_a_template_with_every_cell_it_writes() {
    let (addr, _gw) = spawn_admin(config_for(None), None).await;
    let (status, body) = call(addr, "GET", "/", None, None).await;
    assert_eq!(status, StatusCode::OK);

    let script_start = body
        .find("<script>")
        .expect("the dashboard script is missing");
    let script = &body[script_start..];

    // Each table, the loop that renders it, the row template it must clone,
    // and the cells that loop writes.
    let route_cells: &[&str] = &["c-name", "c-host", "c-prefix", "c-upstream", "c-strip"];
    let policy_cells: &[&str] = &[
        "c-name",
        "c-effect",
        "c-route",
        "c-subjects",
        "c-groups",
        "c-requires",
    ];
    let tables: [(&str, &str, &str, &[&str]); 2] = [
        (
            "Routes",
            "for (const route of routes)",
            "row-template",
            route_cells,
        ),
        (
            "Policies",
            "for (const policy of policies)",
            "policy-row-template",
            policy_cells,
        ),
    ];

    for (table, render_loop, template_id, expected) in tables {
        let start = script
            .find(render_loop)
            .unwrap_or_else(|| panic!("the dashboard has no `{render_loop}` loop"));
        let end = script[start..]
            .find("\n  }")
            .map(|offset| start + offset)
            .unwrap_or_else(|| panic!("the `{render_loop}` loop is unterminated"));
        let loop_body = &script[start..end];

        // The loop must clone the template that actually has its columns.
        let template_at = body
            .find(&format!("<template id=\"{template_id}\""))
            .unwrap_or_else(|| panic!("the dashboard has no {template_id} template"));
        let template_end = body[template_at..]
            .find("</template>")
            .map(|offset| template_at + offset)
            .expect("the row template is unterminated");
        let template = &body[template_at..template_end];

        assert!(
            loop_body.contains(&format!("$(\"{template_id}\")")),
            "the `{render_loop}` loop does not clone {template_id}, so {table} rows come from the wrong template"
        );

        for class in expected {
            assert!(
                template.contains(&format!(r#"class="{class}""#)),
                "{template_id} has no .{class} cell, so the {table} loop silently drops that column"
            );
        }

        // A row with fewer cells than the header has columns renders shifted,
        // which is a second way to end up with a silently wrong table.
        let thead = body
            .find(&format!("<h2>{table}</h2>"))
            .unwrap_or_else(|| panic!("the dashboard has no {table} heading"));
        let thead_end = body[thead..]
            .find("</thead>")
            .map(|offset| thead + offset)
            .expect("the table header is unterminated");
        let columns = body[thead..thead_end].matches("<th>").count();
        let cells = template.matches("<td").count();
        assert_eq!(
            cells, columns,
            "{template_id} has {cells} cells under a {columns}-column {table} header"
        );
    }
}

#[tokio::test]
async fn the_dashboard_is_served_without_a_credential() {
    let (addr, _gw) = spawn_admin(config_for(None), None).await;
    let (status, body) = call(addr, "GET", "/", None, None).await;

    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains("ztgw connections"),
        "the shell should render, got: {body}"
    );
    // The shell must not embed configuration, which is why it is safe to serve
    // it unauthenticated.
    assert!(
        !body.contains("http://127.0.0.1:9"),
        "the shell must not carry the upstream table"
    );
}

#[tokio::test]
async fn health_and_metrics_stay_open() {
    let (addr, _gw) = spawn_admin(config_for(Some(TOKEN)), None).await;

    let (status, body) = call(addr, "GET", "/healthz", None, None).await;
    assert_eq!(status, StatusCode::OK, "healthz must not need a token");
    assert_eq!(body, "ok");

    let (status, body) = call(addr, "GET", "/metrics", None, None).await;
    assert_eq!(status, StatusCode::OK, "metrics must not need a token");
    assert!(body.contains("ztgw_requests_total"));
}

#[tokio::test]
async fn a_write_is_refused_when_no_token_is_configured() {
    // The central safety property: with no credential configured the plane is
    // read-only. An unauthenticated caller must not be able to rewrite routes.
    let (addr, gw) = spawn_admin(config_for(None), None).await;

    let (status, _) = call(
        addr,
        "PUT",
        "/api/routes",
        None,
        Some(r#"{"route":{"name":"evil","upstream":"http://evil.test"}}"#),
    )
    .await;

    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        gw.config().routes.len(),
        1,
        "the route table must be untouched"
    );
}

#[tokio::test]
async fn a_read_is_refused_without_the_token_once_one_is_configured() {
    let (addr, _gw) = spawn_admin(config_for(Some(TOKEN)), None).await;

    let (status, _) = call(addr, "GET", "/api/config", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_write_without_credentials_is_refused() {
    let (addr, gw) = spawn_admin(config_for(Some(TOKEN)), None).await;

    let (status, _) = call(
        addr,
        "PUT",
        "/api/routes",
        None,
        Some(r#"{"route":{"name":"evil","upstream":"http://evil.test"}}"#),
    )
    .await;

    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(gw.config().routes.len(), 1);
}

#[tokio::test]
async fn a_write_with_the_wrong_token_is_refused() {
    let (addr, gw) = spawn_admin(config_for(Some(TOKEN)), None).await;

    let (status, _) = call(
        addr,
        "PUT",
        "/api/routes",
        Some("not-the-token"),
        Some(r#"{"route":{"name":"evil","upstream":"http://evil.test"}}"#),
    )
    .await;

    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(gw.config().routes.len(), 1);
}
#[tokio::test]
async fn an_authenticated_write_changes_routing_and_is_persisted() {
    let config = config_for(Some(TOKEN));
    let path = temp_config(&config);
    let (addr, gw) = spawn_admin(config, Some(path.clone())).await;

    let (status, body) = call(
        addr,
        "PUT",
        "/api/routes",
        Some(TOKEN),
        Some(
            r#"{"route":{"name":"internal","upstream":"http://127.0.0.1:3000",
                 "match":{"path_prefix":"/internal"}}}"#,
        ),
    )
    .await;

    assert_eq!(status, StatusCode::OK, "body: {body}");
    let view: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(routes_of(&view), vec!["api", "internal"]);

    // The running gateway must reflect it immediately, not just the response.
    assert_eq!(gw.config().routes.len(), 2);

    // And it must have reached the disk, so a restart keeps it.
    let on_disk = std::fs::read_to_string(&path).unwrap();
    assert!(
        on_disk.contains("internal"),
        "the edit must be persisted, got:\n{on_disk}"
    );
    // The document on disk must still parse, or the gateway would not boot.
    Config::from_toml(&on_disk).expect("persisted config must be valid");

    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn an_invalid_change_is_rejected_and_leaves_the_running_config_alone() {
    let config = config_for(Some(TOKEN));
    let path = temp_config(&config);
    let (addr, gw) = spawn_admin(config, Some(path.clone())).await;

    // A path prefix that does not start with '/' fails `Config::validate`.
    let (status, body) = call(
        addr,
        "PUT",
        "/api/routes",
        Some(TOKEN),
        Some(
            r#"{"route":{"name":"bad","upstream":"http://x.test",
                 "match":{"path_prefix":"no-slash"}}}"#,
        ),
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert_eq!(
        gw.config().routes.len(),
        1,
        "an invalid route must never reach the running gateway"
    );
    let on_disk = std::fs::read_to_string(&path).unwrap();
    assert!(
        !on_disk.contains("bad"),
        "an invalid route must not be written to disk"
    );

    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn deleting_the_last_route_is_refused() {
    // `Config::validate` requires at least one route, so the admin plane must
    // not be able to empty the table and strand the gateway.
    let config = config_for(Some(TOKEN));
    let path = temp_config(&config);
    let (addr, gw) = spawn_admin(config, Some(path.clone())).await;

    let (status, body) = call(
        addr,
        "DELETE",
        "/api/routes",
        Some(TOKEN),
        Some(r#"{"name":"api"}"#),
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert_eq!(gw.config().routes.len(), 1, "the last route must survive");

    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn a_deletion_removes_the_route_and_persists() {
    let mut config = config_for(Some(TOKEN));
    config.routes.push(ztgw_config::Route {
        name: "extra".to_string(),
        match_: Default::default(),
        upstream: "http://127.0.0.1:10".to_string(),
        strip_prefix: false,
    });
    let path = temp_config(&config);
    let (addr, gw) = spawn_admin(config, Some(path.clone())).await;

    let (status, body) = call(
        addr,
        "DELETE",
        "/api/routes",
        Some(TOKEN),
        Some(r#"{"name":"extra"}"#),
    )
    .await;

    assert_eq!(status, StatusCode::OK, "body: {body}");
    let view: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(routes_of(&view), vec!["api"]);
    assert_eq!(gw.config().routes.len(), 1);

    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn a_policy_can_be_added_and_removed() {
    let config = config_for(Some(TOKEN));
    let path = temp_config(&config);
    let (addr, gw) = spawn_admin(config, Some(path.clone())).await;

    let (status, body) = call(
        addr,
        "PUT",
        "/api/policies",
        Some(TOKEN),
        Some(r#"{"policy":{"name":"staff","effect":"allow","groups":["staff"]}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(gw.config().policies.len(), 2);

    let (status, _) = call(
        addr,
        "DELETE",
        "/api/policies",
        Some(TOKEN),
        Some(r#"{"name":"staff"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(gw.config().policies.len(), 1);

    let _ = std::fs::remove_file(&path);
}

/// The exact payload the dashboard's "Add policy" button posts.
///
/// The button is the only thing in the repository that produces this shape, and
/// `PolicyConfig` denies unknown fields, so a mismatch between what the page
/// sends and what the plane accepts would not fail any other test — it would
/// just make the button return an error an operator only sees in the banner.
/// The posture object is asserted field by field because the page builds it
/// positionally, and a key it misspelled would deserialize as the default.
#[tokio::test]
async fn the_dashboard_policy_payload_is_accepted_and_round_trips() {
    let config = config_for(Some(TOKEN));
    let path = temp_config(&config);
    let (addr, gw) = spawn_admin(config, Some(path.clone())).await;

    let (status, body) = call(
        addr,
        "PUT",
        "/api/policies",
        Some(TOKEN),
        Some(
            r#"{"policy":{"name":"contractors","effect":"deny","route":"api",
                "subjects":[],"groups":["contractors"],
                "require":{"managed_device":false,"disk_encrypted":false,
                           "mfa":true,"compliant":false}}}"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");

    // Read it back through the same view the table is rendered from, so this
    // covers the columns the page displays and not just the stored value.
    let (status, body) = call(addr, "GET", "/api/config", Some(TOKEN), None).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let view: Value = serde_json::from_str(&body).unwrap();
    let policy = view["policies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "contractors")
        .unwrap_or_else(|| panic!("the policy did not come back: {body}"));

    assert_eq!(policy["effect"], "deny");
    assert_eq!(policy["route"], "api");
    assert_eq!(policy["groups"], serde_json::json!(["contractors"]));
    // Empty lists are skipped on the wire rather than sent as `[]`, so the page
    // reads `undefined` here and falls back to "any". Asserting the absence is
    // the point: if that `skip_serializing_if` were ever dropped, the column
    // would still read correctly, but a *different* change — one that renamed
    // the key — would silently blank it, which is the bug this whole fix is
    // about.
    assert!(
        policy.get("subjects").is_none(),
        "an empty subject list is omitted from the view, got {}",
        policy["subjects"]
    );
    assert_eq!(
        policy["require"],
        serde_json::json!({
            "managed_device": false,
            "disk_encrypted": false,
            "mfa": true,
            "compliant": false,
        }),
        "the posture the page asked for must survive the round trip exactly"
    );
    assert_eq!(gw.config().policies.len(), 2);

    let _ = std::fs::remove_file(&path);
}

/// A policy that names no posture demands none.
///
/// The dashboard always sends an explicit `require`, so this path is only
/// reached by a hand-written config or the API. It matters because the table
/// renders the all-false default as an em dash: if the default ever became
/// "demand everything", every policy in the file would silently tighten.
#[tokio::test]
async fn a_policy_without_a_posture_demand_nothing() {
    let config = config_for(Some(TOKEN));
    let path = temp_config(&config);
    let (addr, _gw) = spawn_admin(config, Some(path.clone())).await;

    let (status, body) = call(
        addr,
        "PUT",
        "/api/policies",
        Some(TOKEN),
        Some(r#"{"policy":{"name":"plain","effect":"allow"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");

    let (_status, body) = call(addr, "GET", "/api/config", Some(TOKEN), None).await;
    let view: Value = serde_json::from_str(&body).unwrap();
    let policy = view["policies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "plain")
        .unwrap_or_else(|| panic!("the policy did not come back: {body}"));
    assert_eq!(
        policy["require"],
        serde_json::json!({
            "managed_device": false,
            "disk_encrypted": false,
            "mfa": false,
            "compliant": false,
        })
    );

    let _ = std::fs::remove_file(&path);
}

/// The plane refuses a posture key it does not know.
///
/// The dashboard checks the keys before posting, so that a typo is reported
/// immediately instead of after a round trip. But that check is only a
/// courtesy: the plane is what actually has to refuse, because the page is not
/// the only client. `PostureRequirement` denies unknown fields, and this is the
/// test that says so — if it ever stopped, a misspelled key would be dropped
/// and the rule would install demanding *less* than the caller asked for.
#[tokio::test]
async fn an_unknown_posture_key_is_refused() {
    let config = config_for(Some(TOKEN));
    let path = temp_config(&config);
    let (addr, gw) = spawn_admin(config, Some(path.clone())).await;

    let (status, body) = call(
        addr,
        "PUT",
        "/api/policies",
        Some(TOKEN),
        Some(
            r#"{"policy":{"name":"typo","effect":"allow",
                "require":{"mfa":true,"mfa2":true}}}"#,
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a misspelled posture key must be the caller's problem, body: {body}"
    );
    assert_eq!(
        gw.config().policies.len(),
        1,
        "the policy must not land, in full or partially"
    );

    let _ = std::fs::remove_file(&path);
}

/// A route write replaces the whole route, it does not merge into it.
///
/// This is the contract the dashboard has to respect, and it is the reason
/// `promptRoute` has to ask for every field the table shows. A form that omits
/// one is not leaving it alone: it is deleting it. Losing `host` is the
/// dangerous direction, because a route restricted to one host becomes
/// host-agnostic and starts answering for every `Host` header.
#[tokio::test]
async fn a_route_write_replaces_the_whole_route() {
    let config = config_for(Some(TOKEN));
    let path = temp_config(&config);
    let (addr, gw) = spawn_admin(config, Some(path.clone())).await;

    // The original, as it would appear in the config file.
    let (status, _) = call(
        addr,
        "PUT",
        "/api/routes",
        Some(TOKEN),
        Some(
            r#"{"route":{"name":"api","upstream":"http://127.0.0.1:3000",
                "strip_prefix":true,
                "match":{"host":"api.example.test","path_prefix":"/api"}}}"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // A payload that names only the fields a partial form would send.
    let (status, body) = call(
        addr,
        "PUT",
        "/api/routes",
        Some(TOKEN),
        Some(
            r#"{"route":{"name":"api","upstream":"http://127.0.0.1:4000",
                "strip_prefix":false,"match":{"path_prefix":"/api"}}}"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");

    let view: Value = serde_json::from_str(&body).unwrap();
    let route = view["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "api")
        .unwrap();
    assert_eq!(
        route["upstream"], "http://127.0.0.1:4000",
        "the edit landed"
    );
    assert!(
        route["match"].get("host").is_none(),
        "the host matcher is gone, which widens the route: {}",
        route["match"]
    );
    assert_eq!(route["strip_prefix"], false, "and the strip setting reset");
    assert_eq!(gw.config().routes.len(), 1, "replaced, not appended");

    let _ = std::fs::remove_file(&path);
}
/// A save based on an older revision is refused rather than applied.
///
/// This is the lost update the write lock never covered. Two editors load the
/// same page; the first tightens a route to one host; the second saves an
/// unrelated field from the view they loaded *before* that. Because a write
/// replaces the whole entry, the second save would carry the first editor's
/// older values for every field it did not touch — dropping the host matcher
/// and reporting success. Naming the revision makes the plane refuse it instead,
/// and the earlier edit survives.
#[tokio::test]
async fn a_stale_write_is_refused_rather_than_reverting_an_earlier_edit() {
    let config = config_for(Some(TOKEN));
    let path = temp_config(&config);
    let (addr, _gw) = spawn_admin(config, Some(path.clone())).await;

    // The revision both editors would have loaded.
    let stale = current_revision(addr, Some(TOKEN)).await;

    // Editor B tightens the route to a single host.
    let (status, body) = call(
        addr,
        "PUT",
        "/api/routes",
        Some(TOKEN),
        Some(
            r#"{"route":{"name":"api","upstream":"http://127.0.0.1:9",
                "match":{"host":"tightened.example.test","path_prefix":"/api"}}}"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");

    // Editor A, still on the revision they loaded, saves the same route.
    let (status, body) = send(
        addr,
        "PUT",
        "/api/routes",
        Some(TOKEN),
        Some(
            r#"{"route":{"name":"api","upstream":"http://127.0.0.1:8080",
                "match":{"host":"tightened.example.test","path_prefix":"/api"}}}"#,
        ),
        Some(&format!("\"{stale}\"")),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "a write based on a stale revision must be refused: {body}"
    );

    let (_, view) = call(addr, "GET", "/api/config", Some(TOKEN), None).await;
    assert!(
        view.contains("tightened.example.test"),
        "B's host restriction must survive A's refused edit: {view}"
    );
    assert!(
        !view.contains("http://127.0.0.1:8080"),
        "A's refused edit must not have landed: {view}"
    );

    let _ = std::fs::remove_file(&path);
}
/// A write with no `If-Match` at all is refused.
///
/// The header is required rather than advisory on purpose. An optional guard is
/// a guard that gets dropped, and the failure it prevents is silent: the plane
/// would accept the write and revert fields the caller never mentioned. A caller
/// that has not read the revision cannot know whether it is stale, so the only
/// safe answer is to refuse.
#[tokio::test]
async fn a_write_without_if_match_is_refused() {
    let config = config_for(Some(TOKEN));
    let path = temp_config(&config);
    let (addr, gw) = spawn_admin(config, Some(path.clone())).await;

    let (status, body) = send(
        addr,
        "PUT",
        "/api/routes",
        Some(TOKEN),
        Some(r#"{"route":{"name":"api","upstream":"http://127.0.0.1:8080"}}"#),
        None,
    )
    .await;

    assert_eq!(
        status,
        StatusCode::PRECONDITION_REQUIRED,
        "a write must say which revision it is based on: {body}"
    );
    assert_eq!(gw.config().routes.len(), 1, "and nothing may land");

    let _ = std::fs::remove_file(&path);
}

/// An `If-Match` that is not a revision is a malformed request, not a conflict.
///
/// `*` is rejected deliberately: in RFC terms it means "apply regardless", which
/// is the one thing this header exists to prevent. Honouring it would hand any
/// caller a way to opt out of the guard while still looking compliant.
#[tokio::test]
async fn a_malformed_if_match_is_refused_as_a_bad_request() {
    let config = config_for(Some(TOKEN));
    let path = temp_config(&config);
    let (addr, _gw) = spawn_admin(config, Some(path.clone())).await;

    for header in ["*", "\"abc\"", "3", "W/"] {
        let (status, _) = send(
            addr,
            "PUT",
            "/api/routes",
            Some(TOKEN),
            Some(r#"{"route":{"name":"api","upstream":"http://127.0.0.1:8080"}}"#),
            Some(header),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "If-Match: {header} must be refused as malformed"
        );
    }

    let _ = std::fs::remove_file(&path);
}

/// A write at the current revision lands, advances the revision, and reports it.
///
/// The revision in the body is what lets a client chain writes; it has to
/// describe the state this write produced, not the state before it.
#[tokio::test]
async fn a_write_at_the_current_revision_advances_the_revision() {
    let config = config_for(Some(TOKEN));
    let path = temp_config(&config);
    let (addr, _gw) = spawn_admin(config, Some(path.clone())).await;

    let before = current_revision(addr, Some(TOKEN)).await;

    let (status, body) = send(
        addr,
        "PUT",
        "/api/routes",
        Some(TOKEN),
        Some(
            r#"{"route":{"name":"api","upstream":"http://127.0.0.1:8080",
                "match":{"path_prefix":"/api"}}}"#,
        ),
        Some(&format!("\"{before}\"")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");

    let view: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        view["revision"].as_u64(),
        Some(before + 1),
        "the body must report the revision this write produced"
    );

    // The next write at the *old* revision is now stale, which is the property
    // that makes the guard useful rather than decorative.
    let (status, _) = send(
        addr,
        "PUT",
        "/api/routes",
        Some(TOKEN),
        Some(r#"{"route":{"name":"api","upstream":"http://127.0.0.1:9090"}}"#),
        Some(&format!("\"{before}\"")),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "the old revision is spent");

    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn a_token_without_a_config_file_leaves_the_plane_read_only() {
    // The gateway was started without a path, so there is nowhere to write an
    // edit. Offering the edit and failing on save would be a worse experience
    // than refusing it up front, and silently accepting an edit that a restart
    // discards would be worst of all.
    let (addr, gw) = spawn_admin(config_for(Some(TOKEN)), None).await;

    let (status, _) = call(
        addr,
        "PUT",
        "/api/routes",
        Some(TOKEN),
        Some(r#"{"route":{"name":"evil","upstream":"http://evil.test"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(gw.config().routes.len(), 1);
}

#[tokio::test]
async fn an_unknown_path_is_not_found() {
    let (addr, _gw) = spawn_admin(config_for(None), None).await;
    let (status, _) = call(addr, "GET", "/api/nope", None, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// A body past the admin plane's limit is refused as a client error.
///
/// The limit exists so an unauthenticated-adjacent caller cannot make the
/// gateway buffer an unbounded document, and it is only worth having if it is
/// actually reported: a 500 would read as our fault and hide the fact that the
/// request was simply too large.
#[tokio::test]
async fn an_oversized_body_is_refused_as_too_large() {
    let config = config_for(Some(TOKEN));
    let path = temp_config(&config);
    let (addr, gw) = spawn_admin(config, Some(path.clone())).await;

    // Comfortably past the 256 KiB limit, and still well-formed JSON so the
    // refusal can only be about the size.
    let filler = "x".repeat(300 * 1024);
    let body = format!(r#"{{"route":{{"name":"big","upstream":"{filler}"}}}}"#);

    let (status, _) = call(addr, "PUT", "/api/routes", Some(TOKEN), Some(&body)).await;

    assert_eq!(
        status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "an oversized body must be the client's problem, not a 500"
    );
    assert_eq!(
        gw.config().routes.len(),
        1,
        "the oversized body must not land"
    );

    let _ = std::fs::remove_file(&path);
}

/// The same refusal when the request declares no length at all.
///
/// Framed by hand as `Transfer-Encoding: chunked`, because hyper's client
/// derives Content-Length from any body it can size and would otherwise
/// exercise the check above rather than this one.
#[tokio::test]
async fn an_oversized_chunked_body_is_also_refused_as_too_large() {
    let config = config_for(Some(TOKEN));
    let path = temp_config(&config);
    let (addr, gw) = spawn_admin(config, Some(path.clone())).await;

    let filler = "x".repeat(300 * 1024);
    let payload = format!(r#"{{"route":{{"name":"big","upstream":"{filler}"}}}}"#);
    let if_match = format!("\"{}\"", current_revision(addr, Some(TOKEN)).await);

    let (status, _) = chunked_call(addr, &payload, &if_match).await;

    assert_eq!(
        status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "a chunked oversized body must be refused on its size too, not a 500"
    );
    assert_eq!(
        gw.config().routes.len(),
        1,
        "the oversized body must not land"
    );

    let _ = std::fs::remove_file(&path);
}

/// Send one hand-framed chunked request and return the response status and body.
///
/// The plane stops reading once the body passes its limit and answers, so the
/// write is usually cut short part-way. That is expected and deliberately
/// ignored: the response is already on the wire, and a client that kept
/// writing would only ever see a reset.
async fn chunked_call(
    addr: std::net::SocketAddr,
    payload: &str,
    if_match: &str,
) -> (StatusCode, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut request = format!(
        "PUT /api/routes HTTP/1.1\r\n\
         host: {addr}\r\n\
         authorization: Bearer {TOKEN}\r\n\
         content-type: application/json\r\n\
         if-match: {if_match}\r\n\
         transfer-encoding: chunked\r\n\
         \r\n"
    )
    .into_bytes();
    request.extend_from_slice(format!("{:x}\r\n", payload.len()).as_bytes());
    request.extend_from_slice(payload.as_bytes());
    request.extend_from_slice(b"\r\n0\r\n\r\n");

    let _ = stream.write_all(&request).await;

    // Read until the header block arrives; the response itself is small.
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let read =
            tokio::time::timeout(std::time::Duration::from_secs(10), stream.read(&mut chunk))
                .await
                .expect("the admin plane never answered")
                .expect("the connection failed while reading the response");
        if read == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..read]);
        if buf.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }

    let text = String::from_utf8_lossy(&buf).to_string();
    let code = text
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    (StatusCode::from_u16(code).unwrap(), text)
}

/// Saving must not widen the permissions of the configuration file.
///
/// `rename` installs the temporary file's inode, and with it the temporary
/// file's mode, so without an explicit carry-across the umask default would
/// replace a deliberately restrictive mode on the first save. A config holding
/// literals at `0600` would become readable by every local account.
#[cfg(unix)]
#[tokio::test]
async fn a_save_preserves_the_configuration_file_mode() {
    use std::os::unix::fs::PermissionsExt;

    let config = config_for(Some(TOKEN));
    let path = temp_config(&config);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let (addr, _gw) = spawn_admin(config, Some(path.clone())).await;
    let (status, body) = call(
        addr,
        "PUT",
        "/api/routes",
        Some(TOKEN),
        Some(
            r#"{"route":{"name":"internal","upstream":"http://127.0.0.1:3000",
                 "match":{"path_prefix":"/internal"}}}"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");

    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode, 0o600,
        "a save must not widen the file from 0600, got {mode:o}"
    );

    let _ = std::fs::remove_file(&path);
}

/// An applied change is one line, and it names what it did.
///
/// This is the line that was missing. Rewriting the route table is the most
/// consequential event this gateway commits to, and until now its only trace was
/// an `info!` on stderr that a deployment's log shipping may or may not keep.
/// The assertions are the ones a reader of the stream would need: which
/// operation, on what, whether it landed, which revision it produced, and where
/// it came from.
#[tokio::test]
async fn an_applied_change_is_one_line_naming_what_it_did() {
    let config = config_for(Some(TOKEN));
    let path = temp_config(&config);
    let (addr, _gw, audit) = spawn_admin_recording(config, Some(path.clone())).await;

    let before = current_revision(addr, Some(TOKEN)).await;
    let (status, body) = call(
        addr,
        "PUT",
        "/api/routes",
        Some(TOKEN),
        Some(r#"{"route":{"name":"internal","upstream":"http://127.0.0.1:3000"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");

    let changes = audit.changes();
    assert_eq!(changes.len(), 1, "one write, one line: {}", audit.text());

    let line = &changes[0];
    assert_eq!(line["event"], "config_change");
    assert_eq!(line["action"], "put_route");
    assert_eq!(line["target"], "internal");
    assert_eq!(line["outcome"], "applied");
    assert!(
        line["reason"].is_null(),
        "an applied change has nothing to explain"
    );
    assert_eq!(
        line["revision"].as_u64(),
        Some(before + 1),
        "the line must carry the revision this write produced"
    );
    // The peer address is the only identity the admin plane has: one shared
    // bearer token means there is no per-operator name to record instead.
    let remote = line["remote_addr"].as_str().unwrap_or("");
    assert!(
        remote.starts_with("127.0.0.1:"),
        "the write must be attributed to the connection it arrived on, got {remote:?}"
    );
    assert!(
        !line["request_id"].as_str().unwrap_or("").is_empty(),
        "a line with no identifier cannot be lined up with anything"
    );

    let _ = std::fs::remove_file(&path);
}

/// A delete is recorded against the rule it removed, not the endpoint it went to.
///
/// `action` and `target` are the two fields a reader filters on, and the two
/// most likely to be wrong in a way nothing else would catch: a delete recorded
/// as a put, or against `/api/policies` instead of the policy's name, still
/// leaves a line that looks entirely plausible.
#[tokio::test]
async fn a_delete_is_recorded_against_the_rule_it_removed() {
    let config = config_for(Some(TOKEN));
    let path = temp_config(&config);
    let (addr, gw, audit) = spawn_admin_recording(config, Some(path.clone())).await;

    let (status, body) = call(
        addr,
        "DELETE",
        "/api/policies",
        Some(TOKEN),
        Some(r#"{"name":"open"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(gw.config().policies.len(), 0, "and the rule really went");

    let changes = audit.changes();
    assert_eq!(changes.len(), 1, "one write, one line: {}", audit.text());
    assert_eq!(changes[0]["action"], "delete_policy");
    assert_eq!(changes[0]["target"], "open");
    assert_eq!(changes[0]["outcome"], "applied");

    let _ = std::fs::remove_file(&path);
}
/// A refused change is recorded too, and says why.
///
/// The refusal is the more interesting of the two lines. An applied change says
/// what the route table now looks like; a refused one says somebody tried to
/// change it and did not — a stale dashboard, an automation built against an
/// older revision, or something holding the credential. A trail that kept only
/// the successes would show a gap exactly where the attempt was.
#[tokio::test]
async fn a_refused_change_records_why_it_did_not_land() {
    let config = config_for(Some(TOKEN));
    let path = temp_config(&config);
    let (addr, gw, audit) = spawn_admin_recording(config, Some(path.clone())).await;

    let before = current_revision(addr, Some(TOKEN)).await;
    // Land one change, so the revision below is spent by the time it is used.
    let (status, body) = call(
        addr,
        "PUT",
        "/api/routes",
        Some(TOKEN),
        Some(r#"{"route":{"name":"api","upstream":"http://127.0.0.1:8080"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");

    // The same write again, at the revision it started from.
    let (status, _) = send(
        addr,
        "PUT",
        "/api/routes",
        Some(TOKEN),
        Some(r#"{"route":{"name":"api","upstream":"http://127.0.0.1:9090"}}"#),
        Some(&format!("\"{before}\"")),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let changes = audit.changes();
    assert_eq!(
        changes.len(),
        2,
        "one applied and one refused, in order: {}",
        audit.text()
    );

    let refused = &changes[1];
    assert_eq!(refused["outcome"], "refused");
    assert_eq!(refused["action"], "put_route");
    assert_eq!(refused["target"], "api");
    let reason = refused["reason"].as_str().unwrap_or("");
    assert!(
        reason.contains("configuration changed"),
        "the line must explain the refusal, got {reason:?}"
    );
    assert_eq!(
        refused["revision"].as_u64(),
        Some(before + 1),
        "a refusal reports the revision the plane is at, not the one it wanted"
    );
    assert_eq!(gw.config().routes.len(), 1, "and nothing landed");

    let _ = std::fs::remove_file(&path);
}

/// A body that will not parse is an attempted change that was refused.
///
/// This is the shape a misconfigured automation leaves behind: it holds a valid
/// credential, it is sending writes, and none of them land. The dashboard has
/// forgotten the error by the time anybody looks; the audit stream has not.
#[tokio::test]
async fn an_unreadable_body_is_recorded_as_a_refusal() {
    let config = config_for(Some(TOKEN));
    let path = temp_config(&config);
    let (addr, gw, audit) = spawn_admin_recording(config, Some(path.clone())).await;

    let (status, _) = call(
        addr,
        "PUT",
        "/api/routes",
        Some(TOKEN),
        Some("not json at all"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let changes = audit.changes();
    assert_eq!(
        changes.len(),
        1,
        "one refused write, one line: {}",
        audit.text()
    );
    assert_eq!(changes[0]["outcome"], "refused");
    assert_eq!(changes[0]["action"], "put_route");
    // Nothing in the document was readable, so the endpoint is the only thing
    // this attempt can name.
    assert_eq!(changes[0]["target"], "/api/routes");
    assert!(!changes[0]["reason"].is_null(), "a refusal always says why");
    assert_eq!(gw.config().routes.len(), 1, "and nothing landed");

    let _ = std::fs::remove_file(&path);
}

/// A write that never proved it could change anything leaves no trace.
///
/// This is the rule that keeps the audit log writable only by somebody who
/// passed the credential check, and it is an availability rule as much as a
/// security one: the admin plane has no rate limiter, so a line per
/// refused-at-the-door write would be a line per request anybody who can reach
/// the port can send — and a log an attacker can fill is a log that no longer
/// says anything. Both refusals here are dead ends, and neither is worth a
/// line. Reads are silent for the same reason.
#[tokio::test]
async fn a_write_refused_at_the_door_is_not_recorded() {
    let config = config_for(Some(TOKEN));
    // No config path, so the plane refuses every write, credential or not.
    let (addr, gw, audit) = spawn_admin_recording(config, None).await;

    let (status, _) = send(
        addr,
        "PUT",
        "/api/routes",
        None,
        Some(r#"{"route":{"name":"evil","upstream":"http://evil.test"}}"#),
        Some("\"0\""),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "no credential, no write");

    let (status, _) = send(
        addr,
        "PUT",
        "/api/routes",
        Some(TOKEN),
        Some(r#"{"route":{"name":"evil","upstream":"http://evil.test"}}"#),
        Some("\"0\""),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a credential with nowhere to persist to is still no write"
    );

    let (status, _) = call(addr, "GET", "/api/config", Some(TOKEN), None).await;
    assert_eq!(status, StatusCode::OK, "reads still work");

    assert!(
        audit.changes().is_empty(),
        "nothing landed and nobody proved they could, so there is nothing to \
         record: {}",
        audit.text()
    );
    assert_eq!(gw.config().routes.len(), 1);
}
