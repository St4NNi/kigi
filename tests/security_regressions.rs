//! Security regressions against the fully wired server: RBAC on every admin
//! route, credential isolation, secret leaks, SSRF and the budget race.

mod harness;

use harness::{Auth, Kigi, Reply, openai_sse, sse_response};
use reqwest::{Method, StatusCode};
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

/// Every admin route with dummy path parameters.
const ADMIN_ROUTES: &[(&str, &str)] = &[
    ("GET", "/api/admin/users"),
    ("POST", "/api/admin/users"),
    ("PATCH", "/api/admin/users/x"),
    ("DELETE", "/api/admin/users/x"),
    ("POST", "/api/admin/users/x/revoke-sessions"),
    ("GET", "/api/admin/oidc"),
    ("PUT", "/api/admin/oidc"),
    ("POST", "/api/admin/oidc/test"),
    ("GET", "/api/admin/auth/settings"),
    ("PUT", "/api/admin/auth/settings"),
    ("GET", "/api/admin/policies"),
    ("POST", "/api/admin/policies"),
    ("PATCH", "/api/admin/policies/x"),
    ("DELETE", "/api/admin/policies/x"),
    ("GET", "/api/admin/usage/summary"),
    ("GET", "/api/admin/usage/events"),
    ("GET", "/api/admin/backends"),
    ("POST", "/api/admin/backends"),
    ("POST", "/api/admin/backends/probe-local"),
    ("PATCH", "/api/admin/backends/x"),
    ("DELETE", "/api/admin/backends/x"),
    ("POST", "/api/admin/backends/x/test"),
    ("POST", "/api/admin/backends/x/discover"),
    ("GET", "/api/admin/models"),
    ("POST", "/api/admin/models"),
    ("PATCH", "/api/admin/models/x"),
    ("DELETE", "/api/admin/models/x"),
    ("PUT", "/api/admin/models/x/prices"),
    ("POST", "/api/admin/models/x/routes"),
    ("DELETE", "/api/admin/models/x/routes/y"),
    ("GET", "/api/admin/mcp/servers"),
    ("POST", "/api/admin/mcp/servers"),
    ("PATCH", "/api/admin/mcp/servers/x"),
    ("DELETE", "/api/admin/mcp/servers/x"),
    ("POST", "/api/admin/mcp/servers/x/sync"),
    ("POST", "/api/admin/mcp/servers/x/tools/t/approve"),
    ("PUT", "/api/admin/mcp/servers/x/access"),
    ("GET", "/api/admin/search"),
    ("PUT", "/api/admin/search"),
    ("POST", "/api/admin/search/test"),
    ("GET", "/api/admin/fetch"),
    ("PUT", "/api/admin/fetch"),
    ("POST", "/api/admin/fetch/test"),
    ("GET", "/api/admin/security/pq"),
    ("POST", "/api/admin/security/pq/rotate-dek"),
    ("POST", "/api/admin/security/audit/verify"),
    ("GET", "/api/admin/audit"),
];

const PORTAL_ROUTES: &[(&str, &str)] = &[
    ("GET", "/api/portal/me"),
    ("POST", "/api/portal/me/password"),
    ("GET", "/api/portal/keys"),
    ("POST", "/api/portal/keys"),
    ("DELETE", "/api/portal/keys/x"),
    ("POST", "/api/portal/keys/x/rotate"),
    ("GET", "/api/portal/usage"),
    ("GET", "/api/portal/usage/events"),
    ("GET", "/api/portal/models"),
    ("GET", "/api/portal/tools"),
    ("GET", "/api/portal/conversations"),
    ("POST", "/api/portal/conversations"),
    ("GET", "/api/portal/conversations/x"),
    ("PATCH", "/api/portal/conversations/x"),
    ("DELETE", "/api/portal/conversations/x"),
    ("POST", "/api/portal/conversations/x/messages"),
    ("POST", "/api/portal/conversations/x/approvals/y"),
];

const DATA_ROUTES: &[(&str, &str)] = &[
    ("GET", "/v1/models"),
    ("GET", "/v1/models/x"),
    ("POST", "/v1/chat/completions"),
    ("POST", "/v1/completions"),
    ("POST", "/v1/embeddings"),
    ("POST", "/v1/messages"),
    ("POST", "/v1/messages/count_tokens"),
    ("POST", "/mcp"),
];

async fn call(kigi: &Kigi, route: &(&str, &str), auth: Auth<'_>) -> Reply {
    let method = Method::from_bytes(route.0.as_bytes()).expect("method");
    let body = (method != Method::GET && method != Method::DELETE).then(|| json!({}));
    kigi.send(method, route.1, auth, body).await
}

#[tokio::test]
async fn admin_routes_need_an_admin_session_and_planes_never_mix() {
    let kigi = Kigi::start().await;
    let admin = kigi.setup_admin().await;
    kigi.create_user(&admin, "mallory", None).await;
    let user = kigi.login("mallory").await;
    let admin_key = kigi.create_key(&admin, json!({"name": "admin-key"})).await;
    for route in ADMIN_ROUTES {
        let reply = call(&kigi, route, Auth::None).await;
        assert_eq!(
            reply.status,
            StatusCode::UNAUTHORIZED,
            "{route:?} anonymous"
        );
        let reply = call(&kigi, route, Auth::Session(&user)).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{route:?} as user");
        let reply = call(&kigi, route, Auth::Key(&admin_key)).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{route:?} with key");
    }
    for route in PORTAL_ROUTES {
        let reply = call(&kigi, route, Auth::None).await;
        assert_eq!(
            reply.status,
            StatusCode::UNAUTHORIZED,
            "{route:?} anonymous"
        );
        let reply = call(&kigi, route, Auth::Key(&admin_key)).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{route:?} with key");
    }
    for route in DATA_ROUTES {
        let reply = call(&kigi, route, Auth::Session(&admin)).await;
        assert_eq!(
            reply.status,
            StatusCode::UNAUTHORIZED,
            "{route:?} with cookie"
        );
    }
    let reply = kigi.get("/api/admin/users", Auth::Session(&admin)).await;
    assert_eq!(reply.status, StatusCode::OK);
}

const BACKEND_MARKER: &str = "SECRET_BACKEND_MARKER_991";
const OIDC_MARKER: &str = "SECRET_OIDC_MARKER_992";
const MCP_MARKER: &str = "SECRET_MCP_MARKER_993";
const SEARCH_MARKER: &str = "SECRET_SEARCH_MARKER_994";

/// Rejects every request and echoes all request headers in the body, so a
/// credential Kigi sends upstream would surface if Kigi relays the body.
struct EchoHeaders;

impl Respond for EchoHeaders {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let dump: String = request
            .headers
            .iter()
            .map(|(name, value)| format!("{name}: {} ", value.to_str().unwrap_or("")))
            .collect();
        let message = format!("rejected {dump}");
        ResponseTemplate::new(401).set_body_json(json!({
            "error": {"message": message, "type": "authentication_error"},
            "message": message,
        }))
    }
}

async fn echo_server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(wiremock::matchers::any())
        .respond_with(EchoHeaders)
        .mount(&server)
        .await;
    server
}

fn assert_clean(reply: &Reply, markers: &[&str], what: &str) {
    for marker in markers {
        assert!(!reply.text.contains(marker), "{what} body leaks {marker}");
        for (name, value) in &reply.headers {
            let value = value.to_str().unwrap_or("");
            assert!(
                !value.contains(marker),
                "{what} header {name} leaks {marker}"
            );
        }
    }
}

#[tokio::test]
async fn stored_secrets_never_appear_in_responses() {
    let kigi = Kigi::start().await;
    let admin = kigi.setup_admin().await;
    let upstream = echo_server().await;
    let backend = kigi
        .add_backend(
            &admin,
            json!({"name": "leaky", "kind": "openai_compat",
            "base_url": format!("{}/v1", upstream.uri()), "network_scope": "loopback",
            "api_key": BACKEND_MARKER}),
        )
        .await;
    kigi.add_model(&admin, "leaky-model", "chat", &backend, "up")
        .await;
    let oidc = json!({"enabled": false, "display_name": "SSO", "issuer_url": upstream.uri(),
        "client_id": "kigi", "network_scope": "loopback", "scopes": ["openid"],
        "groups_claim": "groups", "admin_groups": [], "group_policies": {},
        "auto_provision": false, "client_secret": OIDC_MARKER});
    let reply = kigi
        .put("/api/admin/oidc", Auth::Session(&admin), oidc)
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    let server = json!({"slug": "leaky", "name": "Leaky", "transport": "http",
        "url": format!("{}/mcp", upstream.uri()), "network_scope": "loopback",
        "auth_secret": MCP_MARKER, "enabled": false});
    let reply = kigi
        .post("/api/admin/mcp/servers", Auth::Session(&admin), server)
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);
    let server_id = reply.json()["server"]["id"]
        .as_str()
        .expect("id")
        .to_owned();
    let search = json!({"enabled": true, "provider": "brave", "base_url": upstream.uri(),
        "network_scope": "loopback", "max_results": 5, "timeout_ms": 5000, "auto_run": true,
        "api_key": SEARCH_MARKER});
    let reply = kigi
        .put("/api/admin/search", Auth::Session(&admin), search)
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    let created = kigi
        .post(
            "/api/portal/keys",
            Auth::Session(&admin),
            json!({"name": "k"}),
        )
        .await;
    let key = created.json()["plaintext_key"]
        .as_str()
        .expect("key")
        .to_owned();
    assert!(key.starts_with("kigi_"));
    let markers = [
        BACKEND_MARKER,
        OIDC_MARKER,
        MCP_MARKER,
        SEARCH_MARKER,
        harness::PASSWORD,
        key.as_str(),
    ];

    let session = Auth::Session(&admin);
    let gets = [
        "/healthz",
        "/auth/status",
        "/api/portal/me",
        "/api/portal/keys",
        "/api/portal/usage",
        "/api/portal/usage/events",
        "/api/portal/models",
        "/api/portal/tools",
        "/api/portal/conversations",
        "/api/admin/users",
        "/api/admin/oidc",
        "/api/admin/policies",
        "/api/admin/usage/summary",
        "/api/admin/usage/events",
        "/api/admin/backends",
        "/api/admin/models",
        "/api/admin/mcp/servers",
        "/api/admin/search",
        "/api/admin/security/pq",
        "/api/admin/audit?limit=200",
    ];
    for path in gets {
        let reply = kigi.get(path, session).await;
        assert_eq!(reply.status, StatusCode::OK, "{path}: {}", reply.text);
        assert_clean(&reply, &markers, path);
    }
    let posts = [
        format!("/api/admin/backends/{backend}/test"),
        format!("/api/admin/backends/{backend}/discover"),
        format!("/api/admin/mcp/servers/{server_id}/sync"),
        "/api/admin/search/test".to_owned(),
        "/api/admin/oidc/test".to_owned(),
        "/api/admin/security/audit/verify".to_owned(),
    ];
    for path in &posts {
        let reply = kigi.post(path, session, json!({})).await;
        assert_clean(&reply, &markers, path);
    }
    let auth = Auth::Key(&key);
    for (path, body) in [
        (
            "/v1/chat/completions",
            harness::chat_body("leaky-model", false),
        ),
        (
            "/v1/chat/completions",
            harness::chat_body("leaky-model", true),
        ),
        (
            "/v1/messages",
            json!({"model": "leaky-model", "max_tokens": 8,
            "messages": [{"role": "user", "content": "hi"}]}),
        ),
    ] {
        let reply = kigi.post(path, auth, body).await;
        assert_clean(&reply, &markers, path);
    }
    assert_clean(&kigi.get("/v1/models", auth).await, &markers, "/v1/models");
    let login = json!({"login": "admin", "password": "wrong password here"});
    let reply = kigi.post("/auth/login", Auth::None, login).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_clean(&reply, &markers, "/auth/login");
    // The echo upstream saw each credential, so every relay path was tried.
    let sent: String = upstream
        .received_requests()
        .await
        .expect("requests")
        .iter()
        .flat_map(|request| request.headers.values())
        .map(|value| value.to_str().unwrap_or("").to_owned())
        .collect();
    for marker in [BACKEND_MARKER, MCP_MARKER, SEARCH_MARKER] {
        assert!(sent.contains(marker), "{marker} never reached the upstream");
    }
}

#[tokio::test]
async fn admin_targets_cannot_reach_metadata_or_kigi_itself() {
    let kigi = Kigi::start().await;
    let admin = kigi.setup_admin().await;
    let session = Auth::Session(&admin);
    let targets = [
        "http://169.254.169.254/latest/meta-data",
        "http://[::ffff:127.0.0.1]:8080",
    ];
    for target in targets {
        for scope in ["public", "private", "loopback"] {
            let what = format!("{target} in {scope} scope");
            let backend = json!({"name": "ssrf", "kind": "openai_compat", "base_url": target,
                "network_scope": scope});
            let reply = kigi.post("/api/admin/backends", session, backend).await;
            assert!(
                reply.status.is_client_error(),
                "backend {what}: {}",
                reply.text
            );
            let server = json!({"slug": "ssrf", "transport": "http", "url": target,
                "network_scope": scope});
            let reply = kigi.post("/api/admin/mcp/servers", session, server).await;
            assert!(reply.status.is_client_error(), "mcp {what}: {}", reply.text);
            let search = json!({"enabled": true, "provider": "searxng", "base_url": target,
                "network_scope": scope, "max_results": 5, "timeout_ms": 1000,
                "auto_run": true});
            let reply = kigi.put("/api/admin/search", session, search).await;
            assert!(
                reply.status.is_client_error(),
                "search {what}: {}",
                reply.text
            );
            let oidc = json!({"enabled": false, "display_name": "SSO", "issuer_url": target,
                "client_id": "kigi", "network_scope": scope, "scopes": ["openid"],
                "groups_claim": "groups", "admin_groups": [], "group_policies": {},
                "auto_provision": false});
            let reply = kigi.put("/api/admin/oidc", session, oidc).await;
            assert!(
                reply.status.is_client_error(),
                "oidc {what}: {}",
                reply.text
            );
        }
    }
    let backends = kigi.get("/api/admin/backends", session).await.json();
    assert_eq!(backends["backends"], json!([]));
    let servers = kigi.get("/api/admin/mcp/servers", session).await.json();
    assert!(
        servers["servers"]
            .as_array()
            .expect("servers")
            .iter()
            .all(|s| s["transport"] == "builtin")
    );
    let search = kigi.get("/api/admin/search", session).await.json();
    assert_eq!(search["enabled"], false);
    let oidc = kigi.get("/api/admin/oidc", session).await.json();
    assert_eq!(oidc["issuer_url"], "");
}

#[tokio::test]
async fn concurrent_requests_never_overspend_a_key_budget() {
    // Each call costs 2_000 nUSD (1 + 1 tokens at $1 per million). The
    // budget fits at most 11 of the 12 calls, whatever the interleaving.
    const BUDGET_NUSD: i64 = 23_000;
    const CALL_NUSD: i64 = 2_000;
    let kigi = Kigi::start().await;
    let admin = kigi.setup_admin().await;
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(sse_response(openai_sse("ok", 1, 1)))
        .mount(&upstream)
        .await;
    let backend = kigi
        .add_backend(
            &admin,
            json!({"name": "metered", "kind": "openai_compat",
            "base_url": format!("{}/v1", upstream.uri()), "network_scope": "loopback"}),
        )
        .await;
    let model = kigi
        .add_model(&admin, "metered", "chat", &backend, "up")
        .await;
    kigi.set_price(&admin, &model, 1_000_000, 1_000_000).await;
    let policy = json!({"name": "racers", "max_concurrency": 64, "rpm_limit": 1000});
    let reply = kigi
        .post("/api/admin/policies", Auth::Session(&admin), policy)
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);
    let policy_id = reply.json()["policy"]["id"]
        .as_str()
        .expect("id")
        .to_owned();
    kigi.create_user(&admin, "racer", Some(&policy_id)).await;
    let racer = kigi.login("racer").await;
    let key = kigi
        .create_key(
            &racer,
            json!({"name": "tight", "daily_budget_nusd": BUDGET_NUSD}),
        )
        .await;

    let body = json!({"model": "metered", "max_tokens": 1,
        "messages": [{"role": "user", "content": "hi"}]});
    let calls = (0..12).map(|_| kigi.post("/v1/chat/completions", Auth::Key(&key), body.clone()));
    let replies = futures::future::join_all(calls).await;
    let ok = replies
        .iter()
        .filter(|r| r.status == StatusCode::OK)
        .count();
    let limited = replies
        .iter()
        .filter(|r| r.status == StatusCode::TOO_MANY_REQUESTS)
        .count();
    assert_eq!(ok + limited, 12, "unexpected statuses");
    assert!(ok >= 1 && limited >= 1, "ok {ok}, limited {limited}");

    let usage = kigi
        .get("/api/portal/usage", Auth::Session(&racer))
        .await
        .json();
    let spent = usage["totals"]["cost_nusd"].as_i64().expect("cost");
    assert_eq!(spent, i64::try_from(ok).expect("count") * CALL_NUSD);
    assert!(spent <= BUDGET_NUSD, "spent {spent} of {BUDGET_NUSD}");
    let windows: Vec<(i64, i64, Option<i64>)> = sqlx::query_as(
        "SELECT spent_nusd, reserved_nusd, limit_nusd FROM budget_windows \
         WHERE limit_nusd IS NOT NULL",
    )
    .fetch_all(&kigi.runtime.state.db.read)
    .await
    .expect("windows");
    assert!(!windows.is_empty());
    for (spent, reserved, limit) in windows {
        assert_eq!(reserved, 0);
        assert!(Some(spent) <= limit, "spent {spent} over {limit:?}");
    }
}
