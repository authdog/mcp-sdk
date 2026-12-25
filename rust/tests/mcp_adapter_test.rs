//! Real `rmcp` streamable-HTTP server behind `AuthdogLayer`, with a real
//! `AuthdogVerifier` talking to a wiremock introspection endpoint. Requests go
//! over a real TCP socket (reqwest); one authenticated MCP `tools/call` reaches
//! a tool handler that reads the identity from the request extensions.
#![cfg(feature = "mcp-adapter")]

use authdog_mcp::mcp::{AuthIdentity, AuthdogLayer};
use authdog_mcp::{AuthdogVerifier, IntrospectionConfig, VerifierConfig, VerifierMode};
use rmcp::{
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ServerCapabilities,
        ServerConfig,
    },
    service::RequestContext,
    transport::streamable_http_server::{
        session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
    },
    ErrorData, ServerHandler,
};
use serde_json::{json, Value};
use std::sync::Arc;
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const METADATA_URL: &str = "https://mcp.example.test/.well-known/oauth-protected-resource";
const SECRET_TOKENS: [&str; 4] = ["good-token", "narrow-token", "dead-token", "boom-token"];

#[derive(Clone)]
struct WhoAmI;

impl ServerHandler for WhoAmI {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }

    async fn call_tool(
        &self,
        _request: CallToolRequestParams,
        context: RequestContext<rmcp::RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let parts = context
            .extensions
            .get::<http::request::Parts>()
            .expect("rmcp injects the http request parts");
        let who = parts
            .extensions
            .get::<AuthIdentity>()
            .expect("AuthdogLayer attached the identity");
        let text = json!({
            "subject": who.subject,
            "client_id": who.client_id,
            "scopes": who.scopes,
            "username": who.username,
            "resource": who.resource,
            "has_expiry": who.expires_at.is_some(),
        })
        .to_string();
        Ok(CallToolResult::success(vec![ContentBlock::text(text)]).into())
    }
}

fn introspection(token: &str, response: ResponseTemplate) -> Mock {
    Mock::given(method("POST"))
        .and(path("/introspect"))
        .and(body_string_contains(format!("token={token}")))
        .respond_with(response)
}

async fn authdog_upstream() -> MockServer {
    let upstream = MockServer::start().await;
    let exp = chrono::Utc::now().timestamp() + 3600;
    introspection(
        "good-token",
        ResponseTemplate::new(200).set_body_json(json!({
            "active": true, "sub": "user-1", "client_id": "client-9",
            "scope": "tools:call tools:admin", "exp": exp, "username": "jdoe"
        })),
    )
    .mount(&upstream)
    .await;
    introspection(
        "narrow-token",
        ResponseTemplate::new(200).set_body_json(json!({
            "active": true, "sub": "user-2", "scope": "tools:read", "exp": exp
        })),
    )
    .mount(&upstream)
    .await;
    introspection(
        "dead-token",
        ResponseTemplate::new(200).set_body_json(json!({ "active": false })),
    )
    .mount(&upstream)
    .await;
    introspection("boom-token", ResponseTemplate::new(500))
        .mount(&upstream)
        .await;
    upstream
}

async fn spawn_mcp(
    upstream: &MockServer,
    layer: impl FnOnce(AuthdogLayer) -> AuthdogLayer,
) -> String {
    let verifier = Arc::new(AuthdogVerifier::new(VerifierConfig {
        base_url: upstream.uri(),
        mode: VerifierMode::Auto,
        introspection: Some(IntrospectionConfig {
            endpoint: Some(format!("{}/introspect", upstream.uri())),
            client_id: "rs".into(),
            client_secret: "secret".into(),
        }),
        ..VerifierConfig::default()
    }));
    let mcp: StreamableHttpService<WhoAmI, LocalSessionManager> = StreamableHttpService::new(
        || Ok(WhoAmI),
        Default::default(),
        StreamableHttpServerConfig::default()
            .with_legacy_session_mode(false)
            .with_json_response(true)
            .with_sse_keep_alive(None),
    );
    let layer = layer(AuthdogLayer::new(verifier).resource_metadata_url(METADATA_URL));
    let app = axum::Router::new().nest_service("/mcp", mcp).layer(layer);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}/mcp")
}

fn post(url: &str, token: Option<&str>, body: &str) -> reqwest::RequestBuilder {
    let mut req = reqwest::Client::new()
        .post(url)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream")
        .body(body.to_string());
    if let Some(t) = token {
        req = req.header("Authorization", format!("Bearer {t}"));
    }
    req
}

const INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}"#;
const CALL: &str =
    r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"whoami","arguments":{}}}"#;

async fn assert_no_leak(res: reqwest::Response) -> String {
    let headers = format!("{:?}", res.headers());
    let body = res.text().await.unwrap();
    for t in SECRET_TOKENS {
        assert!(!headers.contains(t) && !body.contains(t), "token leaked");
    }
    body
}

#[tokio::test]
async fn authenticated_tool_call_reaches_handler_with_identity() {
    let upstream = authdog_upstream().await;
    let url = spawn_mcp(&upstream, |l| {
        l.required_scopes(["tools:call"])
            .resource("https://mcp.example.test")
    })
    .await;

    let init = post(&url, Some("good-token"), INIT).send().await.unwrap();
    assert_eq!(init.status(), 200);

    let res = post(&url, Some("good-token"), CALL).send().await.unwrap();
    assert_eq!(res.status(), 200);
    let v: Value = serde_json::from_str(&res.text().await.unwrap()).unwrap();
    let text = v["result"]["content"][0]["text"]
        .as_str()
        .expect("tool text");
    let who: Value = serde_json::from_str(text).unwrap();
    assert_eq!(who["subject"], "user-1");
    assert_eq!(who["client_id"], "client-9");
    assert_eq!(who["scopes"], json!(["tools:call", "tools:admin"]));
    assert_eq!(who["username"], "jdoe");
    assert_eq!(who["resource"], "https://mcp.example.test");
    assert_eq!(who["has_expiry"], true);
}

#[tokio::test]
async fn unauthenticated_call_is_refused_before_rmcp() {
    let upstream = authdog_upstream().await;
    let url = spawn_mcp(&upstream, |l| l).await;

    let res = post(&url, None, CALL).send().await.unwrap();
    assert_eq!(res.status(), 401);
    assert_eq!(
        res.headers()["www-authenticate"],
        format!("Bearer resource_metadata=\"{METADATA_URL}\"")
    );
    assert_no_leak(res).await;
}

#[tokio::test]
async fn malformed_authorization_is_a_bearer_challenge() {
    let upstream = authdog_upstream().await;
    let url = spawn_mcp(&upstream, |l| l).await;
    for value in ["Basic abc", "Bearer", "Bearer   ", "good-token"] {
        let res = reqwest::Client::new()
            .post(&url)
            .header("Authorization", value)
            .body(CALL)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 401, "{value}");
        let h = res.headers()["www-authenticate"]
            .to_str()
            .unwrap()
            .to_string();
        assert!(h.starts_with("Bearer") && !h.contains("error="), "{h}");
    }
}

#[tokio::test]
async fn rejected_token_is_401_invalid_token() {
    let upstream = authdog_upstream().await;
    let url = spawn_mcp(&upstream, |l| l).await;
    let res = post(&url, Some("dead-token"), CALL).send().await.unwrap();
    assert_eq!(res.status(), 401);
    let h = res.headers()["www-authenticate"]
        .to_str()
        .unwrap()
        .to_string();
    assert!(h.contains("error=\"invalid_token\""), "{h}");
    assert!(
        h.contains(&format!("resource_metadata=\"{METADATA_URL}\"")),
        "{h}"
    );
    assert_no_leak(res).await;
}

#[tokio::test]
async fn missing_scope_is_403_insufficient_scope() {
    let upstream = authdog_upstream().await;
    let url = spawn_mcp(&upstream, |l| l.required_scopes(["tools:call"])).await;
    let res = post(&url, Some("narrow-token"), CALL).send().await.unwrap();
    assert_eq!(res.status(), 403);
    let h = res.headers()["www-authenticate"]
        .to_str()
        .unwrap()
        .to_string();
    assert!(h.contains("error=\"insufficient_scope\""), "{h}");
    assert!(h.contains("scope=\"tools:call\""), "{h}");
    assert_no_leak(res).await;
}

#[tokio::test]
async fn upstream_failure_is_503_never_401() {
    let upstream = authdog_upstream().await;
    let url = spawn_mcp(&upstream, |l| l).await;
    let res = post(&url, Some("boom-token"), CALL).send().await.unwrap();
    assert_eq!(res.status(), 503);
    assert!(res.headers().get("www-authenticate").is_none());
    assert_no_leak(res).await;
}

#[test]
fn identity_debug_redacts_token_and_falls_back_to_azp_then_subject() {
    use authdog_mcp::AuthInfo;
    let mk = |claims: Option<serde_json::Map<String, Value>>| AuthInfo {
        token: "super-secret".into(),
        subject: "sub-1".into(),
        username: "u".into(),
        email: None,
        scopes: vec![],
        expires_at: None,
        user: None,
        claims,
    };
    let azp = json!({"azp": "app-1"}).as_object().cloned();
    assert_eq!(
        AuthIdentity::from_auth_info(mk(azp), None).client_id,
        "app-1"
    );
    let id = AuthIdentity::from_auth_info(mk(None), None);
    assert_eq!(id.client_id, "sub-1");
    assert!(!format!("{id:?}").contains("super-secret"));
}
