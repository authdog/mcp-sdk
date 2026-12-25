//! An MCP server whose tools need a valid Authdog access token.

use authdog_mcp::mcp::{AuthIdentity, AuthdogLayer};
use authdog_mcp::{
    build_protected_resource_metadata, AuthdogVerifier, VerifierConfig, VerifierMode,
};
use axum::{routing::get, Json, Router};
use rmcp::handler::server::tool::Extension;
use rmcp::transport::streamable_http_server::{
    session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
};
use rmcp::{tool, tool_handler, tool_router, ServerHandler};
use std::env;
use std::sync::Arc;

const METADATA_PATH: &str = "/.well-known/oauth-protected-resource";
const SCOPE: &str = "mcp:tools";

#[derive(Clone)]
struct Example;

#[tool_router]
impl Example {
    #[tool(description = "Return the caller's subject")]
    async fn whoami(&self, Extension(parts): Extension<http::request::Parts>) -> String {
        parts
            .extensions
            .get::<AuthIdentity>()
            .map(|who| who.subject.clone())
            .unwrap_or_default()
    }
}

#[tool_handler]
impl ServerHandler for Example {}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let port = env::var("PORT").unwrap_or_else(|_| "8080".into());
    let resource = env::var("MCP_RESOURCE").unwrap_or_else(|_| format!("http://localhost:{port}"));
    let issuer = env::var("AUTHDOG_OIDC_ISSUER")
        .map_err(|_| "Set AUTHDOG_OIDC_ISSUER to your environment's issuer URL")?;

    let verifier = Arc::new(AuthdogVerifier::try_new(VerifierConfig {
        mode: VerifierMode::Jwt,
        issuer: Some(issuer.clone()),
        audience: Some(resource.clone()),
        ..VerifierConfig::default()
    })?);
    let metadata = build_protected_resource_metadata(&resource, &[issuer], &[SCOPE.into()], None)?;

    // rmcp only answers localhost by default: in production, list your public
    // host with `StreamableHttpServerConfig::with_allowed_hosts`.
    let mcp: StreamableHttpService<Example, LocalSessionManager> = StreamableHttpService::new(
        || Ok(Example),
        Default::default(),
        StreamableHttpServerConfig::default(),
    );
    let auth = AuthdogLayer::new(verifier)
        .resource(resource.clone())
        .required_scopes([SCOPE])
        .resource_metadata_url(format!("{resource}{METADATA_PATH}"));

    // The layer protects /mcp only; the metadata, which tells clients where to
    // log in, is added after it and stays public.
    let app = Router::new()
        .nest_service("/mcp", mcp)
        .layer(auth)
        .route(METADATA_PATH, get(move || async move { Json(metadata) }));

    println!("MCP server on {port}");
    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}")).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
