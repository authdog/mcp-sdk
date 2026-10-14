//! Adapter for the official Rust MCP SDK (`rmcp`), behind the `mcp-adapter`
//! feature.
//!
//! `rmcp`'s streamable-HTTP server is a plain `tower::Service`
//! ([`rmcp::transport::streamable_http_server::StreamableHttpService`]) and
//! defines no bearer-token hook, so this is a small `tower::Layer` that
//! authenticates the request *before* the rmcp service sees it. On success
//! it inserts an [`AuthIdentity`] into the request extensions; rmcp copies the
//! request `http::request::Parts` (extensions included) into every MCP
//! request, so a tool handler reads it with
//! `Extension<http::request::Parts>` and `parts.extensions.get::<AuthIdentity>()`.
//!
//! Error mapping (the bearer token is never echoed in a response body):
//!
//! | Outcome | HTTP |
//! | --- | --- |
//! | verified | request proceeds with [`AuthIdentity`] attached |
//! | missing / malformed `Authorization` | 401 `Bearer` (plus `resource_metadata`) |
//! | token rejected | 401 `Bearer error="invalid_token"` |
//! | missing required scope | 403 `error="insufficient_scope"`, `scope="..."` |
//! | verification could not complete (API error) | 503, no `Bearer` challenge |

use crate::challenge::{build_challenge, challenge_for_error, ChallengeKind};
use crate::types::AuthInfo;
use crate::verifier::AuthdogVerifier;
use axum::body::{Body, Bytes, HttpBody};
use chrono::{DateTime, Utc};
use http::{header, HeaderValue, Request, Response, StatusCode};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tower::{Layer, Service};

/// The verified caller, attached to request extensions by [`AuthdogLayer`].
///
/// `Debug` redacts the token.
#[derive(Clone)]
pub struct AuthIdentity {
    /// The verified bearer token (forward it upstream; never log it).
    pub token: String,
    /// Stable subject identifier.
    pub subject: String,
    /// `client_id` or `azp` claim, else the subject.
    pub client_id: String,
    pub scopes: Vec<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub username: String,
    pub email: Option<String>,
    /// The RFC 8707 resource identifier configured on the layer, if any.
    pub resource: Option<String>,
}

impl fmt::Debug for AuthIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthIdentity")
            .field("token", &"<redacted>")
            .field("subject", &self.subject)
            .field("client_id", &self.client_id)
            .field("scopes", &self.scopes)
            .field("expires_at", &self.expires_at)
            .field("username", &self.username)
            .field("email", &self.email)
            .field("resource", &self.resource)
            .finish()
    }
}

impl AuthIdentity {
    /// Build the identity from a verified [`AuthInfo`].
    pub fn from_auth_info(info: AuthInfo, resource: Option<String>) -> Self {
        let claim = |name: &str| {
            info.claims
                .as_ref()
                .and_then(|c| c.get(name))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        let client_id = claim("client_id")
            .or_else(|| claim("azp"))
            .unwrap_or_else(|| info.subject.clone());
        Self {
            token: info.token,
            subject: info.subject,
            client_id,
            scopes: info.scopes,
            expires_at: info.expires_at,
            username: info.username,
            email: info.email,
            resource,
        }
    }
}

/// `tower::Layer` that authenticates requests with an [`AuthdogVerifier`].
#[derive(Clone)]
pub struct AuthdogLayer {
    verifier: Arc<AuthdogVerifier>,
    required_scopes: Arc<Vec<String>>,
    resource_metadata_url: Option<Arc<str>>,
    resource: Option<Arc<str>>,
}

impl AuthdogLayer {
    pub fn new(verifier: Arc<AuthdogVerifier>) -> Self {
        Self {
            verifier,
            required_scopes: Arc::new(Vec::new()),
            resource_metadata_url: None,
            resource: None,
        }
    }

    /// Scopes every request must carry; a missing one is answered with 403.
    pub fn required_scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.required_scopes = Arc::new(scopes.into_iter().map(Into::into).collect());
        self
    }

    /// RFC 9728 protected-resource-metadata URL, advertised in challenges.
    pub fn resource_metadata_url(mut self, url: impl AsRef<str>) -> Self {
        self.resource_metadata_url = Some(Arc::from(url.as_ref()));
        self
    }

    /// RFC 8707 resource identifier, reported as [`AuthIdentity::resource`].
    pub fn resource(mut self, resource: impl AsRef<str>) -> Self {
        self.resource = Some(Arc::from(resource.as_ref()));
        self
    }
}

impl<S> Layer<S> for AuthdogLayer {
    type Service = AuthdogService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        AuthdogService {
            inner,
            config: self.clone(),
        }
    }
}

/// The service produced by [`AuthdogLayer`].
#[derive(Clone)]
pub struct AuthdogService<S> {
    inner: S,
    config: AuthdogLayer,
}

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

fn reject(status: u16, challenge: Option<String>, error: &str) -> Response<Body> {
    let mut builder = Response::builder()
        .status(StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR))
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(value) = challenge.and_then(|c| HeaderValue::from_str(&c).ok()) {
        builder = builder.header(header::WWW_AUTHENTICATE, value);
    }
    builder
        .body(Body::from(format!("{{\"error\":\"{error}\"}}")))
        .expect("static response parts are valid")
}

/// Extract the token from `Authorization: Bearer <token>` (scheme is
/// case-insensitive). `None` when absent, malformed or empty.
fn bearer_token(headers: &http::HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

impl<S, B, RB> Service<Request<B>> for AuthdogService<S>
where
    S: Service<Request<B>, Response = Response<RB>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    B: Send + 'static,
    RB: HttpBody<Data = Bytes> + Send + 'static,
    RB::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    type Response = Response<Body>;
    type Error = S::Error;
    type Future = BoxFuture<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<B>) -> Self::Future {
        // Take the instance that was polled ready; leave a fresh clone behind.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let cfg = self.config.clone();

        Box::pin(async move {
            let url = cfg.resource_metadata_url.as_deref();
            let Some(token) = bearer_token(req.headers()).map(str::to_string) else {
                let c = build_challenge(ChallengeKind::MissingToken, &[], url);
                return Ok(reject(c.status, Some(c.header), "unauthorized"));
            };

            let info = match cfg.verifier.verify_token(&token).await {
                Ok(info) => info,
                Err(e) => return Ok(reject_error(&e, url)),
            };
            if let Err(e) = info.require_scopes(cfg.required_scopes.as_slice()) {
                return Ok(reject_error(&e, url));
            }

            let identity =
                AuthIdentity::from_auth_info(info, cfg.resource.as_deref().map(str::to_string));
            req.extensions_mut().insert(identity);
            let response = inner.call(req).await?;
            Ok(response.map(Body::new))
        })
    }
}

fn reject_error(error: &crate::errors::AuthdogError, url: Option<&str>) -> Response<Body> {
    let r = challenge_for_error(error, url);
    let code = match r.status {
        401 => "invalid_token",
        403 => "insufficient_scope",
        _ => "temporarily_unavailable",
    };
    reject(r.status, r.header, code)
}
