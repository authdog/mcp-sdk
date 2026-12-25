use crate::errors::{APIError, AuthdogError, AuthenticationError, InvalidArgumentError};
use crate::http::{now_ms, Clock, Http};
use crate::introspection::introspect_token;
use crate::jwt::{looks_like_jwt, JwtSettings, JwtVerifier};
use crate::types::{AuthInfo, UserInfoResponse};
use chrono::{TimeZone, Utc};
use jsonwebtoken::Algorithm;
use reqwest::Client;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const USER_AGENT: &str = concat!("authdog-mcp-rust-sdk/", env!("CARGO_PKG_VERSION"));
const USERINFO_CACHE_MAX: usize = 1000;

/// How tokens are verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VerifierMode {
    /// Always call the userinfo endpoint (or introspection, never JWT).
    Userinfo,
    /// Always verify locally; opaque tokens are rejected. Needs `issuer`.
    Jwt,
    /// Verify JWT-shaped tokens locally when `issuer` is set, everything else
    /// through introspection (if configured) or userinfo.
    #[default]
    Auto,
}

/// Opt-in RFC 7662 introspection for opaque tokens.
///
/// `Debug` redacts the client secret.
#[derive(Clone)]
pub struct IntrospectionConfig {
    /// Defaults to `{issuer}/introspect`.
    pub endpoint: Option<String>,
    pub client_id: String,
    pub client_secret: String,
}

impl std::fmt::Debug for IntrospectionConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IntrospectionConfig")
            .field("endpoint", &self.endpoint)
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .finish()
    }
}

/// Configuration for the Authdog MCP bearer-token verifier.
#[derive(Clone)]
pub struct VerifierConfig {
    /// Base URL of the Authdog API (e.g. `https://api.authdog.com`).
    pub base_url: String,
    /// Request timeout. Defaults to 10 seconds.
    pub timeout: Duration,
    /// Verification mode. Defaults to [`VerifierMode::Auto`].
    pub mode: VerifierMode,
    /// Expected `iss`; enables local verification.
    pub issuer: Option<String>,
    /// Expected `aud`; not checked when unset.
    pub audience: Option<String>,
    /// JWKS URL; skips OIDC discovery when set.
    pub jwks_uri: Option<String>,
    /// Accepted JWS algorithms. Defaults to RS256, ES256, EdDSA. `none` and
    /// HMAC (`HS*`) are never accepted, even if listed.
    pub algorithms: Vec<String>,
    /// Tolerance for `exp` and `nbf`. Defaults to 60 seconds.
    pub clock_skew: Duration,
    /// Injectable clock, also used for caches and `expires_at`.
    pub now: Option<Clock>,
    /// Retries for idempotent requests (timeout, 502, 503, 504). Default 0.
    pub max_retries: u32,
    /// Base retry delay; doubles per attempt with jitter. Default 100 ms.
    pub retry_base_delay: Duration,
    /// JWKS cache lifetime. Default 300 seconds.
    pub jwks_cache_ttl: Duration,
    /// Minimum gap between JWKS fetches caused by a stale cache or unknown
    /// `kid`. Default 30 seconds.
    pub jwks_cooldown: Duration,
    /// Userinfo success cache lifetime; zero (the default) disables it.
    pub userinfo_cache_ttl: Duration,
    /// Opt-in introspection for opaque tokens.
    pub introspection: Option<IntrospectionConfig>,
}

impl std::fmt::Debug for VerifierConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifierConfig")
            .field("base_url", &self.base_url)
            .field("timeout", &self.timeout)
            .field("mode", &self.mode)
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("jwks_uri", &self.jwks_uri)
            .field("algorithms", &self.algorithms)
            .field("clock_skew", &self.clock_skew)
            .field("now", &self.now.as_ref().map(|_| "<fn>"))
            .field("max_retries", &self.max_retries)
            .field("retry_base_delay", &self.retry_base_delay)
            .field("jwks_cache_ttl", &self.jwks_cache_ttl)
            .field("jwks_cooldown", &self.jwks_cooldown)
            .field("userinfo_cache_ttl", &self.userinfo_cache_ttl)
            .field("introspection", &self.introspection)
            .finish()
    }
}

impl Default for VerifierConfig {
    fn default() -> Self {
        Self {
            base_url: "https://api.authdog.com".to_string(),
            timeout: Duration::from_secs(10),
            mode: VerifierMode::Auto,
            issuer: None,
            audience: None,
            jwks_uri: None,
            algorithms: vec!["RS256".into(), "ES256".into(), "EdDSA".into()],
            clock_skew: Duration::from_secs(60),
            now: None,
            max_retries: 0,
            retry_base_delay: Duration::from_millis(100),
            jwks_cache_ttl: Duration::from_secs(300),
            jwks_cooldown: Duration::from_secs(30),
            userinfo_cache_ttl: Duration::ZERO,
            introspection: None,
        }
    }
}

struct CacheEntry {
    info: AuthInfo,
    valid_until: i64,
}

#[derive(Default)]
struct UserinfoCache {
    entries: HashMap<String, CacheEntry>,
    order: VecDeque<String>,
}

/// Verifies MCP bearer tokens: locally as JWTs, by introspection, or against
/// an Authdog userinfo endpoint.
pub struct AuthdogVerifier {
    http: Arc<Http>,
    base_url: String,
    mode: VerifierMode,
    clock: Option<Clock>,
    jwt: Option<JwtVerifier>,
    introspection: Option<IntrospectionConfig>,
    issuer: Option<String>,
    audience: Option<String>,
    userinfo_cache_ttl: Duration,
    userinfo_cache: Mutex<UserinfoCache>,
}

impl AuthdogVerifier {
    /// Create a new verifier from the given configuration.
    ///
    /// # Panics
    ///
    /// Panics on an invalid configuration (see [`AuthdogVerifier::try_new`]).
    pub fn new(config: VerifierConfig) -> Self {
        Self::try_new(config).expect("invalid VerifierConfig")
    }

    /// Create a verifier, reporting configuration errors: a blank `base_url`,
    /// mode `Jwt` without an `issuer`, or an `algorithms` list with no
    /// asymmetric algorithm.
    pub fn try_new(config: VerifierConfig) -> Result<Self, InvalidArgumentError> {
        if config.base_url.trim().is_empty() {
            return Err(InvalidArgumentError::new(
                "VerifierConfig.base_url is required",
            ));
        }
        let issuer = config.issuer.clone().filter(|i| !i.is_empty());
        if config.mode == VerifierMode::Jwt && issuer.is_none() {
            return Err(InvalidArgumentError::new(
                "VerifierConfig.issuer is required when mode is Jwt",
            ));
        }
        // HMAC and "none" are never acceptable for tokens signed by an issuer.
        let algorithms: Vec<Algorithm> = config
            .algorithms
            .iter()
            .filter(|a| !a.starts_with("HS"))
            .filter_map(|a| Algorithm::from_str(a).ok())
            .filter(|a| !matches!(a, Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512))
            .collect();
        if algorithms.is_empty() {
            return Err(InvalidArgumentError::new(
                "VerifierConfig.algorithms has no asymmetric algorithm",
            ));
        }

        let timeout = if config.timeout.is_zero() {
            Duration::from_secs(10)
        } else {
            config.timeout
        };
        let client = Client::builder()
            .user_agent(USER_AGENT)
            .timeout(timeout)
            .build()
            .unwrap_or_else(|_| Client::new());
        let http = Arc::new(Http {
            client,
            max_retries: config.max_retries,
            retry_base_delay: config.retry_base_delay,
        });

        let jwt = match (&issuer, config.mode) {
            (Some(issuer), m) if m != VerifierMode::Userinfo => Some(JwtVerifier::new(
                JwtSettings {
                    issuer: issuer.clone(),
                    audience: config.audience.clone().filter(|a| !a.is_empty()),
                    jwks_uri: config.jwks_uri.clone().filter(|u| !u.is_empty()),
                    algorithms,
                    clock_skew: config.clock_skew,
                    jwks_cache: config.jwks_cache_ttl,
                    jwks_cooldown: config.jwks_cooldown,
                },
                http.clone(),
                config.now.clone(),
            )),
            _ => None,
        };

        Ok(Self {
            http,
            base_url: config.base_url.trim_end_matches('/').to_string(),
            mode: config.mode,
            clock: config.now,
            jwt,
            introspection: config.introspection,
            issuer,
            audience: config.audience.filter(|a| !a.is_empty()),
            userinfo_cache_ttl: config.userinfo_cache_ttl,
            userinfo_cache: Mutex::new(UserinfoCache::default()),
        })
    }

    /// Verify a bearer access token and return the resolved identity.
    ///
    /// Order: an empty token is rejected; with an `issuer` (and mode not
    /// `Userinfo`) a JWT-shaped token (or any token in mode `Jwt`) is verified
    /// locally and a failure is final; then introspection, if configured;
    /// finally `GET {base_url}/v1/userinfo` (optionally cached).
    ///
    /// # Errors
    ///
    /// - [`AuthdogError`] of kind `Authentication` if the token is rejected.
    /// - [`AuthdogError`] of kind `Api` if verification could not be completed
    ///   (transport failure, unexpected upstream status, malformed response).
    pub async fn verify_token(&self, access_token: &str) -> Result<AuthInfo, AuthdogError> {
        if access_token.trim().is_empty() {
            return Err(
                AuthenticationError::new("Access token must not be empty".to_string()).into(),
            );
        }

        if let Some(jwt) = &self.jwt {
            // A JWT-shaped token that fails local verification is rejected; it
            // is never retried against userinfo.
            if self.mode == VerifierMode::Jwt || looks_like_jwt(access_token) {
                return jwt.verify(access_token).await;
            }
        }

        if let Some(settings) = &self.introspection {
            if self.mode != VerifierMode::Userinfo {
                return introspect_token(
                    &self.http.client,
                    settings,
                    self.issuer.as_deref(),
                    self.audience.as_deref(),
                    access_token,
                )
                .await;
            }
        }

        self.verify_via_userinfo_cached(access_token).await
    }

    fn now_ms(&self) -> i64 {
        now_ms(&self.clock)
    }

    /// Optional, bounded cache of successful userinfo results (never failures).
    async fn verify_via_userinfo_cached(&self, token: &str) -> Result<AuthInfo, AuthdogError> {
        let ttl_ms = self.userinfo_cache_ttl.as_millis() as i64;
        if ttl_ms <= 0 {
            return self.verify_via_userinfo(token).await;
        }

        let key: String = Sha256::digest(token.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        {
            let mut cache = self.userinfo_cache.lock().unwrap();
            if let Some(entry) = cache.entries.get(&key) {
                if self.now_ms() < entry.valid_until {
                    return Ok(entry.info.clone());
                }
                cache.entries.remove(&key);
                cache.order.retain(|k| k != &key);
            }
        }

        let info = self.verify_via_userinfo(token).await?;
        let token_end = info.expires_at.map_or(i64::MAX, |t| t.timestamp_millis());
        let now = self.now_ms();
        let valid_until = now.saturating_add(ttl_ms).min(token_end);
        if valid_until > now {
            let mut cache = self.userinfo_cache.lock().unwrap();
            while cache.entries.len() >= USERINFO_CACHE_MAX {
                match cache.order.pop_front() {
                    Some(oldest) => {
                        cache.entries.remove(&oldest);
                    }
                    None => break,
                }
            }
            cache.order.push_back(key.clone());
            cache.entries.insert(
                key,
                CacheEntry {
                    info: info.clone(),
                    valid_until,
                },
            );
        }
        Ok(info)
    }

    async fn verify_via_userinfo(&self, access_token: &str) -> Result<AuthInfo, AuthdogError> {
        let url = format!("{}/v1/userinfo", self.base_url);
        let auth = format!("Bearer {}", access_token);
        // Upstream text may echo the request; keep the token out of messages.
        let api_error = |message: String| {
            AuthdogError::from(APIError::new(message.replace(access_token, "[redacted]")))
        };

        let response = self
            .http
            .send_with_retry(|c| c.get(&url).header("Authorization", &auth))
            .await
            .map_err(|e| {
                if e.is_timeout() {
                    api_error(format!("Request timed out: {}", e))
                } else {
                    api_error(format!("Request failed: {}", e))
                }
            })?;

        if response.status == 401 {
            return Err(AuthenticationError::new(
                "Unauthorized - invalid or expired token".to_string(),
            )
            .into());
        }

        if !(200..300).contains(&response.status) {
            return Err(api_error(format!(
                "HTTP error {}: {}",
                response.status, response.body
            )));
        }

        let data: UserInfoResponse = serde_json::from_str(&response.body)
            .map_err(|e| api_error(format!("Invalid JSON response: {}", e)))?;

        if data.user.id.is_empty() {
            return Err(APIError::new(
                "Invalid response: missing user id in userinfo payload".to_string(),
            )
            .into());
        }

        Ok(self.to_auth_info(access_token, data))
    }

    /// Map a raw userinfo payload to an [`AuthInfo`].
    fn to_auth_info(&self, access_token: &str, data: UserInfoResponse) -> AuthInfo {
        let email = data
            .user
            .emails
            .iter()
            .find(|e| !e.value.is_empty())
            .map(|e| e.value.clone());

        let expires_at = if data.session.remaining_seconds > 0 {
            self.now_ms()
                .checked_add(data.session.remaining_seconds.saturating_mul(1000))
                .and_then(|ms| Utc.timestamp_millis_opt(ms).single())
        } else {
            None
        };

        AuthInfo {
            token: access_token.to_string(),
            subject: data.user.id.clone(),
            username: data.user.user_name.clone(),
            email,
            scopes: vec![],
            expires_at,
            user: Some(data.user),
            claims: None,
        }
    }
}
