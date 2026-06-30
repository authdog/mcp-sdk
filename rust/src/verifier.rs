use crate::errors::{APIError, AuthdogError, AuthenticationError};
use crate::types::{AuthInfo, UserInfoResponse};
use chrono::{Duration as ChronoDuration, Utc};
use reqwest::Client;
use serde_json;
use std::time::Duration;

const USER_AGENT: &str = "authdog-mcp-rust-sdk/0.1.0";

/// Configuration for the Authdog MCP bearer-token verifier.
#[derive(Debug, Clone)]
pub struct VerifierConfig {
    /// Base URL of the Authdog API (e.g. `https://api.authdog.com`).
    pub base_url: String,
    /// Request timeout. Defaults to 10 seconds.
    pub timeout: Duration,
}

impl Default for VerifierConfig {
    fn default() -> Self {
        Self {
            base_url: "https://api.authdog.com".to_string(),
            timeout: Duration::from_secs(10),
        }
    }
}

/// Verifies MCP bearer tokens against an Authdog userinfo endpoint.
pub struct AuthdogVerifier {
    client: Client,
    base_url: String,
}

impl AuthdogVerifier {
    /// Create a new verifier from the given configuration.
    pub fn new(config: VerifierConfig) -> Self {
        let client = Client::builder()
            .user_agent(USER_AGENT)
            .timeout(config.timeout)
            .build()
            .unwrap_or_else(|_| Client::new());

        Self {
            client,
            base_url: config.base_url.trim_end_matches('/').to_string(),
        }
    }

    /// Verify a bearer access token and return the resolved identity.
    ///
    /// Performs `GET {base_url}/v1/userinfo` with an
    /// `Authorization: Bearer <access_token>` header.
    ///
    /// # Errors
    ///
    /// - [`AuthdogError`] wrapping an [`AuthenticationError`] if the token is
    ///   invalid or expired (HTTP 401).
    /// - [`AuthdogError`] wrapping an [`APIError`] for any other non-2xx
    ///   response or transport failure.
    pub async fn verify_token(&self, access_token: &str) -> Result<AuthInfo, AuthdogError> {
        let url = format!("{}/v1/userinfo", self.base_url);

        let response = self
            .client
            .get(&url)
            .header("Authorization", format!("Bearer {}", access_token))
            .send()
            .await
            .map_err(|e| AuthdogError::from(APIError::new(format!("Request failed: {}", e))))?;

        let status = response.status();

        if status.as_u16() == 401 {
            return Err(
                AuthenticationError::new("Unauthorized - invalid or expired token".to_string())
                    .into(),
            );
        }

        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(APIError::new(format!(
                "HTTP error {}: {}",
                status.as_u16(),
                body
            ))
            .into());
        }

        let body = response
            .text()
            .await
            .map_err(|e| AuthdogError::from(APIError::new(format!("Request failed: {}", e))))?;

        let data: UserInfoResponse = serde_json::from_str(&body)
            .map_err(|e| AuthdogError::from(APIError::new(format!("Invalid JSON response: {}", e))))?;

        Ok(Self::to_auth_info(access_token, data))
    }

    /// Map a raw userinfo payload to an [`AuthInfo`].
    fn to_auth_info(access_token: &str, data: UserInfoResponse) -> AuthInfo {
        let email = data
            .user
            .emails
            .iter()
            .find_map(|e| {
                if e.value.is_empty() {
                    None
                } else {
                    Some(e.value.clone())
                }
            });

        let expires_at =
            Utc::now().checked_add_signed(ChronoDuration::seconds(data.session.remaining_seconds));

        AuthInfo {
            token: access_token.to_string(),
            subject: data.user.id.clone(),
            username: data.user.user_name.clone(),
            email,
            scopes: vec![],
            expires_at,
            user: data.user,
        }
    }
}
