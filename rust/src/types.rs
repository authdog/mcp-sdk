use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// User information response from the /v1/userinfo endpoint
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserInfoResponse {
    #[serde(default)]
    pub meta: Meta,
    #[serde(default)]
    pub session: Session,
    pub user: User,
}

/// Metadata in the response
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Meta {
    pub code: i32,
    pub message: String,
}

/// Session information
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Session {
    #[serde(rename = "remainingSeconds")]
    pub remaining_seconds: i64,
}

/// User information
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct User {
    pub id: String,
    #[serde(rename = "externalId")]
    pub external_id: String,
    #[serde(rename = "userName")]
    pub user_name: String,
    #[serde(rename = "displayName")]
    pub display_name: String,
    #[serde(rename = "nickName")]
    pub nick_name: Option<String>,
    #[serde(rename = "profileUrl")]
    pub profile_url: Option<String>,
    pub title: Option<String>,
    #[serde(rename = "userType")]
    pub user_type: Option<String>,
    #[serde(rename = "preferredLanguage")]
    pub preferred_language: Option<String>,
    pub locale: String,
    pub timezone: Option<String>,
    pub active: bool,
    pub names: Names,
    pub photos: Vec<Photo>,
    #[serde(rename = "phoneNumbers")]
    pub phone_numbers: Vec<serde_json::Value>,
    pub addresses: Vec<serde_json::Value>,
    pub emails: Vec<Email>,
    pub verifications: Vec<Verification>,
    pub provider: String,
    #[serde(rename = "createdAt")]
    pub created_at: String,
    #[serde(rename = "updatedAt")]
    pub updated_at: String,
    #[serde(rename = "environmentId")]
    pub environment_id: String,
}

/// User name information
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Names {
    pub id: String,
    pub formatted: Option<String>,
    #[serde(rename = "familyName")]
    pub family_name: String,
    #[serde(rename = "givenName")]
    pub given_name: String,
    #[serde(rename = "middleName")]
    pub middle_name: Option<String>,
    #[serde(rename = "honorificPrefix")]
    pub honorific_prefix: Option<String>,
    #[serde(rename = "honorificSuffix")]
    pub honorific_suffix: Option<String>,
}

/// User photo
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Photo {
    pub id: String,
    pub value: String,
    #[serde(rename = "type")]
    pub photo_type: String,
}

/// User email
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Email {
    pub id: String,
    pub value: String,
    #[serde(rename = "type")]
    pub email_type: Option<String>,
}

/// Email verification status
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Verification {
    pub id: String,
    pub email: String,
    pub verified: bool,
    #[serde(rename = "createdAt")]
    pub created_at: String,
    #[serde(rename = "updatedAt")]
    pub updated_at: String,
}

/// Error response from the API
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub error: String,
}

/// Verified identity returned by [`crate::verifier::AuthdogVerifier::verify_token`].
///
/// This is the MCP-facing shape: the fields an MCP server needs to authorize a
/// request. It is derived from the userinfo payload, from the claims of a
/// locally verified JWT, or from an introspection response.
///
/// `Debug` redacts the token.
#[derive(Clone)]
pub struct AuthInfo {
    /// The bearer access token that was verified.
    pub token: String,
    /// Stable subject identifier (`user.id`, or the `sub` claim).
    pub subject: String,
    /// Human-readable username (`user.userName`; for tokens
    /// `preferred_username`, else `username`, else `sub`).
    pub username: String,
    /// Primary email address, if any.
    pub email: Option<String>,
    /// OAuth-style scopes. Always empty on the userinfo path; populated from
    /// the `scope` or `scp` claim for JWTs and introspection.
    pub scopes: Vec<String>,
    /// Absolute expiry time (token `exp`, or derived from
    /// `session.remainingSeconds`).
    pub expires_at: Option<DateTime<Utc>>,
    /// The raw user object from the userinfo response. `None` for locally
    /// verified or introspected tokens (pre-1.0 breaking change: this was a
    /// plain `User`).
    pub user: Option<User>,
    /// The verified JWT claims or the introspection response. `None` on the
    /// userinfo path.
    pub claims: Option<serde_json::Map<String, serde_json::Value>>,
}

impl std::fmt::Debug for AuthInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthInfo")
            .field("token", &"<redacted>")
            .field("subject", &self.subject)
            .field("username", &self.username)
            .field("email", &self.email)
            .field("scopes", &self.scopes)
            .field("expires_at", &self.expires_at)
            .field("user", &self.user)
            .field("claims", &self.claims)
            .finish()
    }
}

impl AuthInfo {
    /// Fail with an insufficient-scope error unless every scope in `required`
    /// was granted. See [`crate::require_scopes`].
    pub fn require_scopes<R: AsRef<str>>(
        &self,
        required: &[R],
    ) -> Result<(), crate::errors::AuthdogError> {
        crate::scopes::require_scopes(&self.scopes, required)
    }
}
