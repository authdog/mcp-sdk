use std::fmt;

/// Which part of the error taxonomy an [`AuthdogError`] belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// The token was rejected (HTTP 401, or an empty token).
    Authentication,
    /// Verification could not be completed (transport, upstream status,
    /// malformed response).
    Api,
    /// The token is valid but lacks required scopes (maps to HTTP 403).
    InsufficientScope,
}

/// Base error type for all Authdog MCP SDK errors
#[derive(Debug)]
pub struct AuthdogError {
    message: String,
    kind: ErrorKind,
    missing_scopes: Vec<String>,
    required_scopes: Vec<String>,
}

impl AuthdogError {
    /// Create a generic error (classified as [`ErrorKind::Api`]).
    pub fn new(message: String) -> Self {
        Self::with_kind(message, ErrorKind::Api)
    }

    pub(crate) fn with_kind(message: String, kind: ErrorKind) -> Self {
        Self {
            message,
            kind,
            missing_scopes: Vec::new(),
            required_scopes: Vec::new(),
        }
    }

    pub(crate) fn authentication(message: &str) -> Self {
        Self::with_kind(message.to_string(), ErrorKind::Authentication)
    }

    pub(crate) fn api(message: impl Into<String>) -> Self {
        Self::with_kind(message.into(), ErrorKind::Api)
    }

    /// Which part of the taxonomy this error belongs to.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// True when the token was rejected (maps to HTTP 401).
    pub fn is_authentication(&self) -> bool {
        self.kind == ErrorKind::Authentication
    }

    /// True when the token lacks required scopes (maps to HTTP 403).
    pub fn is_insufficient_scope(&self) -> bool {
        self.kind == ErrorKind::InsufficientScope
    }

    /// Scopes that were required but not granted, in required order. Empty
    /// unless this is an insufficient-scope error.
    pub fn missing_scopes(&self) -> &[String] {
        &self.missing_scopes
    }

    /// All scopes that were required (deduplicated, in order). Empty unless
    /// this is an insufficient-scope error.
    pub fn required_scopes(&self) -> &[String] {
        &self.required_scopes
    }
}

impl fmt::Display for AuthdogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for AuthdogError {}

/// Raised when authentication fails
#[derive(Debug)]
pub struct AuthenticationError {
    message: String,
}

impl AuthenticationError {
    pub fn new(message: String) -> Self {
        Self { message }
    }
}

impl fmt::Display for AuthenticationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for AuthenticationError {}

impl From<AuthenticationError> for AuthdogError {
    fn from(err: AuthenticationError) -> Self {
        AuthdogError::with_kind(err.message, ErrorKind::Authentication)
    }
}

/// Raised when API requests fail
#[derive(Debug)]
pub struct APIError {
    message: String,
}

impl APIError {
    pub fn new(message: String) -> Self {
        Self { message }
    }
}

impl fmt::Display for APIError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for APIError {}

impl From<APIError> for AuthdogError {
    fn from(err: APIError) -> Self {
        AuthdogError::new(err.message)
    }
}

/// Raised by [`crate::require_scopes`] when the token lacks required scopes.
#[derive(Debug)]
pub struct InsufficientScopeError {
    missing: Vec<String>,
    required: Vec<String>,
}

impl InsufficientScopeError {
    pub fn new(missing: Vec<String>, required: Vec<String>) -> Self {
        Self { missing, required }
    }

    /// Scopes that were required but not granted, in required order.
    pub fn missing_scopes(&self) -> &[String] {
        &self.missing
    }

    /// All required scopes (deduplicated).
    pub fn required_scopes(&self) -> &[String] {
        &self.required
    }
}

impl fmt::Display for InsufficientScopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Insufficient scope: missing {}", self.missing.join(" "))
    }
}

impl std::error::Error for InsufficientScopeError {}

impl From<InsufficientScopeError> for AuthdogError {
    fn from(err: InsufficientScopeError) -> Self {
        AuthdogError {
            message: err.to_string(),
            kind: ErrorKind::InsufficientScope,
            missing_scopes: err.missing,
            required_scopes: err.required,
        }
    }
}

/// A caller-supplied argument or configuration value is invalid (a
/// programming error, not a verification outcome).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidArgumentError {
    message: String,
}

impl InvalidArgumentError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for InvalidArgumentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for InvalidArgumentError {}
