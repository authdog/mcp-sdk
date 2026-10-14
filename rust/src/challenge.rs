use crate::errors::{AuthdogError, ErrorKind, InvalidArgumentError};
use std::str::FromStr;

/// The kind of `WWW-Authenticate` challenge to build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeKind {
    MissingToken,
    InvalidToken,
    InsufficientScope,
}

impl FromStr for ChallengeKind {
    type Err = InvalidArgumentError;

    /// Parses `missing_token`, `invalid_token` or `insufficient_scope`; any
    /// other value is an invalid-argument error.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "missing_token" => Ok(Self::MissingToken),
            "invalid_token" => Ok(Self::InvalidToken),
            "insufficient_scope" => Ok(Self::InsufficientScope),
            other => Err(InvalidArgumentError::new(format!(
                "Unknown challenge kind: {other}"
            ))),
        }
    }
}

/// An HTTP challenge: status and `WWW-Authenticate` header value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    pub status: u16,
    /// Value for the `WWW-Authenticate` response header.
    pub header: String,
}

/// An HTTP response derived from a verification error. `header` is `None`
/// when no `Bearer` challenge applies (the 503 case).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChallengeResponse {
    pub status: u16,
    pub header: Option<String>,
}

fn quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// Build the RFC 6750 / RFC 9728 `WWW-Authenticate` challenge: 401 when
/// credentials are missing or rejected, 403 when the token lacks scopes.
/// `scopes` is only used for `InsufficientScope`.
pub fn build_challenge(
    kind: ChallengeKind,
    scopes: &[String],
    resource_metadata_url: Option<&str>,
) -> Challenge {
    let mut params: Vec<String> = Vec::new();
    let status = match kind {
        ChallengeKind::MissingToken => 401,
        ChallengeKind::InvalidToken => {
            params.push(format!("error={}", quote("invalid_token")));
            401
        }
        ChallengeKind::InsufficientScope => {
            params.push(format!("error={}", quote("insufficient_scope")));
            if !scopes.is_empty() {
                params.push(format!("scope={}", quote(&scopes.join(" "))));
            }
            403
        }
    };
    if let Some(url) = resource_metadata_url.filter(|u| !u.is_empty()) {
        params.push(format!("resource_metadata={}", quote(url)));
    }
    let header = if params.is_empty() {
        "Bearer".to_string()
    } else {
        format!("Bearer {}", params.join(", "))
    };
    Challenge { status, header }
}

/// Map a verification error to an HTTP response: an authentication error is
/// a 401 `invalid_token`, an insufficient-scope error a 403 naming the
/// required scopes, and an API error (the token could not be checked) a 503
/// with no `Bearer` challenge, because the client did nothing wrong.
pub fn challenge_for_error(
    error: &AuthdogError,
    resource_metadata_url: Option<&str>,
) -> ChallengeResponse {
    match error.kind() {
        ErrorKind::InsufficientScope => {
            let c = build_challenge(
                ChallengeKind::InsufficientScope,
                error.required_scopes(),
                resource_metadata_url,
            );
            ChallengeResponse {
                status: c.status,
                header: Some(c.header),
            }
        }
        ErrorKind::Authentication => {
            let c = build_challenge(ChallengeKind::InvalidToken, &[], resource_metadata_url);
            ChallengeResponse {
                status: c.status,
                header: Some(c.header),
            }
        }
        ErrorKind::Api => ChallengeResponse {
            status: 503,
            header: None,
        },
    }
}
