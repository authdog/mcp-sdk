//! RFC 7662 token introspection for opaque tokens. Not retried.

use crate::errors::AuthdogError;
use crate::jwt::{non_empty_str, scopes_from_claims};
use crate::types::AuthInfo;
use crate::verifier::IntrospectionConfig;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::{TimeZone, Utc};
use reqwest::Client;
use serde_json::Value;

fn rejected() -> AuthdogError {
    AuthdogError::authentication("Invalid or expired token")
}

fn unusable() -> AuthdogError {
    AuthdogError::api(
        "Token introspection failed: the introspection endpoint did not return a usable response",
    )
}

fn form_encode(token: &str) -> String {
    let mut out = String::new();
    for b in token.bytes() {
        // encodeURIComponent's unreserved set.
        if b.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub(crate) async fn introspect_token(
    client: &Client,
    settings: &IntrospectionConfig,
    issuer: Option<&str>,
    audience: Option<&str>,
    token: &str,
) -> Result<AuthInfo, AuthdogError> {
    let endpoint = match (&settings.endpoint, issuer) {
        (Some(e), _) => e.clone(),
        (None, Some(i)) => format!("{}/introspect", i.trim_end_matches('/')),
        (None, None) => {
            return Err(AuthdogError::api(
                "Introspection needs an endpoint or an issuer",
            ))
        }
    };
    let basic = STANDARD.encode(format!("{}:{}", settings.client_id, settings.client_secret));
    let resp = client
        .post(&endpoint)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Accept", "application/json")
        .header("Authorization", format!("Basic {basic}"))
        .body(format!(
            "token={}&token_type_hint=access_token",
            form_encode(token)
        ))
        .send()
        .await
        .map_err(|_| unusable())?;
    if !resp.status().is_success() {
        return Err(unusable());
    }
    let text = resp.text().await.map_err(|_| unusable())?;
    let data: Value = serde_json::from_str(&text).map_err(|_| unusable())?;
    let data = data.as_object().ok_or_else(unusable)?;

    if data.get("active") != Some(&Value::Bool(true)) {
        return Err(rejected());
    }
    if let (Some(want), Some(iss)) = (issuer, data.get("iss")) {
        if iss.as_str() != Some(want) {
            return Err(rejected());
        }
    }
    if let Some(want) = audience {
        let ok = match data.get("aud") {
            Some(Value::String(s)) => s == want,
            Some(Value::Array(a)) => a.iter().any(|v| v.as_str() == Some(want)),
            _ => false,
        };
        if !ok {
            return Err(rejected());
        }
    }
    let subject = non_empty_str(data.get("sub")).ok_or_else(rejected)?;
    Ok(AuthInfo {
        token: token.to_string(),
        username: non_empty_str(data.get("username"))
            .or_else(|| non_empty_str(data.get("preferred_username")))
            .unwrap_or_else(|| subject.clone()),
        email: non_empty_str(data.get("email")),
        scopes: scopes_from_claims(data),
        expires_at: data
            .get("exp")
            .and_then(|v| v.as_f64())
            .and_then(|e| Utc.timestamp_opt(e.floor() as i64, 0).single()),
        subject,
        user: None,
        claims: Some(data.clone()),
    })
}
