//! Local JWT verification against the issuer's JWKS, using `jsonwebtoken`.

use crate::errors::AuthdogError;
use crate::http::{now_ms, Clock, Http};
use crate::jwks::JwksStore;
use crate::types::AuthInfo;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{TimeZone, Utc};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::{Map, Value};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;

/// True when the token has the three dot-separated segments of a compact JWS.
pub(crate) fn looks_like_jwt(token: &str) -> bool {
    let parts: Vec<&str> = token.split('.').collect();
    let ok = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    parts.len() == 3 && !parts[0].is_empty() && !parts[1].is_empty() && parts.iter().all(|p| ok(p))
}

/// Scopes from `scope` (space separated string or array) or `scp`.
pub(crate) fn scopes_from_claims(claims: &Map<String, Value>) -> Vec<String> {
    let raw = claims
        .get("scope")
        .filter(|v| !v.is_null())
        .or_else(|| claims.get("scp"));
    match raw {
        Some(Value::String(s)) => s.split_whitespace().map(str::to_string).collect(),
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

pub(crate) fn non_empty_str(v: Option<&Value>) -> Option<String> {
    v.and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn rejected() -> AuthdogError {
    AuthdogError::authentication("Invalid or expired token")
}

pub(crate) struct JwtSettings {
    pub issuer: String,
    pub audience: Option<String>,
    pub jwks_uri: Option<String>,
    pub algorithms: Vec<Algorithm>,
    pub clock_skew: Duration,
    pub jwks_cache: Duration,
    pub jwks_cooldown: Duration,
}

pub(crate) struct JwtVerifier {
    settings: JwtSettings,
    http: Arc<Http>,
    clock: Option<Clock>,
    store: AsyncMutex<Option<Arc<JwksStore>>>,
}

impl JwtVerifier {
    pub fn new(settings: JwtSettings, http: Arc<Http>, clock: Option<Clock>) -> Self {
        Self {
            settings,
            http,
            clock,
            store: AsyncMutex::new(None),
        }
    }

    pub async fn verify(&self, token: &str) -> Result<AuthInfo, AuthdogError> {
        // The header decides the algorithm; reject anything outside the
        // allowlist (none, HMAC, disallowed) before touching the network.
        let header = parse_header(token).ok_or_else(rejected)?;
        let alg = header
            .0
            .as_deref()
            .and_then(|a| Algorithm::from_str(a).ok())
            .filter(|a| self.settings.algorithms.contains(a))
            .ok_or_else(rejected)?;
        let kid = header.1;

        let store = self.get_store().await?;
        let keys = store.keys_for(kid.as_deref()).await?;

        let mut validation = Validation::new(alg);
        // exp/nbf/aud/iss are checked below against the injected clock.
        validation.validate_exp = false;
        validation.validate_nbf = false;
        validation.validate_aud = false;
        validation.required_spec_claims.clear();

        let mut claims: Option<Map<String, Value>> = None;
        for key in keys.iter() {
            if let Some(k) = &kid {
                if key["kid"].as_str() != Some(k.as_str()) {
                    continue;
                }
            }
            if let Some(use_) = key["use"].as_str() {
                if use_ != "sig" {
                    continue;
                }
            }
            if let Some(key_alg) = key["alg"].as_str() {
                if Algorithm::from_str(key_alg).ok() != Some(alg) {
                    continue;
                }
            }
            let Some(decoding) = decoding_key(key, alg) else {
                continue;
            };
            if let Ok(data) =
                jsonwebtoken::decode::<Map<String, Value>>(token, &decoding, &validation)
            {
                claims = Some(data.claims);
                break;
            }
        }
        let claims = claims.ok_or_else(rejected)?;
        self.check_claims(&claims)?;
        Ok(to_auth_info(token, claims))
    }

    fn check_claims(&self, claims: &Map<String, Value>) -> Result<(), AuthdogError> {
        let now = now_ms(&self.clock) as f64 / 1000.0;
        let skew = self.settings.clock_skew.as_secs_f64();
        if claims.get("iss").and_then(|v| v.as_str()) != Some(self.settings.issuer.as_str()) {
            return Err(rejected());
        }
        if let Some(want) = &self.settings.audience {
            let ok = match claims.get("aud") {
                Some(Value::String(s)) => s == want,
                Some(Value::Array(a)) => a.iter().any(|v| v.as_str() == Some(want.as_str())),
                _ => false,
            };
            if !ok {
                return Err(rejected());
            }
        }
        let exp = claims
            .get("exp")
            .and_then(|v| v.as_f64())
            .ok_or_else(rejected)?;
        // RFC 7519: a token must not be accepted on or after `exp`.
        if now >= exp + skew {
            return Err(rejected());
        }
        if let Some(nbf) = claims.get("nbf") {
            let nbf = nbf.as_f64().ok_or_else(rejected)?;
            if now + skew < nbf {
                return Err(rejected());
            }
        }
        if non_empty_str(claims.get("sub")).is_none() {
            return Err(rejected());
        }
        Ok(())
    }

    async fn get_store(&self) -> Result<Arc<JwksStore>, AuthdogError> {
        // Held across discovery so concurrent callers share it; a failure
        // leaves the slot empty and is retried on the next call.
        let mut slot = self.store.lock().await;
        if let Some(store) = slot.as_ref() {
            return Ok(store.clone());
        }
        let uri = match &self.settings.jwks_uri {
            Some(u) => u.clone(),
            None => self.discover().await?,
        };
        let store = Arc::new(JwksStore::new(
            uri,
            self.http.clone(),
            self.clock.clone(),
            self.settings.jwks_cache,
            self.settings.jwks_cooldown,
        ));
        *slot = Some(store.clone());
        Ok(store)
    }

    async fn discover(&self) -> Result<String, AuthdogError> {
        let failed = || AuthdogError::api("OIDC discovery failed for the configured issuer");
        let issuer = self.settings.issuer.trim_end_matches('/').to_string();
        let url = format!("{issuer}/.well-known/openid-configuration");
        let resp = self
            .http
            .send_with_retry(|c| c.get(&url))
            .await
            .map_err(|_| failed())?;
        if !(200..300).contains(&resp.status) {
            return Err(failed());
        }
        let doc: Value = serde_json::from_str(&resp.body).map_err(|_| failed())?;
        // The document must name this issuer (OIDC Discovery 4.3).
        let reported = doc.get("issuer").and_then(|v| v.as_str());
        if reported.map(|r| r.trim_end_matches('/')) != Some(issuer.as_str()) {
            return Err(failed());
        }
        Ok(non_empty_str(doc.get("jwks_uri"))
            .unwrap_or_else(|| format!("{issuer}/.well-known/jwks.json")))
    }
}

/// (alg, kid) from the JOSE header; None when it is not a JSON object.
fn parse_header(token: &str) -> Option<(Option<String>, Option<String>)> {
    let seg = token.split('.').next()?;
    let bytes = URL_SAFE_NO_PAD.decode(seg).ok()?;
    let v: Value = serde_json::from_slice(&bytes).ok()?;
    let obj = v.as_object()?;
    Some((
        obj.get("alg").and_then(|a| a.as_str()).map(str::to_string),
        obj.get("kid").and_then(|a| a.as_str()).map(str::to_string),
    ))
}

/// Build a verification key from a JWK, only when its key type fits `alg`.
fn decoding_key(jwk: &Value, alg: Algorithm) -> Option<DecodingKey> {
    let s = |name: &str| jwk.get(name).and_then(|v| v.as_str());
    match (s("kty")?, alg) {
        (
            "RSA",
            Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::PS256
            | Algorithm::PS384
            | Algorithm::PS512,
        ) => DecodingKey::from_rsa_components(s("n")?, s("e")?).ok(),
        ("EC", Algorithm::ES256) if s("crv") == Some("P-256") => {
            DecodingKey::from_ec_components(s("x")?, s("y")?).ok()
        }
        ("EC", Algorithm::ES384) if s("crv") == Some("P-384") => {
            DecodingKey::from_ec_components(s("x")?, s("y")?).ok()
        }
        ("OKP", Algorithm::EdDSA) if s("crv") == Some("Ed25519") => {
            DecodingKey::from_ed_components(s("x")?).ok()
        }
        _ => None,
    }
}

fn to_auth_info(token: &str, claims: Map<String, Value>) -> AuthInfo {
    let sub = claims["sub"].as_str().unwrap_or_default().to_string();
    let exp = claims.get("exp").and_then(|v| v.as_f64()).unwrap_or(0.0);
    AuthInfo {
        token: token.to_string(),
        username: non_empty_str(claims.get("preferred_username"))
            .or_else(|| non_empty_str(claims.get("username")))
            .unwrap_or_else(|| sub.clone()),
        email: non_empty_str(claims.get("email")),
        scopes: scopes_from_claims(&claims),
        expires_at: Utc.timestamp_opt(exp.floor() as i64, 0).single(),
        subject: sub,
        user: None,
        claims: Some(claims),
    }
}
