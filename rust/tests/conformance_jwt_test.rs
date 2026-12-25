//! Runs the jwt tier in ../conformance/jwt against a real local HTTP server.

use authdog_mcp::{AuthdogVerifier, ErrorKind, IntrospectionConfig, VerifierConfig, VerifierMode};
use chrono::{TimeZone, Utc};
use serde_json::Value;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn load_vectors() -> Vec<Value> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("conformance")
        .join("jwt");
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) == Some("json") {
            let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
            out.extend(doc["vectors"].as_array().unwrap().iter().cloned());
        }
    }
    out
}

type Hits = Arc<Mutex<HashMap<String, u64>>>;

fn respond(stream: &mut std::net::TcpStream, r: &Value) {
    if let Some(ms) = r["delayMs"].as_u64() {
        std::thread::sleep(Duration::from_millis(ms));
    }
    let status = r["status"].as_u64().unwrap_or(200);
    let body = match r["rawBody"].as_str() {
        Some(raw) => raw.to_string(),
        None => r
            .get("body")
            .map(|b| b.to_string())
            .unwrap_or_else(|| "{}".into()),
    };
    let _ = write!(
        stream,
        "HTTP/1.1 {} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        body.len(),
        body
    );
}

fn serve(routes: Value) -> (String, Hits) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let routes: Value =
        serde_json::from_str(&routes.to_string().replace("{{base}}", &url)).unwrap();
    let hits: Hits = Arc::new(Mutex::new(HashMap::new()));
    let hits_thread = hits.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let routes = routes.clone();
            let hits = hits_thread.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap_or(0);
                let mut parts = line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let path = parts
                    .next()
                    .unwrap_or("")
                    .split('?')
                    .next()
                    .unwrap()
                    .to_string();
                let mut authorization = None;
                let mut length = 0usize;
                loop {
                    let mut header = String::new();
                    if reader.read_line(&mut header).unwrap_or(0) == 0 || header == "\r\n" {
                        break;
                    }
                    if let Some((k, v)) = header.split_once(':') {
                        if k.eq_ignore_ascii_case("authorization") {
                            authorization = Some(v.trim().to_string());
                        }
                        if k.eq_ignore_ascii_case("content-length") {
                            length = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut body = vec![0u8; length];
                let _ = reader.read_exact(&mut body);
                let body = String::from_utf8_lossy(&body).to_string();

                let index = {
                    let mut h = hits.lock().unwrap();
                    let c = h.entry(path.clone()).or_insert(0);
                    let i = *c;
                    *c += 1;
                    i as usize
                };
                let Some(route) = routes.get(&path) else {
                    return respond(&mut stream, &serde_json::json!({"status": 404}));
                };
                if let Some(m) = route["requireMethod"].as_str() {
                    if m != method {
                        return respond(&mut stream, &serde_json::json!({"status": 405}));
                    }
                }
                if let Some(a) = route["requireAuthorization"].as_str() {
                    if authorization.as_deref() != Some(a) {
                        return respond(&mut stream, &serde_json::json!({"status": 401}));
                    }
                }
                if let Some(b) = route["requireBody"].as_str() {
                    if b != body {
                        return respond(&mut stream, &serde_json::json!({"status": 400}));
                    }
                }
                let response = match route["sequence"].as_array() {
                    Some(seq) => &seq[index.min(seq.len() - 1)],
                    None => route,
                };
                respond(&mut stream, response);
            });
        }
    });
    (url, hits)
}

fn substitute(v: &Value, base: &str) -> Option<String> {
    v.as_str().map(|s| s.replace("{{base}}", base))
}

fn check(
    want: &Value,
    result: &Result<authdog_mcp::AuthInfo, authdog_mcp::AuthdogError>,
    token: &str,
) -> Vec<String> {
    let mut problems = Vec::new();
    match (want["outcome"].as_str().unwrap(), result) {
        ("ok", Ok(info)) => {
            let a = &want["authInfo"];
            if let Some(s) = a["subject"].as_str() {
                if info.subject != s {
                    problems.push(format!("subject {}", info.subject));
                }
            }
            if let Some(s) = a["username"].as_str() {
                if info.username != s {
                    problems.push(format!("username {}", info.username));
                }
            }
            if a.get("email").is_some() && info.email.as_deref() != a["email"].as_str() {
                problems.push(format!("email {:?}", info.email));
            }
            if let Some(scopes) = a["scopes"].as_array() {
                let want: Vec<&str> = scopes.iter().map(|s| s.as_str().unwrap()).collect();
                if info.scopes != want {
                    problems.push(format!("scopes {:?}", info.scopes));
                }
            }
            if let Some(b) = a["hasExpiresAt"].as_bool() {
                if info.expires_at.is_some() != b {
                    problems.push(format!("hasExpiresAt {}", info.expires_at.is_some()));
                }
            }
            if let Some(e) = a["expiresAtEpoch"].as_i64() {
                if info.expires_at.map(|t| t.timestamp()) != Some(e) {
                    problems.push(format!("expiresAt {:?}", info.expires_at));
                }
            }
        }
        ("authentication_error", Err(e)) if e.kind() == ErrorKind::Authentication => {}
        ("api_error", Err(e)) if e.kind() == ErrorKind::Api => {}
        (outcome, other) => problems.push(format!(
            "want {}, got {:?}",
            outcome,
            other.as_ref().map(|_| "ok").map_err(|e| e.kind())
        )),
    }
    if let Err(e) = result {
        if !token.trim().is_empty() && e.to_string().contains(token) {
            problems.push("error message contains the token".to_string());
        }
    }
    problems
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conformance_jwt_vectors() {
    let vectors = load_vectors();
    assert!(!vectors.is_empty());
    let mut failures = Vec::new();

    for vector in vectors {
        let id = vector["id"].as_str().unwrap().to_string();
        let (base, hits) = serve(vector["upstream"]["routes"].clone());
        let c = &vector["config"];
        let clock = Arc::new(AtomicI64::new(
            c["nowEpoch"]
                .as_i64()
                .unwrap_or_else(|| Utc::now().timestamp())
                * 1000,
        ));

        let mut config = VerifierConfig {
            base_url: base.clone(),
            issuer: substitute(&c["issuer"], &base),
            audience: c["audience"].as_str().map(String::from),
            jwks_uri: substitute(&c["jwksUri"], &base),
            ..VerifierConfig::default()
        };
        config.mode = match c["mode"].as_str() {
            Some("jwt") => VerifierMode::Jwt,
            Some("userinfo") => VerifierMode::Userinfo,
            _ => VerifierMode::Auto,
        };
        let secs = |k: &str| c[k].as_u64().map(Duration::from_secs);
        if let Some(d) = secs("clockSkewSeconds") {
            config.clock_skew = d;
        }
        if let Some(d) = secs("jwksCacheSeconds") {
            config.jwks_cache_ttl = d;
        }
        if let Some(d) = secs("jwksCooldownSeconds") {
            config.jwks_cooldown = d;
        }
        if let Some(d) = secs("userinfoCacheSeconds") {
            config.userinfo_cache_ttl = d;
        }
        if let Some(n) = c["maxRetries"].as_u64() {
            config.max_retries = n as u32;
        }
        if let Some(ms) = c["retryBaseDelayMs"].as_u64() {
            config.retry_base_delay = Duration::from_millis(ms);
        }
        if let Some(i) = c.get("introspection") {
            config.introspection = Some(IntrospectionConfig {
                endpoint: substitute(&i["endpoint"], &base),
                client_id: i["clientId"].as_str().unwrap().to_string(),
                client_secret: i["clientSecret"].as_str().unwrap().to_string(),
            });
        }
        let clock_for_now = clock.clone();
        config.now = Some(Arc::new(move || {
            Utc.timestamp_millis_opt(clock_for_now.load(Ordering::SeqCst))
                .unwrap()
        }));

        let verifier = Arc::new(AuthdogVerifier::new(config));
        let mut problems: Vec<String> = Vec::new();

        if let Some(steps) = vector["steps"].as_array() {
            for (n, step) in steps.iter().enumerate() {
                let advance = step["advanceSeconds"].as_i64().unwrap_or(0);
                clock.fetch_add(advance * 1000, Ordering::SeqCst);
                let token = step["token"].as_str().or(vector["token"].as_str()).unwrap();
                let result = verifier.verify_token(token).await;
                problems.extend(
                    check(&step["expect"], &result, token)
                        .into_iter()
                        .map(|p| format!("step {n}: {p}")),
                );
            }
        } else if let Some(n) = vector["concurrent"].as_u64() {
            let token = vector["token"].as_str().unwrap().to_string();
            let mut handles = Vec::new();
            for _ in 0..n {
                let v = verifier.clone();
                let t = token.clone();
                handles.push(tokio::spawn(async move { v.verify_token(&t).await }));
            }
            for h in handles {
                let result = h.await.unwrap();
                problems.extend(check(&vector["expect"], &result, &token));
            }
        } else {
            let token = vector["token"].as_str().unwrap();
            let result = verifier.verify_token(token).await;
            problems.extend(check(&vector["expect"], &result, token));
        }

        let wanted = vector["expectAfter"]["requestsTo"]
            .as_object()
            .or_else(|| vector["expect"]["requestsTo"].as_object());
        if let Some(wanted) = wanted {
            let seen = hits.lock().unwrap();
            for (path, count) in wanted {
                let got = seen.get(path).copied().unwrap_or(0);
                if got != count.as_u64().unwrap() {
                    problems.push(format!("requests to {path}: {got} != {count}"));
                }
            }
        }

        if !problems.is_empty() {
            failures.push(format!("{}: {}", id, problems.join("; ")));
        }
    }

    assert!(
        failures.is_empty(),
        "jwt conformance failures:\n{}",
        failures.join("\n")
    );
}
