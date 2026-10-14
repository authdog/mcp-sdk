//! Runs the shared vectors in ../conformance against a real local HTTP server.

use authdog_mcp::{AuthdogVerifier, VerifierConfig};
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn load_vectors() -> Vec<Value> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("conformance")
        .join("vectors");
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

#[derive(Clone, Debug)]
struct Seen {
    method: String,
    path: String,
    authorization: Option<String>,
}

fn serve(upstream: Value) -> (String, Arc<Mutex<Vec<Seen>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_thread = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap_or(0);
            let mut parts = line.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let path = parts.next().unwrap_or("").to_string();
            let mut authorization = None;
            loop {
                let mut header = String::new();
                if reader.read_line(&mut header).unwrap_or(0) == 0 || header == "\r\n" {
                    break;
                }
                if let Some((k, v)) = header.split_once(':') {
                    if k.eq_ignore_ascii_case("authorization") {
                        authorization = Some(v.trim().to_string());
                    }
                }
            }
            seen_thread.lock().unwrap().push(Seen {
                method,
                path,
                authorization,
            });
            if upstream["drop"].as_bool().unwrap_or(false) {
                continue; // dropping the stream closes the connection
            }
            if let Some(ms) = upstream["delayMs"].as_u64() {
                std::thread::sleep(Duration::from_millis(ms));
            }
            let status = upstream["status"].as_u64().unwrap_or(200);
            let body = match upstream["rawBody"].as_str() {
                Some(raw) => raw.to_string(),
                None => upstream
                    .get("body")
                    .map(|b| b.to_string())
                    .unwrap_or_else(|| "{}".to_string()),
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status,
                body.len(),
                body
            );
        }
    });
    (url, seen)
}

#[tokio::test]
async fn conformance_vectors() {
    let vectors = load_vectors();
    assert!(!vectors.is_empty());
    let mut failures = Vec::new();

    for vector in vectors {
        let id = vector["id"].as_str().unwrap().to_string();
        let token = vector["token"].as_str().unwrap().to_string();
        let (url, seen) = serve(vector["upstream"].clone());

        let mut config = VerifierConfig {
            base_url: format!(
                "{}{}",
                url,
                vector["config"]["baseUrlSuffix"].as_str().unwrap_or("")
            ),
            ..VerifierConfig::default()
        };
        if let Some(ms) = vector["config"]["timeoutMs"].as_u64() {
            config.timeout = Duration::from_millis(ms);
        }

        let result = AuthdogVerifier::new(config).verify_token(&token).await;
        let want = &vector["expect"];
        let mut problems: Vec<String> = Vec::new();

        match (want["outcome"].as_str().unwrap(), &result) {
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
                if let Some(b) = a["hasExpiresAt"].as_bool() {
                    if info.expires_at.is_some() != b {
                        problems.push(format!("hasExpiresAt {}", info.expires_at.is_some()));
                    }
                }
                if let (Some(n), Some(at)) = (a["expiresInSecondsApprox"].as_i64(), info.expires_at)
                {
                    let delta = (at - chrono::Utc::now()).num_seconds();
                    if (delta - n).abs() >= 5 {
                        problems.push(format!("expires in {}s", delta));
                    }
                }
                if !info.scopes.is_empty() {
                    problems.push("scopes not empty".to_string());
                }
            }
            ("authentication_error", Err(e)) if e.is_authentication() => {}
            ("api_error", Err(e)) if !e.is_authentication() => {}
            (outcome, other) => problems.push(format!(
                "want {}, got {:?}",
                outcome,
                other.as_ref().map(|_| "ok")
            )),
        }

        let seen = seen.lock().unwrap().clone();
        if let Some(n) = want["requests"].as_u64() {
            if seen.len() as u64 != n {
                problems.push(format!("requests {} != {}", seen.len(), n));
            }
        }
        if let (Some(first), Some(req)) = (seen.first(), want.get("request")) {
            if let Some(m) = req["method"].as_str() {
                if first.method != m {
                    problems.push(format!("method {}", first.method));
                }
            }
            if let Some(p) = req["path"].as_str() {
                if first.path != p {
                    problems.push(format!("path {} != {}", first.path, p));
                }
            }
            if let Some(h) = req["authorization"].as_str() {
                if first.authorization.as_deref() != Some(h) {
                    problems.push(format!("authorization {:?}", first.authorization));
                }
            }
        }
        if let Err(e) = &result {
            if want["messageMustNotContainToken"].as_bool().unwrap_or(true)
                && !token.trim().is_empty()
                && e.to_string().contains(&token)
            {
                problems.push("error message contains the token".to_string());
            }
        }

        if !problems.is_empty() {
            failures.push(format!("{}: {}", id, problems.join("; ")));
        }
    }

    assert!(
        failures.is_empty(),
        "conformance failures:\n{}",
        failures.join("\n")
    );
}
