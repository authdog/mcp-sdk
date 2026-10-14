//! Runs the pure-function vectors in ../conformance/pure.

use authdog_mcp::{
    build_challenge, build_protected_resource_metadata, require_scopes, ChallengeKind, ErrorKind,
};
use serde_json::Value;

fn load_vectors() -> Vec<Value> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("conformance")
        .join("pure");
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

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| a.iter().map(|s| s.as_str().unwrap().to_string()).collect())
        .unwrap_or_default()
}

#[test]
fn conformance_pure_vectors() {
    let vectors = load_vectors();
    assert!(!vectors.is_empty());
    let mut failures = Vec::new();

    for v in vectors {
        let id = v["id"].as_str().unwrap();
        let input = &v["input"];
        let want = &v["expect"];
        let mut problems: Vec<String> = Vec::new();

        match v["op"].as_str().unwrap() {
            "requireScopes" => {
                let result =
                    require_scopes(&strings(&input["granted"]), &strings(&input["required"]));
                match (want["error"].as_str(), result) {
                    (None, Ok(())) => {}
                    (Some("insufficient_scope"), Err(e))
                        if e.kind() == ErrorKind::InsufficientScope =>
                    {
                        if e.missing_scopes() != strings(&want["missing"]) {
                            problems.push(format!("missing {:?}", e.missing_scopes()));
                        }
                    }
                    (_, other) => problems.push(format!("unexpected {:?}", other)),
                }
            }
            "challenge" => {
                let kind = input["kind"].as_str().unwrap().parse::<ChallengeKind>();
                match (want["error"].as_str(), kind) {
                    (Some("invalid_argument"), Err(_)) => {}
                    (None, Ok(kind)) => {
                        let c = build_challenge(
                            kind,
                            &strings(&input["scopes"]),
                            input["resourceMetadataUrl"].as_str(),
                        );
                        if c.status as u64 != want["status"].as_u64().unwrap()
                            || c.header != want["header"].as_str().unwrap()
                        {
                            problems.push(format!("got {:?}", c));
                        }
                    }
                    (_, other) => problems.push(format!("unexpected {:?}", other)),
                }
            }
            "resourceMetadata" => {
                let result = build_protected_resource_metadata(
                    input["resource"].as_str().unwrap(),
                    &strings(&input["authorizationServers"]),
                    &strings(&input["scopesSupported"]),
                    input["resourceName"].as_str(),
                );
                match (want["error"].as_str(), result) {
                    (Some("invalid_argument"), Err(_)) => {}
                    (None, Ok(doc)) => {
                        let got = serde_json::to_value(&doc).unwrap();
                        let expected = &want["document"];
                        let keys =
                            |v: &Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
                        if &got != expected {
                            problems.push(format!("document {}", got));
                        } else if keys(&got) != keys(expected) {
                            problems.push(format!("key order {:?}", keys(&got)));
                        }
                    }
                    (_, other) => problems.push(format!("unexpected {:?}", other)),
                }
            }
            other => problems.push(format!("unknown op {other}")),
        }

        if !problems.is_empty() {
            failures.push(format!("{}: {}", id, problems.join("; ")));
        }
    }

    assert!(
        failures.is_empty(),
        "pure conformance failures:\n{}",
        failures.join("\n")
    );
}
