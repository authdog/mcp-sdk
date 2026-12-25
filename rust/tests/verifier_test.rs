use authdog_mcp::{AuthdogVerifier, VerifierConfig};
use serde_json::json;
use std::time::Duration;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn userinfo_body() -> serde_json::Value {
    json!({
        "meta": {
            "code": 200,
            "message": "Success"
        },
        "session": {
            "remainingSeconds": 3600
        },
        "user": {
            "id": "user123",
            "externalId": "ext123",
            "userName": "testuser",
            "displayName": "Test User",
            "nickName": "test",
            "profileUrl": "https://example.com/profile",
            "title": "Developer",
            "userType": "employee",
            "preferredLanguage": "en",
            "locale": "en-US",
            "timezone": "UTC",
            "active": true,
            "names": {
                "id": "name123",
                "formatted": "Test User",
                "familyName": "User",
                "givenName": "Test",
                "middleName": "Middle",
                "honorificPrefix": "Mr.",
                "honorificSuffix": "Jr."
            },
            "photos": [
                {
                    "id": "photo123",
                    "value": "https://example.com/photo.jpg",
                    "type": "profile"
                }
            ],
            "phoneNumbers": [],
            "addresses": [],
            "emails": [
                {
                    "id": "email123",
                    "value": "test@example.com",
                    "type": "work"
                }
            ],
            "verifications": [
                {
                    "id": "verification123",
                    "email": "test@example.com",
                    "verified": true,
                    "createdAt": "2023-01-01T00:00:00Z",
                    "updatedAt": "2023-01-01T00:00:00Z"
                }
            ],
            "provider": "test",
            "createdAt": "2023-01-01T00:00:00Z",
            "updatedAt": "2023-01-01T00:00:00Z",
            "environmentId": "env123"
        }
    })
}

#[test]
fn test_verifier_config_default() {
    let config = VerifierConfig::default();
    assert_eq!(config.base_url, "https://api.authdog.com");
    assert_eq!(config.timeout, Duration::from_secs(10));
}

#[tokio::test]
async fn test_verify_token_success_maps_to_auth_info() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/v1/userinfo"))
        .and(header("Authorization", "Bearer valid-token"))
        .and(header(
            "User-Agent",
            concat!("authdog-mcp-rust-sdk/", env!("CARGO_PKG_VERSION")),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(userinfo_body()))
        .mount(&mock_server)
        .await;

    let verifier = AuthdogVerifier::new(VerifierConfig {
        base_url: mock_server.uri(),
        timeout: Duration::from_secs(10),
        ..VerifierConfig::default()
    });

    let result = verifier.verify_token("valid-token").await;
    assert!(result.is_ok());

    let auth_info = result.unwrap();
    assert_eq!(auth_info.token, "valid-token");
    assert_eq!(auth_info.subject, "user123");
    assert_eq!(auth_info.username, "testuser");
    assert_eq!(auth_info.email, Some("test@example.com".to_string()));
    assert!(auth_info.scopes.is_empty());
    assert!(auth_info.expires_at.is_some());
    assert_eq!(auth_info.user.as_ref().unwrap().id, "user123");
    assert_eq!(auth_info.user.as_ref().unwrap().display_name, "Test User");
}

#[tokio::test]
async fn test_verify_token_trims_trailing_slash() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/v1/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(userinfo_body()))
        .mount(&mock_server)
        .await;

    let verifier = AuthdogVerifier::new(VerifierConfig {
        base_url: format!("{}/", mock_server.uri()),
        timeout: Duration::from_secs(10),
        ..VerifierConfig::default()
    });

    let result = verifier.verify_token("valid-token").await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_verify_token_unauthorized_is_authentication_error() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/v1/userinfo"))
        .respond_with(ResponseTemplate::new(401).set_body_string("Unauthorized"))
        .mount(&mock_server)
        .await;

    let verifier = AuthdogVerifier::new(VerifierConfig {
        base_url: mock_server.uri(),
        timeout: Duration::from_secs(10),
        ..VerifierConfig::default()
    });

    let result = verifier.verify_token("invalid-token").await;
    assert!(result.is_err());
    let error = result.unwrap_err();
    assert!(error.to_string().contains("Unauthorized"));
}

#[tokio::test]
async fn test_verify_token_server_error_is_api_error() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/v1/userinfo"))
        .respond_with(ResponseTemplate::new(500).set_body_string("Internal Server Error"))
        .mount(&mock_server)
        .await;

    let verifier = AuthdogVerifier::new(VerifierConfig {
        base_url: mock_server.uri(),
        timeout: Duration::from_secs(10),
        ..VerifierConfig::default()
    });

    let result = verifier.verify_token("token").await;
    assert!(result.is_err());
    let error = result.unwrap_err();
    assert!(error.to_string().contains("HTTP error 500"));
}

#[tokio::test]
async fn test_verify_token_invalid_json_is_api_error() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/v1/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_string("not json"))
        .mount(&mock_server)
        .await;

    let verifier = AuthdogVerifier::new(VerifierConfig {
        base_url: mock_server.uri(),
        timeout: Duration::from_secs(10),
        ..VerifierConfig::default()
    });

    let result = verifier.verify_token("token").await;
    assert!(result.is_err());
    let error = result.unwrap_err();
    assert!(error.to_string().contains("Invalid JSON response"));
}

#[tokio::test]
async fn test_verify_token_no_emails_yields_none() {
    let mut body = userinfo_body();
    body["user"]["emails"] = json!([]);

    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/v1/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(&mock_server)
        .await;

    let verifier = AuthdogVerifier::new(VerifierConfig {
        base_url: mock_server.uri(),
        timeout: Duration::from_secs(10),
        ..VerifierConfig::default()
    });

    let auth_info = verifier.verify_token("token").await.unwrap();
    assert_eq!(auth_info.email, None);
}

#[tokio::test]
async fn debug_output_redacts_secrets() {
    let config = VerifierConfig {
        introspection: Some(authdog_mcp::IntrospectionConfig {
            endpoint: None,
            client_id: "client-1".into(),
            client_secret: "fake-client-secret".into(),
        }),
        ..VerifierConfig::default()
    };
    for text in [format!("{config:?}"), format!("{:?}", config.introspection)] {
        assert!(text.contains("client-1"));
        assert!(!text.contains("fake-client-secret"));
    }

    let info = authdog_mcp::AuthInfo {
        token: "fake-bearer".into(),
        subject: "user-1".into(),
        username: "user-1".into(),
        email: None,
        scopes: vec![],
        expires_at: None,
        user: None,
        claims: None,
    };
    let text = format!("{info:?}");
    assert!(text.contains("user-1") && !text.contains("fake-bearer"));
}
