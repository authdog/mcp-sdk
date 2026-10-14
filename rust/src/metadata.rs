use crate::errors::InvalidArgumentError;
use serde::Serialize;

/// RFC 9728 protected resource metadata. Field order is the serialized key
/// order (part of the contract); empty lists and names are omitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProtectedResourceMetadata {
    pub resource: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub authorization_servers: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub scopes_supported: Vec<String>,
    pub bearer_methods_supported: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_name: Option<String>,
}

/// Build the RFC 9728 protected resource metadata document. A blank
/// `resource` is an invalid-argument error.
pub fn build_protected_resource_metadata(
    resource: &str,
    authorization_servers: &[String],
    scopes_supported: &[String],
    resource_name: Option<&str>,
) -> Result<ProtectedResourceMetadata, InvalidArgumentError> {
    if resource.trim().is_empty() {
        return Err(InvalidArgumentError::new("resource is required"));
    }
    Ok(ProtectedResourceMetadata {
        resource: resource.to_string(),
        authorization_servers: authorization_servers.to_vec(),
        scopes_supported: scopes_supported.to_vec(),
        bearer_methods_supported: vec!["header".to_string()],
        resource_name: resource_name.filter(|n| !n.is_empty()).map(str::to_string),
    })
}
