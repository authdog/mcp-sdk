pub mod challenge;
pub mod errors;
mod http;
mod introspection;
mod jwks;
mod jwt;
#[cfg(feature = "mcp-adapter")]
pub mod mcp;
pub mod metadata;
pub mod scopes;
pub mod types;
pub mod verifier;

pub use challenge::{
    build_challenge, challenge_for_error, Challenge, ChallengeKind, ChallengeResponse,
};
pub use errors::{
    APIError, AuthdogError, AuthenticationError, ErrorKind, InsufficientScopeError,
    InvalidArgumentError,
};
pub use http::Clock;
pub use metadata::{build_protected_resource_metadata, ProtectedResourceMetadata};
pub use scopes::require_scopes;
pub use types::*;
pub use verifier::{AuthdogVerifier, IntrospectionConfig, VerifierConfig, VerifierMode};
