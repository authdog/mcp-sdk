import Foundation

/// Verified identity information for an MCP bearer token.
///
/// Returned by ``AuthdogVerifier/verifyToken(_:)`` once an access token has been
/// validated (locally, by introspection, or against `/v1/userinfo`).
public struct AuthInfo {
    /// The bearer token that was verified.
    public let token: String
    /// Stable subject identifier (the Authdog user id, or the token's `sub`).
    public let subject: String
    /// Human-readable username.
    public let username: String
    /// Primary email address, if any.
    public let email: String?
    /// Granted scopes (from the token's `scope`/`scp` claim, or introspection).
    /// Empty for the userinfo path.
    public let scopes: [String]
    /// Absolute expiry time, if known.
    public let expiresAt: Date?
    /// The full user record returned by Authdog userinfo. `nil` for locally
    /// verified and introspected tokens (pre-1.0 breaking change: was non-optional).
    public let user: User?
    /// Verified JWT claims, or the introspection response. `nil` on the userinfo path.
    public let claims: [String: JSONValue]?

    public init(token: String, subject: String, username: String, email: String?,
                scopes: [String], expiresAt: Date?, user: User?,
                claims: [String: JSONValue]? = nil) {
        self.token = token
        self.subject = subject
        self.username = username
        self.email = email
        self.scopes = scopes
        self.expiresAt = expiresAt
        self.user = user
        self.claims = claims
    }
}
