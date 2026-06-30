import Foundation

/// Verified identity information for an MCP bearer token.
///
/// Returned by ``AuthdogVerifier/verifyToken(_:)`` once an access token has been
/// validated against the Authdog `/v1/userinfo` endpoint.
public struct AuthInfo {
    /// The bearer token that was verified.
    public let token: String
    /// Stable subject identifier (the Authdog user id).
    public let subject: String
    /// Human-readable username.
    public let username: String
    /// Primary email address, if the user has one.
    public let email: String?
    /// Granted scopes. Authdog userinfo does not currently return scopes, so this is empty.
    public let scopes: [String]
    /// Absolute expiry time derived from the session's remaining seconds, if available.
    public let expiresAt: Date?
    /// The full user record returned by Authdog.
    public let user: User

    public init(token: String, subject: String, username: String, email: String?,
                scopes: [String], expiresAt: Date?, user: User) {
        self.token = token
        self.subject = subject
        self.username = username
        self.email = email
        self.scopes = scopes
        self.expiresAt = expiresAt
        self.user = user
    }
}
