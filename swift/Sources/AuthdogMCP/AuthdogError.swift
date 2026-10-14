import Foundation

/// Base error type for all Authdog MCP SDK errors.
///
/// The taxonomy is three-way: the token was rejected (``authentication``),
/// verification could not be completed (``api``), or the token is valid but
/// lacks scopes (``insufficientScope``).
public enum AuthdogError: Error, LocalizedError {
    /// The token was rejected (HTTP 401): bad signature, expired, wrong issuer
    /// or audience, inactive, or the userinfo endpoint answered 401.
    case authentication(String)
    /// The request failed for a non-authentication reason
    /// (non-2xx status, transport failure, or unparseable response).
    case api(String)
    /// The token is valid but was not granted every required scope (HTTP 403).
    /// `missing` lists the absent scopes in required order, deduplicated;
    /// `required` is the deduplicated required list.
    case insufficientScope(missing: [String], required: [String])

    public var errorDescription: String? {
        switch self {
        case .authentication(let message):
            return "Authentication failed: \(message)"
        case .api(let message):
            return "API error: \(message)"
        case .insufficientScope(let missing, _):
            return "Insufficient scope: missing \(missing.joined(separator: ", "))"
        }
    }
}

/// Raised for programmer errors: an invalid configuration at construction or an
/// invalid argument to a helper (blank resource, unknown challenge kind).
public struct AuthdogInvalidArgument: Error, LocalizedError, Equatable {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var errorDescription: String? { message }
}
