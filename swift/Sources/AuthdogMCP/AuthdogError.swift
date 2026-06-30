import Foundation

/// Base error type for all Authdog MCP SDK errors.
public enum AuthdogError: Error, LocalizedError {
    /// The token was rejected by the Authdog API (HTTP 401).
    case authentication(String)
    /// The API request failed for a non-authentication reason
    /// (non-2xx status, transport failure, or unparseable response).
    case api(String)

    public var errorDescription: String? {
        switch self {
        case .authentication(let message):
            return "Authentication failed: \(message)"
        case .api(let message):
            return "API error: \(message)"
        }
    }
}
