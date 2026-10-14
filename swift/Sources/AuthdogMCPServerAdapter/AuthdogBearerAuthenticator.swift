import Foundation
import AuthdogMCP

/// What a handler sees once a request is authenticated.
public struct AuthdogIdentity: Sendable {
    public let token: String
    public let subject: String
    /// `client_id` claim, else `azp`, else the subject.
    public let clientId: String
    public let scopes: [String]
    public let expiresAt: Date?
    public let username: String
    public let email: String?
    /// RFC 8707 resource identifier configured on the authenticator, if any.
    public let resource: String?
}

/// HTTP answer for a request that must not proceed.
public struct AuthResponse: Sendable, Equatable {
    public let status: Int
    /// `WWW-Authenticate` value for 401/403; `nil` for 503.
    public let wwwAuthenticate: String?
    /// Fixed, token-free message for the response body.
    public let message: String

    /// Header fields to send (empty when there is no challenge).
    public var headers: [String: String] {
        wwwAuthenticate.map { ["WWW-Authenticate": $0] } ?? [:]
    }
}

public enum AuthdogAuthOutcome: Sendable {
    case authenticated(AuthdogIdentity)
    case rejected(AuthResponse)
}

public struct AuthdogBearerOptions: Sendable {
    /// Scopes every request must carry (exact match).
    public var requiredScopes: [String]
    /// RFC 9728 metadata URL, added to challenges as `resource_metadata`.
    public var resourceMetadataURL: String?
    /// RFC 8707 resource identifier, reported on the identity.
    public var resource: String?

    public init(requiredScopes: [String] = [], resourceMetadataURL: String? = nil,
                resource: String? = nil) {
        self.requiredScopes = requiredScopes
        self.resourceMetadataURL = resourceMetadataURL
        self.resource = resource
    }
}

/// Anything that verifies a bearer token; ``AuthdogVerifier`` conforms.
public protocol AuthdogTokenVerifying {
    func verifyToken(_ accessToken: String) async throws -> AuthInfo
}

extension AuthdogVerifier: AuthdogTokenVerifying {}

/// Framework-neutral bearer authentication: give it the `Authorization` header
/// value, get an identity or the HTTP answer to send. Never re-implements
/// verification and never puts the token in a response.
public struct AuthdogBearerAuthenticator {
    private let verifier: any AuthdogTokenVerifying
    public let options: AuthdogBearerOptions

    public init(verifier: any AuthdogTokenVerifying, options: AuthdogBearerOptions = AuthdogBearerOptions()) {
        self.verifier = verifier
        self.options = options
    }

    public func authenticate(authorizationHeader: String?) async -> AuthdogAuthOutcome {
        guard let token = Self.bearerToken(from: authorizationHeader) else {
            return .rejected(respond(.missingToken, "Missing or malformed bearer token"))
        }
        do {
            let info = try await verifier.verifyToken(token)
            try requireScopes(info, options.requiredScopes)
            return .authenticated(identity(from: info))
        } catch let error as AuthdogError {
            switch error {
            case .authentication:
                return .rejected(respond(.invalidToken, "Invalid or expired token"))
            case .insufficientScope(_, let required):
                return .rejected(respond(.insufficientScope, "Insufficient scope", scopes: required))
            case .api:
                return .rejected(AuthResponse(status: 503, wwwAuthenticate: nil,
                                              message: "Token verification is temporarily unavailable"))
            }
        } catch {
            return .rejected(AuthResponse(status: 503, wwwAuthenticate: nil,
                                          message: "Token verification is temporarily unavailable"))
        }
    }

    /// `Bearer <token>` (scheme case-insensitive, exactly one non-blank token).
    static func bearerToken(from header: String?) -> String? {
        guard let header = header else { return nil }
        let parts = header.split(separator: " ", omittingEmptySubsequences: false)
        guard parts.count == 2, parts[0].lowercased() == "bearer", !parts[1].isEmpty,
              !parts[1].contains(where: { $0.isWhitespace }) else { return nil }
        return String(parts[1])
    }

    private func respond(_ kind: ChallengeKind, _ message: String, scopes: [String] = []) -> AuthResponse {
        let c = buildChallenge(kind: kind, scopes: scopes, resourceMetadataURL: options.resourceMetadataURL)
        return AuthResponse(status: c.status, wwwAuthenticate: c.header, message: message)
    }

    private func identity(from info: AuthInfo) -> AuthdogIdentity {
        func claim(_ key: String) -> String? {
            if case .string(let s)? = info.claims?[key], !s.isEmpty { return s }
            return nil
        }
        return AuthdogIdentity(
            token: info.token, subject: info.subject,
            clientId: claim("client_id") ?? claim("azp") ?? info.subject,
            scopes: info.scopes, expiresAt: info.expiresAt,
            username: info.username, email: info.email, resource: options.resource)
    }
}
