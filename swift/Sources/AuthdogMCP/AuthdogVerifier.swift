import Foundation

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Configuration for an ``AuthdogVerifier``.
public struct AuthdogVerifierConfig {
    /// Base URL of the Authdog API (e.g. `https://api.authdog.com`).
    public let baseURL: String
    /// Request timeout in seconds (default: 10).
    public var timeout: TimeInterval = 10

    public init(baseURL: String, timeout: TimeInterval = 10) {
        self.baseURL = baseURL
        self.timeout = timeout
    }
}

/// Verifies MCP bearer tokens against the Authdog `/v1/userinfo` endpoint.
///
/// The verifier performs a `GET {baseURL}/v1/userinfo` with the supplied access
/// token in the `Authorization` header and maps the response to an ``AuthInfo``.
public struct AuthdogVerifier {
    private static let userAgent = "authdog-mcp-swift-sdk/0.1.0"

    private let baseURL: String
    private let timeout: TimeInterval
    private let session: URLSession

    /// Create a verifier.
    /// - Parameters:
    ///   - config: Verifier configuration.
    ///   - session: URLSession used for requests. Defaults to a session configured
    ///     with the requested timeout. Injectable for testing.
    public init(config: AuthdogVerifierConfig, session: URLSession? = nil) {
        self.baseURL = config.baseURL.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        self.timeout = config.timeout

        if let session = session {
            self.session = session
        } else {
            let configuration = URLSessionConfiguration.default
            configuration.timeoutIntervalForRequest = config.timeout
            configuration.timeoutIntervalForResource = config.timeout
            self.session = URLSession(configuration: configuration)
        }
    }

    /// Verify an MCP bearer token.
    /// - Parameter accessToken: The bearer token presented by the MCP client.
    /// - Returns: ``AuthInfo`` describing the authenticated identity.
    /// - Throws: ``AuthdogError/authentication(_:)`` on HTTP 401,
    ///           ``AuthdogError/api(_:)`` on any other non-2xx status, transport
    ///           failure, or an unparseable response.
    public func verifyToken(_ accessToken: String) async throws -> AuthInfo {
        guard let url = URL(string: "\(baseURL)/v1/userinfo") else {
            throw AuthdogError.api("Invalid base URL: \(baseURL)")
        }

        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.timeoutInterval = timeout
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue(Self.userAgent, forHTTPHeaderField: "User-Agent")
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.data(for: request)
        } catch {
            throw AuthdogError.api("Request failed: \(error.localizedDescription)")
        }

        guard let httpResponse = response as? HTTPURLResponse else {
            throw AuthdogError.api("Invalid response")
        }

        switch httpResponse.statusCode {
        case 200...299:
            let userInfo: UserInfoResponse
            do {
                userInfo = try JSONDecoder().decode(UserInfoResponse.self, from: data)
            } catch {
                throw AuthdogError.api("Failed to parse response: \(error.localizedDescription)")
            }
            return Self.makeAuthInfo(token: accessToken, from: userInfo)
        case 401:
            throw AuthdogError.authentication("Unauthorized - invalid or expired token")
        default:
            if let errorData = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               let errorMessage = errorData["error"] as? String {
                throw AuthdogError.api("HTTP error \(httpResponse.statusCode): \(errorMessage)")
            }
            throw AuthdogError.api("HTTP error \(httpResponse.statusCode)")
        }
    }

    /// Map a userinfo response onto the public ``AuthInfo`` surface.
    private static func makeAuthInfo(token: String, from response: UserInfoResponse) -> AuthInfo {
        let user = response.user
        let expiresAt = Date().addingTimeInterval(TimeInterval(response.session.remainingSeconds))
        return AuthInfo(
            token: token,
            subject: user.id,
            username: user.userName,
            email: user.emails.first?.value,
            scopes: [],
            expiresAt: expiresAt,
            user: user
        )
    }
}
