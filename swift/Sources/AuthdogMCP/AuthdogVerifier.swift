import Foundation
import Crypto

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// How ``AuthdogVerifier`` verifies tokens.
public enum AuthdogVerificationMode: String {
    /// Always call `GET /v1/userinfo`.
    case userinfo
    /// Always verify locally as a JWT (requires `issuer`).
    case jwt
    /// Verify JWT-shaped tokens locally when `issuer` is set; otherwise
    /// introspect (if configured) or call userinfo.
    case auto
}

/// Configuration for an ``AuthdogVerifier``. Every option except `baseURL` has
/// a default; see `specs/001-production-grade-verification/contracts/configuration.md`.
public struct AuthdogVerifierConfig {
    /// Base URL of the Authdog API (e.g. `https://api.authdog.com`).
    public let baseURL: String
    /// Request timeout in seconds (default: 10).
    public var timeout: TimeInterval = 10
    /// Verification mode (default: `.auto`).
    public var mode: AuthdogVerificationMode = .auto
    /// Expected `iss`; enables local verification.
    public var issuer: String?
    /// Expected `aud`; not checked when unset.
    public var audience: String?
    /// JWKS URL; discovered from `{issuer}/.well-known/openid-configuration` when unset.
    public var jwksURI: String?
    /// Accepted signature algorithms (default RS256, ES256, EdDSA). `none` and
    /// HMAC are never accepted, even if listed.
    public var algorithms: [String] = JWTAlgorithm.defaults
    /// Leeway for `exp` and `nbf`, in seconds (default 60).
    public var clockSkew: TimeInterval = 60
    /// Injectable clock, also used for caches and `expiresAt`.
    public var now: @Sendable () -> Date = { Date() }
    /// Retries for idempotent requests (timeout, 502, 503, 504). Default 0.
    public var maxRetries: Int = 0
    /// Base backoff in seconds; doubles per attempt with jitter (default 0.1).
    public var retryBaseDelay: TimeInterval = 0.1
    /// Seconds before cached JWKS keys are refreshed (default 300).
    public var jwksCacheSeconds: TimeInterval = 300
    /// Minimum seconds between JWKS fetches caused by staleness or an unknown `kid` (default 30).
    public var jwksCooldownSeconds: TimeInterval = 30
    /// Seconds to cache successful userinfo results; 0 disables (default).
    public var userinfoCacheSeconds: TimeInterval = 0
    /// Opt-in RFC 7662 introspection for opaque tokens.
    public var introspection: IntrospectionConfig?

    public init(baseURL: String, timeout: TimeInterval = 10,
                mode: AuthdogVerificationMode = .auto,
                issuer: String? = nil,
                audience: String? = nil,
                jwksURI: String? = nil,
                algorithms: [String] = JWTAlgorithm.defaults,
                clockSkew: TimeInterval = 60,
                now: @escaping @Sendable () -> Date = { Date() },
                maxRetries: Int = 0,
                retryBaseDelay: TimeInterval = 0.1,
                jwksCacheSeconds: TimeInterval = 300,
                jwksCooldownSeconds: TimeInterval = 30,
                userinfoCacheSeconds: TimeInterval = 0,
                introspection: IntrospectionConfig? = nil) {
        self.baseURL = baseURL
        self.timeout = timeout
        self.mode = mode
        self.issuer = issuer
        self.audience = audience
        self.jwksURI = jwksURI
        self.algorithms = algorithms
        self.clockSkew = clockSkew
        self.now = now
        self.maxRetries = maxRetries
        self.retryBaseDelay = retryBaseDelay
        self.jwksCacheSeconds = jwksCacheSeconds
        self.jwksCooldownSeconds = jwksCooldownSeconds
        self.userinfoCacheSeconds = userinfoCacheSeconds
        self.introspection = introspection
    }

    /// The configuration problem, if any.
    func validationError() -> AuthdogInvalidArgument? {
        if baseURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return AuthdogInvalidArgument("AuthdogVerifierConfig.baseURL is required")
        }
        if mode == .jwt && (issuer?.isEmpty ?? true) {
            return AuthdogInvalidArgument("AuthdogVerifierConfig.issuer is required when mode is .jwt")
        }
        if JWTAlgorithm.effective(algorithms).isEmpty {
            return AuthdogInvalidArgument(
                "AuthdogVerifierConfig.algorithms has no supported asymmetric algorithm (RS256, ES256, EdDSA)")
        }
        return nil
    }
}

/// Bounded cache of successful userinfo results, keyed by SHA-256 of the token.
actor UserinfoCache {
    private static let capacity = 1000
    private var entries: [String: (info: AuthInfo, validUntil: Date)] = [:]
    private var order: [String] = []

    func get(_ key: String, now: Date) -> AuthInfo? {
        guard let entry = entries[key] else { return nil }
        if now < entry.validUntil { return entry.info }
        entries[key] = nil
        order.removeAll { $0 == key }
        return nil
    }

    func set(_ key: String, info: AuthInfo, validUntil: Date) {
        if entries[key] == nil {
            if order.count >= Self.capacity, let oldest = order.first {
                entries[oldest] = nil
                order.removeFirst()
            }
            order.append(key)
        }
        entries[key] = (info, validUntil)
    }
}

/// Verifies MCP bearer tokens: locally (JWT/JWKS), by introspection, or against
/// the Authdog `/v1/userinfo` endpoint, in that order of precedence.
public struct AuthdogVerifier {
    private static let userAgent = "authdog-mcp-swift-sdk/0.1.0"

    private let baseURL: String
    private let config: AuthdogVerifierConfig
    private let http: HTTPClient
    private let jwt: JWTVerifier?
    private let introspector: Introspector?
    private let userinfoCache = UserinfoCache()
    private let configurationError: AuthdogInvalidArgument?

    /// Create a verifier.
    ///
    /// An invalid configuration (`.jwt` mode without an issuer, or no usable
    /// algorithm) does not trap: every ``verifyToken(_:)`` call then fails
    /// closed with ``AuthdogError/api(_:)``. Use ``init(validating:session:)``
    /// to have it raised at construction instead.
    /// - Parameters:
    ///   - config: Verifier configuration.
    ///   - session: URLSession used for requests. Defaults to a session configured
    ///     with the requested timeout. Injectable for testing.
    public init(config: AuthdogVerifierConfig, session: URLSession? = nil) {
        self.configurationError = config.validationError()
        self.config = config
        self.baseURL = config.baseURL.trimmingCharacters(in: CharacterSet(charactersIn: "/"))

        let resolved: URLSession
        if let session = session {
            resolved = session
        } else {
            let configuration = URLSessionConfiguration.default
            configuration.timeoutIntervalForRequest = config.timeout
            configuration.timeoutIntervalForResource = config.timeout
            resolved = URLSession(configuration: configuration)
        }
        let http = HTTPClient(session: resolved, maxRetries: config.maxRetries,
                              retryBaseDelay: config.retryBaseDelay)
        self.http = http

        if let issuer = config.issuer, !issuer.isEmpty, config.mode != .userinfo,
           configurationError == nil {
            self.jwt = JWTVerifier(config: config, issuer: issuer, http: http)
        } else {
            self.jwt = nil
        }
        if let settings = config.introspection, config.mode != .userinfo {
            self.introspector = Introspector(config: config, settings: settings, http: http)
        } else {
            self.introspector = nil
        }
    }

    /// Like ``init(config:session:)`` but throws ``AuthdogInvalidArgument`` for an
    /// invalid configuration.
    public init(validating config: AuthdogVerifierConfig, session: URLSession? = nil) throws {
        if let problem = config.validationError() { throw problem }
        self.init(config: config, session: session)
    }

    /// Verify an MCP bearer token.
    /// - Parameter accessToken: The bearer token presented by the MCP client.
    /// - Returns: ``AuthInfo`` describing the authenticated identity.
    /// - Throws: ``AuthdogError/authentication(_:)`` when the token is rejected,
    ///           ``AuthdogError/api(_:)`` when verification could not be completed.
    public func verifyToken(_ accessToken: String) async throws -> AuthInfo {
        if accessToken.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            throw AuthdogError.authentication("Access token must not be empty")
        }
        if let problem = configurationError {
            throw AuthdogError.api("Invalid configuration: \(problem.message)")
        }

        // A JWT-shaped token that fails local verification is final: it is
        // never retried against userinfo.
        if let jwt = jwt, config.mode == .jwt || looksLikeJwt(accessToken) {
            return try await jwt.verify(accessToken)
        }
        if let introspector = introspector {
            return try await introspector.introspect(accessToken)
        }
        return try await verifyViaUserinfoCached(accessToken)
    }

    // MARK: userinfo

    private func verifyViaUserinfoCached(_ token: String) async throws -> AuthInfo {
        let ttl = config.userinfoCacheSeconds
        guard ttl > 0 else { return try await verifyViaUserinfo(token) }

        let key = SHA256.hash(data: Data(token.utf8)).map { String(format: "%02x", $0) }.joined()
        if let hit = await userinfoCache.get(key, now: config.now()) { return hit }

        let info = try await verifyViaUserinfo(token)
        let now = config.now()
        let validUntil = min(now.addingTimeInterval(ttl), info.expiresAt ?? .distantFuture)
        if validUntil > now {
            await userinfoCache.set(key, info: info, validUntil: validUntil)
        }
        return info
    }

    private func verifyViaUserinfo(_ accessToken: String) async throws -> AuthInfo {
        guard let url = URL(string: "\(baseURL)/v1/userinfo") else {
            throw AuthdogError.api("Invalid base URL: \(baseURL)")
        }

        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.timeoutInterval = config.timeout
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue(Self.userAgent, forHTTPHeaderField: "User-Agent")
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")

        let data: Data
        let httpResponse: HTTPURLResponse
        do {
            (data, httpResponse) = try await http.send(request, retry: true)
        } catch let error as AuthdogError {
            throw error
        } catch {
            throw AuthdogError.api("Request failed: \(error.localizedDescription)")
        }

        switch httpResponse.statusCode {
        case 200...299:
            let userInfo: UserInfoResponse
            do {
                userInfo = try JSONDecoder().decode(UserInfoResponse.self, from: data)
            } catch {
                throw AuthdogError.api("Failed to parse response: \(error.localizedDescription)")
            }
            if userInfo.user.id.isEmpty {
                throw AuthdogError.api("Invalid response: missing user id in userinfo payload")
            }
            return makeAuthInfo(token: accessToken, from: userInfo)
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
    private func makeAuthInfo(token: String, from response: UserInfoResponse) -> AuthInfo {
        let user = response.user
        let remaining = response.session.remainingSeconds
        let expiresAt: Date? = remaining > 0 ? config.now().addingTimeInterval(TimeInterval(remaining)) : nil
        return AuthInfo(
            token: token,
            subject: user.id,
            username: user.userName,
            email: user.emails.first(where: { !$0.value.isEmpty })?.value,
            scopes: [],
            expiresAt: expiresAt,
            user: user
        )
    }
}
