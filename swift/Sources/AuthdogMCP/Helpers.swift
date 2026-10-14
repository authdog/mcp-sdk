import Foundation

// MARK: requireScopes

/// Throw ``AuthdogError/insufficientScope(missing:required:)`` unless every
/// required scope was granted. Exact, case-sensitive match; a longer scope
/// never satisfies a shorter one. Duplicates in `required` are reported once,
/// in required order.
public func requireScopes(_ granted: [String], _ required: [String]) throws {
    let have = Set(granted)
    var seen = Set<String>()
    let wanted = required.filter { seen.insert($0).inserted }
    let missing = wanted.filter { !have.contains($0) }
    if !missing.isEmpty {
        throw AuthdogError.insufficientScope(missing: missing, required: wanted)
    }
}

/// Convenience overload taking the verified ``AuthInfo``.
public func requireScopes(_ auth: AuthInfo, _ required: [String]) throws {
    try requireScopes(auth.scopes, required)
}

// MARK: challenges

public enum ChallengeKind: String {
    case missingToken = "missing_token"
    case invalidToken = "invalid_token"
    case insufficientScope = "insufficient_scope"
}

/// HTTP status and `WWW-Authenticate` header value for a failed request.
public struct Challenge: Equatable {
    public let status: Int
    public let header: String
}

/// HTTP status (and, for 401/403, a `WWW-Authenticate` value) for an error.
public struct ErrorResponse: Equatable {
    public let status: Int
    public let header: String?
}

private func quote(_ value: String) -> String {
    "\"" + value.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
}

/// Build the RFC 6750 / RFC 9728 `WWW-Authenticate` challenge: 401 when
/// credentials are missing or rejected, 403 when the token lacks scopes.
public func buildChallenge(kind: ChallengeKind, scopes: [String] = [],
                           resourceMetadataURL: String? = nil) -> Challenge {
    var params: [String] = []
    let status: Int
    switch kind {
    case .missingToken:
        status = 401
    case .invalidToken:
        status = 401
        params.append("error=\(quote("invalid_token"))")
    case .insufficientScope:
        status = 403
        params.append("error=\(quote("insufficient_scope"))")
        if !scopes.isEmpty { params.append("scope=\(quote(scopes.joined(separator: " ")))") }
    }
    if let url = resourceMetadataURL, !url.isEmpty {
        params.append("resource_metadata=\(quote(url))")
    }
    return Challenge(status: status, header: params.isEmpty ? "Bearer" : "Bearer " + params.joined(separator: ", "))
}

/// String-keyed variant; an unknown kind throws ``AuthdogInvalidArgument``.
public func buildChallenge(kind: String, scopes: [String] = [],
                           resourceMetadataURL: String? = nil) throws -> Challenge {
    guard let parsed = ChallengeKind(rawValue: kind) else {
        throw AuthdogInvalidArgument("Unknown challenge kind: \(kind)")
    }
    return buildChallenge(kind: parsed, scopes: scopes, resourceMetadataURL: resourceMetadataURL)
}

/// Map a verification error to an HTTP response: authentication error to 401
/// `invalid_token`, insufficient scope to 403 with the required scopes, API
/// error to 503 with no `Bearer` challenge. Returns nil for foreign errors.
public func challengeForError(_ error: Error, resourceMetadataURL: String? = nil) -> ErrorResponse? {
    guard let error = error as? AuthdogError else { return nil }
    switch error {
    case .insufficientScope(_, let required):
        let c = buildChallenge(kind: .insufficientScope, scopes: required, resourceMetadataURL: resourceMetadataURL)
        return ErrorResponse(status: c.status, header: c.header)
    case .authentication:
        let c = buildChallenge(kind: .invalidToken, resourceMetadataURL: resourceMetadataURL)
        return ErrorResponse(status: c.status, header: c.header)
    case .api:
        return ErrorResponse(status: 503, header: nil)
    }
}

// MARK: RFC 9728 metadata

/// RFC 9728 protected resource metadata. Use ``json()`` for the document:
/// key order is part of the contract and Swift's encoders do not preserve it.
public struct ProtectedResourceMetadata: Equatable {
    public let resource: String
    public let authorizationServers: [String]
    public let scopesSupported: [String]
    public let bearerMethodsSupported: [String]
    public let resourceName: String?

    /// JSON keys in emission order.
    public var keys: [String] {
        var k = ["resource"]
        if !authorizationServers.isEmpty { k.append("authorization_servers") }
        if !scopesSupported.isEmpty { k.append("scopes_supported") }
        k.append("bearer_methods_supported")
        if resourceName != nil { k.append("resource_name") }
        return k
    }

    /// The document as JSON text with keys in contract order:
    /// `resource`, `authorization_servers`, `scopes_supported`,
    /// `bearer_methods_supported`, `resource_name`.
    public func json() -> String {
        var fields = ["\"resource\":\(jsonString(resource))"]
        if !authorizationServers.isEmpty {
            fields.append("\"authorization_servers\":[\(authorizationServers.map(jsonString).joined(separator: ","))]")
        }
        if !scopesSupported.isEmpty {
            fields.append("\"scopes_supported\":[\(scopesSupported.map(jsonString).joined(separator: ","))]")
        }
        fields.append("\"bearer_methods_supported\":[\(bearerMethodsSupported.map(jsonString).joined(separator: ","))]")
        if let name = resourceName { fields.append("\"resource_name\":\(jsonString(name))") }
        return "{" + fields.joined(separator: ",") + "}"
    }
}

private func jsonString(_ s: String) -> String {
    var out = "\""
    for u in s.unicodeScalars {
        switch u {
        case "\"": out += "\\\""
        case "\\": out += "\\\\"
        case "\n": out += "\\n"
        case "\r": out += "\\r"
        case "\t": out += "\\t"
        default:
            if u.value < 0x20 { out += String(format: "\\u%04x", u.value) } else { out.unicodeScalars.append(u) }
        }
    }
    return out + "\""
}

/// Build the RFC 9728 document. Empty lists and a blank name are omitted. A
/// blank `resource` throws ``AuthdogInvalidArgument``.
public func buildProtectedResourceMetadata(resource: String, authorizationServers: [String] = [],
                                           scopesSupported: [String] = [],
                                           resourceName: String? = nil) throws -> ProtectedResourceMetadata {
    if resource.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
        throw AuthdogInvalidArgument("resource is required")
    }
    return ProtectedResourceMetadata(
        resource: resource, authorizationServers: authorizationServers,
        scopesSupported: scopesSupported, bearerMethodsSupported: ["header"],
        resourceName: (resourceName?.isEmpty ?? true) ? nil : resourceName)
}
