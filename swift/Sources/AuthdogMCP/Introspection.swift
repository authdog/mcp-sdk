import Foundation

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// RFC 7662 introspection credentials. `endpoint` defaults to `{issuer}/introspect`.
public struct IntrospectionConfig {
    public var endpoint: String?
    public var clientId: String
    public var clientSecret: String

    public init(endpoint: String? = nil, clientId: String, clientSecret: String) {
        self.endpoint = endpoint
        self.clientId = clientId
        self.clientSecret = clientSecret
    }
}

/// RFC 7662 token introspection for opaque tokens. Not retried.
///
/// `active` not true, a wrong issuer or audience, or a missing subject is a
/// rejected token; everything else that goes wrong (including the platform
/// refusing our own credentials) is an API error.
struct Introspector {
    let config: AuthdogVerifierConfig
    let settings: IntrospectionConfig
    let http: HTTPClient

    private static let rejected = AuthdogError.authentication("Invalid or expired token")

    func introspect(_ token: String) async throws -> AuthInfo {
        let failure = AuthdogError.api(
            "Token introspection failed: the introspection endpoint did not return a usable response")
        let endpoint = settings.endpoint ?? config.issuer.map {
            $0.trimmingCharacters(in: CharacterSet(charactersIn: "/")) + "/introspect"
        }
        guard let endpoint = endpoint, !endpoint.isEmpty else {
            throw AuthdogError.api("Introspection needs an endpoint or an issuer")
        }
        guard let url = URL(string: endpoint) else { throw failure }

        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.timeoutInterval = config.timeout
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        let basic = Data("\(settings.clientId):\(settings.clientSecret)".utf8).base64EncodedString()
        request.setValue("Basic \(basic)", forHTTPHeaderField: "Authorization")
        request.httpBody = Data("token=\(Self.formEncode(token))&token_type_hint=access_token".utf8)

        let data: Data
        let response: HTTPURLResponse
        do {
            (data, response) = try await http.send(request, retry: false)
        } catch {
            throw failure
        }
        guard (200...299).contains(response.statusCode),
              let claims = JSONValue.parse(data)?.objectValue else { throw failure }

        guard claims["active"] == .bool(true) else { throw Self.rejected }
        if let issuer = config.issuer, let iss = claims["iss"], iss.stringValue != issuer { throw Self.rejected }
        if let audience = config.audience, !audience.isEmpty {
            let list: [JSONValue]
            switch claims["aud"] {
            case nil: list = []
            case .array(let a)?: list = a
            case let other?: list = [other]
            }
            guard list.contains(where: { $0.stringValue == audience }) else { throw Self.rejected }
        }
        guard let subject = nonEmptyString(claims["sub"]) else { throw Self.rejected }

        return AuthInfo(
            token: token,
            subject: subject,
            username: nonEmptyString(claims["username"]) ?? nonEmptyString(claims["preferred_username"]) ?? subject,
            email: nonEmptyString(claims["email"]),
            scopes: scopesFromClaims(claims),
            expiresAt: claims["exp"]?.numberValue.map { Date(timeIntervalSince1970: $0) },
            user: nil,
            claims: claims)
    }

    /// encodeURIComponent-compatible percent encoding.
    static func formEncode(_ s: String) -> String {
        var out = ""
        for byte in s.utf8 {
            switch byte {
            case 0x41...0x5A, 0x61...0x7A, 0x30...0x39, 0x2D, 0x5F, 0x2E, 0x21, 0x7E, 0x2A, 0x27, 0x28, 0x29:
                out.unicodeScalars.append(Unicode.Scalar(byte))
            default:
                out += String(format: "%%%02X", byte)
            }
        }
        return out
    }
}
