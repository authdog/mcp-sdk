import Foundation
import Crypto
import _CryptoExtras

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// A JSON Web Key as published in a JWKS.
struct JWK {
    let kty: String
    let kid: String?
    let alg: String?
    let use: String?
    let crv: String?
    let n: String?
    let e: String?
    let x: String?
    let y: String?

    init?(_ value: JSONValue) {
        guard let o = value.objectValue, let kty = o["kty"]?.stringValue else { return nil }
        self.kty = kty
        kid = o["kid"]?.stringValue
        alg = o["alg"]?.stringValue
        use = o["use"]?.stringValue
        crv = o["crv"]?.stringValue
        n = o["n"]?.stringValue
        e = o["e"]?.stringValue
        x = o["x"]?.stringValue
        y = o["y"]?.stringValue
    }
}

public enum JWTAlgorithm {
    /// Algorithms this SDK can verify. `none` and HMAC are never among them.
    public static let supported: [String] = ["RS256", "ES256", "EdDSA"]
    /// Default allowlist.
    public static let defaults: [String] = supported

    /// Allowlist filtered to algorithms that are asymmetric and implemented.
    static func effective(_ configured: [String]) -> [String] {
        configured.filter { supported.contains($0) }
    }
}

func base64URLDecode(_ s: String) -> Data? {
    var b = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    switch b.count % 4 {
    case 0: break
    case 2: b += "=="
    case 3: b += "="
    default: return nil
    }
    return Data(base64Encoded: b)
}

private func isBase64URLChar(_ c: UInt8) -> Bool {
    (c >= 0x41 && c <= 0x5A) || (c >= 0x61 && c <= 0x7A) || (c >= 0x30 && c <= 0x39) || c == 0x2D || c == 0x5F
}

/// True when the token has the three dot-separated base64url segments of a
/// compact JWS (the signature segment may be empty).
func looksLikeJwt(_ token: String) -> Bool {
    let parts = token.utf8.split(separator: UInt8(ascii: "."), maxSplits: 3, omittingEmptySubsequences: false)
    guard parts.count == 3, !parts[0].isEmpty, !parts[1].isEmpty else { return false }
    return parts.allSatisfy { $0.allSatisfy(isBase64URLChar) }
}

/// Parsed (not yet verified) compact JWS.
struct ParsedJWT {
    let alg: String
    let kid: String?
    let signingInput: Data
    let signature: Data
    let payload: [String: JSONValue]

    /// Returns nil for anything malformed: wrong shape, bad base64url or JSON,
    /// a `crit` header (we implement no extensions), or a non-string `alg`.
    init?(_ token: String) {
        guard looksLikeJwt(token) else { return nil }
        let parts = token.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3,
              let headerData = base64URLDecode(parts[0]),
              let payloadData = base64URLDecode(parts[1]),
              let sig = base64URLDecode(parts[2]),
              let header = JSONValue.parse(headerData)?.objectValue,
              let payload = JSONValue.parse(payloadData)?.objectValue,
              let alg = header["alg"]?.stringValue,
              header["crit"] == nil
        else { return nil }
        self.alg = alg
        self.kid = header["kid"]?.stringValue
        self.signingInput = Data((parts[0] + "." + parts[1]).utf8)
        self.signature = sig
        self.payload = payload
    }
}

enum JWTCrypto {
    /// Keys that could have signed a token with this `alg` and `kid`.
    static func candidates(keys: [JWK], alg: String, kid: String?) -> [JWK] {
        keys.filter { key in
            if let kid = kid, key.kid != kid { return false }
            if let use = key.use, use != "sig" { return false }
            if let keyAlg = key.alg, keyAlg != alg { return false }
            switch alg {
            case "RS256": return key.kty == "RSA"
            case "ES256": return key.kty == "EC" && key.crv == "P-256"
            case "EdDSA": return key.kty == "OKP" && key.crv == "Ed25519"
            default: return false
            }
        }
    }

    static func verify(alg: String, key: JWK, signingInput: Data, signature: Data) -> Bool {
        switch alg {
        case "RS256":
            guard let n = key.n.flatMap(base64URLDecode), let e = key.e.flatMap(base64URLDecode),
                  let pub = try? _RSA.Signing.PublicKey(n: n, e: e),
                  pub.keySizeInBits >= 2048,
                  signature.count == (pub.keySizeInBits + 7) / 8 else { return false }
            return pub.isValidSignature(_RSA.Signing.RSASignature(rawRepresentation: signature),
                                        for: signingInput, padding: .insecurePKCS1v1_5)
        case "ES256":
            guard let x = key.x.flatMap(base64URLDecode), let y = key.y.flatMap(base64URLDecode),
                  x.count == 32, y.count == 32,
                  let pub = try? P256.Signing.PublicKey(x963Representation: Data([0x04]) + x + y),
                  let sig = try? P256.Signing.ECDSASignature(rawRepresentation: signature) else { return false }
            return pub.isValidSignature(sig, for: signingInput)
        case "EdDSA":
            guard let x = key.x.flatMap(base64URLDecode),
                  let pub = try? Curve25519.Signing.PublicKey(rawRepresentation: x) else { return false }
            return pub.isValidSignature(signature, for: signingInput)
        default:
            return false
        }
    }
}

/// Verifies access tokens locally: signature against the issuer's JWKS, then
/// `iss`, `aud`, `exp`, `nbf` and `sub`. A rejected token is
/// ``AuthdogError/authentication(_:)``; an unreachable or broken issuer is
/// ``AuthdogError/api(_:)``. Messages never contain the token.
actor JWTVerifier {
    private let issuer: String
    private let audience: String?
    private let algorithms: [String]
    private let skew: TimeInterval
    private let now: @Sendable () -> Date
    private let http: HTTPClient
    private let timeout: TimeInterval
    private let jwksURI: String?
    private let cacheSeconds: TimeInterval
    private let cooldownSeconds: TimeInterval

    private var store: JWKSStore?
    private var discovering: Task<JWKSStore, Error>?

    init(config: AuthdogVerifierConfig, issuer: String, http: HTTPClient) {
        self.issuer = issuer
        self.audience = (config.audience?.isEmpty ?? true) ? nil : config.audience
        self.algorithms = JWTAlgorithm.effective(config.algorithms)
        self.skew = config.clockSkew
        self.now = config.now
        self.http = http
        self.timeout = config.timeout
        self.jwksURI = (config.jwksURI?.isEmpty ?? true) ? nil : config.jwksURI
        self.cacheSeconds = config.jwksCacheSeconds
        self.cooldownSeconds = config.jwksCooldownSeconds
    }

    private static let rejected = AuthdogError.authentication("Invalid or expired token")

    func verify(_ token: String) async throws -> AuthInfo {
        guard let jwt = ParsedJWT(token), algorithms.contains(jwt.alg) else { throw Self.rejected }
        let store = try await getStore()
        let keys = try await store.keys(for: jwt.kid)
        let candidates = JWTCrypto.candidates(keys: keys, alg: jwt.alg, kid: jwt.kid)
        guard candidates.contains(where: {
            JWTCrypto.verify(alg: jwt.alg, key: $0, signingInput: jwt.signingInput, signature: jwt.signature)
        }) else { throw Self.rejected }
        try validateClaims(jwt.payload)
        return Self.authInfo(token: token, claims: jwt.payload)
    }

    private func validateClaims(_ c: [String: JSONValue]) throws {
        let nowSec = now().timeIntervalSince1970
        guard c["iss"]?.stringValue == issuer else { throw Self.rejected }
        if let audience = audience {
            switch c["aud"] {
            case .string(let a)?: guard a == audience else { throw Self.rejected }
            case .array(let list)?: guard list.contains(where: { $0.stringValue == audience }) else { throw Self.rejected }
            default: throw Self.rejected
            }
        }
        guard let exp = c["exp"]?.numberValue, exp.isFinite, exp + skew > nowSec else { throw Self.rejected }
        if let nbfValue = c["nbf"] {
            guard let nbf = nbfValue.numberValue, nbf.isFinite, nbf - skew <= nowSec else { throw Self.rejected }
        }
        guard nonEmptyString(c["sub"]) != nil else { throw Self.rejected }
    }

    private static func authInfo(token: String, claims: [String: JSONValue]) -> AuthInfo {
        let sub = claims["sub"]?.stringValue ?? ""
        return AuthInfo(
            token: token,
            subject: sub,
            username: nonEmptyString(claims["preferred_username"]) ?? nonEmptyString(claims["username"]) ?? sub,
            email: nonEmptyString(claims["email"]),
            scopes: scopesFromClaims(claims),
            expiresAt: Date(timeIntervalSince1970: claims["exp"]?.numberValue ?? 0),
            user: nil,
            claims: claims)
    }

    // MARK: discovery

    private func getStore() async throws -> JWKSStore {
        if let store = store { return store }
        if let task = discovering { return try await task.value }
        let task = Task { try await self.createStore() }
        discovering = task
        do {
            let created = try await task.value
            store = created
            discovering = nil
            return created
        } catch {
            discovering = nil // retried on the next call
            throw error
        }
    }

    private func createStore() async throws -> JWKSStore {
        var uri = jwksURI
        if uri == nil {
            let base = issuer.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            do {
                guard let url = URL(string: "\(base)/.well-known/openid-configuration") else { throw URLError(.badURL) }
                var request = URLRequest(url: url)
                request.timeoutInterval = timeout
                let (data, response) = try await http.send(request, retry: true)
                guard (200...299).contains(response.statusCode),
                      let doc = JSONValue.parse(data)?.objectValue,
                      let jwks = doc["jwks_uri"]?.stringValue else { throw URLError(.badServerResponse) }
                if let reported = doc["issuer"]?.stringValue,
                   reported.trimmingCharacters(in: CharacterSet(charactersIn: "/")) != base {
                    throw URLError(.badServerResponse)
                }
                uri = jwks
            } catch {
                throw AuthdogError.api("OIDC discovery failed for the configured issuer")
            }
        }
        return JWKSStore(jwksURI: uri!, timeout: timeout, cacheSeconds: cacheSeconds,
                         cooldownSeconds: cooldownSeconds, http: http, now: now)
    }
}
