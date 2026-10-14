import XCTest
@testable import AuthdogMCP

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Mutable state shared between the stub (loading threads) and the test body.
final class JwtStubState: @unchecked Sendable {
    private let lock = NSLock()
    private var hits: [String: Int] = [:]
    var routes: [String: [String: Any]] = [:]
    var timeoutMs = 10_000

    func reset(routes: [String: [String: Any]], timeoutMs: Int) {
        lock.lock(); defer { lock.unlock() }
        self.routes = routes
        self.timeoutMs = timeoutMs
        hits = [:]
    }

    /// Records a request and returns its zero-based index for the path.
    func record(_ path: String) -> Int {
        lock.lock(); defer { lock.unlock() }
        let index = hits[path] ?? 0
        hits[path] = index + 1
        return index
    }

    func count(_ path: String) -> Int {
        lock.lock(); defer { lock.unlock() }
        return hits[path] ?? 0
    }
}

/// URLProtocol stand-in for the Node runner's HTTP server: per-path routes,
/// `sequence`, `requireMethod/Authorization/Body`, `delayMs`.
final class JwtStubProtocol: URLProtocol {
    static let state = JwtStubState()

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    private func readBody() -> Data {
        if let body = request.httpBody { return body }
        guard let stream = request.httpBodyStream else { return Data() }
        stream.open(); defer { stream.close() }
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        while stream.hasBytesAvailable {
            let n = stream.read(&buffer, maxLength: buffer.count)
            if n <= 0 { break }
            data.append(buffer, count: n)
        }
        return data
    }

    private func reply(_ r: [String: Any]) {
        let status = r["status"] as? Int ?? 200
        var body = Data("{}".utf8)
        if let raw = r["rawBody"] as? String { body = Data(raw.utf8) }
        else if let json = r["body"] { body = (try? JSONSerialization.data(withJSONObject: json)) ?? body }
        let send = { [self] in
            if let delay = r["delayMs"] as? Int, delay > Self.state.timeoutMs {
                client?.urlProtocol(self, didFailWithError: URLError(.timedOut)); return
            }
            let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1",
                                           headerFields: ["Content-Type": "application/json"])!
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: body)
            client?.urlProtocolDidFinishLoading(self)
        }
        if let delay = r["delayMs"] as? Int, delay > 0, delay <= Self.state.timeoutMs {
            DispatchQueue.global().asyncAfter(deadline: .now() + .milliseconds(delay), execute: send)
        } else {
            send()
        }
    }

    override func startLoading() {
        let path = request.url?.path ?? ""
        let index = Self.state.record(path)
        guard let route = Self.state.routes[path] else { return reply(["status": 404]) }
        if let m = route["requireMethod"] as? String, request.httpMethod != m { return reply(["status": 405]) }
        if let a = route["requireAuthorization"] as? String,
           request.value(forHTTPHeaderField: "Authorization") != a { return reply(["status": 401]) }
        if let b = route["requireBody"] as? String, String(decoding: readBody(), as: UTF8.self) != b {
            return reply(["status": 400])
        }
        if let seq = route["sequence"] as? [[String: Any]], !seq.isEmpty {
            return reply(seq[min(index, seq.count - 1)])
        }
        reply(route)
    }

    override func stopLoading() {}
}

/// Injectable clock the test can advance.
final class TestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var epoch: Double
    init(epoch: Double) { self.epoch = epoch }
    func advance(_ seconds: Double) { lock.lock(); epoch += seconds; lock.unlock() }
    var now: Date { lock.lock(); defer { lock.unlock() }; return Date(timeIntervalSince1970: epoch) }
}

/// Runs the jwt tier in ../conformance/jwt.
final class ConformanceJwtTests: XCTestCase {
    private func loadVectors() throws -> [[String: Any]] {
        let dir = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("conformance/jwt")
        var all: [[String: Any]] = []
        for file in try FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)
            where file.pathExtension == "json" {
            let doc = try JSONSerialization.jsonObject(with: Data(contentsOf: file)) as! [String: Any]
            all += doc["vectors"] as! [[String: Any]]
        }
        return all
    }

    private func check(_ id: String, _ want: [String: Any], _ info: AuthInfo?, _ failure: Error?, _ token: String) {
        switch want["outcome"] as! String {
        case "ok":
            guard let info = info else { return XCTFail("\(id): got \(String(describing: failure))") }
            let a = want["authInfo"] as? [String: Any] ?? [:]
            if let s = a["subject"] as? String { XCTAssertEqual(info.subject, s, id) }
            if let s = a["username"] as? String { XCTAssertEqual(info.username, s, id) }
            if a.keys.contains("email") { XCTAssertEqual(info.email, a["email"] as? String, id) }
            if let s = a["scopes"] as? [String] { XCTAssertEqual(info.scopes, s, id) }
            if let b = a["hasExpiresAt"] as? Bool { XCTAssertEqual(info.expiresAt != nil, b, id) }
            if let e = a["expiresAtEpoch"] as? Int {
                XCTAssertEqual(Int((info.expiresAt ?? .distantPast).timeIntervalSince1970.rounded(.down)), e, id)
            }
        case "authentication_error":
            if case AuthdogError.authentication? = failure {} else {
                XCTFail("\(id): want authentication, got \(String(describing: failure))")
            }
        default:
            if case AuthdogError.api? = failure {} else {
                XCTFail("\(id): want api, got \(String(describing: failure))")
            }
        }
        if let failure = failure, !token.trimmingCharacters(in: .whitespaces).isEmpty {
            XCTAssertFalse(((failure as? AuthdogError)?.errorDescription ?? "").contains(token), "\(id): token in message")
        }
    }

    func testVectors() async throws {
        let vectors = try loadVectors()
        XCTAssertGreaterThanOrEqual(vectors.count, 50)
        let base = "http://stub.invalid"

        for vector in vectors {
            let id = vector["id"] as! String
            let c = vector["config"] as! [String: Any]
            let routes = (vector["upstream"] as! [String: Any])["routes"] as! [String: [String: Any]]
            JwtStubProtocol.state.reset(routes: routes, timeoutMs: 10_000)

            let clock = TestClock(epoch: Double(c["nowEpoch"] as? Int ?? Int(Date().timeIntervalSince1970)))
            func sub(_ v: Any?) -> String? { (v as? String)?.replacingOccurrences(of: "{{base}}", with: base) }

            var config = AuthdogVerifierConfig(baseURL: base)
            if let m = c["mode"] as? String { config.mode = AuthdogVerificationMode(rawValue: m)! }
            config.issuer = c["issuer"] as? String
            config.audience = c["audience"] as? String
            config.jwksURI = sub(c["jwksUri"])
            if let v = c["clockSkewSeconds"] as? Double { config.clockSkew = v }
            if let v = c["maxRetries"] as? Int { config.maxRetries = v }
            if let v = c["retryBaseDelayMs"] as? Double { config.retryBaseDelay = v / 1000 }
            if let v = c["jwksCacheSeconds"] as? Double { config.jwksCacheSeconds = v }
            if let v = c["jwksCooldownSeconds"] as? Double { config.jwksCooldownSeconds = v }
            if let v = c["userinfoCacheSeconds"] as? Double { config.userinfoCacheSeconds = v }
            if let i = c["introspection"] as? [String: Any] {
                config.introspection = IntrospectionConfig(
                    endpoint: sub(i["endpoint"]), clientId: i["clientId"] as! String,
                    clientSecret: i["clientSecret"] as! String)
            }
            config.now = { clock.now }

            let configuration = URLSessionConfiguration.ephemeral
            configuration.protocolClasses = [JwtStubProtocol.self]
            let verifier = try AuthdogVerifier(validating: config, session: URLSession(configuration: configuration))
            let defaultToken = vector["token"] as? String ?? ""

            func run(_ token: String, _ want: [String: Any]) async {
                var info: AuthInfo?
                var failure: Error?
                do { info = try await verifier.verifyToken(token) } catch { failure = error }
                check(id, want, info, failure, token)
            }

            if let steps = vector["steps"] as? [[String: Any]] {
                for step in steps {
                    clock.advance(step["advanceSeconds"] as? Double ?? 0)
                    await run(step["token"] as? String ?? defaultToken, step["expect"] as! [String: Any])
                }
            } else if let n = vector["concurrent"] as? Int {
                let want = vector["expect"] as! [String: Any]
                await withTaskGroup(of: (AuthInfo?, Error?).self) { group in
                    for _ in 0..<n {
                        group.addTask {
                            do { return (try await verifier.verifyToken(defaultToken), nil) } catch { return (nil, error) }
                        }
                    }
                    for await (info, failure) in group { self.check(id, want, info, failure, defaultToken) }
                }
            } else {
                await run(defaultToken, vector["expect"] as! [String: Any])
            }

            let after = (vector["expectAfter"] as? [String: Any])?["requestsTo"] as? [String: Int]
                ?? (vector["expect"] as? [String: Any])?["requestsTo"] as? [String: Int] ?? [:]
            for (path, count) in after {
                XCTAssertEqual(JwtStubProtocol.state.count(path), count, "\(id): requests to \(path)")
            }
        }
    }
}
