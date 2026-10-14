import XCTest
@testable import AuthdogMCP

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Runs the shared vectors in ../conformance. Uses a URLProtocol stub (as the
/// other Swift tests do) instead of a socket server: `drop` becomes a lost
/// connection and a `delayMs` longer than the timeout becomes a timeout error.
final class ConformanceStubProtocol: URLProtocol {
    static var upstream: [String: Any] = [:]
    static var timeoutMs: Int = 10_000
    static var seen: [URLRequest] = []

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        Self.seen.append(request)
        let up = Self.upstream
        if up["drop"] as? Bool == true {
            client?.urlProtocol(self, didFailWithError: URLError(.networkConnectionLost))
            return
        }
        if let delay = up["delayMs"] as? Int, delay > Self.timeoutMs {
            client?.urlProtocol(self, didFailWithError: URLError(.timedOut))
            return
        }
        let status = up["status"] as? Int ?? 200
        var body = Data("{}".utf8)
        if let raw = up["rawBody"] as? String {
            body = Data(raw.utf8)
        } else if let json = up["body"] {
            body = (try? JSONSerialization.data(withJSONObject: json)) ?? body
        }
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1",
                                       headerFields: ["Content-Type": "application/json"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: body)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

final class ConformanceTests: XCTestCase {
    private func loadVectors() throws -> [[String: Any]] {
        let dir = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("conformance/vectors")
        let files = try FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "json" }
        var all: [[String: Any]] = []
        for file in files {
            let doc = try JSONSerialization.jsonObject(with: Data(contentsOf: file)) as! [String: Any]
            all += doc["vectors"] as! [[String: Any]]
        }
        return all
    }

    func testVectors() async throws {
        let vectors = try loadVectors()
        XCTAssertFalse(vectors.isEmpty)

        for vector in vectors {
            let id = vector["id"] as! String
            let token = vector["token"] as! String
            let config = vector["config"] as? [String: Any] ?? [:]
            let want = vector["expect"] as! [String: Any]
            let timeoutMs = config["timeoutMs"] as? Int ?? 10_000

            ConformanceStubProtocol.upstream = vector["upstream"] as? [String: Any] ?? [:]
            ConformanceStubProtocol.timeoutMs = timeoutMs
            ConformanceStubProtocol.seen = []

            let configuration = URLSessionConfiguration.ephemeral
            configuration.protocolClasses = [ConformanceStubProtocol.self]
            let verifier = AuthdogVerifier(
                config: AuthdogVerifierConfig(
                    baseURL: "https://api.authdog.com" + (config["baseUrlSuffix"] as? String ?? ""),
                    timeout: TimeInterval(timeoutMs) / 1000),
                session: URLSession(configuration: configuration))

            var info: AuthInfo?
            var failure: AuthdogError?
            do {
                info = try await verifier.verifyToken(token)
            } catch let error as AuthdogError {
                failure = error
            }

            switch want["outcome"] as! String {
            case "ok":
                guard let info = info else { XCTFail("\(id): got \(String(describing: failure))"); continue }
                let a = want["authInfo"] as? [String: Any] ?? [:]
                XCTAssertEqual(info.token, token, id)
                if let s = a["subject"] as? String { XCTAssertEqual(info.subject, s, id) }
                if let s = a["username"] as? String { XCTAssertEqual(info.username, s, id) }
                if a.keys.contains("email") { XCTAssertEqual(info.email, a["email"] as? String, id) }
                XCTAssertTrue(info.scopes.isEmpty, id)
                if let b = a["hasExpiresAt"] as? Bool { XCTAssertEqual(info.expiresAt != nil, b, id) }
                if let n = a["expiresInSecondsApprox"] as? Int, let at = info.expiresAt {
                    XCTAssertLessThan(abs(at.timeIntervalSinceNow - Double(n)), 5, id)
                }
            case "authentication_error":
                if case .authentication? = failure {} else { XCTFail("\(id): want authentication, got \(String(describing: failure))") }
            default:
                if case .api? = failure {} else { XCTFail("\(id): want api, got \(String(describing: failure))") }
            }

            if let n = want["requests"] as? Int {
                XCTAssertEqual(ConformanceStubProtocol.seen.count, n, "\(id): request count")
            }
            if let r = want["request"] as? [String: Any], let first = ConformanceStubProtocol.seen.first {
                if let m = r["method"] as? String { XCTAssertEqual(first.httpMethod, m, id) }
                if let p = r["path"] as? String { XCTAssertEqual(first.url?.path, p, id) }
                if let h = r["authorization"] as? String {
                    XCTAssertEqual(first.value(forHTTPHeaderField: "Authorization"), h, id)
                }
            }
            if let failure = failure, want["messageMustNotContainToken"] as? Bool ?? true,
               !token.trimmingCharacters(in: .whitespaces).isEmpty {
                XCTAssertFalse((failure.errorDescription ?? "").contains(token), "\(id): token in message")
            }
        }
    }
}
