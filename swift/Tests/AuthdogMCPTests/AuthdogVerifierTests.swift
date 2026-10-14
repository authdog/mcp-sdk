import XCTest
@testable import AuthdogMCP

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// URLProtocol-based mock so tests never touch the network.
final class MockURLProtocol: URLProtocol {
    /// Set by each test: produces a (response, body) pair for the incoming request.
    static var requestHandler: ((URLRequest) throws -> (HTTPURLResponse, Data))?
    /// Captures the most recently handled request for assertions.
    static var lastRequest: URLRequest?

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        MockURLProtocol.lastRequest = request
        guard let handler = MockURLProtocol.requestHandler else {
            fatalError("MockURLProtocol.requestHandler not set")
        }
        do {
            let (response, data) = try handler(request)
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    override func stopLoading() {}
}

final class AuthdogVerifierTests: XCTestCase {

    private func makeVerifier(timeout: TimeInterval = 10) -> AuthdogVerifier {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [MockURLProtocol.self]
        let session = URLSession(configuration: configuration)
        let config = AuthdogVerifierConfig(baseURL: "https://api.authdog.com", timeout: timeout)
        return AuthdogVerifier(config: config, session: session)
    }

    private func response(_ url: URL, status: Int) -> HTTPURLResponse {
        HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1",
                        headerFields: ["Content-Type": "application/json"])!
    }

    override func tearDown() {
        MockURLProtocol.requestHandler = nil
        MockURLProtocol.lastRequest = nil
        super.tearDown()
    }

    private let successBody = """
    {
        "meta": { "code": 200, "message": "Success" },
        "session": { "remainingSeconds": 3600 },
        "user": {
            "id": "user_123",
            "externalId": "ext_123",
            "userName": "johndoe",
            "displayName": "John Doe",
            "nickName": null,
            "profileUrl": null,
            "title": null,
            "userType": null,
            "preferredLanguage": null,
            "locale": "en_US",
            "timezone": null,
            "active": true,
            "names": {
                "id": "name_123",
                "formatted": "John Doe",
                "familyName": "Doe",
                "givenName": "John",
                "middleName": null,
                "honorificPrefix": null,
                "honorificSuffix": null
            },
            "photos": [],
            "phoneNumbers": [],
            "addresses": [],
            "emails": [
                { "id": "email_123", "value": "john@example.com", "type": "work" }
            ],
            "verifications": [],
            "provider": "authdog",
            "createdAt": "2023-01-01T00:00:00Z",
            "updatedAt": "2023-01-02T00:00:00Z",
            "environmentId": "env_123"
        }
    }
    """

    func testVerifyTokenSuccessMapping() async throws {
        let body = successBody
        MockURLProtocol.requestHandler = { request in
            return (self.response(request.url!, status: 200), Data(body.utf8))
        }

        let before = Date()
        let info = try await makeVerifier().verifyToken("good-token")

        XCTAssertEqual(info.token, "good-token")
        XCTAssertEqual(info.subject, "user_123")
        XCTAssertEqual(info.username, "johndoe")
        XCTAssertEqual(info.email, "john@example.com")
        XCTAssertEqual(info.scopes, [])
        XCTAssertEqual(info.user?.id, "user_123")

        let expiresAt = try XCTUnwrap(info.expiresAt)
        // expiresAt should be ~ now + 3600s.
        XCTAssertGreaterThanOrEqual(expiresAt.timeIntervalSince(before), 3600)
        XCTAssertLessThan(expiresAt.timeIntervalSince(before), 3660)
    }

    func testVerifyTokenSendsBearerAndUserAgent() async throws {
        let body = successBody
        MockURLProtocol.requestHandler = { request in
            return (self.response(request.url!, status: 200), Data(body.utf8))
        }

        _ = try await makeVerifier().verifyToken("my-token")

        let request = try XCTUnwrap(MockURLProtocol.lastRequest)
        XCTAssertEqual(request.url?.absoluteString, "https://api.authdog.com/v1/userinfo")
        XCTAssertEqual(request.httpMethod, "GET")
        XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer my-token")
        XCTAssertEqual(request.value(forHTTPHeaderField: "User-Agent"), "authdog-mcp-swift-sdk/0.1.0")
    }

    func testVerifyTokenUnauthorizedThrowsAuthenticationError() async {
        MockURLProtocol.requestHandler = { request in
            return (self.response(request.url!, status: 401), Data("{}".utf8))
        }

        do {
            _ = try await makeVerifier().verifyToken("bad-token")
            XCTFail("Expected authentication error")
        } catch let AuthdogError.authentication(message) {
            XCTAssertFalse(message.isEmpty)
        } catch {
            XCTFail("Expected AuthdogError.authentication, got \(error)")
        }
    }

    func testVerifyTokenServerErrorThrowsApiError() async {
        MockURLProtocol.requestHandler = { request in
            let body = #"{"error":"Failed to fetch user info"}"#
            return (self.response(request.url!, status: 500), Data(body.utf8))
        }

        do {
            _ = try await makeVerifier().verifyToken("good-token")
            XCTFail("Expected api error")
        } catch let AuthdogError.api(message) {
            XCTAssertTrue(message.contains("500"))
        } catch {
            XCTFail("Expected AuthdogError.api, got \(error)")
        }
    }

    func testVerifyTokenUnparseableSuccessThrowsApiError() async {
        MockURLProtocol.requestHandler = { request in
            return (self.response(request.url!, status: 200), Data("not json".utf8))
        }

        do {
            _ = try await makeVerifier().verifyToken("good-token")
            XCTFail("Expected api error")
        } catch let AuthdogError.api(message) {
            XCTAssertTrue(message.contains("parse"))
        } catch {
            XCTFail("Expected AuthdogError.api, got \(error)")
        }
    }
}
