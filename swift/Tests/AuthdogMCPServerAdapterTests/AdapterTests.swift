import XCTest
import MCP
@testable import AuthdogMCP
import AuthdogMCPServerAdapter
import AuthdogMCPOfficialSDK

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// URLProtocol stub: no network. Handler picks the answer by request URL/token.
final class AdapterStubProtocol: URLProtocol {
    nonisolated(unsafe) static var handler: ((URLRequest) -> (Int, String))?
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let (status, body) = AdapterStubProtocol.handler!(request)
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1",
                                       headerFields: ["Content-Type": "application/json"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

final class AdapterTests: XCTestCase {
    static let metadataURL = "https://mcp.example.com/.well-known/oauth-protected-resource"

    override func tearDown() {
        AdapterStubProtocol.handler = nil
        super.tearDown()
    }

    private func session() -> URLSession {
        let c = URLSessionConfiguration.ephemeral
        c.protocolClasses = [AdapterStubProtocol.self]
        return URLSession(configuration: c)
    }

    /// Userinfo-mode verifier (scopes are always empty on this path).
    private func userinfoAuthenticator(required: [String] = []) -> AuthdogBearerAuthenticator {
        let v = AuthdogVerifier(config: AuthdogVerifierConfig(baseURL: "https://api.authdog.com"), session: session())
        return AuthdogBearerAuthenticator(verifier: v, options: AuthdogBearerOptions(
            requiredScopes: required, resourceMetadataURL: Self.metadataURL, resource: "https://mcp.example.com/mcp"))
    }

    /// Introspection-mode verifier (scopes, client_id and exp come from the token).
    private func introspectionAuthenticator(required: [String]) -> AuthdogBearerAuthenticator {
        var config = AuthdogVerifierConfig(baseURL: "https://api.authdog.com")
        config.introspection = IntrospectionConfig(endpoint: "https://auth.example.com/introspect",
                                                   clientId: "rs", clientSecret: "secret")
        let v = AuthdogVerifier(config: config, session: session())
        return AuthdogBearerAuthenticator(verifier: v, options: AuthdogBearerOptions(
            requiredScopes: required, resourceMetadataURL: Self.metadataURL))
    }

    private func stubUserinfo(status: Int) {
        AdapterStubProtocol.handler = { _ in (status, status == 200 ? Self.userinfoBody : "{}") }
    }

    private func stubIntrospection(scope: String) {
        AdapterStubProtocol.handler = { _ in
            (200, #"{"active":true,"sub":"u1","client_id":"cli_1","scope":"\#(scope)","exp":4102444800,"username":"jd","email":"j@example.com"}"#)
        }
    }

    private func rejection(_ o: AuthdogAuthOutcome, file: StaticString = #filePath, line: UInt = #line) throws -> AuthResponse {
        guard case .rejected(let r) = o else { XCTFail("expected rejection", file: file, line: line); throw CancellationError() }
        return r
    }

    // MARK: neutral helper

    func testAuthenticatedExposesIdentity() async throws {
        stubIntrospection(scope: "mcp:tools mcp:read")
        let out = await introspectionAuthenticator(required: ["mcp:tools"]).authenticate(authorizationHeader: "Bearer tok-abc")
        guard case .authenticated(let id) = out else { return XCTFail("expected identity") }
        XCTAssertEqual(id.token, "tok-abc")
        XCTAssertEqual(id.subject, "u1")
        XCTAssertEqual(id.clientId, "cli_1")
        XCTAssertEqual(id.scopes, ["mcp:tools", "mcp:read"])
        XCTAssertEqual(id.expiresAt, Date(timeIntervalSince1970: 4102444800))
        XCTAssertEqual(id.username, "jd")
        XCTAssertEqual(id.email, "j@example.com")
    }

    func testClientIdFallsBackToSubjectOnUserinfo() async throws {
        stubUserinfo(status: 200)
        let out = await userinfoAuthenticator().authenticate(authorizationHeader: "bearer good")
        guard case .authenticated(let id) = out else { return XCTFail("expected identity") }
        XCTAssertEqual(id.clientId, "user_123")
        XCTAssertEqual(id.resource, "https://mcp.example.com/mcp")
        XCTAssertEqual(id.email, "john@example.com")
    }

    func testRejectedTokenIs401InvalidToken() async throws {
        stubUserinfo(status: 401)
        let r = try rejection(await userinfoAuthenticator().authenticate(authorizationHeader: "Bearer secret-token-xyz"))
        XCTAssertEqual(r.status, 401)
        XCTAssertEqual(r.wwwAuthenticate, "Bearer error=\"invalid_token\", resource_metadata=\"\(Self.metadataURL)\"")
        XCTAssertFalse(r.message.contains("secret-token-xyz"))
        XCTAssertFalse((r.wwwAuthenticate ?? "").contains("secret-token-xyz"))
    }

    func testMissingHeaderIs401Bearer() async throws {
        stubUserinfo(status: 200)
        let r = try rejection(await userinfoAuthenticator().authenticate(authorizationHeader: nil))
        XCTAssertEqual(r.status, 401)
        XCTAssertEqual(r.wwwAuthenticate, "Bearer resource_metadata=\"\(Self.metadataURL)\"")
    }

    func testMalformedHeadersAre401Bearer() async throws {
        stubUserinfo(status: 200)
        for header in ["", "Bearer", "Bearer ", "Basic abc", "Bearer a b", "abc"] {
            let r = try rejection(await userinfoAuthenticator().authenticate(authorizationHeader: header))
            XCTAssertEqual(r.status, 401, header)
            XCTAssertEqual(r.wwwAuthenticate, "Bearer resource_metadata=\"\(Self.metadataURL)\"", header)
        }
    }

    func testInsufficientScopeIs403WithRequiredScopes() async throws {
        stubIntrospection(scope: "mcp:read")
        let r = try rejection(await introspectionAuthenticator(required: ["mcp:tools", "mcp:read"])
            .authenticate(authorizationHeader: "Bearer t"))
        XCTAssertEqual(r.status, 403)
        XCTAssertEqual(r.wwwAuthenticate,
                       "Bearer error=\"insufficient_scope\", scope=\"mcp:tools mcp:read\", resource_metadata=\"\(Self.metadataURL)\"")
    }

    func testAPIErrorIs503NeverAuthenticatedNeverChallenge() async throws {
        stubUserinfo(status: 500)
        let r = try rejection(await userinfoAuthenticator().authenticate(authorizationHeader: "Bearer t"))
        XCTAssertEqual(r.status, 503)
        XCTAssertNil(r.wwwAuthenticate)
    }

    // MARK: official SDK

    func testMcpHTTPResponseCarriesStatusAndChallenge() async throws {
        stubUserinfo(status: 401)
        let r = try rejection(await userinfoAuthenticator().authenticate(authorizationHeader: "Bearer t"))
        let http = r.mcpHTTPResponse
        XCTAssertEqual(http.statusCode, 401)
        XCTAssertEqual(http.headers["WWW-Authenticate"], r.wwwAuthenticate)
    }

    private func post(_ body: String, auth: String?) -> HTTPRequest {
        var headers = ["Content-Type": "application/json", "Accept": "application/json"]
        if let auth = auth { headers["Authorization"] = auth }
        return HTTPRequest(method: "POST", headers: headers, body: Data(body.utf8))
    }

    /// Real official-SDK Server over its real StatelessHTTPServerTransport.
    func testRealTransportAuthenticatedAndUnauthenticatedCalls() async throws {
        let server = Server(name: "t", version: "1", capabilities: .init(tools: .init()))
        await server.withMethodHandler(ListTools.self) { _ in
            .init(tools: [Tool(name: "ping", description: "p", inputSchema: .object([:]))])
        }
        let transport = StatelessHTTPServerTransport(validationPipeline: StandardValidationPipeline(validators: []))
        try await server.start(transport: transport)
        let auth = userinfoAuthenticator()

        let initBody = #"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}"#
        let listBody = #"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#

        // Unauthenticated: rejected before the transport sees it.
        stubUserinfo(status: 200)
        let denied = await auth.handle(post(initBody, auth: nil)) { await transport.handleRequest($0) }
        XCTAssertEqual(denied.statusCode, 401)
        XCTAssertEqual(denied.headers["WWW-Authenticate"], "Bearer resource_metadata=\"\(Self.metadataURL)\"")

        // Authenticated: initialize then tools/list answered by the real server.
        let initResp = await auth.handle(post(initBody, auth: "Bearer good")) { await transport.handleRequest($0) }
        XCTAssertEqual(initResp.statusCode, 200)
        _ = await auth.handle(post(#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#, auth: "Bearer good")) {
            await transport.handleRequest($0)
        }
        let listResp = await auth.handle(post(listBody, auth: "Bearer good")) { await transport.handleRequest($0) }
        XCTAssertEqual(listResp.statusCode, 200)
        XCTAssertTrue(String(decoding: listResp.bodyData ?? Data(), as: UTF8.self).contains("ping"))

        // Verifier outage: 503, transport not reached.
        stubUserinfo(status: 500)
        let outage = await auth.handle(post(listBody, auth: "Bearer good")) { await transport.handleRequest($0) }
        XCTAssertEqual(outage.statusCode, 503)

        await server.stop()
    }

    private static let userinfoBody = """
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
}
