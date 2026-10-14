import Foundation
import MCP
import AuthdogMCP
import AuthdogMCPServerAdapter

extension AuthResponse {
    /// The official SDK's `HTTPResponse` for this rejection: same status, a
    /// JSON-RPC error body, and the `WWW-Authenticate` header.
    public var mcpHTTPResponse: HTTPResponse {
        .error(statusCode: status, .invalidRequest(message), extraHeaders: headers)
    }
}

extension AuthdogBearerAuthenticator {
    /// Authenticate an official-SDK `HTTPRequest`. Returns the rejection
    /// response, or `nil` when the request may proceed (the same contract as
    /// the SDK's `HTTPRequestValidator`, but async, which the Authdog verifier
    /// needs because it makes network calls).
    public func rejection(for request: HTTPRequest) async -> HTTPResponse? {
        switch await authenticate(authorizationHeader: request.header(HTTPHeaderName.authorization)) {
        case .authenticated: return nil
        case .rejected(let response): return response.mcpHTTPResponse
        }
    }

    /// Run `next` (for example `transport.handleRequest`) only for authenticated requests.
    public func handle(_ request: HTTPRequest,
                       next: (HTTPRequest) async -> HTTPResponse) async -> HTTPResponse {
        if let response = await rejection(for: request) { return response }
        return await next(request)
    }
}
