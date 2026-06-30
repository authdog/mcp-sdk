# Authdog MCP SDK — Common Lisp (planned)

> **Status:** planned. This SDK is not yet implemented and is not part of the moon pipeline.

Authentication for [Model Context Protocol](https://modelcontextprotocol.io) servers, powered by [Authdog](https://authdog.com).

When implemented, this SDK will provide an `AuthdogVerifier` that verifies a bearer access token against Authdog's `GET /v1/userinfo` endpoint and returns an `AuthInfo` (subject, scopes, expiry, user) for your MCP server to authorize against — mirroring the [core SDKs](../../README.md#core-sdks).

## Contributing

Want to drive the Common Lisp SDK? See the root [CONTRIBUTING.md](../../CONTRIBUTING.md) for the shared `AuthdogVerifier` / `AuthInfo` contract every SDK implements, then open an issue to coordinate.
