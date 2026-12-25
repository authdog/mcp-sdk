# Authdog MCP SDK

Authentication for [Model Context Protocol](https://modelcontextprotocol.io) servers, powered by [Authdog](https://authdog.com).

These SDKs let you protect an MCP server with Authdog: verify the bearer access token presented by an MCP client, resolve the authenticated user, and hand your server a structured `AuthInfo` (subject, scopes, expiry) to authorize tool and resource calls.

## SDK Health

[![Node.js](https://github.com/authdog/mcp-sdk/actions/workflows/node-test.yml/badge.svg)](https://github.com/authdog/mcp-sdk/actions/workflows/node-test.yml)
[![Go](https://github.com/authdog/mcp-sdk/actions/workflows/go-test.yml/badge.svg)](https://github.com/authdog/mcp-sdk/actions/workflows/go-test.yml)
[![Rust](https://github.com/authdog/mcp-sdk/actions/workflows/rust-test.yml/badge.svg)](https://github.com/authdog/mcp-sdk/actions/workflows/rust-test.yml)
[![Guard](https://github.com/authdog/mcp-sdk/actions/workflows/guard-test.yml/badge.svg)](https://github.com/authdog/mcp-sdk/actions/workflows/guard-test.yml)

## SDKs

| Language | Directory | Docs |
|----------|-----------|------|
| Node.js / TypeScript | [`node/`](./node/) | [README](./node/README.md) |
| Go | [`go/`](./go/) | [README](./go/README.md) |
| Rust | [`rust/`](./rust/) | [README](./rust/README.md) |

## Runtime guard

The SDKs above tell you who is calling. [`guard/`](./guard/) (`@authdog/mcp-guard`, TypeScript) goes further and decides what that caller may do: it checks the agent against your trust store, asks for a decision on every tool call, and reports calls and refusals. [README](./guard/README.md).

## How it works

An MCP client obtains an Authdog access token (e.g. via OAuth) and sends it as a bearer token on each request to your MCP server. The Authdog MCP SDK verifies that token:

```
client ──Bearer <access-token>──▶ MCP server ──AuthdogVerifier──▶ GET /v1/userinfo (Authdog)
                                       ◀── AuthInfo { subject, scopes, expiresAt, user } ──
```

The verifier wraps a single Authdog endpoint:

```
GET /v1/userinfo
Authorization: Bearer <access-token>
```

On success it returns an `AuthInfo` you attach to the request context; on `401` it raises an `AuthenticationError` so your transport can reject the request. See each SDK's README for how to wire the verifier into that language's MCP server.

## Features

- **Bearer-token verification** -- validate Authdog access tokens presented by MCP clients
- **Local JWT verification** -- verify OAuth 2.1 access tokens locally against Authdog's JWKS, with issuer, audience (RFC 8707 resource) and scope checks
- **MCP-native identities** -- map verified tokens to an `AuthInfo` (subject, scopes, expiry) your server can authorize against
- **RFC 9728 protected resource metadata** -- serve `/.well-known/oauth-protected-resource` documents
- **Structured errors** -- distinguish authentication failures from upstream API errors
- **Type Safety** -- full type support in TypeScript, Go, and Rust
- **Async Support** -- modern async/await APIs where applicable

## Configuration

The SDK reads from environment variables or constructor options:

| Variable | Purpose |
|----------|---------|
| `AUTHDOG_OIDC_ISSUER` | OIDC issuer URL for local JWT verification |
| `MCP_PROTECTED_RESOURCE` | The resource identifier (audience) for RFC 8707 |
| `MCP_REQUIRED_SCOPES` | Comma-separated list of required scopes |
| `MCP_JWT_ONLY` | When `true`, reject opaque tokens (JWT verification only) |

## Development

### Prerequisites

This monorepo uses [moon](https://moonrepo.dev/) for task orchestration and [proto](https://moonrepo.dev/proto) for toolchain management.

```bash
curl -fsSL https://moonrepo.dev/install/proto.sh | bash
curl -fsSL https://moonrepo.dev/install/moon.sh | bash
proto use
```

### Common Commands

```bash
moon check --all          # Run all checks across all SDKs
moon run <sdk>:test       # Run tests for a specific SDK
moon run <sdk>:lint       # Lint a specific SDK
moon run <sdk>:build      # Build a specific SDK
moon run :test            # Run tests for all SDKs
```

### Task Matrix

| Task | Node | Go | Rust |
|------|------|----|------|
| `deps` | deno install | go mod download | -- |
| `test` | vitest | go test | cargo test |
| `lint` | eslint | go vet | cargo clippy |
| `build` | tsc (via deno) | go build | cargo build |

## Conformance

The [`conformance/`](./conformance/) directory contains language-neutral test vectors that all SDKs run. See [`conformance/README.md`](./conformance/README.md) for details.

## Contributing

See [CONTRIBUTING.md](./CONTRIBUTING.md).

## License

[MIT](./LICENSE)
