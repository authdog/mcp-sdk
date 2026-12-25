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

## Status

Version 0.2.0, pre-1.0: a minor version may break the API, and each SDK's changelog says when it does. The packages are not on npm or crates.io yet; each README explains how to install from source.

## How it works

An MCP client obtains an Authdog access token through OAuth and sends it as a bearer token on each request to your MCP server. The SDK verifies the token and gives you an `AuthInfo`:

```
client ──Bearer <access-token>──▶ MCP server ──AuthdogVerifier──▶ AuthInfo { subject, scopes, expiresAt, ... }
                                                   │
                                                   └─ signing keys fetched from your Authdog issuer, then cached
```

- **With an `issuer` configured (recommended)**, JWT access tokens are verified locally: signature, issuer, audience and expiry. Once the keys are cached, verification makes no network request.
- **Without one**, and for opaque tokens, the verifier calls Authdog's `GET /v1/userinfo`. That response carries no scopes. For opaque tokens you can opt in to RFC 7662 introspection instead.

A rejected token and a verification that could not be completed are different errors, so an Authdog outage is never reported to the client as a bad token, and never lets a request through.

## Features

- **Local JWT verification** against Authdog's JWKS, with issuer, audience (RFC 8707) and algorithm checks
- **Scopes** from the token, and a guard that names the ones that are missing
- **Challenges clients understand**: `WWW-Authenticate` for 401 and 403, and RFC 9728 protected resource metadata
- **Resilience**: cached keys survive an issuer outage, concurrent requests share one fetch, key rotation is picked up, retries are opt-in
- **Adapters** for the official MCP SDKs in TypeScript, Go and Rust
- **One behavior in three languages**, enforced by shared [conformance vectors](./conformance/)

## Configuration

Options are passed to the constructor; the SDKs read no environment variables. The ones to set in production:

| Option | Purpose |
|--------|---------|
| `issuer` | Your environment's OIDC issuer; turns on local verification |
| `audience` | Your MCP server's resource identifier. Without it, a token issued for another resource is accepted |
| `mode` | `jwt` rejects opaque tokens instead of sending them to userinfo |

Each language README lists every option and its default.

## Examples

[`examples/`](./examples/) has one runnable MCP server per language. CI runs each against a real MCP client.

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

See [CONTRIBUTING.md](./CONTRIBUTING.md). To report a vulnerability, see [SECURITY.md](./SECURITY.md).

## License

[MIT](./LICENSE)
