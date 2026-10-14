# Authdog MCP SDK

Authentication for [Model Context Protocol](https://modelcontextprotocol.io) servers, powered by [Authdog](https://authdog.com).

These SDKs let you protect an MCP server with Authdog: verify the bearer access token presented by an MCP client, resolve the authenticated user, and hand your server a structured `AuthInfo` (subject, scopes, expiry) to authorize tool and resource calls.

## SDK Health

[![Python](https://github.com/authdog/mcp-sdk/actions/workflows/python-test.yml/badge.svg)](https://github.com/authdog/mcp-sdk/actions/workflows/python-test.yml)
[![Node.js](https://github.com/authdog/mcp-sdk/actions/workflows/node-test.yml/badge.svg)](https://github.com/authdog/mcp-sdk/actions/workflows/node-test.yml)
[![Go](https://github.com/authdog/mcp-sdk/actions/workflows/go-test.yml/badge.svg)](https://github.com/authdog/mcp-sdk/actions/workflows/go-test.yml)
[![Rust](https://github.com/authdog/mcp-sdk/actions/workflows/rust-test.yml/badge.svg)](https://github.com/authdog/mcp-sdk/actions/workflows/rust-test.yml)
[![Java](https://github.com/authdog/mcp-sdk/actions/workflows/java-test.yml/badge.svg)](https://github.com/authdog/mcp-sdk/actions/workflows/java-test.yml)
[![C#](https://github.com/authdog/mcp-sdk/actions/workflows/csharp-test.yml/badge.svg)](https://github.com/authdog/mcp-sdk/actions/workflows/csharp-test.yml)
[![Kotlin](https://github.com/authdog/mcp-sdk/actions/workflows/kotlin-test.yml/badge.svg)](https://github.com/authdog/mcp-sdk/actions/workflows/kotlin-test.yml)
[![Swift](https://github.com/authdog/mcp-sdk/actions/workflows/swift-test.yml/badge.svg)](https://github.com/authdog/mcp-sdk/actions/workflows/swift-test.yml)
Dart has no CI workflow yet; adding one is task T006 in [spec 001](./specs/001-production-grade-verification/tasks.md).

## Core SDKs

| Language | Directory | Docs |
|----------|-----------|------|
| Python | [`python/`](./python/) | [README](./python/README.md) |
| Node.js / TypeScript | [`node/`](./node/) | [README](./node/README.md) |
| Go | [`go/`](./go/) | [README](./go/README.md) |
| Rust | [`rust/`](./rust/) | [README](./rust/README.md) |
| Java | [`java/`](./java/) | [README](./java/README.md) |
| C# | [`csharp/`](./csharp/) | [README](./csharp/README.md) |
| Kotlin | [`kotlin/`](./kotlin/) | [README](./kotlin/README.md) |
| Swift | [`swift/`](./swift/) | [README](./swift/README.md) |
| Dart | [`dart/`](./dart/) | [README](./dart/README.md) |

These mirror the languages with official MCP SDKs, so the Authdog verifier drops into the auth layer your MCP server already uses.

## Planned SDKs

The following SDKs are under development in the [`planned/`](./planned/) directory:

C, C++, Clojure, Common Lisp, Elixir, F#, OCaml, PHP, PowerShell, R, Ruby, Scala, Zig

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

On success it returns an `AuthInfo` you attach to the request context; on `401` it raises an `AuthenticationError` so your transport can reject the request. See each SDK's README for how to wire the verifier into that language's MCP server (e.g. the TypeScript SDK's `requireBearerAuth` / `TokenVerifier`, or a Python `TokenVerifier`).

## Features

- **Bearer-token verification** -- validate Authdog access tokens presented by MCP clients
- **MCP-native identities** -- map verified tokens to an `AuthInfo` (subject, scopes, expiry) your server can authorize against
- **Structured errors** -- distinguish authentication failures from upstream API errors
- **Type Safety** -- full type support in TypeScript, Go, Rust, Java, C#, Kotlin, Swift, and Dart
- **Async Support** -- modern async/await APIs where applicable

## Roadmap

Planned enhancements are specified in [`specs/`](./specs/) using
[Spec Kit](https://github.com/github/spec-kit). The current program,
[001-production-grade-verification](./specs/001-production-grade-verification/),
covers local JWT verification with real scopes, scope and audience enforcement,
shared conformance tests across all nine SDKs, resilience, official MCP SDK
adapters, and registry publication. Today the SDKs verify by calling
`GET /v1/userinfo` and report an empty scope list; they are installed from
source, not from a package registry.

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

| Task | Python | Node | Go | Rust | Java | C# | Kotlin | Swift | Dart |
|------|--------|------|----|------|------|----|--------|-------|------|
| `deps` | pip install | deno install | go mod download | -- | mvn dependency:resolve | dotnet restore | gradle deps | swift resolve | dart pub get |
| `test` | pytest | vitest | go test | cargo test | mvn test | dotnet test | gradle test | swift test | dart test |
| `lint` | flake8 | eslint | go vet | cargo clippy | checkstyle | dotnet format | ktlint | swiftlint | dart analyze |
| `build` | python -m build | tsc (via deno) | go build | cargo build | mvn compile | dotnet build | gradle build | swift build | pub publish --dry-run |

## Contributing

See [CONTRIBUTING.md](./CONTRIBUTING.md).

## License

[MIT](./LICENSE)
