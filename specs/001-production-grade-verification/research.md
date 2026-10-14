# Research: Production-grade verification (001)

**Date**: 2026-10-14 | **Spec**: [spec.md](./spec.md) | **Plan**: [plan.md](./plan.md)

Everything in the evidence tables was measured in this repository on
2026-10-14 (file reads and greps), or read from `platform-next` at the paths
named. Nothing here comes from memory of how the SDKs "should" work.

## Decision

Run one ten-wave program, `001-production-grade-verification`, that takes the
nine core SDKs from "calls `GET /v1/userinfo` and returns an empty scope list"
to "verifies tokens locally, enforces scopes and audience, fails safely, and is
installable from a registry". Wave 0 and Wave 1 are prerequisites for
everything else: they make the repo able to prove parity.

## Evidence: what the SDKs do today

| Fact | Evidence |
| --- | --- |
| Every core SDK verifies by calling `GET /v1/userinfo` and nothing else | `node/src/verifier.ts`; same shape in the other eight |
| **All nine hard-code `scopes` to an empty list** | node `verifier.ts:126`, python `verifier.py:100`, go `types.go:19-20`, rust `verifier.rs:123`, java `AuthdogVerifier.java:163`, csharp `AuthdogVerifier.cs:131`, kotlin `AuthdogVerifier.kt:95`, swift `AuthdogVerifier.swift:109`, dart `verifier.dart:114` |
| Go, C#, Kotlin and Dart document the empty scopes as "userinfo does not yet return scopes" | `go/types.go`, `csharp/Types/AuthInfo.cs`, `kotlin/AuthInfo.kt`, `dart/lib/src/types.dart` |
| No language has JWT or JWKS verification | no JWKS source file in any core SDK |
| No language retries | no retry source file in any core SDK |
| `expiresAt` is derived from `session.remainingSeconds` of the userinfo response, not from the token | `node/src/verifier.ts:114-119` |
| CI exists for eight of nine core languages; **Dart has none** | `.github/workflows/` lists csharp, go, java, kotlin, node, python, rust, swift; the README carries a placeholder comment for the Dart badge |
| All SDKs are version `0.1.0` and install from source | `node/package.json`, `rust/Cargo.toml`, `python/setup.py`, `java/pom.xml`, `dart/pubspec.yaml`, `csharp/*.csproj`; README install commands are path-based |
| The 13 planned SDKs are README stubs | `planned/*` holds one file each |
| Node depends only on `axios`; Java uses OkHttp 4.12 | `node/package.json`, `java/pom.xml` |

## Measured parity matrix (2026-10-14)

| Language | Scopes populated | Default timeout | Cancellation | Tests (approx. count) | CI |
| --- | --- | --- | --- | --- | --- |
| Node.js | no | 10 s | `AbortSignal` parameter | 30 | yes |
| Python | no | 10 s | none beyond timeout | 14 | yes |
| Go | no | 10 s | `context.Context` | 14 | yes |
| Rust | no | 10 s | none beyond timeout | 7 | yes |
| Java | no | 10 s | none found | 11 | yes |
| C# | no | 10 s | **no `CancellationToken`** | 20 | yes |
| Kotlin | no | 10 s | `suspend` | 15 | yes |
| Swift | no | 10 s | `async` | 12 | yes |
| Dart | no | 10 s | none found | 10 | **no** |

The one thing all nine agree on is the thing that is wrong: no scopes. The
differences (cancellation, test depth, Dart CI) are the parity work Wave 0 and
Wave 1 exist to make visible and then close.

## Evidence: what the platform already offers

`platform-next` documents the recommended resource-server path in
`specs/024-mcp-auth-platform/contracts/validation-credential.md`: validate
**JWT access tokens signed by the environment OIDC issuer** using JWKS, with
audience bound to the MCP resource, and expose RFC 9728 protected-resource
metadata. Opaque RFC 7662 introspection is optional and limited.

`platform-next/packages/mcp-sdk` (`@authdog/mcp-sdk`, `private: true`, 0.1.0) is
a second Node package that already implements much of this. It is **not** the
package in this repository, despite the same name:

| Capability | In `platform-next/packages/mcp-sdk` | In this repo |
| --- | --- | --- |
| OIDC discovery with cache, JWKS-based JWT verification | yes (`auth.ts`, `authenticateRequest`) | no |
| Scope claim helpers (`getClaimScopes`, `requireClaimScopes`) | yes | no |
| RFC 9728 metadata builder | yes (`buildProtectedResourceMetadata`) | no |
| Opaque introspection (opt-in) | yes | no |
| Trust store check (off / monitor / enforce) | yes (`trustStore.ts`) | no |
| Per-tool AuthZEN authorization and tool guard | yes (`authorize.ts`) | no |
| Telemetry events | yes (`telemetry.ts`) | no |
| Tool manifest hashing | yes (`toolManifest.ts`) | no |
| `AuthdogVerifier` / `AuthInfo` multi-language contract | no | yes |

Configuration it reads: `AUTHDOG_OIDC_ISSUER`, `AUTHDOG_OIDC_AUDIENCE`,
`MCP_JWT_ONLY`, `MCP_PROTECTED_RESOURCE`, `MCP_REQUIRED_SCOPES`,
`MCP_SCOPES_SUPPORTED`, `MCP_ALLOW_OPAQUE_INTROSPECTION`, and the
`AUTHDOG_INTROSPECTION_*` trio. This is the working reference Wave 2 ports
from; it is a reference for behavior, not code to copy blindly (it targets
Cloudflare Workers and `Request` objects).

Platform JWT access tokens for MCP carry `sub`, `aud` (the resource), `scope`
and `client_id` (`platform-next` `services/openid-server` tests, `token.test.ts`).
That is what makes local scope enforcement possible without changing userinfo.

## Why this order

1. **Wave 0** fixes what is false or missing (Dart CI) and installs the process.
2. **Wave 1** builds the shared conformance vectors. Without them, "all nine
   behave the same" is a claim; with them it is a CI result. Every later wave
   adds vectors first.
3. **Wave 2** is the biggest user-visible gain: local verification removes the
   network call per request and makes `scopes` real.
4. **Waves 3 to 5** build on verified claims: scope and challenge semantics,
   metadata and the introspection fallback, then resilience.
5. **Wave 6** ships the adapters the READMEs only describe.
6. **Wave 7** decides what to do about the second Node package.
7. **Wave 8** is publication, which needs an owner and accounts.
8. **Wave 9** keeps docs, examples and the website honest and sets the bar for
   promoting a planned language.

## Alternatives rejected

- **Port every platform feature (trust store, AuthZEN, telemetry) first.**
  Rejected: those features need verified claims to be useful, and they are Node
  only today. They are Wave 7, after the contract exists in all nine.
- **Change `/v1/userinfo` to return scopes.** Rejected here: it would fix the
  empty list for opaque tokens only, adds a platform dependency, and still
  leaves a network call per request. Recorded as an optional platform follow-up.
- **One shared native core with bindings.** Rejected: it breaks the "plugs into
  each language's official MCP SDK" principle and complicates every build.
  Shared conformance vectors give the same consistency without a shared binary.
- **Publish first.** Rejected: publishing a 0.1.0 whose scopes are always empty
  invites adoption of the wrong behavior. Wave 8 follows Wave 2.

## Non-goals

- Authorization-server behavior (login, consent, token issuance). That is the
  platform.
- A hosted gateway or proxy. That is `platform-next/services/mcp-gateway`.
- Changing the platform's token format or claims.
- Promoting any planned language before Wave 1 conformance vectors exist.

## Open questions

Each has a proposed default so work can proceed; the owner confirms.

| # | Question | Proposed default | Owner |
| --- | --- | --- | --- |
| 1 | Default verification mode: always userinfo, always JWT, or automatic? | `auto`: verify locally when the token is a JWT and an issuer is configured, otherwise fall back to userinfo | SDK maintainers |
| 2 | Is `platform-next/packages/mcp-sdk` retired, kept as a Workers-specific package, or made to depend on this repo's Node package? | Keep it, but have it import shared logic from this repo's Node package once published (Wave 7 decides) | platform + SDK maintainers |
| 3 | Which registries and accounts are in scope for Wave 8? | npm, PyPI, crates.io, Maven Central, NuGet, pub.dev, plus version tags for Go and SwiftPM | repository owner |
| 4 | Do planned languages with an official MCP SDK get priority over those without? | Yes, but the list of official SDKs must be confirmed from the MCP project at promotion time | SDK maintainers |
| 5 | Does `AuthInfo.expiresAt` come from the token `exp` (JWT path) and from `session.remainingSeconds` (userinfo path), and is that difference acceptable? | Yes, documented in the contract | SDK maintainers |
