# Implementation Plan: Production-grade verification

**Branch**: `001-production-grade-verification` | **Date**: 2026-10-14 | **Spec**: [spec.md](./spec.md)

**Input**: [spec.md](./spec.md), evidence in [research.md](./research.md)

## Summary

Ten waves take the three core SDKs from userinfo-only verification with empty
scopes to local JWT verification, scope and audience enforcement, correct
challenges, shared conformance vectors, resilience, shipped MCP SDK adapters,
platform protections, registry publication, and honest docs. Waves 0 and 1 are
prerequisites; Wave 2 is the largest user-visible gain; Wave 8 needs an owner.

## Technical Context

**Languages**: Node.js (reference), Go, Rust. Toolchains pinned in `.prototools`
(deno 2.8.3, go 1.21.13, rust 1.82.0).

**Primary Dependencies**: minimal and justified per wave. Today: none. Wave 2
adds one JOSE/JWT library per language, or the standard library where it
suffices. The choice is recorded in the wave's task before any dependency is
added.

**Testing**: each language's native runner via moon (`vitest`, `go test`,
`cargo test`), plus the shared JSON conformance vectors from Wave 1.

**Target Platform**: server-side MCP servers; the Authdog platform
(`platform-next`) as the token issuer.

**Project Type**: multi-language SDK library repository orchestrated by moon.

**Performance Goals**: zero network calls per verification with a warm key
cache (SC-001); bounded latency on cold cache from the configured timeout.

**Constraints**: fail closed (constitution II); no token in logs (FR-017);
README code blocks stay copy-pasteable (constitution V).

**Scale/Scope**: three core SDKs, one shared vector set.

## Constitution Check

| Principle | Status | Note |
| --- | --- | --- |
| I. One contract, three SDKs | Pass, with work | Wave 1 makes parity provable; gaps are listed in the matrix |
| II. Fail closed, never leak a token | Pass, with work | FR-013, FR-017, SC-005, SC-007 and vectors enforce it |
| III. Compose with the official MCP SDK | Pass | Wave 6 ships adapters for the official interfaces |
| IV. Moon entry point, CI per SDK | Pass | All three SDKs have CI |
| V. README is a contract | Pass, with care | Wave 9 and SC-008 keep the website in sync |
| VI. Spec Kit layout, wave naming | Pass | This folder is `001-production-grade-verification` |
| VII. Releases explicit and owned | Pass | Wave 8 is an owner action with a decision gate |

Re-check after Wave 2 design: the per-language JOSE dependency choices must be
recorded under Complexity Tracking.

## Project Structure

### Documentation (this feature)

```text
specs/001-production-grade-verification/
  spec.md        feature specification
  plan.md        this file
  research.md    measured evidence, alternatives, open questions
  tasks.md       task list by wave
  contracts/     added in Wave 1: error taxonomy, AuthInfo, challenge, vectors schema
```

### Source Code (repository root)

```text
<lang>/                      existing core SDK projects (node go rust)
conformance/                 NEW (Wave 1): shared JSON vectors and their schema
  vectors/*.json
  README.md
examples/                    NEW (Wave 9): one runnable MCP server per language
.github/workflows/<lang>-test.yml   one per core language
.github/workflows/conformance.yml   NEW (Wave 1): validates vectors and the matrix
specs/                       Spec Kit tree
```

**Structure Decision**: keep the existing per-language layout; add a language
neutral `conformance/` directory that every project reads, so consistency is
enforced by data rather than by convention.

## Waves

Every wave ends with its tests green in CI and the parity matrix updated. A
wave may ship language by language; the matrix records who has landed.

### Wave 0: Foundation and honesty

**Goal**: install the process and fix what is plainly missing or false.

- Spec Kit installed (`.specify/`, Claude skills), constitution ratified.
- README "SDK Health" and install sections state publication status truthfully.
- CONTRIBUTING gains the Spec Kit workflow and the README-is-a-contract rule.

**Tests**: All workflows run green on a pull request.
**Exit**: constitution check passes with no violated principle.

### Wave 1: Shared contract and conformance vectors

**Goal**: make "behaves the same in three languages" a CI result.

- `contracts/`: `AuthInfo` fields, error taxonomy (authentication failure,
  insufficient scope, API or transport failure), configuration names.
- `conformance/vectors/`: JSON records of input and expected outcome for the
  current userinfo behavior first (valid, 401, 5xx, malformed, empty token,
  trailing slash base URL), so the harness exists before new behavior does.
- A small loader in each language's test suite that runs every vector.
- `conformance.yml` validates vector files against a schema and publishes the
  parity matrix.

**Tests**: all vectors pass in all three SDKs against the existing behavior.
**Exit**: SC-002 for the current feature set; matrix shows real gaps.

### Wave 2: Local JWT verification

**Goal**: verify access tokens without a per-request call; make scopes real.

- Configuration: issuer, resource (audience), mode (`jwt`, `userinfo`, `auto`),
  allowed algorithms, clock skew.
- OIDC discovery for the JWKS URI, JWKS fetch, key selection by `kid`.
- Checks: signature, `iss`, `aud`, `exp`, `nbf`; algorithm allowlist; reject
  `none` and HMAC.
- Populate `scopes` from `scope`; `expiresAt` from `exp`.
- Opaque tokens keep the userinfo path.
- Order: Node (port of `platform-next/packages/mcp-sdk` behavior), then Go,
  then Rust. New vectors land first.

**Tests**: vectors for every edge case in the spec; SC-001 test per language.
**Exit**: SC-001, SC-004 (populated scopes), SC-005 for the JWT path.

### Wave 3: Scopes, audience and challenges

**Goal**: turn verified claims into correct server behavior.

- Scope guard with a distinct insufficient-scope error.
- Challenge helper: 401 and 403 `WWW-Authenticate` with `resource_metadata`,
  `error`, `scope`.
- Error taxonomy finalized and identical across languages.

**Tests**: vectors for 401 versus 403 and header content.
**Exit**: SC-004 complete; User Story 2 and the 401 half of Story 3 pass.

### Wave 4: Resource metadata and introspection fallback

**Goal**: let clients discover login, and support opaque tokens properly.

- RFC 9728 protected-resource metadata builder (omit empty
  `authorization_servers`).
- Opt-in RFC 7662 introspection using the platform's validation credential
  (`platform-next` `contracts/validation-credential.md`), never enabled by
  default and never skipping verification.

**Tests**: metadata shape vectors; introspection stubs (active, inactive,
wrong client).
**Exit**: User Story 3 complete.

### Wave 5: Resilience and performance

**Goal**: stay correct and fast when Authdog is slow or down.

- JWKS and discovery caches with TTL; collapse concurrent fetches; one rate
  limited refresh on unknown `kid`.
- Bounded, jittered retry for idempotent transient failures.
- Caller-supplied cancellation or deadline in every language.
- Optional userinfo response cache bounded by token expiry.

**Tests**: stampede test, unreachable-issuer tests, cancellation tests.
**Exit**: SC-005 across both paths; User Story 5 complete.

### Wave 6: Official MCP SDK adapters

**Goal**: ship what the READMEs only describe.

- Node: a `TokenVerifier` adapter for `@modelcontextprotocol/sdk`'s
  `requireBearerAuth`.
- Go: an adapter per official interface.
- Rust: an adapter per official interface.
- Each adapter tested against the real interface of the pinned MCP SDK version.

**Tests**: an authenticated and an unauthenticated tool call per language.
**Exit**: FR-018 for every language that has an official interface; the
website wiring samples updated in the same change (constitution V).

### Wave 7: Platform protections

**Goal**: opt-in trust store, per-tool authorization and telemetry.

- Decision first: reconcile this repo's Node package with
  `platform-next/packages/mcp-sdk` (research.md open question 2).
- Then trust-store check, tool-level authorization and telemetry with `off`,
  `monitor` and `enforce` modes, starting with Node, then Go and Rust.

**Tests**: stubbed platform endpoints; `enforce` denies, `monitor` allows and
reports.
**Exit**: User Story 7 for the languages in scope; explicit parity gaps for
the rest.

### Wave 8: Release and supply chain (owner action)

**Goal**: installable from registries with provenance.

- Changelog and semantic versioning per language.
- Release workflow per registry with signed artifacts or provenance where the
  registry supports it, and an SBOM.
- Install instructions and website samples switched from path installs to
  registry installs.

**Owner actions** (cannot be done by an agent): registry accounts and tokens,
namespace claims, and the publish approval.

**Tests**: install from the registry in a clean project and run the example.
**Exit**: SC-006 for Node.js, Go and Rust.

### Wave 9: Docs, examples and future-language promotion

**Goal**: keep every claim true and widen reach responsibly.

- One runnable example MCP server per core language in `examples/`.
- A check that the website samples still match the READMEs runs here too, so a
  README change cannot silently break the website.
- Promotion criteria for future languages: it passes the Wave 1 vectors, has
  CI, and a maintainer is named. Candidates are ranked by whether that language
  has an official MCP SDK (to be confirmed at promotion time).

**Tests**: examples run in CI; promotion checklist.
**Exit**: SC-008; criteria published.

### Wave 6 outcome: official SDKs and adapter shapes

| Language | Official SDK (pinned) | Hook in the official SDK | Adapter | Real tool call tested |
| --- | --- | --- | --- | --- |
| Node.js | `@modelcontextprotocol/sdk` 1.32.1 (optional peer) | `OAuthTokenVerifier` for `requireBearerAuth` | `createMcpTokenVerifier` (`@authdog/mcp-sdk/mcp`) | yes |
| Go | `go-sdk` v1.8.0 | `auth.RequireBearerToken` + `TokenVerifier` | nested module `go/mcpadapter` (needs go 1.25) | yes |
| Rust | `rmcp` 3.12.0 (dev-dependency; resolves from ^3.5.1) | none (tower service) | `AuthdogLayer`, feature `mcp-adapter` (runtime deps: `axum`, `tower`, `http` only) | yes (raw HTTP client) |

## Cross-repo coordination

| Change here | Needed in `platform-next` |
| --- | --- |
| Any edit to a README quick-start or "Wiring into an MCP server" block | Update `apps/marketing/components/mcp` samples; its test diffs them |
| Wave 2 default mode and claim usage | None, if tokens keep `sub`, `aud`, `scope`, `client_id`; flag any claim change |
| Wave 4 introspection | Uses the existing validation credential; no platform change |
| Wave 7 reconciliation | Decision about `packages/mcp-sdk`; spec 024 cross-reference |
| Wave 8 install commands | Marketing install snippets and the MCP SDK docs pages |

## Risks

| Risk | Mitigation |
| --- | --- |
| Populating `scopes` and enabling JWT mode changes behavior for existing users | Pre-1.0 changelog; `auto` mode keeps opaque tokens working; documented migration |
| A JOSE library bug or misuse becomes the security hole | Algorithm allowlist, vectors for `none` and HMAC, prefer widely used libraries, record each choice |
| Three languages drift | Vectors in CI; matrix published; constitution I |
| Publication blocked on accounts | Wave 8 is isolated and does not block Waves 0 to 7 |
| README edits break the website | Wave 9 check and the constitution V rule |

## Complexity Tracking

*Filled in as waves add dependencies. Wave 2 must record, per language, which
JWT library was chosen and why the standard library was not enough.*

| Violation or addition | Why needed | Simpler alternative rejected because |
| --- | --- | --- |
| Node.js: `jose` 5.9.6 (runtime dependency) | Signature and claim verification, JWK handling, with native support for `algorithms`, `clockTolerance` (seconds), `currentDate` and `requiredClaims`. Originally the plan used Authdog's `keylab`, but the needed options only exist in an unpublished 0.1.43 and the published 0.1.42 rejects tokens inside the configured skew and cannot inject a clock — and keylab 0.1.42 is itself a thin wrapper around `jose` (identical error strings), so this uses the same verification semantics without waiting on a release. The SDK still owns its JWKS store (keylab's and jose's key fetching lack clock injection, stale-on-error and kid cooldown) | `keylab` ^0.1.43: unpublished, blocked Node CI (see T034a, superseded). Hand-written verification would be security code to maintain |
| Go: `golang-jwt/jwt/v5` 5.3.1 | JWS verification, `WithValidMethods` allowlist, leeway and injectable clock; JWKS parsed with the stdlib | Stdlib has no JWS; hand-rolling is riskier |
| Rust: `jsonwebtoken` 9 (+ `base64`, `sha2`) | RS256, ES256, EdDSA; keys built from JWK components; SDK does claim checks itself | `ring` directly would mean writing JWS handling |
