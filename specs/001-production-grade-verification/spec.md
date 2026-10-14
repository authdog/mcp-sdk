# Feature Specification: Production-grade verification

**Feature Branch**: `001-production-grade-verification`

**Created**: 2026-10-14

**Status**: Draft

**Input**: Take the nine core MCP SDKs from "calls `GET /v1/userinfo` and
returns empty scopes" to a verifier a production MCP server can rely on.
Evidence and rationale in [research.md](./research.md); ten-wave delivery in
[plan.md](./plan.md).

**Related**: Platform side in `platform-next/specs/024-mcp-auth-platform`
(especially `contracts/validation-credential.md`). Do not duplicate that
spec's scope: it covers the authorization server; this one covers the
resource-server SDKs.

## The one-liner

> An MCP server developer adds one verifier, and every request is checked
> locally, scoped correctly, rejected safely, and answered with the headers a
> client needs to find the login, in whichever of nine languages they use.

## Problem

Today every core SDK verifies a bearer token by calling Authdog's userinfo
endpoint on every request and then reports `scopes` as an empty list
(research.md, evidence table). For an MCP server this means:

- a network round trip and an availability dependency on each tool call;
- no way to enforce scopes, because the list is always empty;
- no audience (resource) check, so a token minted for another resource would
  be accepted if userinfo answers;
- no help producing the `WWW-Authenticate` challenge MCP clients use to
  discover where to log in;
- no proof that the nine languages behave the same, and one (Dart) has no CI;
- nothing installable from a package registry.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Verify a token without calling Authdog each time (Priority: P1)

An MCP server developer configures the Authdog issuer once. Each incoming JWT
access token is verified locally against the environment's published keys. The
network is used only to fetch and refresh keys, not per request.

**Why this priority**: it removes the per-request dependency and is what makes
scopes and audience checkable at all. Every other story builds on verified
claims.

**Independent Test**: with keys cached, verify 1,000 tokens against a stub
issuer and assert zero HTTP requests were made after the first key fetch.

**Acceptance Scenarios**:

1. **Given** a valid, unexpired JWT signed by a key in the issuer's JWKS,
   **When** it is verified, **Then** an `AuthInfo` is returned with `subject`,
   `scopes` taken from the `scope` claim, and `expiresAt` from `exp`.
2. **Given** a token whose signature, issuer, audience, `exp`, or `nbf` is
   wrong, **When** it is verified, **Then** an authentication error is raised
   and no `AuthInfo` is produced.
3. **Given** a token signed with `alg: none` or an HMAC algorithm, **When** it
   is verified, **Then** it is rejected regardless of other claims.
4. **Given** the issuer rotates its signing key, **When** a token with an
   unknown `kid` arrives, **Then** the SDK refreshes keys once (rate limited)
   and verifies against the new set.

---

### User Story 2 - Enforce scopes and audience (Priority: P1)

The developer declares which scopes a tool needs and which resource the server
represents. The SDK rejects a token that lacks a scope with an
insufficient-scope error, and rejects a token minted for a different resource.

**Why this priority**: scopes are the point of authorization. Today they cannot
be enforced.

**Independent Test**: verify tokens with and without the required scope and
with a mismatched `aud`; assert the exact error kind for each.

**Acceptance Scenarios**:

1. **Given** a token with scopes `a b` and a tool requiring `c`, **When** the
   guard runs, **Then** an insufficient-scope error naming `c` is raised
   (HTTP 403 semantics), distinct from an invalid-token error (401).
2. **Given** a token whose `aud` does not match the configured resource,
   **When** it is verified, **Then** it is rejected.

---

### User Story 3 - Answer clients with the right challenge (Priority: P1)

When authentication fails, the server returns a `WWW-Authenticate` header that
points to its protected-resource metadata, and serves that metadata, so an MCP
client can discover the authorization server and start login.

**Why this priority**: without it, a 401 is a dead end for a real MCP client.

**Independent Test**: call the helper with a failure and assert the header
contains `resource_metadata` and the right `error` code; fetch the metadata
document and assert its required fields.

**Acceptance Scenarios**:

1. **Given** a missing or invalid token, **When** the challenge helper runs,
   **Then** it returns status 401 and a `Bearer` challenge carrying
   `resource_metadata`.
2. **Given** an insufficient scope, **When** it runs, **Then** it returns 403
   with `error="insufficient_scope"` and the required `scope`.
3. **Given** a configured issuer and resource, **When** the metadata helper
   runs, **Then** the document names the resource and the authorization server
   and omits `authorization_servers` rather than publishing an empty list.

---

### User Story 4 - The same behavior in all nine languages (Priority: P2)

A team that ships MCP servers in several languages gets identical accept and
reject decisions, error kinds, and `AuthInfo` fields from each SDK.

**Why this priority**: a security library that differs by language is a library
whose weakest port defines its security.

**Independent Test**: one set of JSON conformance vectors (token, JWKS or
userinfo stub, expected result) runs in every core SDK's CI; any divergence
fails that language's build.

**Acceptance Scenarios**:

1. **Given** the shared vectors, **When** a core SDK's CI runs, **Then** every
   vector passes or the build fails.
2. **Given** a new behavior, **When** it is merged, **Then** vectors for it
   exist and pass in all nine, or the missing languages are listed as parity
   gaps in the plan.

---

### User Story 5 - Degrade safely when Authdog is slow or down (Priority: P2)

Key and userinfo lookups are cached, concurrent refreshes are collapsed, and
transient failures are retried within bounds. A failure never turns into
acceptance.

**Why this priority**: verification sits on the request path of every tool call.

**Independent Test**: simulate an unreachable issuer with warm and cold caches;
assert warm-cache verification continues, cold-cache fails closed with an API
error (not an authentication success).

**Acceptance Scenarios**:

1. **Given** a warm key cache and an unreachable issuer, **When** tokens signed
   by cached keys arrive, **Then** they verify.
2. **Given** a cold cache and an unreachable issuer, **When** a token arrives,
   **Then** the call fails with an API error and is never treated as valid.
3. **Given** 100 concurrent verifications on a cold cache, **When** keys are
   fetched, **Then** exactly one fetch is issued.

---

### User Story 6 - Install from a registry and plug into my MCP SDK (Priority: P3)

A developer installs the SDK with their language's package manager and uses a
shipped, tested adapter for that language's official MCP SDK instead of
copying a README snippet.

**Why this priority**: adoption, but only worth doing once behavior is correct.

**Independent Test**: in a clean project, install the published artifact, run
the example server, and complete an authenticated tool call.

**Acceptance Scenarios**:

1. **Given** a published package, **When** installed with the standard command,
   **Then** the documented import compiles and the example runs.
2. **Given** the official MCP SDK's token-verifier interface, **When** the
   adapter is registered, **Then** valid tokens reach the tool and invalid ones
   receive the documented challenge.

---

### User Story 7 - Platform protections for tool calls (Priority: P3)

Servers can opt in to the trust-store check, per-tool authorization, and
telemetry the Authdog platform already provides for Node.

**Why this priority**: differentiators, valuable after the foundation.

**Independent Test**: stub the platform endpoints and assert deny decisions are
enforced in `enforce` mode and only logged in `monitor` mode.

**Acceptance Scenarios**:

1. **Given** a revoked trust entry in `enforce` mode, **When** a tool call
   arrives, **Then** it is denied.
2. **Given** `monitor` mode, **When** the same call arrives, **Then** it is
   allowed and the decision is reported.

---

### Edge Cases

- A token with a valid signature but `exp` in the past, or `nbf` in the future,
  within configured clock skew and just outside it.
- A JWKS with several keys, a key without `kid`, and a key of an unsupported
  type.
- An opaque (non-JWT) token while an issuer is configured: fall back to
  userinfo, never skip verification.
- `aud` as a string and as an array; `scope` as a space-separated string and as
  an array.
- An issuer URL with a trailing slash, an unexpected path, or a different case
  in the host.
- The issuer answers discovery with a `jwks_uri` on a different origin.
- Extremely large tokens and headers; tokens that contain the bearer prefix
  twice.
- Clock skew between the MCP server and the issuer.
- A response that is valid JSON but has the wrong shape.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: Each core SDK MUST verify JWT access tokens locally using the
  issuer's JWKS, checking signature, `iss`, `aud`, `exp` and `nbf`, with a
  configurable clock-skew allowance defaulting to 60 seconds.
- **FR-002**: Verification MUST allow only asymmetric algorithms from an
  allowlist (default `RS256`, `ES256`, `EdDSA`) and MUST reject `none` and HMAC
  algorithms.
- **FR-003**: The SDK MUST discover the JWKS URI through OIDC discovery for the
  configured issuer and MUST fall back to `{issuer}/.well-known/jwks.json` only
  when discovery omits it.
- **FR-004**: `AuthInfo.scopes` MUST be populated from the token's `scope`
  claim (space-separated string or array) on the JWT path.
- **FR-005**: `AuthInfo.expiresAt` MUST come from the token `exp` on the JWT
  path and from the userinfo session data on the userinfo path.
- **FR-006**: The SDK MUST keep the userinfo path for opaque tokens and MUST
  NOT skip verification when a token is not a JWT.
- **FR-007**: Verification mode MUST be configurable as `jwt`, `userinfo` or
  `auto`, with `auto` as the default (see research.md open question 1).
- **FR-008**: The SDK MUST reject a token whose `aud` does not match the
  configured resource when a resource is configured.
- **FR-009**: The SDK MUST expose a scope guard that raises a distinct
  insufficient-scope error naming the missing scope(s).
- **FR-010**: The SDK MUST expose a helper that builds the `WWW-Authenticate`
  challenge (401 invalid token, 403 insufficient scope) including
  `resource_metadata`, and a builder for RFC 9728 protected-resource metadata
  that omits `authorization_servers` when no issuer is configured.
- **FR-011**: The error taxonomy MUST distinguish authentication failure,
  insufficient scope, and API or transport failure, identically in all nine
  languages.
- **FR-012**: Key fetches MUST be cached, collapsed under concurrency, and
  refreshed once (rate limited) on an unknown `kid`.
- **FR-013**: Transient upstream failures (timeouts, 502, 503, 504) on
  idempotent requests MUST be retried with bounded, jittered backoff; a failure
  MUST NEVER yield an authenticated result.
- **FR-014**: Every core SDK MUST accept a caller-supplied cancellation or
  deadline mechanism idiomatic to its language.
- **FR-015**: A shared set of JSON conformance vectors MUST run in every core
  SDK's CI, and CI MUST fail when any vector fails.
- **FR-016**: Every core SDK MUST have its own CI workflow.
- **FR-017**: Bearer tokens MUST NOT be written to logs, error messages, or
  exception text by any SDK.
- **FR-018**: Each core SDK SHOULD ship an adapter for its language's official
  MCP SDK, tested against that SDK's real interface.
- **FR-019**: Each core SDK MUST be installable from its language's registry
  once Wave 8 completes, and the README MUST state publication status
  accurately until then.
- **FR-020**: Optional platform checks (trust store, per-tool authorization,
  telemetry) MUST be opt-in with `off`, `monitor` and `enforce` modes and MUST
  fail closed in `enforce`.

### Key Entities

- **AuthInfo**: the verified identity returned to the server: token, subject,
  username, email, scopes, expiry, user attributes.
- **Verifier configuration**: issuer, resource (audience), mode, allowed
  algorithms, clock skew, timeouts, retry bounds, cache settings.
- **Conformance vector**: a JSON record of an input (token, key set or
  userinfo stub, configuration) and the expected outcome or error kind.
- **Challenge**: the status code and `WWW-Authenticate` header for a failure.
- **Protected-resource metadata**: the RFC 9728 document a server publishes.
- **Parity matrix**: the per-language table of which behaviors pass the
  vectors.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: With a warm key cache, verifying a JWT makes zero network
  requests, asserted by a test in every core SDK.
- **SC-002**: All shared conformance vectors pass in all nine core SDKs in CI;
  the parity matrix shows no unexplained gap.
- **SC-003**: Zero core SDKs lack a CI workflow.
- **SC-004**: `AuthInfo.scopes` is non-empty for a token that carries scopes,
  in all nine SDKs, and a missing required scope yields the insufficient-scope
  error in all nine.
- **SC-005**: A cold-cache verification against an unreachable issuer never
  returns an authenticated result in any SDK (vector-covered).
- **SC-006**: A new developer installs from a registry and completes an
  authenticated tool call against a sample server in 15 minutes or less, for at
  least the Node.js, Python and Go SDKs. (Requires Wave 8 owner actions.)
- **SC-007**: No bearer token appears in any SDK's log output or error text,
  verified by a test that scans emitted messages for the fake token.
- **SC-008**: The website's MCP SDK samples still match the READMEs after every
  wave (the website test passes).

## Assumptions

- The platform issues JWT access tokens for MCP clients with `sub`, `aud`,
  `scope` and `client_id` claims (confirmed in `platform-next` openid-server
  tests).
- Environment issuers publish OIDC discovery and a JWKS (confirmed by
  `platform-next/packages/mcp-sdk/src/auth.ts`).
- Registry publication needs a repository owner with accounts; the agent
  cannot do it (constitution VII).

## Out of scope

Authorization-server behavior; hosted gateway; changing platform token claims;
promoting planned languages before Wave 1 vectors exist.
