# Authdog MCP Node.js SDK

Node.js SDK for verifying [Authdog](https://authdog.com) bearer tokens in
[Model Context Protocol (MCP)](https://modelcontextprotocol.io) servers.

## Installation

The package is not on npm yet. Build it from a clone and install the archive:

```bash
git clone https://github.com/authdog/mcp-sdk
cd mcp-sdk/node && npm install && npm pack
cd /path/to/your-server && npm install /path/to/mcp-sdk/node/authdog-mcp-sdk-0.2.0.tgz
```

Install the archive, not the `node/` directory: npm links a directory, which
loads a second copy of the MCP SDK, and `requireBearerAuth` then answers 500
instead of 401 for a rejected token.

Requires Node.js 20 or newer. The package is ESM only.

## Usage

### Basic Verifier Usage

```typescript
import { AuthdogVerifier, AuthenticationError, APIError } from '@authdog/mcp-sdk';

// Initialize the verifier
const verifier = new AuthdogVerifier({
  baseUrl: 'https://api.authdog.com',
  timeout: 10000, // Optional, defaults to 10 seconds
});

// Verify an incoming bearer token
try {
  const authInfo = await verifier.verifyToken('the-access-token');
  console.log(`Subject: ${authInfo.subject}`);
  console.log(`Username: ${authInfo.username}`);
  console.log(`Email: ${authInfo.email}`);
  console.log(`Scopes: ${authInfo.scopes.join(', ')}`);
  console.log(`Expires at: ${authInfo.expiresAt?.toISOString() ?? 'unknown'}`);
} catch (error) {
  if (error instanceof AuthenticationError) {
    console.error('Authentication failed:', error.message);
  } else if (error instanceof APIError) {
    console.error('API error:', error.message);
  } else {
    console.error('Unexpected error:', error);
  }
}
```

### Wiring into an MCP server's bearer auth

The MCP TypeScript SDK (`@modelcontextprotocol/sdk`) protects HTTP transports
with `requireBearerAuth`, which delegates token validation to an
`OAuthTokenVerifier`. `createMcpTokenVerifier` (from `@authdog/mcp-sdk/mcp`)
adapts an `AuthdogVerifier` to that interface:

```typescript
import express from 'express';
import { requireBearerAuth } from '@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js';
import { AuthdogVerifier } from '@authdog/mcp-sdk';
import { createMcpTokenVerifier } from '@authdog/mcp-sdk/mcp';

const authdog = new AuthdogVerifier({
  baseUrl: 'https://api.authdog.com',
  issuer: 'https://api.authdog.com/oidc/<environmentId>',
  audience: 'https://mcp.example.com',
});

const app = express();

// Protect your MCP HTTP endpoint with Authdog-backed bearer auth
app.use(
  '/mcp',
  requireBearerAuth({
    verifier: createMcpTokenVerifier(authdog, { resource: 'https://mcp.example.com' }),
    requiredScopes: ['tools:call'],
    resourceMetadataUrl: 'https://mcp.example.com/.well-known/oauth-protected-resource',
    expectedResource: 'https://mcp.example.com',
  }),
);
```

The adapter translates errors into the MCP SDK's own types, which is what makes
`requireBearerAuth` answer correctly: a rejected token is an HTTP 401 with a
`WWW-Authenticate` challenge, an insufficient scope is a 403, and a
verification that could not be completed (an `APIError`) is a 500, since the
MCP middleware has no 503. A raw `AuthdogVerifier` error that is not translated
would be reported as a 500 for every failure. `requireBearerAuth` also rejects
tokens that carry no expiry, so a userinfo or introspection result without one
is answered with a 401.

`@modelcontextprotocol/sdk` (1.32 or newer) is an optional peer dependency,
needed only for `@authdog/mcp-sdk/mcp`.

## API Reference

### AuthdogVerifier

#### Constructor

```typescript
new AuthdogVerifier(config: AuthdogVerifierConfig)
```

**Config Options:**
- `baseUrl` (string): The base URL of the Authdog API. Required; trailing
  slashes are stripped automatically. Throws `TypeError` if missing or blank.
- `timeout` (number, optional): Request timeout in milliseconds (default: 10000)
- `issuer`, `audience`, `mode`, `jwksUri`, `algorithms`, `clockSkewSeconds`
  (optional): local JWT verification, see below.

#### Methods

##### `verifyToken(accessToken: string, signal?: AbortSignal): Promise<AuthInfo>`

Verify a bearer token: locally when `issuer` is set and the token is a JWT,
otherwise by introspection (if configured) or `GET {baseUrl}/v1/userinfo`. Pass
an `AbortSignal` to stop waiting, for example when the incoming MCP request is
itself cancelled; that throws an `APIError`. Throws `AuthenticationError` immediately, without making a
request, if `accessToken` is empty or blank.

**Returns:** `Promise<AuthInfo>`

```typescript
interface AuthInfo {
  token: string;
  subject: string;        // user.id, or the sub claim
  username: string;       // user.userName, or a username claim, else sub
  email: string | null;   // first non-empty email, or null
  scopes: string[];       // from the token or introspection; [] for userinfo
  expiresAt: Date | null; // exp claim, or now + session.remainingSeconds, or null
  user: UserInfoResponse['user'] | null; // null when verified locally from a JWT
  claims?: Record<string, unknown>;      // verified JWT claims (local verification only)
}
```

**Throws:**
- `AuthenticationError` — when the token is invalid or expired (HTTP 401)
- `APIError` — when verification could not be completed

### Local JWT verification

Set `issuer` to verify access tokens locally instead of calling userinfo on
every request. The SDK fetches the issuer's OIDC discovery document and JWKS
once, caches the keys, and checks signature, `iss`, `aud`, `exp` and `nbf`.
Scopes come from the `scope` (or `scp`) claim.

```typescript
const verifier = new AuthdogVerifier({
  baseUrl: "https://api.authdog.com",
  issuer: "https://api.authdog.com/oidc/<environmentId>",
  audience: "https://mcp.example.com", // your MCP server's resource identifier
});
```

- `mode: "auto"` (default): JWT-shaped tokens are verified locally when
  `issuer` is set; other tokens go through userinfo. Without `issuer`
  every token does.
- `mode: "jwt"`: local verification only; opaque tokens are rejected.
  Requires `issuer`.
- `mode: "userinfo"`: always call userinfo.
- `audience`: when set, the token's `aud` must contain it. Set it in production
  so a token issued for another resource is not accepted.
- `algorithms`: defaults to RS256, ES256 and EdDSA. `none` and HMAC algorithms
  are never accepted.
- `clockSkewSeconds`: tolerance for `exp` and `nbf` (default 60).
- `jwksUri`: skip discovery and use this JWKS URL.
- `jwksCacheSeconds` (300), `jwksCooldownSeconds` (30): keys are cached; a
  failed refresh keeps using the cached keys; an unknown `kid` triggers at most
  one refresh per cooldown, so a rotated key is picked up quickly. Concurrent
  verifications share one fetch.
- `maxRetries` (0), `retryBaseDelayMs` (100): opt-in bounded, jittered retry for
  timeouts, 502, 503 and 504 on discovery, JWKS and userinfo requests. A 401 is
  never retried.
- `userinfoCacheSeconds` (0, off): cache successful userinfo results, never past
  the token's own expiry.
- `introspection` (`{ endpoint?, clientId, clientSecret }`, off): RFC 7662
  introspection for opaque tokens, using a confidential client of your Authdog
  environment. Only used for tokens that are not JWTs, and not in `userinfo`
  mode.

### Scopes, challenges and resource metadata

```typescript
import {
  requireScopes,
  buildChallenge,
  challengeForError,
  buildProtectedResourceMetadata,
  InsufficientScopeError,
} from "@authdog/mcp-sdk";

const auth = await verifier.verifyToken(token);
requireScopes(auth, ["tools:call"]); // throws InsufficientScopeError

// On failure, answer with the right status and WWW-Authenticate header:
const response = challengeForError(error, "https://mcp.example.com/.well-known/oauth-protected-resource");
// { status: 401 | 403 | 503, header?: string }

// Serve at /.well-known/oauth-protected-resource:
const metadata = buildProtectedResourceMetadata({
  resource: "https://mcp.example.com",
  authorizationServers: ["https://api.authdog.com/oidc/<environmentId>"],
  scopesSupported: ["tools:call"],
});
```

An insufficient scope is a 403 with `error="insufficient_scope"`; a missing or
rejected token is a 401; a verification that could not be completed (API
error) is a 503 with no `Bearer` challenge, because the client did nothing
wrong.

A JWT that fails local verification is rejected with `AuthenticationError`; it
is never retried against userinfo. If the issuer's discovery or JWKS cannot be
reached and no key is cached, verification fails with `APIError` (fail closed).

## Exceptions

- `AuthdogError`: Base exception for all Authdog SDK errors
- `AuthenticationError`: The token was rejected (answer 401)
- `InsufficientScopeError`: The token lacks required scopes (answer 403)
- `APIError`: Verification could not be completed (answer 503)

No error message contains the bearer token.

## Development

This SDK is developed with [Deno](https://deno.com/) as its toolchain — it
runs the TypeScript dependencies (`vitest`, `typescript`, `eslint`) from npm
without a separate package manager.

```bash
# Install dependencies
deno install

# Build the project (tsc -> dist/)
deno run -A npm:typescript/tsc

# Run tests
deno run -A npm:vitest run

# Run tests in watch mode
deno run -A npm:vitest

# Lint code
deno run -A npm:eslint "src/**/*.ts"

# Format code
deno run -A npm:prettier --write "src/**/*.ts"
```

Or via moon from the repository root: `moon run node:{test,lint,build}`.

## TypeScript Support

This SDK is written in TypeScript and provides full type definitions. Import types as needed:

```typescript
import { AuthInfo, AuthdogVerifierConfig, UserInfoResponse } from '@authdog/mcp-sdk';
```
