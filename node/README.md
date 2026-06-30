# Authdog MCP Node.js SDK

Node.js SDK for verifying [Authdog](https://authdog.com) bearer tokens in
[Model Context Protocol (MCP)](https://modelcontextprotocol.io) servers.

## Installation

```bash
deno add npm:@authdog/mcp-sdk
# or, with another package manager: npm install @authdog/mcp-sdk
```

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
with `requireBearerAuth`, which delegates token validation to a `TokenVerifier`.
`AuthdogVerifier.verifyToken` returns an `AuthInfo` whose `token`, `scopes`, and
`expiresAt` fields map directly onto MCP's `AuthInfo`, so you can adapt it in a
few lines:

```typescript
import express from 'express';
import { requireBearerAuth } from '@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js';
import type { OAuthTokenVerifier } from '@modelcontextprotocol/sdk/server/auth/provider.js';
import type { AuthInfo as McpAuthInfo } from '@modelcontextprotocol/sdk/server/auth/types.js';
import { AuthdogVerifier } from '@authdog/mcp-sdk';

const authdog = new AuthdogVerifier({ baseUrl: 'https://api.authdog.com' });

// Adapt the Authdog verifier to MCP's TokenVerifier interface
const verifier: OAuthTokenVerifier = {
  async verifyAccessToken(token: string): Promise<McpAuthInfo> {
    const info = await authdog.verifyToken(token);
    return {
      token: info.token,
      clientId: info.subject,
      scopes: info.scopes,
      expiresAt: info.expiresAt
        ? Math.floor(info.expiresAt.getTime() / 1000) // MCP expects epoch seconds
        : undefined,
      extra: { username: info.username, email: info.email },
    };
  },
};

const app = express();

// Protect your MCP HTTP endpoint with Authdog-backed bearer auth
app.use('/mcp', requireBearerAuth({ verifier }));
```

When the token is missing, invalid, or expired, `verifyToken` throws an
`AuthenticationError`, which `requireBearerAuth` surfaces to the client as an
HTTP 401.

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

#### Methods

##### `verifyToken(accessToken: string, signal?: AbortSignal): Promise<AuthInfo>`

Verify a bearer token by calling `GET {baseUrl}/v1/userinfo` with an
`Authorization: Bearer <accessToken>` header. Pass an `AbortSignal` to cancel
the in-flight request (e.g. when the incoming MCP request is itself
cancelled). Throws `AuthenticationError` immediately, without making a
request, if `accessToken` is empty or blank.

**Returns:** `Promise<AuthInfo>`

```typescript
interface AuthInfo {
  token: string;
  subject: string;        // user.id
  username: string;       // user.userName
  email: string | null;   // first user.emails[].value, or null
  scopes: string[];       // [] (userinfo does not return scopes yet)
  expiresAt: Date | null; // now + session.remainingSeconds, or null
  user: UserInfoResponse['user'];
}
```

**Throws:**
- `AuthenticationError` — when the token is invalid or expired (HTTP 401)
- `APIError` — for other non-2xx responses or transport errors

## Exceptions

- `AuthdogError`: Base exception for all Authdog SDK errors
- `AuthenticationError`: Raised when authentication fails (401 responses)
- `APIError`: Raised when API requests fail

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
