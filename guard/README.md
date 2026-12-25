# @authdog/mcp-guard

Secure a [Model Context Protocol](https://modelcontextprotocol.io) server with
Authdog. The guard runs inside your MCP server and layers four controls over a
tool call:

1. **Authenticate**, verify the caller's access token against your Authdog
   environment's JWKS (RFC 9728 protected-resource metadata included).
2. **Trust store**, check the calling identity is a _verified_ non-human
   identity (agent / MCP server / workload) and within its allowed scopes.
3. **Authorize**, ask Authdog's AuthZEN PDP whether this identity may invoke
   _this specific tool_.
4. **Telemetry**, emit tool-call events (invoked / denied / failed) to
   Authdog for audit, SIEM, and threat detection.

Each layer works on its own, so you can add them one at a time.

## Install

The package is not on npm yet. Build it from a clone and install the archive:

```bash
git clone https://github.com/authdog/mcp-sdk
cd mcp-sdk/guard && npm install && npm pack
cd /path/to/your-server && npm install /path/to/mcp-sdk/guard/authdog-mcp-guard-0.1.0.tgz
```

It runs on Node.js 20 or later and on Cloudflare Workers. If you only need to
check who is calling, `@authdog/mcp-sdk` is the smaller package: it verifies
the token and stops there.

## Configure

Set these on your worker's environment:

| Variable                 | Purpose                                                                                                |
| ------------------------ | ------------------------------------------------------------------------------------------------------ |
| `AUTHDOG_OIDC_ISSUER`    | Your environment's OIDC issuer (`https://identity.authdog.com/oidc/<envId>`). JWKS is derived from it. |
| `AUTHDOG_OIDC_AUDIENCE`  | The audience your tokens are minted for (your MCP server URL).                                         |
| `MCP_REQUIRED_SCOPES`    | Space-separated scopes required on every call (e.g. `mcp:invoke`).                                     |
| `AUTHDOG_API_BASE_URL`   | Authdog public API base (`https://api.authdog.com`), used by trust store, authorize, and telemetry.    |
| `AUTHDOG_ENV_API_SECRET` | An environment API secret (`adenv_…`) authenticating the SDK to those endpoints.                       |
| `MCP_TRUST_STORE_MODE`   | `off` (default, staging) · `monitor` · `enforce` (documented happy path).                              |
| `MCP_AUTHZ_MODE`         | unset (follow the Authdog console) · `off` · `monitor` · `enforce`.                                    |
| `MCP_TELEMETRY`          | `true` to emit tool-call events.                                                                       |
| `AUTHDOG_DEV_MODE`       | `true` only for local dev, allows `http://localhost` issuers. **Never set in production.**             |

## Usage

```ts
import {
  authenticateRequest,
  checkTrustStore,
  createAuthdogTelemetry,
  withAuthdogToolGuard,
  computeToolManifestHash,
} from "@authdog/mcp-guard"

export default {
  async fetch(request: Request, env) {
    // 1. Verify the token.
    const auth = await authenticateRequest(request, env)
    if (!auth.ok) {
      return new Response(auth.message, { status: auth.status })
    }

    // 2. Enforce the trust store (deny unverified/revoked identities).
    const trust = await checkTrustStore(auth.claims, env)
    if (!trust.ok) {
      return new Response(trust.message, { status: trust.status })
    }

    // 3 + 4. Guard each tool with per-tool authorization + telemetry.
    const telemetry = createAuthdogTelemetry(env)
    const readFile = withAuthdogToolGuard(
      "my-server",
      "read_file",
      env,
      async (args, claims) => {
        /* ... your tool ... */
        return { ok: true }
      },
      { telemetry, argumentsDigestFrom: (a) => digestOf(a) },
    )

    // ... dispatch to readFile(args, auth.claims), then:
    await telemetry.flush() // or ctx.waitUntil(telemetry.flush())
  },
}
```

### Try it

`examples/refuse-a-call.mjs` runs a small server on your machine and has an
agent call a tool it isn't allowed to use. It takes an Authdog environment and a
few minutes: <https://www.authdog.com/docs/quickstarts/refuse-a-tool-call>.

### Handling denials

`withAuthdogToolGuard` throws an `AuthdogMcpToolError` when a call is denied.
It carries `status` (403 for a deny, 503 when the PDP is unreachable in
`enforce` mode), the PDP `reasonCode`, and the full `decision`, so an adapter
can map it to a JSON-RPC error without parsing the message:

```ts
import { AuthdogMcpToolError } from "@authdog/mcp-guard"

try {
  await readFile(args, auth.claims)
} catch (error) {
  if (error instanceof AuthdogMcpToolError) {
    return jsonRpcError(error.status === 503 ? -32000 : -32003, error.message)
  }
  throw error
}
```

### Resilience

Every network hop the SDK makes is bounded by a timeout (discovery and
introspection 5s, trust-store resolve 3s, PDP 1.5s, telemetry 3s). Discovery,
trust-store, and authorization results are cached in memory with a hard entry
cap, and concurrent lookups for the same key are coalesced into one request.
JWKS fetching, retry, and key-rotation refresh are handled by `keylab`.

### Modes

Every enforcement layer defaults to a non-breaking posture: `off` for the trust
store, `monitor` for authorization. In `monitor` each call runs and the guard
records the ones it would have refused.

With `MCP_AUTHZ_MODE` unset, authorization follows the mode set in the Authdog
console under Agents, Enforcement. It arrives with each decision, so a switch
reaches a running server within about a minute. Setting the variable pins the
mode on that server and the console no longer changes it.

A server that has never reached Authdog monitors until its first answer. From
then on it keeps the last mode it saw, also while Authdog is unreachable. Set
`MCP_AUTHZ_MODE=enforce` when a server must refuse from its first call.

Each decision reports `mode`, `modeSource` (`server`, `console` or `default`)
and `wouldRefuse`, which is true when `enforce` refuses the call.

### Tool-manifest pinning (rug-pull detection)

Report your tool manifest hash so Authdog can detect a server changing its tools
after registration:

```ts
const hash = await computeToolManifestHash(myTools)
// Pin it on the trust-store entry from the console or the API.
```

## What needs an Authdog account

The guard is MIT licensed and does the enforcing inside your server. The
answers come from your Authdog environment: which agents are trusted, which
tools each may call, who approves a held call, and where the audit events go.
Token verification needs only your environment's public keys.

## Develop

```bash
npm install
npm test
npm run build
```
