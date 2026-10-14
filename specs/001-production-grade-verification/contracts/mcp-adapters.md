# Contract: official MCP SDK adapters (Wave 6)

Every core SDK ships an adapter for the hook its language's **official** MCP
SDK defines (constitution III). Where the official SDK defines no
authentication hook, the adapter is a small HTTP middleware/filter for the
language's standard server stack and the README says so. Nothing here forks or
replaces an MCP server stack.

Reference implementation: `node/src/mcp.ts`, tests `node/tests/mcp.test.ts`.

## Behavior (all languages)

1. The adapter wraps an existing verifier (`verify(token)` as defined by the
   other contracts) and never re-implements verification.
2. Error mapping to what the official hook expects, so the client gets the
   right HTTP answer:

   | Verifier outcome | HTTP answer |
   | --- | --- |
   | `AuthInfo` | request proceeds with the identity attached |
   | authentication error (token rejected) | 401, `WWW-Authenticate: Bearer error="invalid_token"` plus `resource_metadata` when configured |
   | insufficient scope | 403, `error="insufficient_scope"`, `scope` listing the required scopes |
   | API error (verification could not be completed) | a server error (503 where the framework allows, otherwise 500). Never 401, never "authenticated" |
   | missing or malformed `Authorization` header | 401 `Bearer` challenge |

   If the official SDK's own middleware already produces some of these from its
   own error types, the adapter translates into those types (see Node).
3. Identity fields exposed to handlers: token, subject, client id (`client_id`
   or `azp` claim, else subject), scopes, expiry, and `username`/`email`.
4. The resource (RFC 8707) identifier is reportable so the framework's
   `expectedResource` style check works where one exists.
5. No bearer token in any error message, log line or response body.
6. Optional dependency: the official MCP SDK must not become a hard runtime
   dependency of the core verifier package where the language allows an
   optional/separate artifact (Node subpath export with an optional peer
   dependency; Python extra; Java/Kotlin/C#/Dart/Swift/Rust: a separate module,
   feature, or clearly separated package surface). Record the choice.
7. The adapter is tested against the **real** official SDK (pinned version
   recorded in plan.md), with one authenticated and one unauthenticated call
   (task T090). Where a real tool call over the transport is impractical,
   test through the SDK's real auth middleware and say so.

## README rule

The "Wiring into an MCP server" section of each README is load-bearing (the
website copies its first fenced code block verbatim). It must show the
adapter, keep its heading, and keep a single fenced block for the code. The
website sample is regenerated from that block.
