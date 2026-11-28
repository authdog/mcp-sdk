# Conformance vectors

Language-neutral test data that every core SDK runs. Each vector describes a
bearer token, what a stub `GET /v1/userinfo` endpoint does, and the outcome the
SDK must produce. Parity across the SDKs is therefore a test result, not
a claim.

- `schema.json`: JSON Schema for a vector file.
- `vectors/*.json`: the baseline tier (userinfo behavior). Every core SDK runs it.
- `jwt/*.json`: the local JWT verification tier (config `mode`, `issuer`, a
  pinned clock, per-path stub `routes`). Tokens are signed with test-only keys
  from `node/scripts/gen-jwt-vectors.mjs`; regenerate with
  `cd node && node scripts/gen-jwt-vectors.mjs`.
- `validate.py`: checks every file against the schema (run by CI).

## How a runner works

1. Start a local HTTP server that records each request.
2. For each vector, make the server behave as `upstream` says (status, body,
   raw body, delay, or dropped connection).
3. Build a verifier pointing at the server (`config.baseUrlSuffix` is appended
   to the base URL, `config.timeoutMs` sets the timeout).
4. Call verify with `token` and compare with `expect`: outcome, request count,
   request method/path/authorization, and the `authInfo` fields listed.
5. For error outcomes, the message must not contain the token unless
   `messageMustNotContainToken` is `false`.

Outcomes map to each language's error taxonomy (see
`specs/001-production-grade-verification/contracts/auth-info.md`):
`authentication_error` is the rejected-token error, `api_error` is every other
failure.

## Status

| SDK | Runner | Result |
| --- | --- | --- |
| Node.js | `node/tests/conformance.test.ts` | passes |
| Go | `go/conformance_test.go` | passes |
| Rust | `rust/tests/conformance_test.rs` | passes |

Request counts are asserted only where the contract fixes them: a transport
layer may retry an idempotent GET after a dropped connection, so the
dropped-connection vector asserts the outcome alone.

Vectors use obviously fake tokens only. Never add a real credential.

## Parity matrix

| SDK | baseline (18) | jwt tier (50) | pure tier (20) |
| --- | --- | --- | --- |
| Node.js | pass | pass | pass |
| Go | pass | pass | pass |
| Rust | pass | pass | pass |

`node/scripts/test-keys.json` holds throwaway private keys used only to make
the vectors reproducible. They protect nothing; a secret scanner that flags
them should be told to ignore that path.
