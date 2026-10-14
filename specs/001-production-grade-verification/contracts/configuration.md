# Contract: configuration, behavior defaults and helper functions

Normative for all nine core SDKs. Names below are the Node.js spelling; each
language uses its own casing and idiom (`maxRetries`, `max_retries`,
`MaxRetries`) but the same meaning, default and behavior. The vectors in
`conformance/` are the executable form.

## Options

| Option | Default | Meaning |
| --- | --- | --- |
| `baseUrl` | required | Authdog API base, trailing slashes stripped |
| `timeout` | 10 s | Per request |
| `mode` | `auto` | `userinfo`, `jwt`, or `auto` |
| `issuer` | none | Expected `iss`; enables local verification |
| `audience` | none | Expected `aud`; not checked when unset |
| `jwksUri` | discovered | Skips discovery when set |
| `algorithms` | RS256, ES256, EdDSA | `none` and HMAC are never accepted, even if listed |
| `clockSkewSeconds` | 60 | For `exp` and `nbf` |
| `now` | system clock | Injectable clock, also used for caches and `expiresAt` |
| `maxRetries` | 0 | Retries for idempotent requests (timeout, 502, 503, 504). Never 401 or other statuses |
| `retryBaseDelayMs` | 100 | Doubles per attempt with jitter |
| `jwksCacheSeconds` | 300 | Keys are refreshed when older; a failed refresh keeps the cached keys (max 24 h) |
| `jwksCooldownSeconds` | 30 | Minimum gap between JWKS fetch attempts caused by a stale cache or an unknown `kid` |
| `userinfoCacheSeconds` | 0 (off) | Caches successes only, keyed by a SHA-256 of the token, never past the token's own `expiresAt`; at most 1000 entries |
| `introspection` | none | `{endpoint?, clientId, clientSecret}`; opt-in RFC 7662, endpoint defaults to `{issuer}/introspect` |

Constructing with `mode: jwt` and no `issuer`, or with an `algorithms` list that
contains no asymmetric algorithm, is a configuration error raised at construction.

## Verification order

1. Empty or whitespace token: authentication error, no request.
2. `issuer` set and mode not `userinfo`, and (mode `jwt` or the token is JWT-shaped, three base64url segments): local verification. A failure is final.
3. `introspection` set and mode not `userinfo`: introspect (opaque tokens only).
4. Userinfo (with the optional cache).

## JWKS behavior

- One in-flight fetch is shared by all concurrent callers.
- Cold cache and fetch failure: API error. Warm but stale cache and refresh failure: keep using the cached keys.
- Unknown `kid`: refresh once if the cooldown has elapsed, then verify; otherwise reject without refetching.
- Discovery (`{issuer}/.well-known/openid-configuration`) must report the same `issuer`; a mismatch is an API error. A failed discovery is retried on the next call.

## Introspection

`POST` form `token=<urlencoded>&token_type_hint=access_token` with
`Authorization: Basic base64(clientId:clientSecret)`. Not retried.

| Response | Result |
| --- | --- |
| `active: true`, `sub` present, `iss` and `aud` match when configured | `AuthInfo` (`username` from `username`, `preferred_username`, else `sub`; `scopes` from `scope`; `expiresAt` from `exp` or null) |
| `active` not `true`, wrong `iss`, wrong or missing `aud` while `audience` is set, no `sub` | authentication error |
| Any non-2xx (including 401 for our own credentials), transport failure, unusable body | API error |

## Helpers

| Function | Behavior |
| --- | --- |
| `requireScopes(granted, required)` | Raises the insufficient-scope error listing missing scopes in required order, deduplicated; exact, case-sensitive match |
| `buildChallenge(kind, scopes?, resourceMetadataUrl?)` | Returns status and `WWW-Authenticate` value. `missing_token` 401 `Bearer`; `invalid_token` 401 `Bearer error="invalid_token"`; `insufficient_scope` 403 `Bearer error="insufficient_scope", scope="a b"`. `resource_metadata="<url>"` is appended last when given. `"` and `\` in values are escaped. An unknown kind is an invalid-argument error |
| `buildProtectedResourceMetadata(resource, authorizationServers?, scopesSupported?, resourceName?)` | RFC 9728 document. Key order: `resource`, `authorization_servers`, `scopes_supported`, `bearer_methods_supported` (`["header"]`), `resource_name`. Empty lists omitted. Blank `resource` is an invalid-argument error |
| error to response mapping | authentication error to 401 `invalid_token`; insufficient scope to 403 with the required scopes; API error to 503 with no `Bearer` challenge |

## Error taxonomy additions

`InsufficientScopeError` (subclass of the base error) carries `missingScopes`
and `requiredScopes`.
