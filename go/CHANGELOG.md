# Changelog

## 0.2.0

The first version meant for release. "Breaking" compares with 0.1.0, which was
only available from source.

### Added
- `mcpadapter` nested module (`github.com/authdog/mcp-sdk/go/mcpadapter`,
  Go 1.25) adapting `*Verifier` to the official MCP Go SDK
  (`modelcontextprotocol/go-sdk` v1.8.0) `auth.RequireBearerToken`: `NewTokenVerifier`,
  `RequireBearerToken`, `Options`. Rejected tokens map to `auth.ErrInvalidToken`
  (401), API errors to a 500, scopes via the SDK's `Scopes` option (403).
  Tested against the real SDK, including a streamable-HTTP tool call.
- Local JWT verification against the issuer's JWKS (`Mode`, `Issuer`,
  `Audience`, `JWKSURI`, `Algorithms`, `ClockSkew`, `Now`). `Scopes` and
  `ExpiresAt` are populated from the token; `AuthInfo.Claims` carries the claims.
  `none` and HMAC are never accepted.
- JWKS cache with TTL, shared in-flight fetch, unknown-`kid` cooldown and
  stale-on-error; opt-in retry (`MaxRetries`, `RetryBaseDelay`); opt-in userinfo
  cache (`UserinfoCacheTTL`).
- Opt-in RFC 7662 introspection for opaque tokens (`Introspection`).
- `RequireScopes`, `InsufficientScopeError`, `BuildChallenge`,
  `ChallengeForError`, `BuildProtectedResourceMetadata`.
- `New(cfg) (*Verifier, error)`, which reports an invalid configuration as an
  error. `NewVerifier` panics on the same invalid configurations, which only
  new options can trigger.
- Dependency: `github.com/golang-jwt/jwt/v5`.

- `Version` constant.

### Fixed
- An `*APIError` built from an upstream response never contains the bearer token.
- A discovery document without `jwks_uri` falls back to
  `{Issuer}/.well-known/jwks.json`.

### Changed
- A blank `BaseURL` is an invalid configuration.
- `AuthInfo.User` is the zero value for locally verified or introspected tokens.
- `IsAuthenticationError`, `IsAPIError` and `IsAuthdogError` now see through
  wrapped errors.
- `AuthInfo.Email` is the first non-empty email, and `ExpiresAt` uses the
  injectable clock.
- Conformance runners for the `jwt` and `pure` tiers; the baseline runner no
  longer races on its request log.
