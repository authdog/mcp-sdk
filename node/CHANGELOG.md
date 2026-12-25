# Changelog

## 0.2.0

The first version meant for release. "Breaking" compares with 0.1.0, which was
only available from source.

### Added
- `requireScopes`, `InsufficientScopeError`, `buildChallenge`,
  `challengeForError`, `buildProtectedResourceMetadata`.
- Opt-in RFC 7662 introspection for opaque tokens.
- JWKS cache with TTL, shared in-flight fetch, unknown-`kid` cooldown and
  stale-on-error; opt-in retry; opt-in userinfo cache.
- Local JWT verification against the issuer's JWKS (`issuer`, `audience`,
  `mode`, `jwksUri`, `algorithms`, `clockSkewSeconds`). `scopes` and `expiresAt`
  are populated from the token. Signature and claim checks use `jose` 5.
- `AuthInfo.claims` for locally verified tokens.

### Changed (breaking for TypeScript consumers)
- `AuthInfo.user` is `UserInfoResponse["user"] | null`; it is null when the
  token was verified locally.
- A userinfo response without a non-empty `user.id` is now an `APIError`
  instead of an authenticated result with an empty subject.
- A `remainingSeconds` of 0 now yields `expiresAt: null`.

- `AuthInfo.email` is the first non-empty email.
- Node.js 20 or newer is required.

### Fixed
- An `APIError` built from an upstream response never contains the bearer token.
- A discovery document that names no issuer is rejected; one without `jwks_uri`
  falls back to `{issuer}/.well-known/jwks.json`.
- Opaque tokens and disallowed algorithms are rejected in `jwt` mode without
  contacting the issuer.
- `AbortSignal` is honored on the JWT and introspection paths.

### Behavior
- With no `issuer` configured, `mode: "auto"` behaves exactly like 0.1.0.
