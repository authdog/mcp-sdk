# Changelog

## Unreleased

### Added
- `requireScopes`, `InsufficientScopeError`, `buildChallenge`,
  `challengeForError`, `buildProtectedResourceMetadata`.
- Opt-in RFC 7662 introspection for opaque tokens.
- JWKS cache with TTL, shared in-flight fetch, unknown-`kid` cooldown and
  stale-on-error; opt-in retry; opt-in userinfo cache.
- Local JWT verification against the issuer's JWKS (`issuer`, `audience`,
  `mode`, `jwksUri`, `algorithms`, `clockSkewSeconds`). `scopes` and `expiresAt`
  are populated from the token. Signature and claim checks use `jose` 5.9.6.
- `AuthInfo.claims` for locally verified tokens.

### Changed (breaking for TypeScript consumers)
- `AuthInfo.user` is `UserInfoResponse["user"] | null`; it is null when the
  token was verified locally.
- A userinfo response without a non-empty `user.id` is now an `APIError`
  instead of an authenticated result with an empty subject.
- A `remainingSeconds` of 0 now yields `expiresAt: null`.

### Behavior
- With no `issuer` configured, `mode: "auto"` behaves exactly like 0.1.0.
