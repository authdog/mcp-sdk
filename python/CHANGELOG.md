# Changelog

## Unreleased

- New `authdog_mcp.mcp.AuthdogTokenVerifier`: adapter for the official MCP Python SDK `TokenVerifier` protocol (optional extra `authdog-mcp[mcp]`, tested against `mcp` 2.3.0). Rejected token -> `None` (401), `APIError` -> raised (500), reports `resource`, client id (`client_id`/`azp`/subject), scopes and expiry; runs the blocking verifier off the event loop.
- Local JWT verification against the issuer JWKS (`issuer`, `audience`, `jwks_uri`, `algorithms`, `clock_skew_seconds`, `mode`), built on PyJWT with `cryptography`. `none` and HMAC are never accepted.
- JWKS cache with shared in-flight fetch, stale-if-error and unknown-`kid` cooldown; OIDC discovery with issuer check.
- Opt-in RFC 7662 introspection (`IntrospectionConfig`) for opaque tokens.
- Retry for idempotent requests (`max_retries`, `retry_base_delay_ms`) and an optional userinfo success cache (`userinfo_cache_seconds`).
- Injectable clock (`now`).
- New helpers: `require_scopes`, `build_challenge`, `challenge_for_error`, `build_protected_resource_metadata`; new `InsufficientScopeError`.
- `AuthInfo.user` is now `None` for locally verified or introspected tokens; added `AuthInfo.claims`.
- New runtime dependency: `PyJWT[crypto]>=2.8.0`.
