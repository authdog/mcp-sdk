# Changelog

## Unreleased

### Added
- Local JWT verification against the issuer JWKS (`issuer`, `audience`, `jwks_uri`,
  `algorithms`, `clock_skew`, injectable `now`), with OIDC discovery, shared
  in-flight JWKS fetch, stale-if-error and kid-miss cooldown.
- `mode` (`Userinfo`, `Jwt`, `Auto`), opt-in RFC 7662 introspection, bounded
  retry (`max_retries`, `retry_base_delay`), optional userinfo success cache.
- `require_scopes`, `build_challenge`, `challenge_for_error`,
  `build_protected_resource_metadata`, `InsufficientScopeError`
  (`ErrorKind::InsufficientScope`), `InvalidArgumentError`, `AuthdogVerifier::try_new`.
- `AuthInfo.claims`.
- `mcp-adapter` Cargo feature (off by default): `authdog_mcp::mcp::{AuthdogLayer, AuthIdentity}`,
  a `tower::Layer` for the official `rmcp` 3.5.1 streamable-HTTP server (401/403/503 mapping,
  `required_scopes`, `resource_metadata_url`, `resource`), tested against a real `rmcp` server.
- Shared conformance runners for the `jwt` and `pure` tiers.

### Changed (breaking, pre-1.0)
- `AuthInfo.user` is now `Option<User>` (`None` for locally verified or
  introspected tokens).
- `VerifierConfig` has new fields; build it with `..VerifierConfig::default()`.
- `AuthdogVerifier::new` panics on invalid configuration (use `try_new`).
- `ErrorKind` gains `InsufficientScope`.
