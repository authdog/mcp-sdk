# Changelog

## 0.2.0

The first version meant for release. "Breaking" compares with 0.1.0, which was
only available from source.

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
  a `tower::Layer` for the official `rmcp` 3 streamable-HTTP server (401/403/503 mapping,
  `required_scopes`, `resource_metadata_url`, `resource`), tested against a real `rmcp` server.
- Shared conformance runners for the `jwt` and `pure` tiers.

### Fixed
- A token is rejected at exactly `exp` plus the clock skew, not one instant later.
- An API error built from an upstream response never contains the bearer token,
  and `Debug` output of `AuthInfo` and `IntrospectionConfig` redacts secrets.
- A discovery document that names no issuer is rejected; one without `jwks_uri`
  falls back to `{issuer}/.well-known/jwks.json`.

### Changed (breaking, pre-1.0)
- TLS uses rustls with bundled and system roots; OpenSSL is no longer needed.
- `tokio` is no longer capped below 1.48.
- `AuthInfo.user` is now `Option<User>` (`None` for locally verified or
  introspected tokens).
- `VerifierConfig` has new fields; build it with `..VerifierConfig::default()`.
- `AuthdogVerifier::new` panics on invalid configuration (use `try_new`).
- `ErrorKind` gains `InsufficientScope`.
