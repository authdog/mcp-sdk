# Contract: AuthInfo and the error taxonomy

Normative for all nine core SDKs. The vectors in `conformance/vectors/` are the
executable form of this document.

## Verify

`verify(token)` returns an `AuthInfo` or raises one of the errors below. Names
follow each language's conventions; the three-way split does not vary.

### Preconditions

- An empty or whitespace-only token is an **authentication error**. No network
  request is made.

### Userinfo request (current mode)

- `GET {baseUrl}/v1/userinfo`, trailing slashes on `baseUrl` removed first.
- Header `Authorization: Bearer <token>`.
- A configurable timeout applies (default 10 seconds).

### Outcomes

| Upstream | Result |
| --- | --- |
| 200 with a `user` object whose `id` is a non-empty string | `AuthInfo` |
| 401 | authentication error |
| any other status (including 403 and 5xx) | API error |
| timeout, dropped connection, DNS or TLS failure | API error |
| 200 with a body that is not JSON | API error |
| 200 without `user`, or with a `user` lacking a non-empty `id` | API error |

Everything not positively verified fails closed (constitution II).

### AuthInfo fields

| Field | Value |
| --- | --- |
| `token` | the token that was verified |
| `subject` | `user.id` |
| `username` | `user.userName` |
| `email` | first non-empty `user.emails[].value`, else null |
| `scopes` | `[]` in userinfo mode (populated from the token's `scope` claim from Wave 2 on) |
| `expiresAt` | now + `session.remainingSeconds` when that is a number greater than 0, else null |
| `user` | the raw `user` object |

## Local JWT verification (the `jwt` tier)

Vectors in `conformance/jwt/`. Config: `issuer`, `audience` (optional),
`mode` (`jwt` | `userinfo` | `auto`, default `auto`), `jwksUri` (optional,
otherwise discovered from `{issuer}/.well-known/openid-configuration`),
`algorithms` (default RS256, ES256, EdDSA), `clockSkewSeconds` (default 60),
and an injectable clock.

| Situation | Result |
| --- | --- |
| valid signature, `iss`, `aud` (if configured), time window, with `sub` and `exp` | `AuthInfo` with `subject = sub`, `scopes` from `scope` (space separated string) or `scp`, `expiresAt = exp`, `user = null`, `claims` set |
| bad signature, unknown `kid`, wrong `iss` or `aud`, expired beyond skew, `nbf` in the future, missing `sub` or `exp`, `alg` none, HMAC, disallowed algorithm | authentication error |
| mode `jwt` and an opaque token | authentication error |
| JWKS or discovery unreachable or invalid, no cached key | API error |
| mode `auto`, token not JWT-shaped | userinfo path |
| mode `auto`, JWT-shaped token that fails verification | authentication error, **never** retried against userinfo |
| mode `auto` without an `issuer` | userinfo path (0.1.0 behavior) |

`username` is `preferred_username`, else `username`, else `sub`. `email` is the
`email` claim or null.

## Error taxonomy

```text
AuthdogError                 base class
  AuthenticationError        the token was rejected (maps to HTTP 401)
  APIError                   verification could not be completed (transport,
                             upstream status, malformed response)
```

Wave 3 adds an insufficient-scope error (maps to HTTP 403) that names the
missing scopes.

### Message hygiene

No error message, log line or exception text contains the bearer token
(FR-017, SC-007). Vectors assert this for the API error path.

## Known deviations found while writing the vectors

Recorded here so they are visible, and fixed in the same change that
introduced the runner:

- Node accepted a `user` without an `id` as authenticated. Fixed.
- Python accepted an empty token, a missing `user`, and a `user` without an
  `id`, and treated `remainingSeconds: 0` as a valid expiry. Fixed.
- Go accepted an empty token, a missing or id-less `user`, and did not trim
  trailing slashes from the base URL. Fixed.
- Rust required every optional userinfo field, so a minimal valid payload
  failed, and `AuthdogError` lost the 401-versus-API distinction (callers
  could not branch on it). Fields now default; `AuthdogError::kind()` and
  `is_authentication()` were added; empty token and id-less user are rejected;
  `remainingSeconds` of 0 yields a null expiry. Fixed.
- Java did not trim more than one trailing slash, accepted an empty token and
  an id-less user, and treated `remainingSeconds` of 0 as a valid expiry. Fixed.
- Kotlin required every userinfo field (a minimal valid payload failed) and
  had the same empty-token, id-less-user and zero-expiry gaps. Fixed.
- Swift required every userinfo field and had the same gaps. Fixed with
  lenient decoding.
- C# accepted an empty token and an id-less user. Fixed (unverified locally).
- Dart accepted an empty token, crashed with a cast error on a non-object
  `user`, and had the same id and expiry gaps. Fixed (unverified locally).
