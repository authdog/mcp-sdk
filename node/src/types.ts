/**
 * User information response from the /userinfo endpoint
 */
export interface UserInfoResponse {
  meta: {
    code: number;
    message: string;
  };
  session: {
    remainingSeconds: number;
  };
  user: {
    id: string;
    externalId: string;
    userName: string;
    displayName: string;
    nickName: string | null;
    profileUrl: string | null;
    title: string | null;
    userType: string | null;
    preferredLanguage: string | null;
    locale: string;
    timezone: string | null;
    active: boolean;
    names: {
      id: string;
      formatted: string | null;
      familyName: string;
      givenName: string;
      middleName: string | null;
      honorificPrefix: string | null;
      honorificSuffix: string | null;
    };
    photos: Array<{
      id: string;
      value: string;
      type: string;
    }>;
    phoneNumbers: Array<unknown>;
    addresses: Array<unknown>;
    emails: Array<{
      id: string;
      value: string;
      type: string | null;
    }>;
    verifications: Array<{
      id: string;
      email: string;
      verified: boolean;
      createdAt: string;
      updatedAt: string;
    }>;
    provider: string;
    createdAt: string;
    updatedAt: string;
    environmentId: string;
  };
}

/**
 * Configuration for the AuthdogVerifier
 */
export interface AuthdogVerifierConfig {
  /** Base URL of the Authdog API (used for the userinfo path). */
  baseUrl: string;
  /** Request timeout in milliseconds (default 10000). */
  timeout?: number;
  /**
   * How tokens are verified.
   * - `"userinfo"`: always call `GET /v1/userinfo` (the 0.1.0 behavior).
   * - `"jwt"`: verify locally against the issuer's JWKS; opaque tokens are rejected.
   * - `"auto"` (default): JWT-shaped tokens are verified locally when an
   *   `issuer` is configured, everything else goes through userinfo. Without an
   *   `issuer`, `"auto"` behaves like `"userinfo"`.
   */
  mode?: "userinfo" | "jwt" | "auto";
  /** Expected `iss` claim, e.g. `https://api.authdog.com/oidc/<environmentId>`. Required for local verification. */
  issuer?: string;
  /** Expected `aud` claim (the protected resource). Not checked when omitted. */
  audience?: string;
  /** JWKS URL. Defaults to the `jwks_uri` from `{issuer}/.well-known/openid-configuration`. */
  jwksUri?: string;
  /** Accepted signature algorithms (default RS256, ES256, EdDSA). `none` and HMAC are never accepted. */
  algorithms?: string[];
  /** Allowed clock difference in seconds for `exp` and `nbf` (default 60). */
  clockSkewSeconds?: number;
  /** Clock override, mainly for tests. */
  now?: () => Date;
  /** Retries for idempotent requests on timeouts, 502, 503, 504 (default 0: opt-in). A 401 is never retried. */
  maxRetries?: number;
  /** Base backoff in milliseconds, doubled per attempt with jitter (default 100). */
  retryBaseDelayMs?: number;
  /** How long fetched JWKS keys are used before a refresh (seconds, default 300). A failed refresh keeps using the cached keys. */
  jwksCacheSeconds?: number;
  /** Minimum seconds between JWKS fetch attempts triggered by an unknown `kid` or a stale cache (default 30). */
  jwksCooldownSeconds?: number;
  /** Cache successful userinfo results for this many seconds, never past the token's own expiry (default 0: off). */
  userinfoCacheSeconds?: number;
  /**
   * Opt-in RFC 7662 introspection for opaque tokens, using a confidential
   * client of the Authdog environment. Not used for JWTs or in `"userinfo"` mode.
   */
  introspection?: {
    /** Introspection endpoint; defaults to `{issuer}/introspect`. */
    endpoint?: string;
    clientId: string;
    clientSecret: string;
  };
}

/**
 * Authentication information resolved from a verified bearer token.
 *
 * This shape maps naturally onto the Model Context Protocol `AuthInfo`
 * (token / scopes / expiresAt), while also exposing the full Authdog user.
 */
export interface AuthInfo {
  /** The verified access token */
  token: string;
  /** Subject identifier (`user.id`, or the `sub` claim) */
  subject: string;
  /** The user's username */
  username: string;
  /** The user's primary email, or null if none is present */
  email: string | null;
  /** Granted scopes, from the token or introspection; always empty on the userinfo path */
  scopes: string[];
  /** Token/session expiry, or null if unknown */
  expiresAt: Date | null;
  /** The full user object from the userinfo response; null when verified locally from a JWT */
  user: UserInfoResponse["user"] | null;
  /** The verified JWT claims; present only when the token was verified locally */
  claims?: Record<string, unknown>;
}
