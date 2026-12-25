import { verifyTokenWithPublicKey } from "keylab"
import {
  BoundedCache,
  fetchWithTimeout,
  flagEnabled,
  SingleFlight,
  splitList,
  trimTrailingSlashes,
} from "./internal/env.js"

export interface JwtPayload {
  iss?: string
  sub?: string
  aud?: string | string[]
  jti?: string
  nbf?: number
  exp?: number
  iat?: number
  [propName: string]: unknown
}

/** The part of a Workers execution context that a handler may use. */
export interface WaitUntilContext {
  waitUntil(promise: Promise<unknown>): void
}

export interface AuthdogMcpEnv {
  AUTHDOG_OIDC_ISSUER?: string
  JWKS_URI?: string
  MCP_REQUIRED_SCOPES?: string
  AUTHDOG_OIDC_AUDIENCE?: string
  MCP_ALLOW_QUERY_TOKEN?: string
  AUTHDOG_INTROSPECTION_ENDPOINT?: string
  AUTHDOG_INTROSPECTION_CLIENT_ID?: string
  AUTHDOG_INTROSPECTION_CLIENT_SECRET?: string
  MCP_SCOPES_SUPPORTED?: string
  MCP_PROTECTED_RESOURCE?: string
  /** When `"true"`, JWT verification is required; introspection is never used. */
  MCP_JWT_ONLY?: string
  /**
   * When `"true"`, opaque access tokens may be validated via introspection after JWT verification fails.
   * Defaults to off so leftover `AUTHDOG_INTROSPECTION_*` bindings do not call Authdog with invalid credentials.
   */
  MCP_ALLOW_OPAQUE_INTROSPECTION?: string
  /**
   * When `"true"`, `https://localhost`/`127.0.0.1` issuers are rewritten to
   * `http://` for discovery/JWKS/introspection and treated as scheme-equivalent
   * when matching. Off in production, where issuer URLs are compared verbatim.
   */
  AUTHDOG_DEV_MODE?: string
  /**
   * When `"true"`, a token from one Authdog environment (`{host}/oidc/{envA}`)
   * is accepted by a server configured for a sibling env (`{host}/oidc/{envB}`)
   * on the same host. Off by default: cross-environment tokens are rejected so
   * one tenant's token cannot be replayed against another's MCP server.
   */
  AUTHDOG_ALLOW_ENV_SUBISSUERS?: string
}

const isDevMode = (env: AuthdogMcpEnv): boolean =>
  flagEnabled(env.AUTHDOG_DEV_MODE)

const allowsEnvSubIssuers = (env: AuthdogMcpEnv): boolean =>
  flagEnabled(env.AUTHDOG_ALLOW_ENV_SUBISSUERS)

const rewriteLocalhostForDev = (url: string, devMode: boolean): string =>
  devMode
    ? url.replace(
        /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?/,
        "http://127.0.0.1$2",
      )
    : url

export type AuthdogMcpClaims = JwtPayload & Record<string, unknown>
export type AuthdogMcpContext = {
  token: string
  claims: AuthdogMcpClaims
}

export type AuthdogMcpAuthResult =
  | AuthdogMcpAuthSuccess
  | { ok: false; status: number; message: string }

export type AuthdogMcpAuthSuccess = {
  ok: true
  token: string
  claims: AuthdogMcpClaims
}

type DiscoveryCacheEntry = {
  issuer: string
  introspectionEndpoint?: string
  jwksUri?: string
  fetchedAtMs: number
}

const DISCOVERY_TTL_MS = 10 * 60 * 1000
const DISCOVERY_TIMEOUT_MS = 5000
const DISCOVERY_MAX_ISSUERS = 256

const discoveryCache = new BoundedCache<DiscoveryCacheEntry>(
  DISCOVERY_MAX_ISSUERS,
)
const discoveryInflight = new SingleFlight<DiscoveryCacheEntry>()

function parseScopes(raw: unknown): string[] {
  if (typeof raw === "string") {
    return raw
      .split(/\s+/g)
      .map((value) => value.trim())
      .filter(Boolean)
  }
  if (Array.isArray(raw)) {
    return raw
      .map((value) => String(value))
      .map((value) => value.trim())
      .filter(Boolean)
  }
  return []
}

const parseRequiredScopes = (raw: string | undefined): string[] =>
  splitList(raw)

const parseAudiences = (raw: string | undefined): string[] =>
  splitList(raw).map(normalizeAudienceValue).filter(Boolean)

function normalizeAudienceValue(value: string): string {
  if (!value) return ""
  return /^https?:\/\//i.test(value) ? trimTrailingSlashes(value) : value
}

function matchesAudience(
  actual: unknown,
  expectedAudiences: string[],
): boolean {
  if (expectedAudiences.length === 0) return true
  const normalizedExpected = expectedAudiences.map(normalizeAudienceValue)
  if (typeof actual === "string") {
    return normalizedExpected.includes(normalizeAudienceValue(actual))
  }
  if (Array.isArray(actual)) {
    const actualValues = actual.map((value) =>
      normalizeAudienceValue(String(value)),
    )
    return normalizedExpected.some((audience) =>
      actualValues.includes(audience),
    )
  }
  return false
}

const parseSupportedScopes = (env: AuthdogMcpEnv): string[] =>
  splitList(env.MCP_SCOPES_SUPPORTED || env.MCP_REQUIRED_SCOPES)

// RFC 6750 §2.1: the scheme is case-insensitive and may be followed by one or
// more spaces. `b64token` never contains whitespace, so a trailing segment is
// a malformed header, not a token.
const BEARER_HEADER = /^\s*bearer\s+(\S+)\s*$/i

/** Extract the bearer token from a request, or null. Exported for adapters. */
export function readBearerToken(
  request: Request,
  env: AuthdogMcpEnv,
): string | null {
  // Header names are case-insensitive, one lookup suffices.
  const header = request.headers.get("authorization")
  if (header) {
    const match = BEARER_HEADER.exec(header)
    if (match?.[1]) return match[1]
  }

  if (flagEnabled(env.MCP_ALLOW_QUERY_TOKEN)) {
    const url = new URL(request.url)
    const token = url.searchParams.get("access_token")
    if (token) return token
  }

  return null
}

async function resolveOidcDiscovery(
  issuer: string,
  devMode: boolean,
): Promise<DiscoveryCacheEntry> {
  const now = Date.now()
  // Dev-mode rewrites change the fetched URLs, so keep the cache keyed per mode.
  const cacheKey = `${devMode ? "dev" : "prod"}:${issuer}`
  const cached = discoveryCache.get(cacheKey)
  if (cached && now - cached.fetchedAtMs < DISCOVERY_TTL_MS) {
    return cached
  }

  return discoveryInflight.run(cacheKey, async () => {
    const normalizedIssuer = trimTrailingSlashes(issuer)
    const candidate = `${normalizedIssuer}/.well-known/openid-configuration`
    const response = await fetchWithTimeout(
      rewriteLocalhostForDev(candidate, devMode),
      { headers: { Accept: "application/json" } },
      DISCOVERY_TIMEOUT_MS,
    )
    if (!response.ok) {
      // Serve a stale document over a hard failure: issuer metadata is stable.
      if (cached) return cached
      throw new Error(`Failed to fetch OIDC discovery (${response.status})`)
    }
    const json = (await response.json()) as Record<string, unknown>
    const readUrl = (key: string): string | undefined => {
      const value = json?.[key]
      return typeof value === "string" && value
        ? rewriteLocalhostForDev(value, devMode)
        : undefined
    }

    const entry: DiscoveryCacheEntry = {
      issuer:
        typeof json?.issuer === "string" && json.issuer ? json.issuer : issuer,
      jwksUri: readUrl("jwks_uri"),
      introspectionEndpoint: readUrl("introspection_endpoint"),
      fetchedAtMs: Date.now(),
    }

    discoveryCache.set(cacheKey, entry)
    return entry
  })
}

function hasRequiredScopes(
  claims: Record<string, unknown>,
  raw: string | undefined,
) {
  const requiredScopes = parseRequiredScopes(raw)
  if (requiredScopes.length === 0) return null

  const grantedScopes = getClaimScopes(claims)
  const missingScopes = requiredScopes.filter(
    (scope) => !grantedScopes.includes(scope),
  )

  return missingScopes.length > 0
    ? `Missing required scopes: ${missingScopes.join(", ")}`
    : null
}

export function getClaimScopes(claims: Record<string, unknown>): string[] {
  return [...parseScopes(claims.scope), ...parseScopes(claims.scp)]
}

export function requireClaimScopes(
  claims: Record<string, unknown>,
  requiredScopes: string[],
) {
  const grantedScopes = getClaimScopes(claims)
  const missingScopes = requiredScopes.filter(
    (scope) => !grantedScopes.includes(scope),
  )

  if (missingScopes.length > 0) {
    throw new Error(`Missing required scopes: ${missingScopes.join(", ")}`)
  }
}

function normalizeLocalIssuer(issuer: string, devMode: boolean): string {
  // Wrangler dev workers may report https:// for localhost even when the
  // server uses http://. Normalize both schemes so they compare equal, but
  // only in dev mode; in prod, issuer URLs are compared verbatim.
  return devMode
    ? issuer.replace(
        /^https:\/\/(localhost|127\.0\.0\.1)(:\d+)?/,
        "http://$1$2",
      )
    : issuer
}

function isEquivalentAuthdogEnvIssuer(
  actualIssuer: string,
  expectedIssuer: string,
) {
  try {
    const actualUrl = new URL(actualIssuer)
    const expectedUrl = new URL(expectedIssuer)
    if (actualUrl.origin !== expectedUrl.origin) return false

    const actualSegments = actualUrl.pathname
      .replace(/\/+$/, "")
      .split("/")
      .filter(Boolean)
    const expectedSegments = expectedUrl.pathname
      .replace(/\/+$/, "")
      .split("/")
      .filter(Boolean)

    return (
      actualSegments.length === 2 &&
      expectedSegments.length === 2 &&
      actualSegments[0] === "oidc" &&
      expectedSegments[0] === "oidc"
    )
  } catch {
    return false
  }
}

/** Unverified JWT payload peek (for iss → JWKS routing only). */
function peekJwtPayload(token: string): Record<string, unknown> | null {
  const parts = token.split(".")
  const payloadSegment = parts[1]
  if (!payloadSegment) return null
  try {
    const normalized = payloadSegment.replace(/-/g, "+").replace(/_/g, "/")
    const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4)
    const json = atob(padded)
    const parsed = JSON.parse(json)
    return parsed && typeof parsed === "object"
      ? (parsed as Record<string, unknown>)
      : null
  } catch {
    return null
  }
}

function matchesIssuer(
  actual: unknown,
  expectedIssuers: string[],
  opts: { devMode: boolean; allowEnvSubIssuers: boolean },
): boolean {
  if (expectedIssuers.length === 0) return true
  if (typeof actual !== "string" || !actual) return false
  const normalizedActual = normalizeLocalIssuer(actual, opts.devMode)
  return expectedIssuers.some((expected) => {
    const normalizedExpected = normalizeLocalIssuer(expected, opts.devMode)
    if (normalizedActual === normalizedExpected) return true
    // Accept env-scoped issuer only when the configured issuer is the *base*
    // issuer (no env segment): `.../oidc` + `/oidc/{env}`. When the configured
    // issuer already pins an env, this never fires, so a sibling env is rejected.
    if (normalizedActual.startsWith(`${normalizedExpected}/oidc/`)) return true
    // Cross-environment acceptance (env A token on env B server, same host) is
    // opt-in only, it is a tenant-isolation hole when left on.
    if (
      opts.allowEnvSubIssuers &&
      isEquivalentAuthdogEnvIssuer(normalizedActual, normalizedExpected)
    ) {
      return true
    }
    return false
  })
}

const INTROSPECTION_TIMEOUT_MS = 5000

async function introspectToken(
  token: string,
  env: AuthdogMcpEnv,
  discovery?: DiscoveryCacheEntry,
): Promise<AuthdogMcpClaims> {
  const introspectionClientId = env.AUTHDOG_INTROSPECTION_CLIENT_ID?.trim()
  const introspectionClientSecret =
    env.AUTHDOG_INTROSPECTION_CLIENT_SECRET?.trim()

  if (!introspectionClientId || !introspectionClientSecret) {
    throw new Error(
      "Introspection client credentials are missing (AUTHDOG_INTROSPECTION_CLIENT_ID / AUTHDOG_INTROSPECTION_CLIENT_SECRET)",
    )
  }

  const endpoint =
    env.AUTHDOG_INTROSPECTION_ENDPOINT?.trim() ||
    discovery?.introspectionEndpoint

  if (!endpoint) {
    throw new Error("OIDC discovery missing introspection_endpoint")
  }

  const body = new URLSearchParams({
    token,
    token_type_hint: "access_token",
  })

  // Localhost rewriting is a dev-only convenience, same gate as discovery.
  const urlToFetch = rewriteLocalhostForDev(endpoint, isDevMode(env))

  const response = await fetchWithTimeout(
    urlToFetch,
    {
      method: "POST",
      headers: {
        Authorization: `Basic ${btoa(`${introspectionClientId}:${introspectionClientSecret}`)}`,
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
      },
      body: body.toString(),
    },
    INTROSPECTION_TIMEOUT_MS,
  )

  const responseText = await response.text()
  if (!response.ok) {
    const hint = responseText.trim().slice(0, 280)
    throw new Error(
      `Token introspection failed (${response.status})` +
        (hint ? `: ${hint}` : ""),
    )
  }

  const claims = JSON.parse(responseText) as Record<string, unknown>
  if (!claims.active) {
    throw new Error("Inactive token")
  }

  return claims as AuthdogMcpClaims
}

function canIntrospect(env: AuthdogMcpEnv): boolean {
  return Boolean(
    env.AUTHDOG_INTROSPECTION_CLIENT_ID?.trim() &&
      env.AUTHDOG_INTROSPECTION_CLIENT_SECRET?.trim(),
  )
}

const isJwtOnlyMode = (env: AuthdogMcpEnv): boolean =>
  flagEnabled(env.MCP_JWT_ONLY)

const isOpaqueIntrospectionEnabled = (env: AuthdogMcpEnv): boolean =>
  flagEnabled(env.MCP_ALLOW_OPAQUE_INTROSPECTION)

function introspectionAllowed(env: AuthdogMcpEnv): boolean {
  return (
    canIntrospect(env) &&
    !isJwtOnlyMode(env) &&
    isOpaqueIntrospectionEnabled(env)
  )
}

function mcpAuthJwtOnlyMissingJwks(): AuthdogMcpAuthResult {
  return {
    ok: false,
    status: 401,
    message:
      "MCP_JWT_ONLY is enabled but no JWKS URL is available. Set AUTHDOG_OIDC_ISSUER (JWKS is derived from OIDC discovery or {issuer}/.well-known/jwks.json) or set JWKS_URI.",
  }
}

function mcpAuthMissingVerificationConfig(): AuthdogMcpAuthResult {
  return {
    ok: false,
    status: 401,
    message:
      "This MCP server is missing token verification settings. Set AUTHDOG_OIDC_ISSUER (JWKS is derived automatically) or JWKS_URI for JWT access tokens, or for opaque tokens set AUTHDOG_INTROSPECTION_CLIENT_ID, AUTHDOG_INTROSPECTION_CLIENT_SECRET, and MCP_ALLOW_OPAQUE_INTROSPECTION=true. See examples/mcp-auth-sample README.",
  }
}

function mcpAuthJwtFailedNoIntrospection(): AuthdogMcpAuthResult {
  return {
    ok: false,
    status: 401,
    message:
      "Access token could not be verified as a JWT. For opaque access tokens, set AUTHDOG_INTROSPECTION_CLIENT_ID, AUTHDOG_INTROSPECTION_CLIENT_SECRET, and MCP_ALLOW_OPAQUE_INTROSPECTION=true on the worker.",
  }
}

function mcpAuthJwtVerificationFailed(
  env: AuthdogMcpEnv,
  _jwtError: unknown,
): AuthdogMcpAuthResult {
  if (isJwtOnlyMode(env)) {
    return {
      ok: false,
      status: 401,
      message: "Access token could not be verified as a JWT",
    }
  }
  return mcpAuthJwtFailedNoIntrospection()
}

type ClaimPolicy = {
  expectedIssuers: string[]
  audiences: string[]
  requiredScopes: string | undefined
  issuerOpts: { devMode: boolean; allowEnvSubIssuers: boolean }
}

/**
 * iss / aud / scope checks shared by the JWT and introspection paths. The
 * signature (or introspection `active`) is already proven by the caller.
 */
function acceptClaims(
  token: string,
  claims: AuthdogMcpClaims,
  policy: ClaimPolicy,
): AuthdogMcpAuthResult {
  if (!matchesIssuer(claims.iss, policy.expectedIssuers, policy.issuerOpts)) {
    return { ok: false, status: 401, message: "Token issuer mismatch" }
  }
  if (!matchesAudience(claims.aud, policy.audiences)) {
    return { ok: false, status: 401, message: "Token audience mismatch" }
  }
  const scopeError = hasRequiredScopes(claims, policy.requiredScopes)
  if (scopeError) {
    return { ok: false, status: 403, message: scopeError }
  }
  return { ok: true, token, claims }
}

export async function authenticateRequest(
  request: Request,
  env: AuthdogMcpEnv,
): Promise<AuthdogMcpAuthResult> {
  const token = readBearerToken(request, env)
  if (!token) {
    return {
      ok: false,
      status: 401,
      message: "Missing Authorization: Bearer <token>",
    }
  }

  try {
    const configuredIssuer = env.AUTHDOG_OIDC_ISSUER?.trim()
    const configuredJwksUri = env.JWKS_URI?.trim()
    const audiences = parseAudiences(env.AUTHDOG_OIDC_AUDIENCE)
    const devMode = isDevMode(env)
    const allowEnvSubIssuers = allowsEnvSubIssuers(env)
    const issuerOpts = { devMode, allowEnvSubIssuers }

    // When the token is minted by another Authdog environment on the same
    // identity host, verify against that env's JWKS (keys differ per env).
    const peekedIss = peekJwtPayload(token)?.iss
    const tokenIssuer =
      typeof peekedIss === "string" ? trimTrailingSlashes(peekedIss) : ""
    const useTokenIssuerJwks = Boolean(
      tokenIssuer &&
        configuredIssuer &&
        matchesIssuer(tokenIssuer, [configuredIssuer], issuerOpts) &&
        normalizeLocalIssuer(tokenIssuer, devMode) !==
          normalizeLocalIssuer(trimTrailingSlashes(configuredIssuer), devMode),
    )
    const effectiveIssuer = useTokenIssuerJwks ? tokenIssuer : configuredIssuer

    let discovery: DiscoveryCacheEntry | undefined
    if (effectiveIssuer) {
      discovery = await resolveOidcDiscovery(effectiveIssuer, devMode)
    }

    const trimmedIssuer = effectiveIssuer
      ? trimTrailingSlashes(effectiveIssuer)
      : ""
    // Discovery metadata sometimes omits jwks_uri; Authdog identity always serves JWKS here.
    const jwksUri =
      (!useTokenIssuerJwks ? configuredJwksUri : undefined) ||
      discovery?.jwksUri ||
      (trimmedIssuer ? `${trimmedIssuer}/.well-known/jwks.json` : undefined)

    // Derive the introspection endpoint (env takes priority, discovery is fallback)
    const resolvedIntrospectionEndpoint =
      env.AUTHDOG_INTROSPECTION_ENDPOINT?.trim() ||
      discovery?.introspectionEndpoint

    const expectedIssuers = [
      configuredIssuer,
      effectiveIssuer,
      discovery?.issuer,
      // Include the origin of the introspection endpoint so tokens whose `iss`
      // points to the token server (not the OIDC discovery server) still pass.
      resolvedIntrospectionEndpoint
        ? new URL(resolvedIntrospectionEndpoint).origin
        : undefined,
    ].filter(Boolean) as string[]

    const policy: ClaimPolicy = {
      expectedIssuers,
      audiences,
      requiredScopes: env.MCP_REQUIRED_SCOPES,
      issuerOpts,
    }

    if (jwksUri) {
      try {
        // Signature via JWKS; iss/aud validated manually (env-scoped iss, URL aud normalization).
        const { payload } = await verifyTokenWithPublicKey(token, null, {
          jwksUri,
        })
        return acceptClaims(token, payload as AuthdogMcpClaims, policy)
      } catch (jwtError) {
        if (!introspectionAllowed(env)) {
          return mcpAuthJwtVerificationFailed(env, jwtError)
        }
        const claims = await introspectToken(token, env, discovery)
        return acceptClaims(token, claims, policy)
      }
    }

    if (isJwtOnlyMode(env)) {
      return mcpAuthJwtOnlyMissingJwks()
    }

    if (!introspectionAllowed(env)) {
      if (!canIntrospect(env)) {
        return mcpAuthMissingVerificationConfig()
      }
      return {
        ok: false,
        status: 401,
        message:
          'Opaque introspection is disabled (MCP_ALLOW_OPAQUE_INTROSPECTION is not "true"). Delete stale AUTHDOG_INTROSPECTION_* secrets in the Cloudflare dashboard if this worker should only verify JWTs, or enable opaque introspection with valid credentials.',
      }
    }
    const claims = await introspectToken(token, env, discovery)
    return acceptClaims(token, claims, policy)
  } catch (error) {
    return {
      ok: false,
      status: 401,
      message: error instanceof Error ? error.message : "Invalid token",
    }
  }
}

/** Test/hook helper: clear the in-memory OIDC discovery cache. */
export function __clearDiscoveryCache() {
  discoveryCache.clear()
  discoveryInflight.clear()
}

export function responseJson(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  })
}

export function buildProtectedResourceMetadata(
  request: Request,
  env: AuthdogMcpEnv,
) {
  const baseUrl = new URL(request.url).origin
  const authorizationServer = env.AUTHDOG_OIDC_ISSUER?.trim()

  return {
    resource: env.MCP_PROTECTED_RESOURCE?.trim() || `${baseUrl}/mcp`,
    // RFC 9728 makes this optional. An empty array would tell MCP clients that
    // discovery succeeded with nowhere to log in, so omit it until an issuer
    // is configured.
    ...(authorizationServer
      ? { authorization_servers: [authorizationServer] }
      : {}),
    scopes_supported: parseSupportedScopes(env),
    bearer_methods_supported: ["header"],
  }
}

export function attachAuthdogContext(
  ctx: WaitUntilContext,
  auth: AuthdogMcpAuthSuccess,
) {
  ;(ctx as any).props = {
    authdog: { token: auth.token, claims: auth.claims },
  }
}
