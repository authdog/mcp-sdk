import { type AuthdogMcpClaims, getClaimScopes } from "./auth.js"
import {
  apiCredentials,
  BoundedCache,
  fetchWithTimeout,
  flagEnabled,
  SingleFlight,
  splitList,
} from "./internal/env.js"
import { type McpWireEvent, postMcpEvents } from "./internal/events.js"

/**
 * Runtime trust-store enforcement for an MCP server.
 *
 * After `authenticateRequest` proves the token is validly signed, this checks
 * the caller against the Authdog trust store (an environment-scoped registry of
 * non-human identities): is this subject still `verified` (not revoked), and is
 * the requested scope within what the entry permits? The entry is fetched from
 * `GET {AUTHDOG_API_BASE_URL}/v1/mcp/trust-store/resolve?subject=…` using the
 * environment API secret (`adenv_`), and cached briefly.
 *
 * Modes (`MCP_TRUST_STORE_MODE`):
 *   - `off`     (default), no enforcement; non-breaking for existing servers.
 *   - `monitor`, resolve + return the decision, but never deny.
 *   - `enforce`, deny unless the entry is verified and the scopes are allowed.
 *
 * Availability: results cache for `CACHE_TTL_MS`; a stale entry is served for up
 * to `STALE_TTL_MS` if the control plane is unreachable, after which enforce
 * mode fails closed (set `MCP_TRUST_STORE_FAIL_OPEN=true` to soft-launch).
 */
export interface AuthdogTrustStoreEnv {
  MCP_TRUST_STORE_MODE?: string
  AUTHDOG_ENV_API_SECRET?: string
  AUTHDOG_API_BASE_URL?: string
  MCP_TRUST_STORE_FAIL_OPEN?: string
  MCP_TELEMETRY?: string
}

export type TrustStoreMode = "off" | "monitor" | "enforce"

export interface TrustStoreEntry {
  id: string
  subject: string | null
  identityType: string | null
  verificationStatus: string
  allowedScopes: string[] | null
  toolManifestHash?: string | null
  rateLimitPerMinute?: number | null
  callBudget?: number | null
}

export interface TrustStoreDecision {
  ok: boolean
  mode: TrustStoreMode
  status?: number
  message?: string
  entry?: TrustStoreEntry | null
}

const CACHE_TTL_MS = 60 * 1000
const STALE_TTL_MS = 5 * 60 * 1000
const RESOLVE_TIMEOUT_MS = 3000
const CACHE_MAX_SUBJECTS = 10_000

type CacheRecord = {
  entry: TrustStoreEntry | null
  fetchedAtMs: number
}

type Resolved = { entry: TrustStoreEntry | null; stale: boolean } | null

const cache = new BoundedCache<CacheRecord>(CACHE_MAX_SUBJECTS)
const inflight = new SingleFlight<Resolved>()

const mode = (env: AuthdogTrustStoreEnv): TrustStoreMode => {
  const raw = String(env.MCP_TRUST_STORE_MODE ?? "off").toLowerCase()
  return raw === "enforce" || raw === "monitor" ? raw : "off"
}

const failOpen = (env: AuthdogTrustStoreEnv): boolean =>
  flagEnabled(env.MCP_TRUST_STORE_FAIL_OPEN)

const parseScopeList = (value: unknown): string[] | null => {
  if (Array.isArray(value)) return value.map(String)
  if (typeof value === "string" && value.trim()) {
    try {
      const parsed = JSON.parse(value)
      if (Array.isArray(parsed)) return parsed.map(String)
    } catch {
      return splitList(value)
    }
  }
  return null
}

const asNumber = (value: unknown): number | null =>
  typeof value === "number" && Number.isFinite(value) ? value : null

/** Normalize a raw resolve payload into a `TrustStoreEntry`. */
function toEntry(raw: Record<string, unknown> | null): TrustStoreEntry | null {
  if (!raw) return null
  return {
    id: String(raw.id),
    subject: typeof raw.subject === "string" ? raw.subject : null,
    identityType:
      typeof raw.identityType === "string" ? raw.identityType : null,
    verificationStatus: String(raw.verificationStatus ?? "unverified"),
    allowedScopes: parseScopeList(raw.allowedScopes),
    toolManifestHash:
      typeof raw.toolManifestHash === "string" ? raw.toolManifestHash : null,
    rateLimitPerMinute: asNumber(raw.rateLimitPerMinute),
    callBudget: asNumber(raw.callBudget),
  }
}

/** The subject to look up: prefer explicit machine-identity claims over `sub`. */
export function trustSubjectFromClaims(
  claims: AuthdogMcpClaims,
): string | null {
  for (const key of ["trust_subject", "client_id", "sub"] as const) {
    const value = claims[key]
    if (typeof value === "string" && value) return value
  }
  return null
}

async function resolveEntry(
  subject: string,
  env: AuthdogTrustStoreEnv,
): Promise<Resolved> {
  const now = Date.now()
  const cached = cache.get(subject)
  if (cached && now - cached.fetchedAtMs < CACHE_TTL_MS) {
    return { entry: cached.entry, stale: false }
  }
  const staleFallback = (): Resolved =>
    cached && now - cached.fetchedAtMs < STALE_TTL_MS
      ? { entry: cached.entry, stale: true }
      : null

  const credentials = apiCredentials(env)
  if (!credentials) {
    // Misconfigured: treat like an outage so mode/fail-open policy decides.
    return staleFallback()
  }

  // Coalesce a burst of calls for one subject into a single resolve.
  return inflight.run(subject, async () => {
    try {
      const url = `${credentials.base}/v1/mcp/trust-store/resolve?subject=${encodeURIComponent(subject)}`
      const response = await fetchWithTimeout(
        url,
        {
          headers: {
            Authorization: `Bearer ${credentials.secret}`,
            Accept: "application/json",
          },
        },
        RESOLVE_TIMEOUT_MS,
      )
      if (!response.ok) throw new Error(`resolve failed (${response.status})`)
      const body = (await response.json()) as {
        entry?: Record<string, unknown> | null
      }
      const entry = toEntry(body?.entry ?? null)
      cache.set(subject, { entry, fetchedAtMs: Date.now() })
      return { entry, stale: false }
    } catch {
      return staleFallback()
    }
  })
}

async function emitTrustViolation(
  env: AuthdogTrustStoreEnv,
  claims: AuthdogMcpClaims,
  decision: TrustStoreDecision,
): Promise<void> {
  if (!flagEnabled(env.MCP_TELEMETRY)) return
  await postMcpEvents<McpWireEvent>(env, [
    {
      eventType: "MCP_TRUST_VIOLATION",
      subject: trustSubjectFromClaims(claims) ?? undefined,
      trustEntryId: decision.entry?.id,
      decision: "deny",
      reason: decision.message,
    },
  ])
}

/**
 * Enforce the trust store for an authenticated request's claims. Call after
 * `authenticateRequest` succeeds.
 */
export async function checkTrustStore(
  claims: AuthdogMcpClaims,
  env: AuthdogTrustStoreEnv,
): Promise<TrustStoreDecision> {
  const activeMode = mode(env)
  const deny = async (decision: TrustStoreDecision) => {
    await emitTrustViolation(env, claims, decision)
    return decision
  }

  if (activeMode === "off") {
    return { ok: true, mode: activeMode }
  }

  const subject = trustSubjectFromClaims(claims)
  if (!subject) {
    return activeMode === "enforce"
      ? deny({
          ok: false,
          mode: activeMode,
          status: 403,
          message: "No trust-store subject on the token",
        })
      : { ok: true, mode: activeMode }
  }

  const resolved = await resolveEntry(subject, env)

  // Control plane unreachable and no usable cache.
  if (resolved === null) {
    if (activeMode === "enforce" && !failOpen(env)) {
      return deny({
        ok: false,
        mode: activeMode,
        status: 503,
        message: "Trust store unavailable",
      })
    }
    return { ok: true, mode: activeMode }
  }

  const { entry } = resolved
  if (!entry) {
    return activeMode === "enforce"
      ? deny({
          ok: false,
          mode: activeMode,
          status: 403,
          message: `Subject "${subject}" is not in the trust store`,
          entry: null,
        })
      : { ok: true, mode: activeMode, entry: null }
  }

  if (entry.verificationStatus !== "verified") {
    return activeMode === "enforce"
      ? deny({
          ok: false,
          mode: activeMode,
          status: 403,
          message: `Subject "${subject}" is ${entry.verificationStatus}`,
          entry,
        })
      : { ok: true, mode: activeMode, entry }
  }

  // Scope ceiling: token scopes must be within the entry's allowed scopes.
  if (entry.allowedScopes && entry.allowedScopes.length > 0) {
    const tokenScopes = getClaimScopes(claims as Record<string, unknown>)
    const disallowed = tokenScopes.filter(
      (scope) => !entry.allowedScopes?.includes(scope),
    )
    if (disallowed.length > 0 && activeMode === "enforce") {
      return deny({
        ok: false,
        mode: activeMode,
        status: 403,
        message: `Scopes not permitted for this identity: ${disallowed.join(", ")}`,
        entry,
      })
    }
  }

  return { ok: true, mode: activeMode, entry }
}

/** Test/hook helper: clear the in-memory resolve cache. */
export function __clearTrustStoreCache() {
  cache.clear()
  inflight.clear()
}
