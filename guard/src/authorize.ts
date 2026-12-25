import type { AuthdogMcpClaims } from "./auth.js"
import { apiCredentials, BoundedCache, fetchWithTimeout } from "./internal/env.js"
import type { AuthdogTelemetry } from "./telemetry.js"
import { trustSubjectFromClaims } from "./trustStore.js"

/**
 * Per-tool authorization for an MCP server, backed by Authdog's AuthZEN PDP.
 *
 * After `authenticateRequest` + `checkTrustStore`, ask the PDP whether this
 * agent may invoke a specific tool. The decision request is
 * `POST {AUTHDOG_API_BASE_URL}/access/v1/evaluation` authed by the environment
 * API secret (`adenv_`), the same secret the trust-store resolve uses.
 *
 * Modes (`MCP_AUTHZ_MODE`):
 *   - `off`    , no check (returns allow).
 *   - `monitor` (default), evaluate + return the decision, but always allow.
 *   - `enforce`, deny when the PDP denies, times out, or is unreachable.
 *
 * Decisions cache for 30s per (subject, tool); a hard `TIMEOUT_MS` bounds the
 * PDP round-trip so a slow control plane never stalls a tool call.
 */
export interface AuthdogAuthzEnv {
  MCP_AUTHZ_MODE?: string
  AUTHDOG_ENV_API_SECRET?: string
  AUTHDOG_API_BASE_URL?: string
}

export type AuthzMode = "off" | "monitor" | "enforce"

export interface ToolCallInput {
  /** Verified token claims from authenticateRequest. */
  claims: AuthdogMcpClaims
  /** MCP server id this tool belongs to (part of the resource id). */
  serverId: string
  /** Tool name being invoked. */
  tool: string
  /** Optional extra context forwarded to the PDP (ip, arguments_digest, …). */
  context?: Record<string, unknown>
}

export interface AuthzDecision {
  ok: boolean
  mode: AuthzMode
  /** The PDP's raw decision, when one was obtained. */
  decision?: boolean
  reasonCode?: string
  status?: number
  message?: string
}

const CACHE_TTL_MS = 30 * 1000
const TIMEOUT_MS = 1500
const CACHE_MAX_DECISIONS = 10_000

type CacheRecord = { decision: boolean; reasonCode?: string; atMs: number }
const cache = new BoundedCache<CacheRecord>(CACHE_MAX_DECISIONS)

/**
 * Thrown by {@link withAuthdogToolGuard} when a call is denied. Carries the
 * HTTP-ish `status` and the PDP `reasonCode` so adapters can map it to a
 * JSON-RPC error or an HTTP response without string-matching the message.
 */
export class AuthdogMcpToolError extends Error {
  readonly status: number
  readonly reasonCode?: string
  readonly decision: AuthzDecision

  constructor(decision: AuthzDecision) {
    super(decision.message ?? "Tool call not permitted")
    this.name = "AuthdogMcpToolError"
    this.status = decision.status ?? 403
    this.reasonCode = decision.reasonCode
    this.decision = decision
  }
}

const mode = (env: AuthdogAuthzEnv): AuthzMode => {
  const raw = String(env.MCP_AUTHZ_MODE ?? "monitor").toLowerCase()
  return raw === "off" || raw === "enforce" ? raw : "monitor"
}

async function evaluate(
  subject: string,
  resourceId: string,
  input: ToolCallInput,
  env: AuthdogAuthzEnv,
): Promise<{ decision: boolean; reasonCode?: string } | null> {
  const credentials = apiCredentials(env)
  if (!credentials) return null

  try {
    const response = await fetchWithTimeout(
      `${credentials.base}/access/v1/evaluation`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${credentials.secret}`,
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify({
          subject: { type: "agent", id: subject },
          action: { name: "tools/call" },
          resource: { type: "mcp_tool", id: resourceId },
          ...(input.context ? { context: input.context } : {}),
        }),
      },
      TIMEOUT_MS,
    )
    if (!response.ok) return null
    const body = (await response.json()) as {
      decision?: boolean
      context?: { reason_admin?: { reason_code?: string } }
    }
    return {
      decision: Boolean(body?.decision),
      reasonCode: body?.context?.reason_admin?.reason_code,
    }
  } catch {
    return null
  }
}

/** Ask the PDP whether the agent in `claims` may call `serverId/tool`. */
export async function authorizeToolCall(
  input: ToolCallInput,
  env: AuthdogAuthzEnv,
): Promise<AuthzDecision> {
  const activeMode = mode(env)
  if (activeMode === "off") return { ok: true, mode: activeMode }

  const subject = trustSubjectFromClaims(input.claims)
  const resourceId = `${input.serverId}/${input.tool}`
  if (!subject) {
    return activeMode === "enforce"
      ? {
          ok: false,
          mode: activeMode,
          status: 403,
          message: "No agent subject on the token",
        }
      : { ok: true, mode: activeMode }
  }

  const cacheKey = `${subject}::${resourceId}`
  const cached = cache.get(cacheKey)
  const now = Date.now()
  let result: { decision: boolean; reasonCode?: string } | null =
    cached && now - cached.atMs < CACHE_TTL_MS
      ? { decision: cached.decision, reasonCode: cached.reasonCode }
      : null

  if (!result) {
    result = await evaluate(subject, resourceId, input, env)
    // Pending and timeout must not stick: the next call has to see the
    // human's decision. A cached deny would hide an approval for 30s.
    const sticky =
      result &&
      result.reasonCode !== "approval_pending" &&
      result.reasonCode !== "approval_timeout"
    if (sticky && result) {
      cache.set(cacheKey, { ...result, atMs: now })
    }
  }

  // PDP unreachable / timed out.
  if (!result) {
    return activeMode === "enforce"
      ? {
          ok: false,
          mode: activeMode,
          status: 503,
          message: "Authorization service unavailable",
        }
      : { ok: true, mode: activeMode }
  }

  const pending = result.reasonCode === "approval_pending"
  // Enforce fails closed on pending. Monitor still records the decision.
  const ok = activeMode === "enforce" ? result.decision && !pending : true
  return {
    ok,
    mode: activeMode,
    decision: result.decision,
    reasonCode: result.reasonCode,
    ...(ok
      ? {}
      : {
          status: 403,
          message: pending
            ? "Approval required before this tool can run"
            : "Tool call not permitted",
        }),
  }
}

/**
 * Wrap a tool handler so it is authorized (and, when provided, its call is
 * recorded) before running. In `monitor` mode a denied decision still runs the
 * handler but the decision is available to `onDecision` for logging.
 */
export function withAuthdogToolGuard<Args, Result>(
  serverId: string,
  tool: string,
  env: AuthdogAuthzEnv,
  handler: (args: Args, claims: AuthdogMcpClaims) => Promise<Result>,
  options?: {
    onDecision?: (decision: AuthzDecision) => void | Promise<void>
    contextFrom?: (args: Args) => Record<string, unknown>
    /** When set, the guard records tool-call telemetry automatically. */
    telemetry?: AuthdogTelemetry
    /** Digest of the tool arguments (never the raw args) for the event. */
    argumentsDigestFrom?: (args: Args) => string | undefined
  },
): (args: Args, claims: AuthdogMcpClaims) => Promise<Result> {
  return async (args, claims) => {
    const decision = await authorizeToolCall(
      {
        claims,
        serverId,
        tool,
        context: options?.contextFrom?.(args),
      },
      env,
    )
    if (options?.onDecision) await options.onDecision(decision)

    const digest = options?.argumentsDigestFrom?.(args)
    const emit = (
      eventType: "MCP_TOOL_INVOKED" | "MCP_TOOL_DENIED" | "MCP_TOOL_FAILED",
      extra?: { reason?: string; durationMs?: number; errorClass?: string },
    ) =>
      options?.telemetry?.recordToolCall(claims, {
        eventType,
        serverId,
        toolName: tool,
        trustEntryId:
          typeof claims.trust_entry_id === "string"
            ? claims.trust_entry_id
            : undefined,
        decision: decision.decision === false ? "deny" : "permit",
        argumentsDigest: digest,
        ...extra,
      })

    if (!decision.ok) {
      emit("MCP_TOOL_DENIED", { reason: decision.reasonCode })
      throw new AuthdogMcpToolError(decision)
    }

    const startedAt = Date.now()
    try {
      const result = await handler(args, claims)
      emit("MCP_TOOL_INVOKED", { durationMs: Date.now() - startedAt })
      return result
    } catch (error) {
      emit("MCP_TOOL_FAILED", {
        durationMs: Date.now() - startedAt,
        errorClass: error instanceof Error ? error.constructor.name : "Error",
      })
      throw error
    }
  }
}

/** Test/hook helper: clear the in-memory decision cache. */
export function __clearAuthzCache() {
  cache.clear()
}
