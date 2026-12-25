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
 * Modes:
 *   - `off`    , no check (returns allow).
 *   - `monitor`, evaluate + return the decision, but always allow.
 *   - `enforce`, deny when the PDP denies, times out, or is unreachable.
 *
 * `MCP_AUTHZ_MODE` pins the mode on this server. Left unset, the server
 * follows the environment's mode in the Authdog console, which arrives with
 * each decision. Until the first decision arrives the mode is `monitor`; after
 * that the last mode seen holds, also while Authdog is unreachable.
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

/**
 * Where the active mode came from: `MCP_AUTHZ_MODE` on this server, the
 * Authdog console, or neither yet.
 */
export type AuthzModeSource = "server" | "console" | "default"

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
  modeSource: AuthzModeSource
  /**
   * True when `enforce` refuses this call. In `monitor` the call still runs,
   * and this is what would have happened.
   */
  wouldRefuse: boolean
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

type ConsoleMode = "monitor" | "enforce"
/** Last mode the console sent, per Authdog environment credential. */
const consoleModes = new BoundedCache<ConsoleMode>(1_000)

/** Sent when a token names no agent, so the PDP can still answer. */
const NO_SUBJECT = "(no subject)"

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

/** The mode pinned on this server, or null to follow the console. */
const pinnedMode = (env: AuthdogAuthzEnv): AuthzMode | null => {
  const raw = String(env.MCP_AUTHZ_MODE ?? "")
    .trim()
    .toLowerCase()
  return raw === "off" || raw === "monitor" || raw === "enforce" ? raw : null
}

/** Two environments must never share a cached decision or a mode. */
const credentialKey = (env: AuthdogAuthzEnv): string => {
  const credentials = apiCredentials(env)
  return credentials ? `${credentials.base}|${credentials.secret}` : ""
}

const activeModeFor = (
  env: AuthdogAuthzEnv,
): { mode: AuthzMode; modeSource: AuthzModeSource } => {
  const pinned = pinnedMode(env)
  if (pinned) return { mode: pinned, modeSource: "server" }
  const fromConsole = consoleModes.get(credentialKey(env))
  return fromConsole
    ? { mode: fromConsole, modeSource: "console" }
    : { mode: "monitor", modeSource: "default" }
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
      context?: {
        reason_admin?: { reason_code?: string }
        metadata?: { enforcement_mode?: string }
      }
    }
    const sent = body?.context?.metadata?.enforcement_mode
    if (sent === "monitor" || sent === "enforce") {
      consoleModes.set(credentialKey(env), sent)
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
  const pinned = pinnedMode(env)
  if (pinned === "off") {
    return { ok: true, mode: "off", modeSource: "server", wouldRefuse: false }
  }

  const subject = trustSubjectFromClaims(input.claims)
  // With the mode pinned there is nothing to ask about a token without a
  // subject. Otherwise ask anyway: the answer carries the console's mode.
  if (!subject && pinned) {
    return settle(env, {
      refuse: true,
      reasonCode: "no_subject",
      status: 403,
      message: "No agent subject on the token",
    })
  }

  const resourceId = `${input.serverId}/${input.tool}`
  const cacheKey = [credentialKey(env), subject ?? "", resourceId].join("::")
  const cached = cache.get(cacheKey)
  const now = Date.now()
  let result: { decision: boolean; reasonCode?: string } | null =
    cached && now - cached.atMs < CACHE_TTL_MS
      ? { decision: cached.decision, reasonCode: cached.reasonCode }
      : null

  if (!result) {
    result = await evaluate(subject ?? NO_SUBJECT, resourceId, input, env)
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

  if (!subject) {
    return settle(env, {
      refuse: true,
      reasonCode: "no_subject",
      status: 403,
      message: "No agent subject on the token",
    })
  }

  // PDP unreachable / timed out.
  if (!result) {
    return settle(env, {
      refuse: true,
      reasonCode: "decision_unavailable",
      status: 503,
      message: "Authorization service unavailable",
    })
  }

  const pending = result.reasonCode === "approval_pending"
  return settle(env, {
    refuse: !result.decision || pending,
    decision: result.decision,
    reasonCode: result.reasonCode,
    status: 403,
    message: pending
      ? "Approval required before this tool can run"
      : "Tool call not permitted",
  })
}

/** Apply the active mode to an outcome. Only `enforce` refuses. */
function settle(
  env: AuthdogAuthzEnv,
  outcome: {
    refuse: boolean
    decision?: boolean
    reasonCode?: string
    status: number
    message: string
  },
): AuthzDecision {
  const active = activeModeFor(env)
  const ok = !(active.mode === "enforce" && outcome.refuse)
  return {
    ok,
    ...active,
    wouldRefuse: outcome.refuse,
    ...(outcome.decision === undefined ? {} : { decision: outcome.decision }),
    reasonCode: outcome.reasonCode,
    ...(ok ? {} : { status: outcome.status, message: outcome.message }),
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
      extra?: { durationMs?: number; errorClass?: string },
    ) =>
      options?.telemetry?.recordToolCall(claims, {
        eventType,
        serverId,
        toolName: tool,
        trustEntryId:
          typeof claims.trust_entry_id === "string"
            ? claims.trust_entry_id
            : undefined,
        decision: decision.wouldRefuse ? "deny" : "permit",
        reason: decision.reasonCode,
        enforcementMode: decision.mode,
        modeSource: decision.modeSource,
        argumentsDigest: digest,
        ...extra,
      })

    if (!decision.ok) {
      emit("MCP_TOOL_DENIED")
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

/** Test/hook helper: clear the in-memory decisions and console modes. */
export function __clearAuthzCache() {
  cache.clear()
  consoleModes.clear()
}
