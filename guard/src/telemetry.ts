import type { AuthdogMcpClaims } from "./auth.js"
import { apiCredentials, flagEnabled } from "./internal/env.js"
import { postMcpEvents } from "./internal/events.js"
import { trustSubjectFromClaims } from "./trustStore.js"

/**
 * MCP tool-call telemetry emitter.
 *
 * Batches runtime events and flushes them to
 * `POST {AUTHDOG_API_BASE_URL}/v1/mcp/events` using the environment API secret
 * (`adenv_`). They show up with your other Authdog events and go to any SIEM
 * channel you subscribed. Enable with `MCP_TELEMETRY=true`.
 *
 * Never emits raw tool arguments, pass a precomputed `argumentsDigest`.
 */
export interface AuthdogTelemetryEnv {
  MCP_TELEMETRY?: string
  AUTHDOG_ENV_API_SECRET?: string
  AUTHDOG_API_BASE_URL?: string
}

export type McpEventType =
  | "MCP_TOOL_INVOKED"
  | "MCP_TOOL_DENIED"
  | "MCP_TOOL_FAILED"
  | "MCP_AUTH_DENIED"
  | "MCP_TRUST_VIOLATION"

export interface McpToolEvent {
  eventType: McpEventType
  serverId?: string
  toolName?: string
  subject?: string
  trustEntryId?: string
  decision?: string
  reason?: string
  /** Mode the guard was in: "off", "monitor" or "enforce". */
  enforcementMode?: string
  /** What set that mode: "server", "console" or "default". */
  modeSource?: string
  durationMs?: number
  errorClass?: string
  argumentsDigest?: string
  actChain?: unknown
  remoteIp?: string
  userAgent?: string
  timestamp?: string
}

export interface AuthdogTelemetry {
  /** Buffer an event. Stamps `timestamp` with the current time when absent. */
  record: (event: McpToolEvent) => void
  /** Send every buffered event now. Safe to call concurrently. */
  flush: () => Promise<void>
  /** Whether events are actually being sent (flag on + credentials present). */
  readonly enabled?: boolean
  /** Number of events waiting for the next flush. */
  readonly pending?: number
  /** Convenience: derive subject/act from claims, then record. */
  recordToolCall: (
    claims: AuthdogMcpClaims,
    event: Omit<McpToolEvent, "subject" | "actChain">,
  ) => void
}

const FLUSH_EVERY = 20
/** Hard ceiling on buffered events; beyond it the oldest are dropped. */
const MAX_BUFFER = 1000

const isEnabled = (env: AuthdogTelemetryEnv): boolean =>
  flagEnabled(env.MCP_TELEMETRY) && apiCredentials(env) !== null

/**
 * Create a telemetry emitter bound to an environment. Call `flush()` from your
 * worker's `ctx.waitUntil` (or after handling a request) to send buffered
 * events; `record()` auto-flushes once the buffer reaches `FLUSH_EVERY`.
 * Delivery is batched (50 per request), bounded by a timeout, and never throws.
 */
export function createAuthdogTelemetry(
  env: AuthdogTelemetryEnv,
): AuthdogTelemetry {
  const enabled = isEnabled(env)
  let buffer: McpToolEvent[] = []

  const flush = async () => {
    if (buffer.length === 0) return
    const batch = buffer
    buffer = []
    await postMcpEvents(env, batch)
  }

  const record = (event: McpToolEvent) => {
    if (!enabled) return
    buffer.push({
      ...event,
      timestamp: event.timestamp ?? new Date().toISOString(),
    })
    if (buffer.length > MAX_BUFFER) buffer.splice(0, buffer.length - MAX_BUFFER)
    if (buffer.length >= FLUSH_EVERY) void flush()
  }

  const recordToolCall: AuthdogTelemetry["recordToolCall"] = (
    claims,
    event,
  ) => {
    const actChain = claims?.act
    record({
      ...event,
      subject: trustSubjectFromClaims(claims) ?? undefined,
      ...(actChain ? { actChain } : {}),
    })
  }

  return {
    record,
    flush,
    recordToolCall,
    enabled,
    get pending() {
      return buffer.length
    },
  }
}
