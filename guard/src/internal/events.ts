import { apiCredentials, fetchWithTimeout } from "./env.js"

/** Wire shape accepted by `POST /v1/mcp/events`. Kept loose on purpose. */
export type McpWireEvent = { eventType: string; [key: string]: unknown }

export const EVENTS_MAX_BATCH = 50
const EVENTS_TIMEOUT_MS = 3000

/**
 * Best-effort delivery of MCP runtime events to Authdog. Splits into batches
 * of `EVENTS_MAX_BATCH` so nothing is silently dropped, and never throws:
 * telemetry must not fail a tool call.
 */
export async function postMcpEvents<E extends { eventType: string }>(
  env: { AUTHDOG_API_BASE_URL?: string; AUTHDOG_ENV_API_SECRET?: string },
  events: readonly E[],
): Promise<void> {
  if (events.length === 0) return
  const credentials = apiCredentials(env)
  if (!credentials) return
  const url = `${credentials.base}/v1/mcp/events`
  for (let i = 0; i < events.length; i += EVENTS_MAX_BATCH) {
    const batch = events.slice(i, i + EVENTS_MAX_BATCH)
    try {
      await fetchWithTimeout(
        url,
        {
          method: "POST",
          headers: {
            Authorization: `Bearer ${credentials.secret}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ events: batch }),
        },
        EVENTS_TIMEOUT_MS,
      )
    } catch {
      // Telemetry is best-effort, never surface a delivery error to the tool.
    }
  }
}
