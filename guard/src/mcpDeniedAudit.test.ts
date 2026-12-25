import { afterEach, describe, expect, it, vi } from "vitest"
import { __clearAuthzCache, authorizeToolCall } from "./authorize.js"
import { createAuthdogTelemetry } from "./telemetry.js"

const enabledEnv = {
  MCP_TELEMETRY: "true",
  AUTHDOG_API_BASE_URL: "https://api.authdog.com",
  AUTHDOG_ENV_API_SECRET: "adenv_test",
  MCP_AUTHZ_MODE: "enforce",
}

const claims = {
  client_id: "client:agent-1",
  scope: "mcp:invoke",
}

describe("MCP_TOOL_DENIED audit pipeline (SDK → ingest API)", () => {
  afterEach(() => {
    __clearAuthzCache()
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
  })

  it("posts MCP_TOOL_DENIED after AuthZEN denies a tool call", async () => {
    const fetchMock = vi.fn(
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(
          typeof input === "string" ? input : (input as Request).url,
        )
        if (url.includes("/access/v1/evaluation")) {
          return new Response(
            JSON.stringify({
              decision: false,
              context: {
                reason_admin: { reason_code: "tool_not_allowed" },
              },
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          )
        }
        if (url.includes("/v1/mcp/events")) {
          return new Response("{}", { status: 200 })
        }
        throw new Error(`unexpected fetch: ${url}`)
      },
    )
    vi.stubGlobal("fetch", fetchMock)

    const decision = await authorizeToolCall(
      { claims, serverId: "srv1", tool: "delete_repo" },
      enabledEnv,
    )
    expect(decision.ok).toBe(false)

    const telemetry = createAuthdogTelemetry(enabledEnv)
    telemetry.recordToolCall(claims, {
      eventType: "MCP_TOOL_DENIED",
      serverId: "srv1",
      toolName: "delete_repo",
      decision: "deny",
      reason: decision.reasonCode ?? "tool_not_allowed",
    })
    await telemetry.flush()

    const ingestCall = fetchMock.mock.calls.find((c) =>
      String(typeof c[0] === "string" ? c[0] : (c[0] as Request).url).includes(
        "/v1/mcp/events",
      ),
    )
    expect(ingestCall).toBeDefined()
    const body = JSON.parse((ingestCall![1] as RequestInit).body as string)
    expect(body.events[0].eventType).toBe("MCP_TOOL_DENIED")
    expect(body.events[0].toolName).toBe("delete_repo")
    expect(body.events[0].reason).toBe("tool_not_allowed")
  })
})
