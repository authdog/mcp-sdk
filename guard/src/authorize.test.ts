import { afterEach, describe, expect, it, vi } from "vitest"
import {
  __clearAuthzCache,
  AuthdogMcpToolError,
  authorizeToolCall,
  withAuthdogToolGuard,
} from "./authorize.js"

const baseEnv = {
  AUTHDOG_API_BASE_URL: "https://api.authdog.com",
  AUTHDOG_ENV_API_SECRET: "adenv_test",
}

const claims = { client_id: "client:agent-1", scope: "mcp:invoke" }

const stubDecision = (decision: boolean, reasonCode = "tool_grant") =>
  vi.stubGlobal(
    "fetch",
    vi.fn(
      async () =>
        new Response(
          JSON.stringify({
            decision,
            context: { reason_admin: { reason_code: reasonCode } },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
    ),
  )

describe("authorizeToolCall", () => {
  afterEach(() => {
    __clearAuthzCache()
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
  })

  it("is a no-op in off mode", async () => {
    const result = await authorizeToolCall(
      { claims, serverId: "srv1", tool: "read" },
      { ...baseEnv, MCP_AUTHZ_MODE: "off" },
    )
    expect(result.ok).toBe(true)
    expect(result.mode).toBe("off")
  })

  it("enforce: allows when the PDP permits", async () => {
    stubDecision(true)
    const result = await authorizeToolCall(
      { claims, serverId: "srv1", tool: "read" },
      { ...baseEnv, MCP_AUTHZ_MODE: "enforce" },
    )
    expect(result.ok).toBe(true)
    expect(result.decision).toBe(true)
  })

  it("enforce: fails closed on approval_pending and does not cache it", async () => {
    const fetchMock = vi.fn(
      async () =>
        new Response(
          JSON.stringify({
            decision: false,
            context: { reason_admin: { reason_code: "approval_pending" } },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
    )
    vi.stubGlobal("fetch", fetchMock)
    const env = { ...baseEnv, MCP_AUTHZ_MODE: "enforce" as const }
    const input = { claims, serverId: "srv1", tool: "write" }
    const first = await authorizeToolCall(input, env)
    const second = await authorizeToolCall(input, env)
    expect(first.ok).toBe(false)
    expect(first.message).toMatch(/Approval required/)
    expect(second.reasonCode).toBe("approval_pending")
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  it("enforce: denies when the PDP denies", async () => {
    stubDecision(false, "tool_not_allowed")
    const result = await authorizeToolCall(
      { claims, serverId: "srv1", tool: "delete" },
      { ...baseEnv, MCP_AUTHZ_MODE: "enforce" },
    )
    expect(result.ok).toBe(false)
    expect(result.status).toBe(403)
    expect(result.reasonCode).toBe("tool_not_allowed")
  })

  it("monitor: never denies but surfaces the PDP decision", async () => {
    stubDecision(false, "tool_not_allowed")
    const result = await authorizeToolCall(
      { claims, serverId: "srv1", tool: "delete" },
      { ...baseEnv, MCP_AUTHZ_MODE: "monitor" },
    )
    expect(result.ok).toBe(true)
    expect(result.decision).toBe(false)
  })

  it("enforce: denies when the PDP is unreachable", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new Error("down")
      }),
    )
    const result = await authorizeToolCall(
      { claims, serverId: "srv1", tool: "read" },
      { ...baseEnv, MCP_AUTHZ_MODE: "enforce" },
    )
    expect(result.ok).toBe(false)
    expect(result.status).toBe(503)
  })

  it("caches decisions per (subject, tool)", async () => {
    const fetchMock = vi.fn(
      async () =>
        new Response(JSON.stringify({ decision: true, context: {} }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
    )
    vi.stubGlobal("fetch", fetchMock)

    const env = { ...baseEnv, MCP_AUTHZ_MODE: "enforce" }
    await authorizeToolCall({ claims, serverId: "srv1", tool: "read" }, env)
    await authorizeToolCall({ claims, serverId: "srv1", tool: "read" }, env)
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })
})

describe("withAuthdogToolGuard", () => {
  afterEach(() => {
    __clearAuthzCache()
    vi.unstubAllGlobals()
  })

  it("enforce: throws before running the handler on deny", async () => {
    stubDecision(false, "tool_not_allowed")
    const handler = vi.fn(async () => "ran")
    const guarded = withAuthdogToolGuard(
      "srv1",
      "delete",
      { ...baseEnv, MCP_AUTHZ_MODE: "enforce" },
      handler,
    )
    const error = await guarded({}, claims).catch((e: unknown) => e)
    expect(error).toBeInstanceOf(AuthdogMcpToolError)
    const typed = error as AuthdogMcpToolError
    expect(typed.message).toContain("not permitted")
    expect(typed.status).toBe(403)
    expect(typed.reasonCode).toBe("tool_not_allowed")
    expect(typed.decision.decision).toBe(false)
    expect(handler).not.toHaveBeenCalled()
  })

  it("enforce: surfaces 503 on the error when the PDP is unreachable", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("down", { status: 502 })),
    )
    const guarded = withAuthdogToolGuard(
      "srv1",
      "read",
      { ...baseEnv, MCP_AUTHZ_MODE: "enforce" },
      async () => "ran",
    )
    const error = (await guarded({}, claims).catch(
      (e: unknown) => e,
    )) as AuthdogMcpToolError
    expect(error.status).toBe(503)
  })

  it("monitor: runs the handler but still reports the decision", async () => {
    stubDecision(false, "tool_not_allowed")
    const handler = vi.fn(async () => "ran")
    const decisions: unknown[] = []
    const guarded = withAuthdogToolGuard(
      "srv1",
      "delete",
      { ...baseEnv, MCP_AUTHZ_MODE: "monitor" },
      handler,
      { onDecision: (d) => void decisions.push(d) },
    )
    await expect(guarded({}, claims)).resolves.toBe("ran")
    expect(handler).toHaveBeenCalledOnce()
    expect(decisions).toHaveLength(1)
  })

  it("records an MCP_TOOL_INVOKED event on success via the telemetry hook", async () => {
    stubDecision(true)
    const recorded: any[] = []
    const telemetry = {
      record: () => {},
      flush: async () => {},
      recordToolCall: (_c: unknown, e: unknown) => void recorded.push(e),
    }
    const guarded = withAuthdogToolGuard(
      "srv1",
      "read",
      { ...baseEnv, MCP_AUTHZ_MODE: "enforce" },
      async () => "ok",
      { telemetry },
    )
    await guarded({}, claims)
    expect(recorded).toHaveLength(1)
    expect(recorded[0].eventType).toBe("MCP_TOOL_INVOKED")
    expect(recorded[0].toolName).toBe("read")
  })

  it("records an MCP_TOOL_DENIED event when enforce denies", async () => {
    stubDecision(false, "tool_not_allowed")
    const recorded: any[] = []
    const telemetry = {
      record: () => {},
      flush: async () => {},
      recordToolCall: (_c: unknown, e: unknown) => void recorded.push(e),
    }
    const guarded = withAuthdogToolGuard(
      "srv1",
      "delete",
      { ...baseEnv, MCP_AUTHZ_MODE: "enforce" },
      async () => "ok",
      { telemetry },
    )
    await expect(guarded({}, claims)).rejects.toThrow()
    expect(recorded[0].eventType).toBe("MCP_TOOL_DENIED")
    expect(recorded[0].reason).toBe("tool_not_allowed")
  })
})

/** Answers like the PDP does, with the console's mode when one is given. */
const stubPdp = (state: {
  decision: boolean
  reason?: string
  mode?: string
  down?: boolean
}) => {
  const fetchMock = vi.fn(async (_url: string, _init?: RequestInit) => {
    if (state.down) throw new Error("down")
    return new Response(
      JSON.stringify({
        decision: state.decision,
        context: {
          reason_admin: { reason_code: state.reason ?? "tool_not_allowed" },
          metadata: state.mode ? { enforcement_mode: state.mode } : {},
        },
      }),
      { status: 200 },
    )
  })
  vi.stubGlobal("fetch", fetchMock)
  return fetchMock
}

describe("mode set from the console", () => {
  afterEach(() => {
    __clearAuthzCache()
    vi.unstubAllGlobals()
    vi.useRealTimers()
  })

  const call = (tool: string, env: Record<string, string> = baseEnv) =>
    authorizeToolCall({ claims, serverId: "srv1", tool }, env)

  it("refuses the very first call when the console enforces", async () => {
    stubPdp({ decision: false, mode: "enforce" })
    expect(await call("delete")).toMatchObject({
      ok: false,
      mode: "enforce",
      modeSource: "console",
      wouldRefuse: true,
      status: 403,
    })
  })

  it("lets the call run while the console monitors, and says so", async () => {
    stubPdp({ decision: false, mode: "monitor" })
    expect(await call("delete")).toMatchObject({
      ok: true,
      mode: "monitor",
      modeSource: "console",
      wouldRefuse: true,
    })
  })

  it("applies a switch to decisions that are already cached", async () => {
    const state = { decision: false, mode: "monitor" }
    const fetchMock = stubPdp(state)
    expect((await call("delete")).ok).toBe(true)
    state.mode = "enforce"
    await call("other")
    expect((await call("delete")).ok).toBe(false)
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  it("picks up a switch once a cached decision expires", async () => {
    vi.useFakeTimers()
    const state = { decision: false, mode: "monitor" }
    stubPdp(state)
    expect((await call("delete")).ok).toBe(true)
    state.mode = "enforce"
    vi.advanceTimersByTime(31_000)
    expect((await call("delete")).ok).toBe(false)
  })

  it("a mode set on the server wins in both directions", async () => {
    stubPdp({ decision: false, mode: "enforce" })
    const monitored = await call("a", { ...baseEnv, MCP_AUTHZ_MODE: "monitor" })
    expect(monitored).toMatchObject({ ok: true, modeSource: "server" })
    __clearAuthzCache()
    stubPdp({ decision: false, mode: "monitor" })
    const enforced = await call("a", { ...baseEnv, MCP_AUTHZ_MODE: "enforce" })
    expect(enforced).toMatchObject({ ok: false, modeSource: "server" })
  })

  it("keeps enforcing when Authdog goes away", async () => {
    const state = { decision: true, mode: "enforce", down: false }
    stubPdp(state)
    expect((await call("read")).ok).toBe(true)
    state.down = true
    expect(await call("never-asked")).toMatchObject({
      ok: false,
      status: 503,
      reasonCode: "decision_unavailable",
    })
  })

  it("monitors when Authdog never answered", async () => {
    stubPdp({ decision: true, down: true })
    expect(await call("read")).toMatchObject({
      ok: true,
      mode: "monitor",
      modeSource: "default",
      wouldRefuse: true,
    })
  })

  it("refuses a token without an agent, even as the first call", async () => {
    stubPdp({ decision: false, reason: "subject_not_found", mode: "enforce" })
    const result = await authorizeToolCall(
      { claims: {}, serverId: "srv1", tool: "read" },
      baseEnv,
    )
    expect(result).toMatchObject({ ok: false, reasonCode: "no_subject" })
  })

  it("never shares a mode or a decision between environments", async () => {
    stubPdp({ decision: false, mode: "enforce" })
    expect((await call("read")).ok).toBe(false)
    stubPdp({ decision: true, reason: "tool_grant", mode: "monitor" })
    const other = await call("read", {
      ...baseEnv,
      AUTHDOG_ENV_API_SECRET: "adenv_other",
    })
    expect(other).toMatchObject({ ok: true, mode: "monitor", decision: true })
  })

  it("records what would have been refused, with the reason", async () => {
    stubPdp({ decision: false, mode: "monitor" })
    const recorded: Record<string, unknown>[] = []
    const handler = vi.fn(async () => "ran")
    const guarded = withAuthdogToolGuard("srv1", "delete", baseEnv, handler, {
      telemetry: {
        record: () => {},
        flush: async () => {},
        recordToolCall: (_claims, event) => recorded.push({ ...event }),
      },
    })
    expect(await guarded({}, claims)).toBe("ran")
    expect(recorded).toEqual([
      expect.objectContaining({
        eventType: "MCP_TOOL_INVOKED",
        decision: "deny",
        reason: "tool_not_allowed",
        enforcementMode: "monitor",
        modeSource: "console",
      }),
    ])
  })
})
