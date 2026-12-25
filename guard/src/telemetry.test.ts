import { afterEach, describe, expect, it, vi } from "vitest"
import { createAuthdogTelemetry } from "./telemetry.js"

const enabledEnv = {
  MCP_TELEMETRY: "true",
  AUTHDOG_API_BASE_URL: "https://api.authdog.com",
  AUTHDOG_ENV_API_SECRET: "adenv_test",
}

const captureFetch = () => {
  const fn = vi.fn(async () => new Response("{}", { status: 200 }))
  vi.stubGlobal("fetch", fn)
  return fn
}

describe("createAuthdogTelemetry", () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
  })

  it("does nothing when telemetry is disabled", async () => {
    const fetchMock = captureFetch()
    const t = createAuthdogTelemetry({ ...enabledEnv, MCP_TELEMETRY: "false" })
    t.record({ eventType: "MCP_TOOL_INVOKED", toolName: "read" })
    await t.flush()
    expect(fetchMock).not.toHaveBeenCalled()
  })

  it("flushes buffered events to /v1/mcp/events with the env secret", async () => {
    const fetchMock = captureFetch()
    const t = createAuthdogTelemetry(enabledEnv)
    t.record({ eventType: "MCP_TOOL_INVOKED", toolName: "read" })
    await t.flush()

    expect(fetchMock).toHaveBeenCalledOnce()
    const [url, init] = fetchMock.mock.calls[0] as any as [string, RequestInit]
    expect(url).toBe("https://api.authdog.com/v1/mcp/events")
    expect((init as RequestInit).headers).toMatchObject({
      Authorization: "Bearer adenv_test",
    })
    const body = JSON.parse((init as RequestInit).body as string)
    expect(body.events[0].toolName).toBe("read")
  })

  it("derives subject and act chain from claims in recordToolCall", async () => {
    const fetchMock = captureFetch()
    const t = createAuthdogTelemetry(enabledEnv)
    t.recordToolCall(
      { client_id: "client:agent-1", act: { sub: "client:agent-1" } },
      { eventType: "MCP_TOOL_INVOKED", toolName: "read", serverId: "srv1" },
    )
    await t.flush()
    const body = JSON.parse(
      ((fetchMock.mock.calls[0] as any)[1] as RequestInit).body as string,
    )
    expect(body.events[0].subject).toBe("client:agent-1")
    expect(body.events[0].actChain).toEqual({ sub: "client:agent-1" })
  })

  it("auto-flushes once the buffer reaches the threshold", async () => {
    const fetchMock = captureFetch()
    const t = createAuthdogTelemetry(enabledEnv)
    for (let i = 0; i < 20; i++) {
      t.record({ eventType: "MCP_TOOL_INVOKED", toolName: `t${i}` })
    }
    // Auto-flush fired at 20 without an explicit flush().
    await Promise.resolve()
    expect(fetchMock).toHaveBeenCalledOnce()
  })
})

describe("createAuthdogTelemetry batching", () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
  })

  it("stamps a timestamp and exposes pending/enabled", async () => {
    const fetchMock = captureFetch()
    const t = createAuthdogTelemetry(enabledEnv)
    expect(t.enabled).toBe(true)
    t.record({ eventType: "MCP_TOOL_INVOKED", toolName: "read" })
    expect(t.pending).toBe(1)
    await t.flush()
    expect(t.pending).toBe(0)
    const body = JSON.parse(
      ((fetchMock.mock.calls[0] as any)[1] as RequestInit).body as string,
    )
    expect(typeof body.events[0].timestamp).toBe("string")
  })

  it("splits an oversized flush into 50-event batches instead of dropping", async () => {
    const fetchMock = captureFetch()
    const t = createAuthdogTelemetry(enabledEnv)
    // Collect 120 events without the auto-flush sending (flush is async and
    // swaps the buffer synchronously, so record in one tick after each swap).
    for (let i = 0; i < 19; i++) t.record({ eventType: "MCP_TOOL_INVOKED" })
    expect(fetchMock).not.toHaveBeenCalled()
    // Force a large direct batch through the same path used by flush.
    const { postMcpEvents } = await import("./internal/events.js")
    await postMcpEvents(
      enabledEnv,
      Array.from({ length: 120 }, () => ({ eventType: "MCP_TOOL_INVOKED" })),
    )
    const sizes = fetchMock.mock.calls.map(
      (call) =>
        JSON.parse(((call as any)[1] as RequestInit).body as string).events
          .length,
    )
    expect(sizes).toEqual([50, 50, 20])
  })

  it("reports disabled when credentials are missing", () => {
    const t = createAuthdogTelemetry({ MCP_TELEMETRY: "true" })
    expect(t.enabled).toBe(false)
    t.record({ eventType: "MCP_TOOL_INVOKED" })
    expect(t.pending).toBe(0)
  })
})
