import { afterEach, describe, expect, it, vi } from "vitest"
import {
  __clearDiscoveryCache,
  authenticateRequest,
  readBearerToken,
} from "./auth.js"

vi.mock("keylab", () => ({
  verifyTokenWithPublicKey: vi.fn(async () => {
    throw new Error("not a jwt")
  }),
}))

const req = (authorization?: string, url = "https://mcp.local/mcp") =>
  new Request(url, { headers: authorization ? { authorization } : {} })

describe("readBearerToken", () => {
  it("accepts a case-insensitive scheme and extra spacing", () => {
    expect(readBearerToken(req("Bearer abc"), {})).toBe("abc")
    expect(readBearerToken(req("bearer abc"), {})).toBe("abc")
    expect(readBearerToken(req("BEARER   abc  "), {})).toBe("abc")
  })

  it("rejects other schemes, empty and malformed tokens", () => {
    expect(readBearerToken(req("Basic abc"), {})).toBeNull()
    expect(readBearerToken(req("Bearer"), {})).toBeNull()
    expect(readBearerToken(req("Bearer a b"), {})).toBeNull()
    expect(readBearerToken(req(), {})).toBeNull()
  })

  it("reads access_token from the query only when enabled", () => {
    const url = "https://mcp.local/mcp?access_token=q"
    expect(readBearerToken(req(undefined, url), {})).toBeNull()
    expect(
      readBearerToken(req(undefined, url), { MCP_ALLOW_QUERY_TOKEN: "true" }),
    ).toBe("q")
  })
})

describe("OIDC discovery", () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    __clearDiscoveryCache()
  })

  const env = {
    AUTHDOG_OIDC_ISSUER: "https://identity.authdog.com/oidc/env-a",
    MCP_JWT_ONLY: "true",
  }

  it("fetches discovery once for concurrent requests, then serves from cache", async () => {
    const fetchMock = vi.fn(
      async () =>
        new Response(
          JSON.stringify({
            issuer: env.AUTHDOG_OIDC_ISSUER,
            jwks_uri: `${env.AUTHDOG_OIDC_ISSUER}/.well-known/jwks.json`,
          }),
          { status: 200 },
        ),
    )
    vi.stubGlobal("fetch", fetchMock)
    await Promise.all([
      authenticateRequest(req("Bearer x.y.z"), env),
      authenticateRequest(req("Bearer x.y.z"), env),
    ])
    await authenticateRequest(req("Bearer x.y.z"), env)
    expect(fetchMock).toHaveBeenCalledOnce()
    expect(String((fetchMock.mock.calls[0] as unknown[])[0])).toBe(
      `${env.AUTHDOG_OIDC_ISSUER}/.well-known/openid-configuration`,
    )
  })

  it("does not rewrite the introspection endpoint to localhost outside dev mode", async () => {
    const fetchMock = vi.fn(async (input: string | URL | Request) => {
      const url = String(input)
      if (url.includes("openid-configuration")) {
        return new Response(
          JSON.stringify({
            issuer: "https://localhost:8787/oidc/env-a",
            introspection_endpoint: "https://localhost:8787/oidc/introspect",
          }),
          { status: 200 },
        )
      }
      return new Response(JSON.stringify({ active: false }), { status: 200 })
    })
    vi.stubGlobal("fetch", fetchMock)
    const opaqueEnv = {
      AUTHDOG_OIDC_ISSUER: "https://localhost:8787/oidc/env-a",
      AUTHDOG_INTROSPECTION_CLIENT_ID: "id",
      AUTHDOG_INTROSPECTION_CLIENT_SECRET: "secret",
      MCP_ALLOW_OPAQUE_INTROSPECTION: "true",
    }
    await authenticateRequest(req("Bearer opaque"), opaqueEnv)
    const urls = fetchMock.mock.calls.map((call) => String(call[0]))
    expect(urls).toContain("https://localhost:8787/oidc/introspect")
    expect(urls.some((url) => url.startsWith("http://127.0.0.1"))).toBe(false)

    __clearDiscoveryCache()
    fetchMock.mockClear()
    await authenticateRequest(req("Bearer opaque"), {
      ...opaqueEnv,
      AUTHDOG_DEV_MODE: "true",
    })
    const devUrls = fetchMock.mock.calls.map((call) => String(call[0]))
    expect(devUrls).toContain("http://127.0.0.1:8787/oidc/introspect")
  })
})
