import { verifyTokenWithPublicKey } from "keylab"
import { afterEach, describe, expect, it, vi } from "vitest"
import { authenticateRequest, buildProtectedResourceMetadata } from "./auth.js"

vi.mock("keylab", () => ({
  verifyTokenWithPublicKey: vi.fn(),
}))

const mockedVerifyToken = vi.mocked(verifyTokenWithPublicKey)

function unsignedToken(payload: Record<string, unknown>): string {
  const encoded = Buffer.from(JSON.stringify(payload)).toString("base64url")
  return `header.${encoded}.signature`
}

const discoveryResponse = () =>
  new Response(
    JSON.stringify({
      issuer: "https://identity.authdog.com/oidc/test",
      jwks_uri: "https://identity.authdog.com/oidc/test/.well-known/jwks.json",
    }),
    {
      status: 200,
      headers: { "Content-Type": "application/json" },
    },
  )

describe("MCP token authentication", () => {
  afterEach(() => {
    vi.restoreAllMocks()
  })

  it("rejects a signed token when the issuer claim is missing", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => discoveryResponse()),
    )
    mockedVerifyToken.mockResolvedValue({
      protectedHeader: { alg: "RS256" },
      payload: {
        aud: "https://api.authdog.com/mcp",
        scope: "mcp:invoke",
      },
    } as Awaited<ReturnType<typeof verifyTokenWithPublicKey>>)

    const result = await authenticateRequest(
      new Request("https://api.authdog.com/mcp", {
        headers: {
          Authorization: `Bearer ${unsignedToken({})}`,
        },
      }),
      {
        AUTHDOG_OIDC_ISSUER: "https://identity.authdog.com/oidc/test",
        AUTHDOG_OIDC_AUDIENCE: "https://api.authdog.com/mcp",
        MCP_REQUIRED_SCOPES: "mcp:invoke",
        MCP_JWT_ONLY: "true",
      },
    )

    expect(result).toEqual({
      ok: false,
      status: 401,
      message: "Token issuer mismatch",
    })
  })

  it("rejects a token minted for a sibling environment on the same host", async () => {
    // Token issued by env "other", verifies against its own JWKS, but the
    // server is configured for env "test". Cross-env acceptance is off by
    // default, so this must be rejected as an issuer mismatch.
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => discoveryResponse()),
    )
    mockedVerifyToken.mockResolvedValue({
      protectedHeader: { alg: "RS256" },
      payload: {
        iss: "https://identity.authdog.com/oidc/other",
        aud: "https://api.authdog.com/mcp",
        scope: "mcp:invoke",
      },
    } as Awaited<ReturnType<typeof verifyTokenWithPublicKey>>)

    const result = await authenticateRequest(
      new Request("https://api.authdog.com/mcp", {
        headers: {
          Authorization: `Bearer ${unsignedToken({
            iss: "https://identity.authdog.com/oidc/other",
          })}`,
        },
      }),
      {
        AUTHDOG_OIDC_ISSUER: "https://identity.authdog.com/oidc/test",
        AUTHDOG_OIDC_AUDIENCE: "https://api.authdog.com/mcp",
        MCP_REQUIRED_SCOPES: "mcp:invoke",
        MCP_JWT_ONLY: "true",
      },
    )

    expect(result).toEqual({
      ok: false,
      status: 401,
      message: "Token issuer mismatch",
    })
  })

  it("accepts a sibling-env token only when AUTHDOG_ALLOW_ENV_SUBISSUERS is set", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => discoveryResponse()),
    )
    mockedVerifyToken.mockResolvedValue({
      protectedHeader: { alg: "RS256" },
      payload: {
        iss: "https://identity.authdog.com/oidc/other",
        aud: "https://api.authdog.com/mcp",
        scope: "mcp:invoke",
      },
    } as Awaited<ReturnType<typeof verifyTokenWithPublicKey>>)

    const result = await authenticateRequest(
      new Request("https://api.authdog.com/mcp", {
        headers: {
          Authorization: `Bearer ${unsignedToken({
            iss: "https://identity.authdog.com/oidc/other",
          })}`,
        },
      }),
      {
        AUTHDOG_OIDC_ISSUER: "https://identity.authdog.com/oidc/test",
        AUTHDOG_OIDC_AUDIENCE: "https://api.authdog.com/mcp",
        MCP_REQUIRED_SCOPES: "mcp:invoke",
        MCP_JWT_ONLY: "true",
        AUTHDOG_ALLOW_ENV_SUBISSUERS: "true",
      },
    )

    expect(result.ok).toBe(true)
  })

  it("does not expose JWT parser details to clients", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => discoveryResponse()),
    )
    mockedVerifyToken.mockRejectedValue(
      new Error("sensitive parser implementation detail"),
    )

    const result = await authenticateRequest(
      new Request("https://api.authdog.com/mcp", {
        headers: {
          Authorization: `Bearer ${unsignedToken({
            iss: "https://identity.authdog.com/oidc/test",
          })}`,
        },
      }),
      {
        AUTHDOG_OIDC_ISSUER: "https://identity.authdog.com/oidc/test",
        MCP_JWT_ONLY: "true",
      },
    )

    expect(result).toEqual({
      ok: false,
      status: 401,
      message: "Access token could not be verified as a JWT",
    })
  })
})

describe("buildProtectedResourceMetadata (RFC 9728, conformance C-003)", () => {
  const request = new Request(
    "https://mcp.example.com/.well-known/oauth-protected-resource",
  )

  it("names the resource and the authorization server", () => {
    const metadata = buildProtectedResourceMetadata(request, {
      MCP_PROTECTED_RESOURCE: "https://mcp.example.com/mcp",
      AUTHDOG_OIDC_ISSUER: "https://id.authdog.com/oidc/env-1",
    } as any)
    expect(metadata.resource).toBe("https://mcp.example.com/mcp")
    expect(new URL(metadata.resource).protocol).toBe("https:")
    expect(metadata.authorization_servers).toEqual([
      "https://id.authdog.com/oidc/env-1",
    ])
    expect(metadata.bearer_methods_supported).toEqual(["header"])
  })

  it("defaults the resource to the request origin", () => {
    const metadata = buildProtectedResourceMetadata(request, {} as any)
    expect(metadata.resource).toBe("https://mcp.example.com/mcp")
  })

  it("omits authorization_servers instead of publishing an empty list", () => {
    const metadata = buildProtectedResourceMetadata(request, {} as any)
    expect("authorization_servers" in metadata).toBe(false)
  })
})
