import { describe, expect, it } from "vitest"
import { AuthdogMcpAuthProvider } from "./provider.js"

describe("AuthdogMcpAuthProvider", () => {
  it("returns unauthorized when Authorization header is missing", async () => {
    const provider = new AuthdogMcpAuthProvider({ env: {} })
    const result = await provider.validateAccessToken(null)
    expect(result.ok).toBe(false)
    if (!result.ok) {
      expect(result.status).toBe(401)
    }
  })
})
