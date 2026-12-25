import { describe, expect, it, vi } from "vitest"
import {
  apiCredentials,
  BoundedCache,
  flagEnabled,
  SingleFlight,
  splitList,
} from "./env.js"

describe("flagEnabled", () => {
  it("accepts true in any case with whitespace", () => {
    expect(flagEnabled("true")).toBe(true)
    expect(flagEnabled(" TRUE ")).toBe(true)
    expect(flagEnabled("1")).toBe(false)
    expect(flagEnabled(undefined)).toBe(false)
  })
})

describe("splitList", () => {
  it("splits on commas and whitespace", () => {
    expect(splitList(" a, b\tc  ")).toEqual(["a", "b", "c"])
    expect(splitList(undefined)).toEqual([])
  })
})

describe("apiCredentials", () => {
  it("trims trailing slashes and requires both values", () => {
    expect(
      apiCredentials({
        AUTHDOG_API_BASE_URL: "https://api.authdog.com///",
        AUTHDOG_ENV_API_SECRET: " adenv_x ",
      }),
    ).toEqual({ base: "https://api.authdog.com", secret: "adenv_x" })
    expect(apiCredentials({ AUTHDOG_API_BASE_URL: "https://x" })).toBeNull()
  })
})

describe("BoundedCache", () => {
  it("evicts the least recently used entry past the cap", () => {
    const cache = new BoundedCache<number>(2)
    cache.set("a", 1)
    cache.set("b", 2)
    cache.get("a")
    cache.set("c", 3)
    expect(cache.get("b")).toBeUndefined()
    expect(cache.get("a")).toBe(1)
    expect(cache.get("c")).toBe(3)
    expect(cache.size).toBe(2)
  })
})

describe("SingleFlight", () => {
  it("coalesces concurrent calls for one key", async () => {
    const flight = new SingleFlight<number>()
    const work = vi.fn(async () => 42)
    const [a, b] = await Promise.all([
      flight.run("k", work),
      flight.run("k", work),
    ])
    expect(a).toBe(42)
    expect(b).toBe(42)
    expect(work).toHaveBeenCalledOnce()
    await flight.run("k", work)
    expect(work).toHaveBeenCalledTimes(2)
  })
})
