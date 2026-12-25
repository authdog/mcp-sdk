import { afterEach, describe, expect, it } from "vitest"
import { __clearAgentSlots, consumeAgentSlot } from "./limits.js"

describe("consumeAgentSlot", () => {
  afterEach(() => __clearAgentSlots())

  it("allows everything when no caps are set", () => {
    for (let i = 0; i < 5; i++) {
      expect(consumeAgentSlot({ subject: "a" })).toEqual({ ok: true })
    }
  })

  it("enforces a sliding per-minute window", () => {
    const base = 1_000_000
    const call = (now: number) =>
      consumeAgentSlot({ subject: "a", rateLimitPerMinute: 2, now })
    expect(call(base).ok).toBe(true)
    expect(call(base + 1).ok).toBe(true)
    expect(call(base + 2)).toEqual({ ok: false, reason: "rate_limit" })
    // First call falls out of the window after 60s.
    expect(call(base + 60_001).ok).toBe(true)
  })

  it("enforces a lifetime budget and ranks it before the rate limit", () => {
    const opts = { subject: "b", callBudget: 1, rateLimitPerMinute: 0 }
    // Budget still has room, but the rate limit of 0 denies.
    expect(consumeAgentSlot(opts)).toEqual({ ok: false, reason: "rate_limit" })
    expect(consumeAgentSlot({ subject: "b", callBudget: 1 }).ok).toBe(true)
    expect(consumeAgentSlot({ subject: "b", callBudget: 1 })).toEqual({
      ok: false,
      reason: "budget",
    })
  })

  it("ignores negative or non-finite caps", () => {
    expect(
      consumeAgentSlot({
        subject: "c",
        rateLimitPerMinute: -1,
        callBudget: NaN,
      }).ok,
    ).toBe(true)
  })
})
