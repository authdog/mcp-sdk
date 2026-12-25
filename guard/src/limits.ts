/**
 * Per-agent rate limit and call budget, counted in this process only.
 * A null limit means unlimited. Exceeding either cap denies the call.
 *
 * Memory is bounded: timestamps older than the window are trimmed on every
 * call, idle subjects are swept periodically, and the number of tracked
 * subjects is capped (oldest evicted first).
 */

export type AgentSlotDecision =
  | { ok: true }
  | { ok: false; reason: "rate_limit" | "budget" }

const WINDOW_MS = 60_000
const SWEEP_EVERY_MS = 5 * 60_000
const MAX_SUBJECTS = 10_000

type SlotState = { timestamps: number[]; total: number; lastSeenMs: number }

const slots = new Map<string, SlotState>()
let lastSweepMs = 0

const isCap = (value: number | null | undefined): value is number =>
  typeof value === "number" && Number.isFinite(value) && value >= 0

/** Drop timestamps at or before `windowStart`. The array is append-only sorted. */
function trimWindow(timestamps: number[], windowStart: number): void {
  let drop = 0
  while (
    drop < timestamps.length &&
    (timestamps[drop] as number) <= windowStart
  ) {
    drop++
  }
  if (drop > 0) timestamps.splice(0, drop)
}

function sweep(now: number): void {
  if (now - lastSweepMs < SWEEP_EVERY_MS) return
  lastSweepMs = now
  for (const [subject, state] of slots) {
    // A subject with a budget total must stay, its count is the guardrail.
    if (state.total === 0 && now - state.lastSeenMs > WINDOW_MS) {
      slots.delete(subject)
    }
  }
}

function stateFor(subject: string, now: number): SlotState {
  const existing = slots.get(subject)
  if (existing) {
    existing.lastSeenMs = now
    return existing
  }
  if (slots.size >= MAX_SUBJECTS) {
    const oldest = slots.keys().next().value
    if (oldest !== undefined) slots.delete(oldest)
  }
  const created: SlotState = { timestamps: [], total: 0, lastSeenMs: now }
  slots.set(subject, created)
  return created
}

export function consumeAgentSlot(input: {
  subject: string
  rateLimitPerMinute?: number | null
  callBudget?: number | null
  now?: number
}): AgentSlotDecision {
  const subject = input.subject.trim()
  if (!subject) return { ok: true }
  const hasBudget = isCap(input.callBudget)
  const hasLimit = isCap(input.rateLimitPerMinute)
  if (!hasBudget && !hasLimit) return { ok: true }

  const now = input.now ?? Date.now()
  sweep(now)
  const state = stateFor(subject, now)

  if (hasBudget && state.total >= (input.callBudget as number)) {
    return { ok: false, reason: "budget" }
  }
  if (hasLimit) {
    trimWindow(state.timestamps, now - WINDOW_MS)
    if (state.timestamps.length >= (input.rateLimitPerMinute as number)) {
      return { ok: false, reason: "rate_limit" }
    }
    state.timestamps.push(now)
  }
  if (hasBudget) state.total += 1
  return { ok: true }
}

/** Test/hook helper: forget every tracked subject. */
export function __clearAgentSlots() {
  slots.clear()
  lastSweepMs = 0
}
