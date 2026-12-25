/**
 * Small helpers shared by every SDK layer. Internal: not part of the public
 * `exports` map, so the shape can change without a release note.
 */

/** `"true"` (any case, surrounding whitespace ignored) enables a flag. */
export const flagEnabled = (value: unknown): boolean =>
  String(value ?? "")
    .trim()
    .toLowerCase() === "true"

/** Strip trailing slashes so `${base}/path` never doubles a `/`. */
export const trimTrailingSlashes = (value: string): string =>
  value.replace(/\/+$/, "")

/** Authdog public API base + env secret, or null when either is missing. */
export function apiCredentials(env: {
  AUTHDOG_API_BASE_URL?: string
  AUTHDOG_ENV_API_SECRET?: string
}): { base: string; secret: string } | null {
  const base = trimTrailingSlashes((env.AUTHDOG_API_BASE_URL ?? "").trim())
  const secret = (env.AUTHDOG_ENV_API_SECRET ?? "").trim()
  return base && secret ? { base, secret } : null
}

/** Split a space- or comma-separated list into trimmed, non-empty values. */
export const splitList = (raw: string | undefined | null): string[] =>
  raw
    ? raw
        .split(/[\s,]+/g)
        .map((value) => value.trim())
        .filter(Boolean)
    : []

/**
 * `fetch` with a hard deadline. A slow control plane must never stall a tool
 * call indefinitely, every SDK network hop goes through this.
 */
export async function fetchWithTimeout(
  input: string,
  init: RequestInit,
  timeoutMs: number,
): Promise<Response> {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)
  try {
    return await fetch(input, { ...init, signal: controller.signal })
  } finally {
    clearTimeout(timer)
  }
}

/**
 * Insertion-ordered cache with a hard entry cap. Oldest entries are evicted
 * once `maxEntries` is reached, so a worker that sees many distinct subjects
 * cannot grow memory without bound. Reads refresh recency (LRU).
 */
export class BoundedCache<V> {
  private readonly entries = new Map<string, V>()

  constructor(private readonly maxEntries: number) {}

  get(key: string): V | undefined {
    const value = this.entries.get(key)
    if (value === undefined) return undefined
    this.entries.delete(key)
    this.entries.set(key, value)
    return value
  }

  set(key: string, value: V): void {
    if (this.entries.has(key)) this.entries.delete(key)
    this.entries.set(key, value)
    while (this.entries.size > this.maxEntries) {
      const oldest = this.entries.keys().next().value
      if (oldest === undefined) break
      this.entries.delete(oldest)
    }
  }

  delete(key: string): void {
    this.entries.delete(key)
  }

  clear(): void {
    this.entries.clear()
  }

  get size(): number {
    return this.entries.size
  }
}

/**
 * Coalesce concurrent calls for the same key into one in-flight promise, so
 * a burst of requests after a cache expiry triggers a single upstream fetch.
 */
export class SingleFlight<V> {
  private readonly inflight = new Map<string, Promise<V>>()

  run(key: string, work: () => Promise<V>): Promise<V> {
    const existing = this.inflight.get(key)
    if (existing) return existing
    const promise = work().finally(() => {
      this.inflight.delete(key)
    })
    this.inflight.set(key, promise)
    return promise
  }

  clear(): void {
    this.inflight.clear()
  }
}
