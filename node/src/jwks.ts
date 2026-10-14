import axios from "axios";
import { APIError } from "./exceptions.js";
import { withRetry } from "./retry.js";

export interface JwksStoreOptions {
  jwksUri: string;
  timeoutMs: number;
  cacheSeconds: number;
  cooldownSeconds: number;
  maxRetries?: number;
  retryBaseDelayMs?: number;
  /** Milliseconds since epoch; injectable for tests. */
  now: () => number;
}

const MAX_STALE_MS = 24 * 60 * 60 * 1000;

type Jwk = Record<string, unknown> & { kid?: string };

/**
 * Keeps the issuer's signing keys.
 *
 * - Concurrent callers share one in-flight fetch (no stampede).
 * - Keys are refreshed after `cacheSeconds`; if the refresh fails the cached
 *   keys keep being used (for at most a day), so an issuer outage does not
 *   take verification down.
 * - A token naming an unknown `kid` triggers at most one refresh per
 *   `cooldownSeconds`, so a flood of bad tokens cannot hammer the issuer, while
 *   a rotated key is picked up quickly.
 * - With no cached keys, a failed fetch is an APIError (fail closed).
 */
export class JwksStore {
  private keys?: Jwk[];
  private fetchedAt = 0;
  private lastAttempt = Number.NEGATIVE_INFINITY;
  private inflight?: Promise<void>;

  constructor(private readonly options: JwksStoreOptions) {}

  async keysFor(kid: string | undefined): Promise<Jwk[]> {
    const now = this.options.now();
    if (!this.keys) {
      await this.refresh();
      return this.keys!;
    }
    const stale = now - this.fetchedAt >= this.options.cacheSeconds * 1000;
    const unknownKid = kid !== undefined && !this.keys.some((k) => k.kid === kid);
    if ((stale || unknownKid) && this.cooldownElapsed(now)) {
      try {
        await this.refresh();
      } catch (error) {
        if (now - this.fetchedAt > MAX_STALE_MS) throw error;
        // Otherwise keep serving the cached keys.
      }
    }
    return this.keys;
  }

  private cooldownElapsed(now: number): boolean {
    return now - this.lastAttempt >= this.options.cooldownSeconds * 1000;
  }

  private refresh(): Promise<void> {
    if (!this.inflight) {
      this.lastAttempt = this.options.now();
      this.inflight = this.fetch().finally(() => {
        this.inflight = undefined;
      });
    }
    return this.inflight;
  }

  private async fetch(): Promise<void> {
    try {
      const { data } = await withRetry(
        () => axios.get(this.options.jwksUri, { timeout: this.options.timeoutMs }),
        this.options,
      );
      if (!data || !Array.isArray(data.keys)) {
        throw new Error("invalid JWKS");
      }
      this.keys = data.keys as Jwk[];
      this.fetchedAt = this.options.now();
    } catch {
      throw new APIError(
        "Token verification failed: could not reach the JWKS endpoint or it returned an invalid response",
      );
    }
  }
}
