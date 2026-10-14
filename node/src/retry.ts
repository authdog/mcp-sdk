import axios from "axios";

export interface RetryOptions {
  /** Retries after the first attempt (default 0: retry is opt-in). */
  maxRetries?: number;
  /** Base backoff in milliseconds; doubles each attempt with jitter (default 100). */
  retryBaseDelayMs?: number;
}

const RETRYABLE_STATUS = new Set([502, 503, 504]);

function isRetryable(error: unknown): boolean {
  if (!axios.isAxiosError(error)) return false;
  if (error.response) return RETRYABLE_STATUS.has(error.response.status);
  // No response: a timeout is retryable; a cancelled request is not.
  return error.code === "ECONNABORTED" || error.code === "ETIMEDOUT";
}

/**
 * Run an idempotent request, retrying transient failures (timeouts, 502, 503,
 * 504) with bounded, jittered exponential backoff. A 401 or any other status
 * is never retried.
 */
export async function withRetry<T>(run: () => Promise<T>, options: RetryOptions): Promise<T> {
  const max = Math.max(0, options.maxRetries ?? 0);
  const base = options.retryBaseDelayMs ?? 100;
  for (let attempt = 0; ; attempt++) {
    try {
      return await run();
    } catch (error) {
      if (attempt >= max || !isRetryable(error)) throw error;
      const delay = base * 2 ** attempt * (0.5 + Math.random() / 2);
      await new Promise((resolve) => setTimeout(resolve, delay));
    }
  }
}
