import { APIError } from "./exceptions.js";

/**
 * Stop waiting for shared work when the caller aborts. The work itself (a JWKS
 * or discovery fetch other callers may be waiting on) keeps running.
 */
export function abortable<T>(work: Promise<T>, signal?: AbortSignal): Promise<T> {
  if (!signal) return work;
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(new APIError("Request cancelled"));
    if (signal.aborted) {
      work.catch(() => undefined);
      onAbort();
      return;
    }
    signal.addEventListener("abort", onAbort, { once: true });
    work.then(resolve, reject).finally(() => signal.removeEventListener("abort", onAbort));
  });
}
