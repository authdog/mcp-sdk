import { InsufficientScopeError } from "./exceptions.js";
import { AuthInfo } from "./types.js";

/**
 * Throw InsufficientScopeError unless the token was granted every required
 * scope. Comparison is exact and case sensitive; a longer scope never satisfies
 * a shorter one. Duplicates in `required` are reported once.
 */
export function requireScopes(
  auth: Pick<AuthInfo, "scopes"> | string[],
  required: string[],
): void {
  const granted = new Set(Array.isArray(auth) ? auth : auth.scopes);
  const wanted = [...new Set(required)];
  const missing = wanted.filter((scope) => !granted.has(scope));
  if (missing.length > 0) {
    throw new InsufficientScopeError(missing, wanted);
  }
}
