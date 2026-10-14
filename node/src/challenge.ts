import { APIError, AuthenticationError, InsufficientScopeError } from "./exceptions.js";

export type ChallengeKind = "missing_token" | "invalid_token" | "insufficient_scope";

export interface ChallengeOptions {
  kind: ChallengeKind;
  /** Scopes the resource requires; only used for insufficient_scope. */
  scopes?: string[];
  /** URL of the RFC 9728 protected resource metadata document. */
  resourceMetadataUrl?: string;
}

export interface Challenge {
  status: 401 | 403;
  /** Value for the `WWW-Authenticate` response header. */
  header: string;
}

const quote = (value: string): string => `"${value.replace(/[\\"]/g, "\\$&")}"`;

/**
 * Build the RFC 6750 / RFC 9728 `WWW-Authenticate` challenge for a failed
 * request: 401 when credentials are missing or rejected, 403 when the token is
 * valid but lacks scopes.
 */
export function buildChallenge(options: ChallengeOptions): Challenge {
  const params: string[] = [];
  let status: 401 | 403;
  switch (options.kind) {
    case "missing_token":
      status = 401;
      break;
    case "invalid_token":
      status = 401;
      params.push(`error=${quote("invalid_token")}`);
      break;
    case "insufficient_scope":
      status = 403;
      params.push(`error=${quote("insufficient_scope")}`);
      if (options.scopes && options.scopes.length > 0) {
        params.push(`scope=${quote(options.scopes.join(" "))}`);
      }
      break;
    default:
      throw new TypeError(`Unknown challenge kind: ${String(options.kind)}`);
  }
  if (options.resourceMetadataUrl) {
    params.push(`resource_metadata=${quote(options.resourceMetadataUrl)}`);
  }
  return { status, header: params.length ? `Bearer ${params.join(", ")}` : "Bearer" };
}

/**
 * Map a verification error to an HTTP response. An authentication error is a
 * 401 invalid_token, an insufficient scope error a 403, and an API error (the
 * token could not be checked) a 503 with no Bearer challenge, because the
 * client did nothing wrong. Returns null for errors this SDK does not own.
 */
export function challengeForError(
  error: unknown,
  resourceMetadataUrl?: string,
): { status: 401 | 403 | 503; header?: string } | null {
  if (error instanceof InsufficientScopeError) {
    return buildChallenge({ kind: "insufficient_scope", scopes: error.requiredScopes, resourceMetadataUrl });
  }
  if (error instanceof AuthenticationError) {
    return buildChallenge({ kind: "invalid_token", resourceMetadataUrl });
  }
  if (error instanceof APIError) {
    return { status: 503 };
  }
  return null;
}
