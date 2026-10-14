import {
  InsufficientScopeError as McpInsufficientScopeError,
  InvalidTokenError,
  ServerError,
} from "@modelcontextprotocol/sdk/server/auth/errors.js";
import type { OAuthTokenVerifier } from "@modelcontextprotocol/sdk/server/auth/provider.js";
import type { AuthInfo as McpAuthInfo } from "@modelcontextprotocol/sdk/server/auth/types.js";
import {
  APIError,
  AuthenticationError,
  InsufficientScopeError,
} from "./exceptions.js";
import type { AuthInfo } from "./types.js";

/** The part of AuthdogVerifier the adapter needs. */
export interface TokenVerifierSource {
  verifyToken(accessToken: string, signal?: AbortSignal): Promise<AuthInfo>;
}

export interface McpTokenVerifierOptions {
  /**
   * The RFC 8707 resource identifier of this MCP server. When set it is
   * reported as `AuthInfo.resource`, so `requireBearerAuth({ expectedResource })`
   * can confirm the token was issued for this server. The Authdog verifier has
   * already checked `aud` when you configured `audience`.
   */
  resource?: string | URL;
}

/**
 * Adapt an AuthdogVerifier to the official MCP TypeScript SDK's
 * `OAuthTokenVerifier`, for use with `requireBearerAuth`.
 *
 * Errors are translated to the MCP SDK's own error types, which is what makes
 * `requireBearerAuth` answer correctly: a rejected token becomes HTTP 401, an
 * insufficient scope 403, and a verification that could not be completed 500
 * (the MCP middleware has no 503). Without this translation the middleware
 * answers 500 for every Authdog error.
 *
 * Note `requireBearerAuth` rejects tokens with no expiry: userinfo and
 * introspection results without one are reported as 401 by the middleware.
 */
export function createMcpTokenVerifier(
  verifier: TokenVerifierSource,
  options: McpTokenVerifierOptions = {},
): OAuthTokenVerifier {
  const resource = options.resource === undefined ? undefined : new URL(String(options.resource));

  return {
    async verifyAccessToken(token: string): Promise<McpAuthInfo> {
      let info: AuthInfo;
      try {
        info = await verifier.verifyToken(token);
      } catch (error) {
        if (error instanceof InsufficientScopeError) {
          throw new McpInsufficientScopeError("Insufficient scope");
        }
        if (error instanceof AuthenticationError) {
          throw new InvalidTokenError("Invalid or expired token");
        }
        if (error instanceof APIError) {
          throw new ServerError("Token verification is temporarily unavailable");
        }
        throw error;
      }

      const claims = info.claims ?? {};
      const clientId =
        typeof claims.client_id === "string" && claims.client_id
          ? claims.client_id
          : typeof claims.azp === "string" && claims.azp
            ? claims.azp
            : info.subject;

      return {
        token: info.token,
        clientId,
        scopes: info.scopes,
        expiresAt: info.expiresAt ? Math.floor(info.expiresAt.getTime() / 1000) : undefined,
        ...(resource ? { resource } : {}),
        extra: { subject: info.subject, username: info.username, email: info.email },
      };
    },
  };
}
